use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use yive::miner::generate;
use yive::node::{Config, Node};
use yive::params::*;
use yive::types::*;
use yive::{crypto, rpc};

fn config(name: &str, peers: &[&Arc<Node>]) -> Config {
    Config {
        params: Params::regtest(),
        datadir: std::env::temp_dir().join(format!("yive-net-{name}-{}", hex::encode(crypto::random_bytes::<6>()))),
        listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        nodes: peers.iter().map(|p| format!("127.0.0.1:{}", p.net.port())).collect(),
        connect_only: true,
        mine: false,
        threads: Some(2),
        solo: false,
        server: false,
        wallet_port: None,
    }
}
fn node(name: &str, peers: &[&Arc<Node>]) -> Arc<Node> {
    Node::start(config(name, peers)).unwrap()
}
fn wait(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(60), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn tip(n: &Node) -> Hash {
    n.chain.lock().tip()
}
fn level(n: &Node) -> bool {
    let h = n.chain.lock().height();
    n.wallet.lock().scanned_height() == Some(h)
}
fn assert_supply(n: &Node) {
    let c = n.chain.lock();
    assert_eq!(c.coin_stats().unwrap().1, n.params.issued(c.height()));
}

#[test]
fn sync_pay_and_heal() {
    let a = node("a", &[]);
    generate(&a, 2300).unwrap(); // more than one batch of headers
    let b = node("b", &[&a]);
    let c = node("c", &[&b]); // only reaches a through b
    wait("initial sync", || tip(&b) == tip(&a) && tip(&c) == tip(&a));
    wait("wallets", || level(&a) && level(&c));

    // A payment from a to c crosses b.
    let to = c.wallet.lock().receive_address();
    let before = a.balance().available;
    let p = a.prepare(&to, 5 * COIN, "lunch", None).unwrap();
    a.send(&p).unwrap();
    wait("payment relayed", || c.balance().pending == 5 * COIN);
    assert_eq!(a.balance().available, before - 5 * COIN - p.fee);
    // c mines it, so c also earns the fee.
    generate(&c, 1).unwrap();
    wait("block relayed", || tip(&a) == tip(&c) && level(&a) && level(&c));
    assert_eq!(c.balance().available, 5 * COIN);
    assert_eq!(c.balance().immature, a.params.subsidy(2301) + p.fee);
    let h = a.wallet.lock().history(2301);
    let sent = h.iter().find(|t| t.kind == "sent").unwrap();
    assert_eq!((sent.confirmations, sent.debit, sent.note.as_str()), (1, 5 * COIN + p.fee, "lunch"));

    // Network split: d mines alone, the others mine more, then d rejoins.
    let d = node("d", &[]);
    generate(&d, 5).unwrap();
    assert_ne!(tip(&d), tip(&a));
    wait("d scanned", || level(&d));
    assert!(d.balance().immature > 0);
    d.net.add_node(&format!("127.0.0.1:{}", a.net.port()));
    wait("split healed", || tip(&d) == tip(&a) && level(&d));
    assert_eq!(d.balance(), Default::default(), "orphaned rewards must vanish");
    [&a, &b, &c, &d].into_iter().for_each(|n| assert_supply(n));

    // Background mining works and spreads.
    let h = a.chain.lock().height();
    a.miner.set_enabled(true);
    wait("miner", || a.chain.lock().height() > h + 3);
    a.miner.set_enabled(false);
    wait("mined blocks spread", || tip(&d) == tip(&a));
    [a, b, c, d].iter().for_each(|n| n.shutdown());
}

#[test]
fn double_spend_across_a_split() {
    let a = node("ds-a", &[]);
    generate(&a, 101).unwrap();
    let b = node("ds-b", &[&a]);
    wait("sync", || tip(&b) == tip(&a) && level(&a));
    let words = a.wallet.lock().recovery_phrase(None).unwrap();
    let shop = b.wallet.lock().receive_address();

    // The same wallet on a second, isolated node spends the same coin elsewhere.
    let evil = node("ds-evil", &[&a]);
    wait("evil sync", || tip(&evil) == tip(&a));
    evil.wallet.lock().restore(&words, &evil.params).unwrap();
    wait("evil wallet", || level(&evil) && evil.balance().available > 0);
    evil.shutdown();
    let mut cfg = config("x", &[]);
    cfg.datadir = evil.datadir.clone();
    drop(evil);
    let mut again = None;
    let t = Instant::now();
    while again.is_none() {
        let c = Config { params: cfg.params.clone(), datadir: cfg.datadir.clone(), nodes: vec![], ..config("x", &[]) };
        again = Node::start(c).ok();
        assert!(t.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(100));
    }
    let evil = again.unwrap();
    let own = evil.wallet.lock().new_address("mine").unwrap();
    let p = evil.prepare(&own, 20 * COIN, "", None).unwrap();
    evil.send(&p).unwrap();
    generate(&evil, 3).unwrap();

    let p = a.prepare(&shop, 20 * COIN, "", None).unwrap();
    a.send(&p).unwrap();
    generate(&a, 1).unwrap();
    wait("shop sees payment", || level(&b) && b.balance().available == 20 * COIN);
    // The longer chain wins, as in Bitcoin. This is why people wait for confirmations.
    evil.net.add_node(&format!("127.0.0.1:{}", a.net.port()));
    wait("reorg", || tip(&a) == tip(&evil) && tip(&b) == tip(&evil) && level(&b));
    assert_eq!(b.balance().available, 0);
    [&a, &b, &evil].into_iter().for_each(|n| assert_supply(n));
    [a, b, evil].iter().for_each(|n| n.shutdown());
}

/// A payment announced while a node is still downloading blocks must not be lost.
#[test]
fn payments_reach_nodes_that_were_behind() {
    let a = node("late-a", &[]);
    generate(&a, 600).unwrap();
    wait("scan", || level(&a));
    let to = a.wallet.lock().receive_address();
    let before = a.prepare(&to, COIN, "", None).unwrap();
    a.send(&before).unwrap();
    for i in 0..6 {
        let b = node(&format!("late-{i}"), &[&a]);
        // Land at a different point in the initial download each time.
        wait("started", || b.chain.lock().height() >= i * 90);
        let p = a.prepare(&to, COIN, "", None).unwrap();
        let id = a.send(&p).unwrap();
        wait("both payments known", || {
            let c = b.chain.lock();
            c.mempool.txs.contains_key(&before.tx.txid()) && c.mempool.txs.contains_key(&id)
        });
        b.shutdown();
    }
    a.shutdown();
}

#[test]
fn hostile_peers() {
    let a = node("victim", &[]);
    generate(&a, 5).unwrap();
    let t = tip(&a);
    let addr = format!("127.0.0.1:{}", a.net.port());
    let frame = |cmd: &str, body: &[u8]| {
        let mut m = a.params.magic.to_vec();
        let mut c = [0u8; 12];
        c[..cmd.len()].copy_from_slice(cmd.as_bytes());
        m.extend(c);
        m.extend((body.len() as u32).to_le_bytes());
        m.extend(&crypto::sha256d(body).0[..4]);
        m.extend(body);
        m
    };
    let mut version = vec![1, 0, 0, 0];
    version.extend(a.params.genesis_hash.0);
    version.extend([0; 16]);
    version.extend(9999u32.to_le_bytes());
    version.extend([0, 0, 1, b'x']);
    let closed = |mut s: TcpStream| {
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut b = [0; 4096];
        loop {
            match s.read(&mut b) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e) => return e.kind() != std::io::ErrorKind::WouldBlock && e.kind() != std::io::ErrorKind::TimedOut,
            }
        }
    };
    // Raw noise, a giant length, and messages before the handshake.
    let mut s = TcpStream::connect(&addr).unwrap();
    s.write_all(&crypto::random_bytes::<512>()).unwrap();
    assert!(closed(s));
    let mut s = TcpStream::connect(&addr).unwrap();
    let mut m = frame("version", &version);
    m[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    s.write_all(&m).unwrap();
    assert!(closed(s));
    let mut s = TcpStream::connect(&addr).unwrap();
    s.write_all(&frame("getaddr", &[])).unwrap();
    assert!(closed(s));
    // After a valid handshake: malformed bodies for every message type.
    for cmd in ["headers", "block", "tx", "inv", "getdata", "getheaders", "ping", "addr", "notfound"] {
        for _ in 0..8 {
            let mut s = TcpStream::connect(&addr).unwrap();
            s.write_all(&[frame("version", &version), frame("verack", &[])].concat()).unwrap();
            let _ = s.write_all(&frame(cmd, &crypto::random_bytes::<200>()));
            let _ = s.write_all(&frame(cmd, &[255; 40]));
        }
    }
    // A header without enough work.
    let mut b = a.chain.lock().template(&[0; 28]);
    let (target, mut h) = (yive::pow::target_from_bits(b.header.bits).unwrap(), yive::pow::Hasher::new(&a.params));
    while h.hash(&b.header) <= target {
        b.header.nonce += 1;
    }
    let mut s = TcpStream::connect(&addr).unwrap();
    let body = yive::ser::Codec::encode(&b);
    s.write_all(&[frame("version", &version), frame("verack", &[]), frame("block", &body)].concat()).unwrap();
    assert!(closed(s));
    assert_eq!(tip(&a), t);
    // Valid but useless blocks on a weak branch must not fill the disk.
    let side = node("junk", &[]);
    let junk = generate(&side, 1).unwrap()[0];
    let body = side.chain.lock().read_block_bytes(&junk).unwrap().unwrap();
    let mut s = TcpStream::connect(&addr).unwrap();
    s.write_all(&[frame("version", &version), frame("verack", &[]), frame("block", &body)].concat()).unwrap();
    wait("header seen", || a.chain.lock().entry(&junk).is_some());
    std::thread::sleep(Duration::from_millis(300));
    assert!(!a.chain.lock().has_data(&junk));
    side.shutdown();
    drop(s);
    // Still healthy afterwards.
    let b = node("after", &[&a]);
    wait("sync after abuse", || tip(&b) == t);
    wait("dead connections cleaned up", || a.net.ready_count() == 1);
    [a, b].iter().for_each(|n| n.shutdown());
}

#[test]
fn wallet_passphrase_restore_and_restart() {
    let a = node("w", &[]);
    generate(&a, 110).unwrap();
    wait("scan", || level(&a));
    // Create history on many addresses.
    for i in 0..5 {
        let to = a.wallet.lock().new_address(&format!("n{i}")).unwrap();
        let p = a.prepare(&to, COIN, "", None).unwrap();
        a.send(&p).unwrap();
        generate(&a, 1).unwrap();
    }
    wait("scan", || level(&a));
    let want = a.balance();
    let words = a.wallet.lock().recovery_phrase(None).unwrap().to_string();
    assert_eq!(words.split(' ').count(), 24);

    let pass = "correct horse";
    assert!(a.wallet.lock().encrypt(None, "short").is_err());
    a.wallet.lock().encrypt(None, pass).unwrap();
    let file = std::fs::read_to_string(a.datadir.join("wallet.dat")).unwrap();
    assert!(file.contains("Encrypted") && !file.contains("Plain"));
    let to = a.wallet.lock().receive_address();
    assert!(a.prepare(&to, COIN, "", None).unwrap_err().contains("locked"));
    assert!(a.prepare(&to, COIN, "", Some("wrong pass")).unwrap_err().contains("Wrong"));
    assert!(a.wallet.lock().recovery_phrase(None).is_err());
    assert_eq!(a.wallet.lock().recovery_phrase(Some(pass)).unwrap().as_str(), words);
    a.prepare(&to, COIN, "", Some(pass)).unwrap();

    // The phrase alone recovers everything on another machine.
    let b = node("w2", &[&a]);
    wait("sync", || tip(&b) == tip(&a) && level(&b));
    assert!(b.wallet.lock().restore("abandon abandon", &b.params).is_err());
    b.wallet.lock().restore(&words.to_uppercase(), &b.params).unwrap();
    wait("restored", || level(&b) && b.balance() == want);
    // New addresses do not repeat old ones.
    let used: Vec<_> = a.wallet.lock().addresses().into_iter().map(|x| x.0).collect();
    assert!(!used.contains(&b.wallet.lock().new_address("").unwrap()));

    // Payment errors are clear and cost nothing.
    for (to, v, why) in [("yive1nonsense", COIN, "not a valid"), (to.as_str(), MAX_MONEY, "Not enough"), (to.as_str(), 1, "smallest")] {
        let e = b.prepare(to, v, "", None).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
    assert_eq!(b.balance(), want);

    // RPC needs the cookie.
    let r = rpc::call(&b, "getinfo", &[]).unwrap();
    assert_eq!(r["blocks"], 115);
    [a, b].iter().for_each(|n| n.shutdown());
}

// ---- one malicious peer against a healthy network ---------------------------------

/// A hand-made peer that says whatever the test wants.
struct Raw(TcpStream, [u8; 4]);
impl Raw {
    fn connect(n: &Node) -> Raw {
        let s = TcpStream::connect(("127.0.0.1", n.net.port())).unwrap();
        let mut r = Raw(s, n.params.magic);
        let mut v = vec![1, 0, 0, 0];
        v.extend(n.params.genesis_hash.0);
        v.extend([0; 8]);
        v.extend(crypto::random_bytes::<8>());
        v.extend([0, 0, 0, 0, 0, 0, 1, b'x']);
        r.send("version", &v);
        r.send("verack", &[]);
        r
    }
    fn send(&mut self, cmd: &str, body: &[u8]) {
        let mut m = self.1.to_vec();
        let mut c = [0u8; 12];
        c[..cmd.len()].copy_from_slice(cmd.as_bytes());
        m.extend(c);
        m.extend((body.len() as u32).to_le_bytes());
        m.extend(&crypto::sha256d(body).0[..4]);
        m.extend(body);
        let _ = self.0.write_all(&m);
    }
}

/// Announcing a block and never delivering it must not stop miners, payments, or
/// the spread of honest blocks.
#[test]
fn withheld_blocks_do_not_stop_the_network() {
    let a = node("wh-a", &[]);
    generate(&a, 105).unwrap();
    let b = node("wh-b", &[&a]);
    wait("sync", || tip(&b) == tip(&a) && level(&a));
    // The attacker finds two blocks in private and shows everyone only the headers.
    let evil = node("wh-evil", &[&a]);
    wait("sync", || tip(&evil) == tip(&a));
    evil.net.disconnect_all();
    let p2 = evil.datadir.clone();
    evil.shutdown();
    drop(evil);
    let mut alone = None;
    while alone.is_none() {
        std::thread::sleep(Duration::from_millis(50));
        alone = Node::start(Config { datadir: p2.clone(), listen: None, ..config("wh-x", &[]) }).ok();
    }
    let alone = alone.unwrap();
    let hidden = generate(&alone, 2).unwrap();
    let mut body = vec![2];
    for h in &hidden {
        body.extend(yive::ser::Codec::encode(&alone.chain.lock().entry(h).unwrap().header));
    }
    let mut liars = vec![Raw::connect(&a), Raw::connect(&b)];
    liars.iter_mut().for_each(|l| l.send("headers", &body));
    wait("headers believed", || [&a, &b].iter().all(|n| n.chain.lock().entry(&hidden[1]).is_some()));

    let to = b.wallet.lock().receive_address();
    let p = a.prepare(&to, COIN, "", None).expect("payments must keep working");
    a.send(&p).unwrap();
    // An honest block with less work than the hidden pair still spreads.
    generate(&a, 1).unwrap();
    let honest = tip(&a);
    wait("honest block spreads", || tip(&b) == honest);
    // And the built-in miner carries on.
    b.miner.set_enabled(true);
    let h = b.chain.lock().height();
    wait("miner keeps going", || b.chain.lock().height() > h + 2);
    b.miner.set_enabled(false);
    wait("all agree", || tip(&a) == tip(&b));
    [a, b, alone].iter().for_each(|n| n.shutdown());
}

/// Claiming to have a payment and never sending it must not hide it.
#[test]
fn payments_cannot_be_squatted() {
    let a = node("sq-a", &[]);
    generate(&a, 101).unwrap();
    let b = node("sq-b", &[&a]);
    wait("sync", || tip(&b) == tip(&a) && level(&a));
    let to = b.wallet.lock().receive_address();
    let p = a.prepare(&to, COIN, "", None).unwrap();
    let mut liar = Raw::connect(&b);
    std::thread::sleep(Duration::from_millis(500));
    liar.send("inv", &[&[1u8, 1][..], &p.tx.txid().0].concat());
    std::thread::sleep(Duration::from_millis(500));
    a.send(&p).unwrap();
    wait("payment arrives anyway", || b.balance().pending == COIN);
    [a, b].iter().for_each(|n| n.shutdown());
}

/// Peers that ask for a lot and never read the answers must not use up memory.
#[test]
fn replies_to_silent_readers_are_bounded() {
    let a = node("mem", &[]);
    generate(&a, 2100).unwrap();
    let mut lazy = Raw::connect(&a);
    let ask = [&[1u8][..], &a.params.genesis_hash.0].concat();
    lazy.0.set_write_timeout(Some(Duration::from_millis(500))).unwrap();
    for _ in 0..1500 {
        lazy.send("getheaders", &ask); // 264 MB of replies if nothing held back
    }
    std::thread::sleep(Duration::from_secs(1));
    assert!(a.net.queued_bytes() < 3_000_000, "{} bytes queued", a.net.queued_bytes());
    a.shutdown();
}
