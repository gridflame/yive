//! The browser wallet's server and its checks, driven from here over a real
//! WebSocket against a regtest node.
use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tungstenite::{stream::MaybeTlsStream, Message, WebSocket};
use yive::light::{self, HeaderChain, Reply, Request, TxStatus};
use yive::miner::generate;
use yive::node::{Config, Node};
use yive::params::*;
use yive::types::*;
use yive::wallet::{ChainView, Wallet};
use yive::{crypto, VERSION};

fn node(name: &str) -> Arc<Node> {
    Node::start(Config {
        params: Params::regtest(),
        datadir: std::env::temp_dir().join(format!("yive-light-{name}-{}", hex::encode(crypto::random_bytes::<6>()))),
        listen: None,
        nodes: vec![],
        connect_only: true,
        mine: false,
        threads: Some(2),
        solo: false,
        server: false,
        wallet_port: None,
    })
    .unwrap()
}

fn wait(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(60), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Client {
    ws: WebSocket<MaybeTlsStream<TcpStream>>,
    id: u32,
}
impl Client {
    fn connect(n: &Arc<Node>) -> Client {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        light::serve(n, SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        let (ws, _) = tungstenite::connect(format!("ws://127.0.0.1:{port}{}", light::PATH)).unwrap();
        Client { ws, id: 0 }
    }
    fn ask(&mut self, r: &Request) -> Reply {
        self.id += 1;
        self.ws.send(Message::binary(light::encode_request(self.id, r))).unwrap();
        loop {
            if let Message::Binary(b) = self.ws.read().unwrap() {
                let (id, reply) = light::decode_reply(&b).unwrap();
                assert_eq!(id, self.id);
                return reply;
            }
        }
    }
    /// Fetch and check every header the server has.
    fn headers(&mut self, chain: &mut HeaderChain) {
        loop {
            let Reply::Headers { start, headers } = self.ask(&Request::Headers(chain.locator())) else { panic!("not headers") };
            if headers.is_empty() {
                break;
            }
            chain.offer(start, &headers, yive::now()).unwrap();
            if headers.len() < light::MAX_HEADERS {
                break;
            }
        }
        chain.check_some(usize::MAX).unwrap();
    }
}

/// What the browser wallet gives its wallet: checked headers and checked blocks.
struct View<'a> {
    chain: &'a HeaderChain,
    blocks: &'a BTreeMap<u32, Block>,
}
impl ChainView for View<'_> {
    fn height(&self) -> u32 {
        self.chain.height()
    }
    fn hash_at(&self, h: u32) -> Option<Hash> {
        self.chain.hash_at(h)
    }
    fn is_active(&self, hash: &Hash) -> bool {
        (0..=self.chain.height()).any(|h| self.chain.hash_at(h).as_ref() == Some(hash))
    }
    fn block_at(&self, h: u32) -> Result<Option<Block>, String> {
        Ok(self.blocks.get(&h).filter(|b| Some(b.header.hash()) == self.chain.hash_at(h)).cloned())
    }
}

fn fetch_blocks(c: &mut Client, chain: &HeaderChain, from: u32, blocks: &mut BTreeMap<u32, Block>) {
    let mut next = from;
    while next <= chain.height() {
        let count = (chain.height() - next + 1).min(light::MAX_BLOCKS as u32) as u16;
        let Reply::Blocks { start, blocks: got } = c.ask(&Request::Blocks { start: next, count }) else { panic!("not blocks") };
        assert_eq!(start, next);
        assert!(!got.is_empty());
        for b in got {
            assert_eq!(Some(b.header.hash()), chain.hash_at(next));
            assert_eq!(merkle_root(&b.txs), b.header.merkle);
            blocks.insert(next, b);
            next += 1;
        }
    }
}

#[test]
fn browser_wallet_follows_pays_and_is_paid() {
    let _ = VERSION;
    let a = node("a");
    generate(&a, 2300).unwrap(); // more than one reply of headers
    let mut c = Client::connect(&a);
    let mut chain = HeaderChain::new(Params::regtest());
    c.headers(&mut chain);
    assert_eq!(chain.height(), 2300);
    assert_eq!(chain.hash_at(2300), Some(a.chain.lock().tip()));
    assert!(chain.is_checked());

    // A browser wallet, paid by the node.
    let dir = std::env::temp_dir().join(format!("yive-light-w-{}", hex::encode(crypto::random_bytes::<6>())));
    std::fs::create_dir_all(&dir).unwrap();
    let mut w = Wallet::open_with(dir.join("wallet.dat"), &Params::regtest(), false).unwrap();
    assert!(!w.is_kept() && !dir.join("wallet.dat").exists(), "kept before it has a passphrase");
    w.set_kdf(1024, 1);
    w.encrypt(None, "correct horse").unwrap();
    assert!(w.is_kept() && dir.join("wallet.dat").exists());
    w.start_at(chain.height(), chain.hash_at(chain.height()).unwrap());

    wait("node wallet", || a.wallet.lock().scanned_height() == Some(2300));
    let to = w.receive_address();
    let p = a.prepare(&to, 7 * COIN, "", None).unwrap();
    a.send(&p).unwrap();

    // Seen first in the memory pool...
    let Reply::Mempool(txs) = c.ask(&Request::Mempool) else { panic!("not mempool") };
    assert_eq!(txs.len(), 1);
    for t in &txs {
        w.on_mempool_tx(t);
    }
    assert_eq!(w.balance(chain.height()).pending, 7 * COIN);

    // ...then in a block.
    generate(&a, 1).unwrap();
    c.headers(&mut chain);
    let mut blocks = BTreeMap::new();
    fetch_blocks(&mut c, &chain, 2301, &mut blocks);
    assert!(w.sync(&View { chain: &chain, blocks: &blocks }, 500).unwrap());
    assert_eq!(w.balance(chain.height()).available, 7 * COIN);

    // The browser wallet pays back through the server.
    let back = a.wallet.lock().receive_address();
    assert!(w.prepare(chain.height(), &back, 2 * COIN, "", None).is_err(), "signed without the passphrase");
    let p = w.prepare(chain.height(), &back, 2 * COIN, "", Some("correct horse")).unwrap();
    let Reply::Tx(status, _) = c.ask(&Request::Tx(p.tx.clone())) else { panic!("not tx") };
    assert_eq!(status, TxStatus::Accepted);
    w.commit(&p).unwrap();
    wait("node sees the payment", || a.balance().pending == 2 * COIN);

    // Spending the same Yive again is refused, with a reason.
    let mut twice = p.tx.clone();
    twice.outputs[0].value -= 1;
    let Reply::Tx(status, why) = c.ask(&Request::Tx(twice)) else { panic!("not tx") };
    assert_eq!(status, TxStatus::Refused);
    assert!(!why.is_empty());

    // Asking for blocks past the tip gets none, not an error.
    let Reply::Blocks { blocks, .. } = c.ask(&Request::Blocks { start: 99_999, count: 5 }) else { panic!("not blocks") };
    assert!(blocks.is_empty());
}

#[test]
fn checkpoints_hold_against_a_longer_fork() {
    let a = node("cp");
    generate(&a, 60).unwrap();
    let mut c = Client::connect(&a);
    let mut honest = HeaderChain::new(Params::regtest());
    c.headers(&mut honest);

    // Another chain from genesis, with more work, as a server could make cheaply
    // below an old checkpoint.
    let b = node("fork");
    generate(&b, 80).unwrap();
    let mut cb = Client::connect(&b);
    let mut fork = HeaderChain::new(Params::regtest());
    cb.headers(&mut fork);
    let fork_headers: Vec<Header> = (1..=80).map(|h| *fork.header_at(h).unwrap()).collect();

    // Without a checkpoint the heavier fork wins, as it should.
    let mut plain = HeaderChain::new(Params::regtest());
    cb.headers(&mut plain);
    c.headers(&mut plain);
    assert_eq!(plain.hash_at(80), fork.hash_at(80));

    // With one at height 50 it cannot get in.
    let cp: &'static str = Box::leak(honest.hash_at(50).unwrap().to_string().into_boxed_str());
    let params = Params { checkpoints: Box::leak(vec![(50, cp)].into_boxed_slice()), ..Params::regtest() };
    let mut guarded = HeaderChain::new(params);
    c.headers(&mut guarded);
    assert!(guarded.offer(1, &fork_headers, yive::now()).is_err());
    assert_eq!(guarded.hash_at(60), honest.hash_at(60));
    // Nor can a fresh client be led down it first.
    let mut fresh = HeaderChain::new(guarded_params(cp));
    let _ = &mut fresh;
    assert!(fresh.offer(1, &fork_headers, yive::now()).is_err());
}

fn guarded_params(cp: &'static str) -> Params {
    Params { checkpoints: Box::leak(vec![(50, cp)].into_boxed_slice()), ..Params::regtest() }
}
