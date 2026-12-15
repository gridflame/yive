//! Peer-to-peer network: discovery, connections, and relay of blocks and
//! transactions. Headers are synchronised first, then blocks are fetched from
//! many peers in parallel.
use crate::chain::Reject;
use crate::crypto::{random_bytes, sha256d};
use crate::node::Node;
use crate::ser::*;
use crate::types::*;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PROTOCOL: u32 = 1;
const MAX_MESSAGE: usize = 4_200_000;
const MAX_HEADERS: usize = 2000;
const MAX_INV: usize = 1000;
const MAX_OUTBOUND: usize = 8;
const MAX_INBOUND: usize = 100;
const MAX_PER_IP: usize = 4;
const WINDOW: usize = 256;
const PER_PEER: usize = 16;
const QUEUE_LIMIT: usize = 10_000_000;
/// Stop answering a peer while this much is still waiting to be sent to it.
const QUEUE_PAUSE: usize = 1_000_000;
const STALL: Duration = Duration::from_secs(120);
const BAN_SECS: u64 = 24 * 60 * 60;

#[derive(Default)]
struct PeerState {
    got_version: bool,
    got_verack: bool,
    agent: String,
    /// Where an incoming peer says it accepts connections.
    listens_on: Option<SocketAddr>,
    known_height: u32,
    score: u32,
    unconnected: u32,
    ping: Option<(u64, Instant)>,
    ping_ms: Option<u64>,
    known_txs: HashSet<Hash>,
    sent_pool: Option<Instant>,
    sent_addrs: bool,
    asked_addrs: bool,
}

pub struct Peer {
    id: u64,
    pub addr: SocketAddr,
    pub inbound: bool,
    queue: SyncSender<Arc<Vec<u8>>>,
    queued: AtomicUsize,
    sock: TcpStream,
    alive: AtomicBool,
    since: Instant,
    state: Mutex<PeerState>,
}

#[derive(Serialize, Clone, Debug)]
pub struct PeerInfo {
    pub addr: String,
    pub inbound: bool,
    pub agent: String,
    pub height: u32,
    pub ping_ms: Option<u64>,
    pub connected_secs: u64,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct AddrInfo {
    seen: u64,
    tried: u64,
    ok: u64,
    fails: u32,
}

#[derive(Default)]
struct AddrBook {
    map: HashMap<SocketAddr, AddrInfo>,
}
impl AddrBook {
    fn add(&mut self, a: SocketAddr, seen: u64) {
        if let Some(i) = self.map.get_mut(&a) {
            i.seen = i.seen.max(seen);
            return;
        }
        if self.map.len() >= 8000 {
            let victim = self.map.iter().filter(|(_, i)| i.ok == 0).min_by_key(|(_, i)| i.seen).map(|(a, _)| *a);
            match victim {
                Some(v) => self.map.remove(&v),
                None => return,
            };
        }
        self.map.insert(a, AddrInfo { seen, ..Default::default() });
    }
    /// Pick a random address that is due a try and is in a new network group, so
    /// one operator with many addresses cannot easily surround a node.
    fn pick(&self, taken: &HashSet<Vec<u8>>, now: u64, spread: bool) -> Option<SocketAddr> {
        let due: Vec<_> = self
            .map
            .iter()
            .filter(|(a, i)| {
                now >= i.tried + (30u64 << i.fails.min(10)) && !(spread && taken.contains(&group(&a.ip())))
            })
            .collect();
        let proven: Vec<_> = due.iter().filter(|(_, i)| i.ok > 0).collect();
        let r = u64::from_le_bytes(random_bytes());
        let pick = (r >> 1) as usize;
        if r & 1 == 0 && !proven.is_empty() {
            return Some(*proven[pick % proven.len()].0);
        }
        (!due.is_empty()).then(|| *due[pick % due.len()].0)
    }
}

fn group(ip: &IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets()[..2].to_vec(),
        IpAddr::V6(a) => a.octets()[..4].to_vec(),
    }
}
fn routable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && o[1] & 0xc0 == 64))
        }
        // Global unicast only.
        IpAddr::V6(a) => a.segments()[0] & 0xe000 == 0x2000,
    }
}

pub struct Net {
    peers: Mutex<HashMap<u64, Arc<Peer>>>,
    /// Blocks being downloaded: who from, and since when.
    inflight: Mutex<HashMap<Hash, (u64, Instant)>>,
    tx_requests: Mutex<HashMap<Hash, Instant>>,
    tx_rejects: Mutex<HashSet<Hash>>,
    addrs: Mutex<AddrBook>,
    bans: Mutex<HashMap<IpAddr, u64>>,
    /// Addresses the user asked for. Always reconnected.
    manual: Mutex<Vec<String>>,
    /// Connect only to `manual` peers.
    connect_only: bool,
    /// Payments were announced while we were catching up and had to be skipped.
    missed_txs: AtomicBool,
    connecting: AtomicUsize,
    next_id: AtomicU64,
    nonce: u64,
    listen_port: AtomicUsize,
}

impl Net {
    pub fn new(node_addrs: Vec<String>, connect_only: bool) -> Net {
        Net {
            peers: Mutex::default(),
            inflight: Mutex::default(),
            tx_requests: Mutex::default(),
            tx_rejects: Mutex::default(),
            addrs: Mutex::default(),
            bans: Mutex::default(),
            manual: Mutex::new(node_addrs),
            connect_only,
            missed_txs: AtomicBool::new(false),
            connecting: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            nonce: u64::from_le_bytes(random_bytes()),
            listen_port: AtomicUsize::new(0),
        }
    }
    fn all(&self) -> Vec<Arc<Peer>> {
        self.peers.lock().values().cloned().collect()
    }
    pub fn ready_count(&self) -> usize {
        self.all().iter().filter(|p| p.ready()).count()
    }
    pub fn peer_info(&self) -> Vec<PeerInfo> {
        let mut v: Vec<_> = self.all().iter().filter(|p| p.ready()).map(|p| (p.id, p.info())).collect();
        v.sort_by_key(|x| x.0);
        v.into_iter().map(|x| x.1).collect()
    }
    pub fn add_node(&self, addr: &str) {
        let mut m = self.manual.lock();
        if !m.iter().any(|a| a == addr) {
            m.push(addr.to_string());
        }
    }
    /// Bytes waiting to be sent, over all peers.
    pub fn queued_bytes(&self) -> usize {
        self.all().iter().map(|p| p.queued.load(Relaxed)).sum()
    }
    pub fn port(&self) -> u16 {
        self.listen_port.load(Relaxed) as u16
    }
    pub fn disconnect_all(&self) {
        self.all().iter().for_each(|p| p.close());
    }
    /// Unblock the listening thread so that it notices the node is stopping.
    pub fn wake_listener(&self) {
        if self.port() != 0 {
            let me = SocketAddr::from(([127, 0, 0, 1], self.port()));
            let _ = TcpStream::connect_timeout(&me, Duration::from_millis(500));
        }
    }
}

impl Peer {
    /// Is this the peer reachable at `a`, whichever side opened the connection?
    fn is_at(&self, a: &SocketAddr) -> bool {
        self.addr == *a || self.state.lock().listens_on == Some(*a)
    }
    fn ready(&self) -> bool {
        let s = self.state.lock();
        s.got_version && s.got_verack
    }
    fn close(&self) {
        self.alive.store(false, Relaxed);
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
    }
    fn info(&self) -> PeerInfo {
        let s = self.state.lock();
        PeerInfo {
            addr: self.addr.to_string(),
            inbound: self.inbound,
            agent: s.agent.clone(),
            height: s.known_height,
            ping_ms: s.ping_ms,
            connected_secs: self.since.elapsed().as_secs(),
        }
    }
    fn send_raw(&self, m: Arc<Vec<u8>>) {
        let n = m.len();
        if self.queued.fetch_add(n, Relaxed) + n > QUEUE_LIMIT || self.queue.try_send(m).is_err() {
            self.close();
        }
    }
    fn send(&self, node: &Node, cmd: &str, payload: &[u8]) {
        self.send_raw(Arc::new(frame(&node.params.magic, cmd, payload)));
    }
}

fn frame(magic: &[u8; 4], cmd: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(24 + payload.len());
    m.extend(magic);
    let mut c = [0u8; 12];
    c[..cmd.len()].copy_from_slice(cmd.as_bytes());
    m.extend(c);
    m.extend((payload.len() as u32).to_le_bytes());
    m.extend(&sha256d(payload).0[..4]);
    m.extend(payload);
    m
}

fn read_message(s: &mut TcpStream, magic: &[u8; 4], max: usize) -> Result<(String, Vec<u8>), String> {
    let mut h = [0u8; 24];
    s.read_exact(&mut h).map_err(|e| e.to_string())?;
    if h[..4] != magic[..] {
        return Err("wrong network".into());
    }
    let len = u32::from_le_bytes(h[16..20].try_into().unwrap()) as usize;
    if len > max {
        return Err("message too large".into());
    }
    let mut body = vec![];
    s.take(len as u64).read_to_end(&mut body).map_err(|e| e.to_string())?;
    if body.len() != len {
        return Err("connection closed".into());
    }
    if sha256d(&body).0[..4] != h[20..24] {
        return Err("bad checksum".into());
    }
    let cmd: Vec<u8> = h[4..16].iter().copied().take_while(|&b| b != 0).collect();
    Ok((String::from_utf8_lossy(&cmd).into_owned(), body))
}

// ---- startup and connection management --------------------------------------

pub fn start(node: &Arc<Node>, listen: Option<SocketAddr>) -> Result<(), String> {
    load_addrs(node);
    if let Some(a) = listen {
        match TcpListener::bind(a) {
            Ok(l) => {
                let port = l.local_addr().map(|a| a.port()).unwrap_or(a.port());
                node.net.listen_port.store(port as usize, Relaxed);
                let n = node.clone();
                std::thread::spawn(move || accept_loop(n, l));
            }
            // Outbound connections still work, so this is not fatal.
            Err(e) => eprintln!("Cannot listen on {a}: {e}. Incoming connections are disabled."),
        }
    }
    let n = node.clone();
    std::thread::spawn(move || maintain(n));
    Ok(())
}

fn accept_loop(node: Arc<Node>, l: TcpListener) {
    for s in l.incoming() {
        if node.stopping() {
            return;
        }
        let Ok(s) = s else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let Ok(addr) = s.peer_addr() else { continue };
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        let inbound: Vec<_> = node.net.all().into_iter().filter(|p| p.inbound).collect();
        let same = inbound.iter().filter(|p| p.addr.ip() == addr.ip()).count();
        let banned = node.net.bans.lock().get(&addr.ip()).is_some_and(|t| *t > crate::now());
        if banned || (same >= MAX_PER_IP && !addr.ip().is_loopback()) {
            continue;
        }
        if inbound.len() >= MAX_INBOUND {
            // Full. Make room by dropping the newest peer of the most crowded part of
            // the internet, so one operator cannot keep everyone else out.
            let mut groups: HashMap<Vec<u8>, Vec<&Arc<Peer>>> = HashMap::new();
            inbound.iter().for_each(|p| groups.entry(group(&p.addr.ip())).or_default().push(p));
            let crowd = groups.values().max_by_key(|g| g.len()).unwrap();
            if crowd.len() < 2 {
                continue;
            }
            let newest = crowd.iter().max_by_key(|p| p.id).unwrap();
            newest.close();
            node.net.peers.lock().remove(&newest.id);
        }
        run_peer(&node, s, addr, true);
    }
}

fn load_addrs(node: &Node) {
    let Ok(text) = std::fs::read_to_string(node.datadir.join("peers.json")) else { return };
    if let Ok(v) = serde_json::from_str::<Vec<(SocketAddr, AddrInfo)>>(&text) {
        node.net.addrs.lock().map.extend(v.into_iter().take(8000));
    }
}
pub fn save_addrs(node: &Node) {
    let v: Vec<_> = node.net.addrs.lock().map.iter().map(|(a, i)| (*a, i.clone())).collect();
    let tmp = node.datadir.join("peers.tmp");
    if std::fs::write(&tmp, serde_json::to_vec(&v).unwrap()).is_ok() {
        let _ = std::fs::rename(tmp, node.datadir.join("peers.json"));
    }
}

fn connect(node: &Arc<Node>, addr: SocketAddr) {
    node.net.connecting.fetch_add(1, Relaxed);
    if let Some(i) = node.net.addrs.lock().map.get_mut(&addr) {
        i.tried = crate::now();
    }
    let node = node.clone();
    std::thread::spawn(move || {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
            Ok(s) if !node.stopping() => run_peer(&node, s, addr, false),
            _ => {
                let mut b = node.net.addrs.lock();
                if let Some(i) = b.map.get_mut(&addr) {
                    i.fails += 1;
                    if i.fails > 12 {
                        b.map.remove(&addr);
                    }
                }
            }
        }
        node.net.connecting.fetch_sub(1, Relaxed);
    });
}

/// Once-a-tick housekeeping for the whole network layer.
fn maintain(node: Arc<Node>) {
    let mut last_dns = None::<Instant>;
    let mut last_manual = None::<Instant>;
    let mut last_slow = Instant::now();
    while !node.stopping() {
        std::thread::sleep(Duration::from_millis(250));
        let net = &node.net;
        let peers = net.all();

        for p in &peers {
            let mut s = p.state.lock();
            if !(s.got_version && s.got_verack) {
                if p.since.elapsed() > Duration::from_secs(20) {
                    drop(s);
                    p.close();
                }
                continue;
            }
            let due = match s.ping {
                None => p.since.elapsed().as_secs() > 1 && s.ping_ms.is_none(),
                Some((0, t)) => t.elapsed() > Duration::from_secs(60),
                Some((_, t)) => {
                    if t.elapsed() > Duration::from_secs(180) {
                        p.close();
                    }
                    false
                }
            };
            if due {
                let n = u64::from_le_bytes(random_bytes()).max(1);
                s.ping = Some((n, Instant::now()));
                drop(s);
                p.send(&node, "ping", &n.to_le_bytes());
            }
        }

        // A peer that does not deliver a requested block is dropped.
        let stalled: HashSet<u64> =
            net.inflight.lock().values().filter(|(_, t)| t.elapsed() > STALL).map(|(p, _)| *p).collect();
        peers.iter().filter(|p| stalled.contains(&p.id)).for_each(|p| p.close());
        request_blocks(&node);

        // Someone offered a payment and did not send it. Ask everybody else.
        {
            let mut asked = net.tx_requests.lock();
            let before = asked.len();
            asked.retain(|_, t| t.elapsed() < Duration::from_secs(5));
            if asked.len() < before {
                net.missed_txs.store(true, Relaxed);
            }
        }
        // Level with the chain again: ask for the payments we had to skip.
        if net.missed_txs.load(Relaxed) && node.chain.lock().is_synced() {
            net.missed_txs.store(false, Relaxed);
            peers.iter().filter(|p| p.ready()).for_each(|p| p.send(&node, "mempool", &[]));
        }

        if last_manual.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
            last_manual = Some(Instant::now());
            let manual = net.manual.lock().clone();
            for m in manual {
                let with_port = if m.parse::<SocketAddr>().is_ok() || (m.contains(':') && m.parse::<Ipv6Addr>().is_err()) {
                    m
                } else if m.contains(':') {
                    format!("[{m}]:{}", node.params.port)
                } else {
                    format!("{m}:{}", node.params.port)
                };
                if let Some(a) = with_port.to_socket_addrs().ok().and_then(|mut a| a.next()) {
                    if !peers.iter().any(|p| p.is_at(&a)) {
                        connect(&node, a);
                    }
                }
            }
        }
        if !net.connect_only {
            let outbound: Vec<_> = peers.iter().filter(|p| !p.inbound).collect();
            let starving = peers.is_empty() || net.addrs.lock().map.len() < 8;
            let wait = Duration::from_secs(if peers.is_empty() { 60 } else { 600 });
            if starving && last_dns.is_none_or(|t| t.elapsed() > wait) {
                last_dns = Some(Instant::now());
                let n = node.clone();
                std::thread::spawn(move || {
                    for s in n.params.seeds {
                        for a in (*s, n.params.port).to_socket_addrs().into_iter().flatten() {
                            n.net.addrs.lock().add(a, crate::now());
                        }
                    }
                });
            }
            if outbound.len() + net.connecting.load(Relaxed) < MAX_OUTBOUND {
                let spread = !node.params.is_regtest();
                let taken = outbound.iter().map(|p| group(&p.addr.ip())).collect();
                let pick = net.addrs.lock().pick(&taken, crate::now(), spread);
                if let Some(a) = pick.filter(|a| !peers.iter().any(|p| p.is_at(a))) {
                    connect(&node, a);
                }
            }
        }
        if last_slow.elapsed() > Duration::from_secs(60) {
            last_slow = Instant::now();
            save_addrs(&node);
            net.bans.lock().retain(|_, t| *t > crate::now());
            // Ask someone for headers in case an announcement was missed.
            let ready: Vec<_> = peers.iter().filter(|p| p.ready()).collect();
            if !ready.is_empty() {
                let i = u64::from_le_bytes(random_bytes()) as usize % ready.len();
                ask_headers(&node, ready[i], None);
            }
        }
    }
    net_shutdown(&node);
}

fn net_shutdown(node: &Node) {
    save_addrs(node);
    node.net.disconnect_all();
}

fn run_peer(node: &Arc<Node>, sock: TcpStream, addr: SocketAddr, inbound: bool) {
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(Duration::from_secs(300)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(60)));
    let (Ok(mut rd), Ok(mut wr)) = (sock.try_clone(), sock.try_clone()) else { return };
    let (tx, rx) = sync_channel::<Arc<Vec<u8>>>(5000);
    let peer = Arc::new(Peer {
        id: node.net.next_id.fetch_add(1, Relaxed),
        addr,
        inbound,
        queue: tx,
        queued: AtomicUsize::new(0),
        sock,
        alive: AtomicBool::new(true),
        since: Instant::now(),
        state: Mutex::default(),
    });
    node.net.peers.lock().insert(peer.id, peer.clone());

    let p = peer.clone();
    std::thread::spawn(move || {
        // Wakes regularly so the thread ends even if nothing more is queued.
        while p.alive.load(Relaxed) {
            if let Ok(m) = rx.recv_timeout(Duration::from_secs(1)) {
                if wr.write_all(&m).is_err() {
                    break;
                }
                p.queued.fetch_sub(m.len(), Relaxed);
            }
        }
        p.close();
    });

    send_version(node, &peer);
    let node = node.clone();
    std::thread::spawn(move || {
        struct Cleanup(Arc<Node>, Arc<Peer>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                self.1.close();
                self.0.net.peers.lock().remove(&self.1.id);
                self.0.net.inflight.lock().retain(|_, (p, _)| *p != self.1.id);
            }
        }
        let guard = Cleanup(node, peer);
        let (node, peer) = (&guard.0, &guard.1);
        while peer.alive.load(Relaxed) && !node.stopping() {
            // Strangers only get to send small messages.
            let max = if peer.ready() { MAX_MESSAGE } else { 1024 };
            let Ok((cmd, body)) = read_message(&mut rd, &node.params.magic, max) else { break };
            match handle(node, peer, &cmd, &body) {
                Ok(()) => {}
                Err(Fault::Close) => break,
                Err(Fault::Score(n, why)) => {
                    let mut s = peer.state.lock();
                    s.score += n;
                    if s.score >= 100 {
                        eprintln!("disconnecting {}: {why}", peer.addr);
                        if !peer.addr.ip().is_loopback() {
                            node.net.bans.lock().insert(peer.addr.ip(), crate::now() + BAN_SECS);
                        }
                        break;
                    }
                }
            }
        }
    });
}

// ---- protocol ----------------------------------------------------------------

enum Fault {
    Close,
    Score(u32, String),
}
impl From<DecodeError> for Fault {
    fn from(e: DecodeError) -> Self {
        Fault::Score(100, e.to_string())
    }
}

fn send_version(node: &Node, p: &Peer) {
    let height = node.chain.lock().height();
    let mut v = vec![];
    v.extend(PROTOCOL.to_le_bytes());
    node.params.genesis_hash.write(&mut v);
    v.extend(crate::now().to_le_bytes());
    v.extend(node.net.nonce.to_le_bytes());
    v.extend(height.to_le_bytes());
    v.extend(node.net.port().to_le_bytes());
    put_bytes(&mut v, format!("/yive:{}/", crate::VERSION).as_bytes());
    p.send(node, "version", &v);
}

fn ask_headers(node: &Node, p: &Peer, after: Option<Hash>) {
    let mut loc = node.chain.lock().locator();
    if let Some(h) = after {
        loc.insert(0, h);
    }
    let mut v = vec![];
    put_size(&mut v, loc.len());
    loc.iter().for_each(|h| h.write(&mut v));
    p.send(node, "getheaders", &v);
}

fn encode_headers(h: &[Header]) -> Vec<u8> {
    let mut v = vec![];
    put_size(&mut v, h.len());
    h.iter().for_each(|h| h.write(&mut v));
    v
}

const ITEM_TX: u8 = 1;
const ITEM_BLOCK: u8 = 2;
fn encode_items(kind: u8, hashes: &[Hash]) -> Vec<u8> {
    let mut v = vec![];
    put_size(&mut v, hashes.len());
    for h in hashes {
        v.push(kind);
        h.write(&mut v);
    }
    v
}
fn decode_items(body: &[u8]) -> Result<Vec<(u8, Hash)>, Fault> {
    let mut r = Reader::new(body);
    let n = r.count(33)?;
    if n > MAX_INV {
        return Err(Fault::Score(100, "too many items".into()));
    }
    let mut v = vec![];
    for _ in 0..n {
        v.push((r.u8()?, Hash::read(&mut r)?));
    }
    r.finish()?;
    Ok(v)
}

/// Tell every peer about our new best block.
pub fn announce_tip(node: &Node) {
    let h = {
        let c = node.chain.lock();
        if !c.is_synced() {
            return;
        }
        c.tip_entry().header
    };
    node.net.tx_rejects.lock().clear();
    let m = Arc::new(frame(&node.params.magic, "headers", &encode_headers(&[h])));
    node.net.all().iter().filter(|p| p.ready()).for_each(|p| p.send_raw(m.clone()));
}

/// Announce a transaction to peers that have not seen it, or to everyone if it is
/// one of ours that is taking a while.
pub fn relay_tx(node: &Node, txid: Hash, again: bool) {
    let m = Arc::new(frame(&node.params.magic, "inv", &encode_items(ITEM_TX, &[txid])));
    for p in node.net.all() {
        if p.ready() && (note_tx(&p, txid) || again) {
            p.send_raw(m.clone());
        }
    }
}
fn note_tx(p: &Peer, id: Hash) -> bool {
    let mut s = p.state.lock();
    if s.known_txs.len() > 20_000 {
        s.known_txs.clear();
    }
    s.known_txs.insert(id)
}

/// Spread the next blocks we need over the peers that should have them.
fn request_blocks(node: &Node) {
    let wanted = node.chain.lock().wanted(WINDOW);
    if wanted.is_empty() {
        return;
    }
    let peers: Vec<_> = node.net.all().into_iter().filter(|p| p.ready()).collect();
    let mut asks: HashMap<u64, Vec<Hash>> = HashMap::new();
    {
        let mut inflight = node.net.inflight.lock();
        let mut load: HashMap<u64, usize> = HashMap::new();
        for (p, _) in inflight.values() {
            *load.entry(*p).or_default() += 1;
        }
        let heights: Vec<_> = peers.iter().map(|p| (p.id, p.state.lock().known_height)).collect();
        for (height, hash) in wanted {
            if inflight.contains_key(&hash) {
                continue;
            }
            let free = heights.iter().filter(|(id, h)| *h >= height && load.get(id).copied().unwrap_or(0) < PER_PEER);
            let Some((id, _)) = free.min_by_key(|(id, _)| load.get(id).copied().unwrap_or(0)) else { continue };
            *load.entry(*id).or_default() += 1;
            inflight.insert(hash, (*id, Instant::now()));
            asks.entry(*id).or_default().push(hash);
        }
    }
    for p in peers {
        if let Some(h) = asks.get(&p.id) {
            p.send(node, "getdata", &encode_items(ITEM_BLOCK, h));
        }
    }
}

/// Hold off until a peer has read most of what it was already sent.
fn wait_for_room(node: &Node, p: &Peer) -> Result<(), Fault> {
    while p.queued.load(Relaxed) > QUEUE_PAUSE {
        if !p.alive.load(Relaxed) || node.stopping() {
            return Err(Fault::Close);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn handle(node: &Arc<Node>, p: &Arc<Peer>, cmd: &str, body: &[u8]) -> Result<(), Fault> {
    wait_for_room(node, p)?;
    let mut r = Reader::new(body);
    if cmd == "version" {
        return on_version(node, p, r);
    }
    if !p.state.lock().got_version {
        return Err(Fault::Close);
    }
    if cmd == "verack" {
        p.state.lock().got_verack = true;
        ask_headers(node, p, None);
        p.send(node, "mempool", &[]);
        if !p.inbound {
            p.state.lock().asked_addrs = true;
            p.send(node, "getaddr", &[]);
        }
        return Ok(());
    }
    if !p.ready() {
        return Err(Fault::Close);
    }
    match cmd {
        "ping" => p.send(node, "pong", &r.u64()?.to_le_bytes()),
        "pong" => {
            let n = r.u64()?;
            let mut s = p.state.lock();
            if let Some((want, t)) = s.ping {
                if n == want && n != 0 {
                    s.ping_ms = Some(t.elapsed().as_millis() as u64);
                    s.ping = Some((0, Instant::now()));
                }
            }
        }
        "getheaders" => {
            let n = r.count(32)?;
            if n > 200 {
                return Err(Fault::Score(100, "locator too long".into()));
            }
            let mut loc = vec![];
            for _ in 0..n {
                loc.push(Hash::read(&mut r)?);
            }
            let h = node.chain.lock().headers_after(&loc, MAX_HEADERS);
            if !h.is_empty() {
                p.send(node, "headers", &encode_headers(&h));
            }
        }
        "headers" => {
            let n = r.count(HEADER_LEN)?;
            if n > MAX_HEADERS {
                return Err(Fault::Score(100, "too many headers".into()));
            }
            let mut h = vec![];
            for _ in 0..n {
                h.push(Header::read(&mut r)?);
            }
            r.finish()?;
            on_headers(node, p, &h)?;
        }
        "inv" => {
            let items = decode_items(body)?;
            let mut want = vec![];
            {
                let c = node.chain.lock();
                if !c.is_synced() {
                    node.net.missed_txs.store(true, Relaxed);
                    return Ok(());
                }
                let mut asked = node.net.tx_requests.lock();
                let rejects = node.net.tx_rejects.lock();
                for (kind, h) in items {
                    if kind != ITEM_TX {
                        continue;
                    }
                    note_tx(p, h);
                    let recent = asked.get(&h).is_some_and(|t| t.elapsed() < Duration::from_secs(30));
                    if !recent && asked.len() < 50_000 && !rejects.contains(&h) && !c.mempool.txs.contains_key(&h) {
                        asked.insert(h, Instant::now());
                        want.push(h);
                    }
                }
            }
            if !want.is_empty() {
                p.send(node, "getdata", &encode_items(ITEM_TX, &want));
            }
        }
        "mempool" => {
            // Answering costs little, but not nothing.
            let recent = p.state.lock().sent_pool.is_some_and(|t| t.elapsed() < Duration::from_millis(200));
            if !recent {
                p.state.lock().sent_pool = Some(Instant::now());
                // Parents first, or the receiver would refuse their children.
                let ids: Vec<Hash> = {
                    let c = node.chain.lock();
                    let m = &c.mempool;
                    let mut v: Vec<_> = m.txs.iter().map(|(h, e)| (m.ancestors(&e.tx).len(), *h)).collect();
                    v.sort();
                    v.into_iter().map(|x| x.1).take(20 * MAX_INV).collect()
                };
                ids.chunks(MAX_INV).for_each(|c| p.send(node, "inv", &encode_items(ITEM_TX, c)));
            }
        }
        "getdata" => {
            let mut missing = vec![];
            for (kind, h) in decode_items(body)? {
                // Do not read more from disk than this peer is able to receive.
                wait_for_room(node, p)?;
                let c = node.chain.lock();
                if kind == ITEM_TX {
                    if let Some(e) = c.mempool.txs.get(&h) {
                        let raw = e.tx.encode();
                        drop(c);
                        p.send(node, "tx", &raw);
                    }
                } else if kind == ITEM_BLOCK {
                    let raw = c.read_block_bytes(&h).ok().flatten();
                    drop(c);
                    match raw {
                        Some(b) => p.send(node, "block", &b),
                        None => missing.push(h),
                    }
                }
            }
            if !missing.is_empty() {
                p.send(node, "notfound", &encode_items(ITEM_BLOCK, &missing));
            }
        }
        "notfound" => {
            let items = decode_items(body)?;
            let mut inflight = node.net.inflight.lock();
            for (_, h) in items {
                if inflight.get(&h).is_some_and(|(id, _)| *id == p.id) {
                    inflight.remove(&h);
                    // It is not on the chain we thought. Wait for new headers.
                    p.state.lock().known_height = 0;
                }
            }
        }
        "block" => {
            let b = Block::decode(body)?;
            let hash = b.header.hash();
            let mut requested = false;
            {
                let mut inflight = node.net.inflight.lock();
                if inflight.get(&hash).is_some_and(|(id, _)| *id == p.id) {
                    inflight.remove(&hash);
                    requested = true;
                    // Delivering is progress, so restart the clock on the rest.
                    inflight.values_mut().filter(|(id, _)| *id == p.id).for_each(|x| x.1 = Instant::now());
                }
            }
            match node.process_block(&b, requested) {
                Err(Reject::Invalid(e)) => return Err(Fault::Score(100, e)),
                Err(Reject::Orphan) => ask_headers(node, p, None),
                Err(Reject::Db(e)) => node.storage_failure(&e),
                _ => {}
            }
            request_blocks(node);
        }
        "tx" => {
            let tx = Tx::decode(body)?;
            let id = tx.txid();
            note_tx(p, id);
            node.net.tx_requests.lock().remove(&id);
            match node.accept_tx(tx) {
                Ok(_) | Err(Reject::Duplicate) => {}
                Err(Reject::Invalid(e)) => return Err(Fault::Score(100, e)),
                Err(Reject::Db(e)) => node.storage_failure(&e),
                // The parent may simply not have arrived yet.
                Err(Reject::MissingInputs) => {}
                Err(_) => {
                    let mut rej = node.net.tx_rejects.lock();
                    if rej.len() < 50_000 {
                        rej.insert(id);
                    }
                }
            }
        }
        "getaddr" => {
            // Once per connection, and never to peers we chose, which would let
            // them map the network.
            if p.inbound && !std::mem::replace(&mut p.state.lock().sent_addrs, true) {
                let fresh = crate::now().saturating_sub(14 * 24 * 60 * 60);
                let list: Vec<_> = node.net.addrs.lock().map.iter()
                    .filter(|(_, i)| i.ok > fresh)
                    .take(500)
                    .map(|(a, i)| (*a, i.ok))
                    .collect();
                let mut v = vec![];
                put_size(&mut v, list.len());
                for (a, t) in list {
                    v.extend(t.to_le_bytes());
                    let ip = match a.ip() {
                        IpAddr::V4(x) => x.to_ipv6_mapped(),
                        IpAddr::V6(x) => x,
                    };
                    v.extend(ip.octets());
                    v.extend(a.port().to_le_bytes());
                }
                p.send(node, "addr", &v);
            }
        }
        "addr" => {
            if !std::mem::replace(&mut p.state.lock().asked_addrs, false) {
                return Ok(());
            }
            let n = r.count(26)?.min(500);
            let now = crate::now();
            for _ in 0..n {
                let t = r.u64()?.min(now);
                let a = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.array::<16>()?)).to_canonical(), r.u16()?);
                if a.port() != 0 && (routable(&a.ip()) || node.params.is_regtest()) {
                    node.net.addrs.lock().add(a, t);
                }
            }
        }
        _ => {} // Unknown messages are ignored so the protocol can grow.
    }
    Ok(())
}

fn on_version(node: &Arc<Node>, p: &Arc<Peer>, mut r: Reader) -> Result<(), Fault> {
    let _protocol = r.u32()?;
    let genesis = Hash::read(&mut r)?;
    let _time = r.u64()?;
    let nonce = r.u64()?;
    let height = r.u32()?;
    let port = r.u16()?;
    let agent = r.bytes(128)?;
    // Later versions may append fields, so trailing data is fine.
    if genesis != node.params.genesis_hash {
        return Err(Fault::Close);
    }
    if nonce == node.net.nonce {
        node.net.addrs.lock().map.remove(&p.addr); // connected to ourselves
        node.net.manual.lock().retain(|a| a.parse() != Ok(p.addr));
        return Err(Fault::Close);
    }
    {
        let mut s = p.state.lock();
        if s.got_version {
            return Err(Fault::Score(20, "repeated version".into()));
        }
        s.got_version = true;
        s.known_height = height;
        s.listens_on = (p.inbound && port != 0).then(|| SocketAddr::new(p.addr.ip(), port));
        s.agent = String::from_utf8_lossy(&agent).chars().filter(|c| c.is_ascii_graphic() || *c == ' ').collect();
    }
    let now = crate::now();
    let mut book = node.net.addrs.lock();
    if p.inbound {
        let a = SocketAddr::new(p.addr.ip(), port);
        if port != 0 && (routable(&a.ip()) || node.params.is_regtest()) {
            book.add(a, now);
        }
    } else {
        book.add(p.addr, now);
        if let Some(i) = book.map.get_mut(&p.addr) {
            (i.ok, i.fails) = (now, 0);
        }
    }
    drop(book);
    p.send(node, "verack", &[]);
    Ok(())
}

fn on_headers(node: &Arc<Node>, p: &Arc<Peer>, h: &[Header]) -> Result<(), Fault> {
    let Some(last) = h.last() else { return Ok(()) };
    match node.process_headers(h) {
        Ok(()) => {}
        Err(Reject::Orphan) => {
            let mut s = p.state.lock();
            s.unconnected += 1;
            if s.unconnected > 20 {
                return Err(Fault::Score(100, "headers never connect".into()));
            }
            drop(s);
            ask_headers(node, p, None);
            return Ok(());
        }
        Err(Reject::Invalid(e)) => return Err(Fault::Score(100, e)),
        Err(Reject::Db(e)) => {
            node.storage_failure(&e);
            return Err(Fault::Close);
        }
        Err(_) => return Ok(()),
    }
    let hash = last.hash();
    let height = node.chain.lock().entry(&hash).map_or(0, |e| e.height);
    {
        let mut s = p.state.lock();
        s.unconnected = 0;
        s.known_height = s.known_height.max(height);
    }
    if h.len() == MAX_HEADERS {
        ask_headers(node, p, Some(hash));
    }
    // Fetch what this peer announced from this peer, whatever others claim to have.
    let want = node.chain.lock().direct_fetch(&hash);
    let want: Vec<Hash> = {
        let mut inflight = node.net.inflight.lock();
        let free = want.into_iter().filter(|h| !inflight.contains_key(h)).collect::<Vec<_>>();
        inflight.extend(free.iter().map(|h| (*h, (p.id, Instant::now()))));
        free
    };
    if !want.is_empty() {
        p.send(node, "getdata", &encode_items(ITEM_BLOCK, &want));
    }
    request_blocks(node);
    Ok(())
}
