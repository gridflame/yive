//! The light protocol: how the browser wallet talks to a node over a WebSocket.
//!
//! The browser does not trust the server. It checks every header against the
//! difficulty rules, timestamps, checkpoints and proof of work, and every block
//! against its header. A server can go quiet or hold data back, but it cannot make
//! the wallet show a confirmed payment that is not in a chain of real work.
//!
//! Every message starts with a request id (u32) and a kind (u8). Replies carry
//! the id of the request they answer.
use crate::params::{Params, MAX_FUTURE_SECS, MTP_SPAN};
use crate::pow::{self, Hasher, Parent};
use crate::ser::*;
use crate::types::*;
use primitive_types::U256;

/// Where the WebSocket listens, behind the web server that adds HTTPS.
pub const PATH: &str = "/light";
pub const MAX_HEADERS: usize = 2000;
pub const MAX_BLOCKS: usize = 100;
/// Replies stay under this, so a few large blocks are sent over several requests.
pub const MAX_REPLY: usize = 4_000_000;
pub const MAX_MESSAGE: usize = 4_400_000;

const HEADERS: u8 = 1;
const BLOCKS: u8 = 2;
const TX: u8 = 3;
const MEMPOOL: u8 = 4;
const ERROR: u8 = 255;

pub enum Request {
    /// Headers of the server's best chain after the first locator hash it knows.
    Headers(Vec<Hash>),
    /// Blocks of the server's best chain from `start`.
    Blocks { start: u32, count: u16 },
    /// Pass a payment to the network.
    Tx(Tx),
    /// Payments waiting to go into a block.
    Mempool,
}

/// How a payment fared.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TxStatus {
    Accepted = 0,
    /// It can never go through as it is.
    Refused = 1,
    /// The server could not take it now. Try again later.
    Later = 2,
}

pub enum Reply {
    Headers { start: u32, headers: Vec<Header> },
    Blocks { start: u32, blocks: Vec<Block> },
    Tx(TxStatus, String),
    Mempool(Vec<Tx>),
    Error(String),
}

pub fn encode_request(id: u32, r: &Request) -> Vec<u8> {
    let mut v = id.to_le_bytes().to_vec();
    match r {
        Request::Headers(loc) => {
            v.push(HEADERS);
            put_size(&mut v, loc.len());
            loc.iter().for_each(|h| h.write(&mut v));
        }
        Request::Blocks { start, count } => {
            v.push(BLOCKS);
            v.extend(start.to_le_bytes());
            v.extend(count.to_le_bytes());
        }
        Request::Tx(tx) => {
            v.push(TX);
            tx.write(&mut v);
        }
        Request::Mempool => v.push(MEMPOOL),
    }
    v
}

pub fn decode_request(b: &[u8]) -> Decoded<(u32, Request)> {
    let mut r = Reader::new(b);
    let id = r.u32()?;
    let req = match r.u8()? {
        HEADERS => {
            let n = r.count(32)?;
            if n > 200 {
                return Err(DecodeError("locator too long"));
            }
            Request::Headers((0..n).map(|_| Hash::read(&mut r)).collect::<Decoded<_>>()?)
        }
        BLOCKS => Request::Blocks { start: r.u32()?, count: r.u16()? },
        TX => Request::Tx(Tx::read(&mut r)?),
        MEMPOOL => Request::Mempool,
        _ => return Err(DecodeError("unknown request")),
    };
    r.finish()?;
    Ok((id, req))
}

pub fn encode_reply(id: u32, r: &Reply) -> Vec<u8> {
    let mut v = id.to_le_bytes().to_vec();
    match r {
        Reply::Headers { start, headers } => {
            v.push(HEADERS);
            v.extend(start.to_le_bytes());
            put_size(&mut v, headers.len());
            headers.iter().for_each(|h| h.write(&mut v));
        }
        Reply::Blocks { start, blocks } => {
            v.push(BLOCKS);
            v.extend(start.to_le_bytes());
            put_size(&mut v, blocks.len());
            blocks.iter().for_each(|b| put_bytes(&mut v, &b.encode()));
        }
        Reply::Tx(status, msg) => {
            v.push(TX);
            v.push(*status as u8);
            put_bytes(&mut v, msg.as_bytes());
        }
        Reply::Mempool(txs) => {
            v.push(MEMPOOL);
            put_size(&mut v, txs.len());
            txs.iter().for_each(|t| put_bytes(&mut v, &t.encode()));
        }
        Reply::Error(msg) => {
            v.push(ERROR);
            put_bytes(&mut v, msg.as_bytes());
        }
    }
    v
}

pub fn decode_reply(b: &[u8]) -> Decoded<(u32, Reply)> {
    let mut r = Reader::new(b);
    let id = r.u32()?;
    let text = |r: &mut Reader| -> Decoded<String> { Ok(String::from_utf8_lossy(&r.bytes(1000)?).into_owned()) };
    let reply = match r.u8()? {
        HEADERS => {
            let start = r.u32()?;
            let n = r.count(HEADER_LEN)?;
            if n > MAX_HEADERS {
                return Err(DecodeError("too many headers"));
            }
            Reply::Headers { start, headers: (0..n).map(|_| Header::read(&mut r)).collect::<Decoded<_>>()? }
        }
        BLOCKS => {
            let start = r.u32()?;
            let n = r.count(1)?.min(MAX_BLOCKS + 1);
            let blocks = (0..n).map(|_| Block::decode(&r.bytes(MAX_MESSAGE)?)).collect::<Decoded<_>>()?;
            Reply::Blocks { start, blocks }
        }
        TX => {
            let status = match r.u8()? {
                0 => TxStatus::Accepted,
                1 => TxStatus::Refused,
                _ => TxStatus::Later,
            };
            Reply::Tx(status, text(&mut r)?)
        }
        MEMPOOL => {
            let n = r.count(1)?;
            Reply::Mempool((0..n).map(|_| Tx::decode(&r.bytes(MAX_MESSAGE)?)).collect::<Decoded<_>>()?)
        }
        ERROR => Reply::Error(text(&mut r)?),
        _ => return Err(DecodeError("unknown reply")),
    };
    r.finish()?;
    Ok((id, reply))
}

// ---- checking headers in the wallet --------------------------------------------

/// A chain of headers checked as strictly as a full node checks them, apart from
/// the transactions inside the blocks. Below the last checkpoint only the links
/// are checked: the checkpoint's hash commits to everything before it.
pub struct HeaderChain {
    params: Params,
    headers: Vec<Header>,
    hashes: Vec<Hash>,
    /// Total work up to and including each header.
    work: Vec<U256>,
    /// Headers below this height have had their proof of work checked.
    checked: usize,
    hasher: Option<Hasher>,
}

impl HeaderChain {
    pub fn new(params: Params) -> HeaderChain {
        let g = params.genesis.header;
        HeaderChain {
            headers: vec![g],
            hashes: vec![params.genesis_hash],
            work: vec![pow::work_from_bits(g.bits)],
            checked: 1,
            hasher: None,
            params,
        }
    }
    pub fn height(&self) -> u32 {
        self.headers.len() as u32 - 1
    }
    pub fn hash_at(&self, h: u32) -> Option<Hash> {
        self.hashes.get(h as usize).copied()
    }
    pub fn header_at(&self, h: u32) -> Option<&Header> {
        self.headers.get(h as usize)
    }
    pub fn tip_work(&self) -> U256 {
        *self.work.last().unwrap()
    }
    /// Every header so far has had its proof of work checked, and the chain has
    /// reached the last checkpoint, so it can be relied on.
    pub fn is_checked(&self) -> bool {
        self.checked == self.headers.len() && self.height() >= self.last_checkpoint()
    }
    /// (checked, total) for showing progress.
    pub fn progress(&self) -> (u32, u32) {
        (self.checked as u32, self.headers.len() as u32)
    }
    fn last_checkpoint(&self) -> u32 {
        self.params.checkpoints.iter().map(|c| c.0).max().unwrap_or(0)
    }
    pub fn locator(&self) -> Vec<Hash> {
        let mut v = vec![];
        let mut i = self.hashes.len() - 1;
        let mut step = 1;
        while i > 0 {
            v.push(self.hashes[i]);
            if v.len() >= 10 {
                step *= 2;
            }
            i = i.saturating_sub(step);
        }
        v.push(self.hashes[0]);
        v
    }
    pub fn next_bits(&self) -> u32 {
        pow::next_bits(&self.params, &self.parent(self.height(), &self.headers))
    }
    fn parent(&self, h: u32, list: &[Header]) -> Parent {
        let anchor_time = list.get(1).map_or(0, |b| b.time);
        Parent { height: h, time: list[h as usize].time, anchor_time }
    }

    /// Check headers that follow height `start - 1`, without proof of work, and
    /// adopt them if the result has more work. Returns true if the chain changed.
    pub fn offer(&mut self, start: u32, new: &[Header], now: u64) -> Result<bool, String> {
        if new.is_empty() {
            return Ok(false);
        }
        let start = start as usize;
        if start == 0 || start > self.headers.len() {
            return Err("headers do not connect".into());
        }
        let fixed = self.last_checkpoint() as usize;
        if start <= fixed && start < self.headers.len() && self.hashes.get(start) != Some(&new[0].hash()) {
            return Err("forks off before a checkpoint".into());
        }
        let mut headers = self.headers[..start].to_vec();
        let mut hashes = self.hashes[..start].to_vec();
        let mut work = self.work[..start].to_vec();
        for h in new {
            let height = headers.len();
            let hash = h.hash();
            if h.prev != hashes[height - 1] {
                return Err("headers do not link".into());
            }
            if let Some(c) = self.params.checkpoints.iter().find(|c| c.0 as usize == height) {
                if Hash::from_hex(c.1) != Some(hash) {
                    return Err("conflicts with a checkpoint".into());
                }
            }
            if height > fixed {
                let parent = self.parent(height as u32 - 1, &headers);
                if h.bits != pow::next_bits(&self.params, &parent) {
                    return Err("wrong difficulty".into());
                }
                let from = headers.len().saturating_sub(MTP_SPAN);
                let mut times: Vec<u64> = headers[from..].iter().map(|x| x.time).collect();
                times.sort_unstable();
                if h.time <= times[times.len() / 2] {
                    return Err("block time too early".into());
                }
                if h.time > now + MAX_FUTURE_SECS {
                    return Err("block time too far in the future".into());
                }
            }
            work.push(work[height - 1].saturating_add(pow::work_from_bits(h.bits)));
            headers.push(*h);
            hashes.push(hash);
        }
        let extends = start == self.headers.len();
        if !extends && *work.last().unwrap() <= self.tip_work() {
            return Ok(false);
        }
        self.checked = self.checked.min(start);
        self.headers = headers;
        self.hashes = hashes;
        self.work = work;
        Ok(true)
    }

    /// Check proof of work on up to `n` more headers. A failure throws the bad
    /// header and everything after it away.
    pub fn check_some(&mut self, n: usize) -> Result<(), String> {
        let fixed = self.last_checkpoint() as usize;
        // Below the last checkpoint the links alone are enough.
        if self.checked <= fixed {
            self.checked = (fixed + 1).min(self.headers.len());
        }
        for _ in 0..n {
            let i = self.checked;
            let Some(h) = self.headers.get(i) else { return Ok(()) };
            let ok = match pow::target_from_bits(h.bits) {
                Some(t) if t <= self.params.pow_limit => {
                    self.hasher.get_or_insert_with(|| Hasher::new(&self.params)).hash(h) <= t
                }
                _ => false,
            };
            if !ok {
                self.headers.truncate(i);
                self.hashes.truncate(i);
                self.work.truncate(i);
                return Err("insufficient proof of work".into());
            }
            self.checked += 1;
        }
        Ok(())
    }
    /// Header times from `from` to the tip.
    pub fn times(&self, from: u32) -> Vec<u64> {
        self.headers[from as usize..].iter().map(|h| h.time).collect()
    }
    /// Estimated network hashes per second over the last `n` blocks.
    pub fn hashrate(&self, n: u32) -> f64 {
        let h = self.height();
        if h < 2 {
            return 0.0;
        }
        let a = h.saturating_sub(n).max(1) as usize;
        let secs = self.headers[h as usize].time.saturating_sub(self.headers[a].time).max(1);
        (self.work[h as usize] - self.work[a]).low_u128() as f64 / secs as f64
    }
}

// ---- the server side -------------------------------------------------------------

#[cfg(feature = "node")]
pub use server::serve;

#[cfg(feature = "node")]
mod server {
    use super::*;
    use crate::chain::Reject;
    use crate::node::Node;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::sync::Arc;
    use std::time::Duration;
    use tungstenite::protocol::WebSocketConfig;
    use tungstenite::Message;

    const MAX_CLIENTS: usize = 300;

    /// Answer browser wallets on `addr`. Meant to sit behind a web server that adds
    /// HTTPS, so it should listen on 127.0.0.1.
    pub fn serve(node: &Arc<Node>, addr: SocketAddr) -> Result<(), String> {
        let l = TcpListener::bind(addr).map_err(|e| format!("Cannot listen for wallets on {addr}: {e}"))?;
        let node = node.clone();
        let clients = Arc::new(AtomicUsize::new(0));
        std::thread::spawn(move || {
            for s in l.incoming() {
                if node.stopping() {
                    return;
                }
                let Ok(s) = s else { continue };
                if clients.load(Relaxed) >= MAX_CLIENTS {
                    continue;
                }
                clients.fetch_add(1, Relaxed);
                let (node, clients) = (node.clone(), clients.clone());
                std::thread::spawn(move || {
                    let _ = client(&node, s);
                    clients.fetch_sub(1, Relaxed);
                });
            }
        });
        Ok(())
    }

    fn client(node: &Node, s: TcpStream) -> Result<(), tungstenite::Error> {
        s.set_read_timeout(Some(Duration::from_secs(300)))?;
        s.set_write_timeout(Some(Duration::from_secs(60)))?;
        let cfg = WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE)).max_frame_size(Some(MAX_MESSAGE));
        let mut ws = tungstenite::accept_with_config(s, Some(cfg)).map_err(|e| match e {
            tungstenite::HandshakeError::Failure(e) => e,
            tungstenite::HandshakeError::Interrupted(_) => tungstenite::Error::ConnectionClosed,
        })?;
        while !node.stopping() {
            match ws.read()? {
                Message::Binary(b) => {
                    let reply = match decode_request(&b) {
                        Ok((id, r)) => encode_reply(id, &answer(node, r)),
                        Err(_) => return Ok(()),
                    };
                    ws.send(Message::binary(reply))?;
                }
                Message::Close(_) | Message::Text(_) => return Ok(()),
                _ => {}
            }
        }
        Ok(())
    }

    fn answer(node: &Node, r: Request) -> Reply {
        match r {
            Request::Headers(loc) => {
                let c = node.chain.lock();
                let from = loc.iter().find(|h| c.is_active(h)).and_then(|h| c.entry(h)).map_or(0, |e| e.height);
                Reply::Headers { start: from + 1, headers: c.headers_after(&loc, MAX_HEADERS) }
            }
            Request::Blocks { start, count } => {
                let c = node.chain.lock();
                let (mut blocks, mut size) = (vec![], 0);
                for h in start..start.saturating_add(count.min(MAX_BLOCKS as u16) as u32) {
                    let Some(hash) = c.hash_at(h) else { break };
                    let Ok(Some(b)) = c.read_block(&hash) else { break };
                    size += b.encode().len();
                    if size > MAX_REPLY && !blocks.is_empty() {
                        break;
                    }
                    blocks.push(b);
                }
                Reply::Blocks { start, blocks }
            }
            Request::Tx(tx) => match node.accept_tx(tx) {
                Ok(_) | Err(Reject::Duplicate) => Reply::Tx(TxStatus::Accepted, String::new()),
                Err(Reject::Db(e)) => Reply::Tx(TxStatus::Later, e),
                Err(e) => Reply::Tx(TxStatus::Refused, e.to_string()),
            },
            Request::Mempool => {
                let c = node.chain.lock();
                let m = &c.mempool;
                // Parents first, or the wallet would not know what a child spends.
                let mut v: Vec<_> = m.txs.values().map(|e| (m.ancestors(&e.tx).len(), &e.tx)).collect();
                v.sort_by_key(|x| x.0);
                let mut size = 0;
                let txs = v
                    .into_iter()
                    .map(|x| x.1.clone())
                    .take_while(|t| {
                        size += t.encode().len();
                        size <= MAX_REPLY
                    })
                    .collect();
                Reply::Mempool(txs)
            }
        }
    }
}
