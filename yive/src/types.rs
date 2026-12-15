use crate::crypto::{sha256d, tagged};
use crate::params::{COIN, MAX_BLOCK_SIZE};
use crate::ser::*;
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub const ZERO: Hash = Hash([0; 32]);
    pub fn from_hex(s: &str) -> Option<Hash> {
        let mut b: [u8; 32] = hex::decode(s).ok()?.try_into().ok()?;
        b.reverse();
        Some(Hash(b))
    }
}
/// Displayed byte-reversed, following Bitcoin's convention.
impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut b = self.0;
        b.reverse();
        f.write_str(&hex::encode(b))
    }
}
impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl Codec for Hash {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.0)
    }
    fn read(r: &mut Reader) -> Decoded<Self> {
        Ok(Hash(r.array()?))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: Hash,
    pub vout: u32,
}
impl OutPoint {
    pub const NULL: OutPoint = OutPoint { txid: Hash::ZERO, vout: u32::MAX };
    pub fn key(&self) -> [u8; 36] {
        let mut k = [0; 36];
        k[..32].copy_from_slice(&self.txid.0);
        k[32..].copy_from_slice(&self.vout.to_be_bytes());
        k
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxIn {
    pub prev: OutPoint,
    pub sequence: u32,
}

pub const MAX_PROGRAM: usize = 64;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxOut {
    pub value: u64,
    /// Selects the spending rules. Versions this software does not know are left
    /// open so that later releases can define them by soft fork.
    pub version: u8,
    pub program: Vec<u8>,
}
impl Codec for TxOut {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.value.to_le_bytes());
        out.push(self.version);
        put_bytes(out, &self.program);
    }
    fn read(r: &mut Reader) -> Decoded<Self> {
        Ok(TxOut { value: r.u64()?, version: r.u8()?, program: r.bytes(MAX_PROGRAM)? })
    }
}

/// Proof that an input may be spent. For a coinbase, `sig` holds free-form data.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Witness {
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tx {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
    pub witness: Vec<Witness>, // always one per input
}

impl Tx {
    fn write_base(&self, out: &mut Vec<u8>) {
        out.extend(self.version.to_le_bytes());
        put_size(out, self.inputs.len());
        for i in &self.inputs {
            i.prev.txid.write(out);
            out.extend(i.prev.vout.to_le_bytes());
            out.extend(i.sequence.to_le_bytes());
        }
        put_size(out, self.outputs.len());
        for o in &self.outputs {
            o.write(out);
        }
        out.extend(self.lock_time.to_le_bytes());
    }
    /// Excludes signatures, so third parties cannot change a transaction's id.
    pub fn txid(&self) -> Hash {
        let mut v = Vec::new();
        self.write_base(&mut v);
        tagged("yive/txid", &[&v])
    }
    /// Covers everything including signatures.
    pub fn wtxid(&self) -> Hash {
        tagged("yive/wtxid", &[&self.encode()])
    }
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1 && self.inputs[0].prev == OutPoint::NULL
    }
    /// Data common to every input's signature hash: the chain, the whole
    /// transaction, and the amount and owner of every coin being spent.
    pub fn sighash_base(&self, genesis: &Hash, spent: &[TxOut]) -> Hash {
        let mut v = Vec::new();
        for s in spent {
            s.write(&mut v);
        }
        tagged("yive/sighash-base", &[&genesis.0, &self.txid().0, &v])
    }
    pub fn is_final(&self, height: u32, mtp: u64) -> bool {
        let lt = self.lock_time as u64;
        lt == 0
            || lt < if lt < 500_000_000 { height as u64 } else { mtp }
            || self.inputs.iter().all(|i| i.sequence == u32::MAX)
    }
}
pub fn sighash(base: &Hash, input: u32) -> Hash {
    tagged("yive/sighash", &[&base.0, &input.to_le_bytes()])
}

impl Codec for Tx {
    fn write(&self, out: &mut Vec<u8>) {
        self.write_base(out);
        for w in &self.witness {
            put_bytes(out, &w.pubkey);
            put_bytes(out, &w.sig);
        }
    }
    fn read(r: &mut Reader) -> Decoded<Self> {
        let version = r.u32()?;
        let n = r.count(42)?;
        let mut inputs = Vec::with_capacity(n);
        for _ in 0..n {
            inputs.push(TxIn { prev: OutPoint { txid: Hash::read(r)?, vout: r.u32()? }, sequence: r.u32()? });
        }
        let m = r.count(10)?;
        let mut outputs = Vec::with_capacity(m);
        for _ in 0..m {
            outputs.push(TxOut::read(r)?);
        }
        let lock_time = r.u32()?;
        let mut witness = Vec::with_capacity(n);
        for _ in 0..n {
            witness.push(Witness { pubkey: r.bytes(MAX_BLOCK_SIZE)?, sig: r.bytes(MAX_BLOCK_SIZE)? });
        }
        Ok(Tx { version, inputs, outputs, lock_time, witness })
    }
}

pub const HEADER_LEN: usize = 88;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub version: u32,
    pub prev: Hash,
    pub merkle: Hash,
    pub time: u64,
    pub bits: u32,
    pub nonce: u64,
}
impl Header {
    pub fn hash(&self) -> Hash {
        sha256d(&self.encode())
    }
}
impl Codec for Header {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.version.to_le_bytes());
        self.prev.write(out);
        self.merkle.write(out);
        out.extend(self.time.to_le_bytes());
        out.extend(self.bits.to_le_bytes());
        out.extend(self.nonce.to_le_bytes());
    }
    fn read(r: &mut Reader) -> Decoded<Self> {
        Ok(Header {
            version: r.u32()?,
            prev: Hash::read(r)?,
            merkle: Hash::read(r)?,
            time: r.u64()?,
            bits: r.u32()?,
            nonce: r.u64()?,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Block {
    pub header: Header,
    pub txs: Vec<Tx>,
}
impl Codec for Block {
    fn write(&self, out: &mut Vec<u8>) {
        self.header.write(out);
        put_size(out, self.txs.len());
        for t in &self.txs {
            t.write(out);
        }
    }
    fn read(r: &mut Reader) -> Decoded<Self> {
        let header = Header::read(r)?;
        let n = r.count(10)?;
        let mut txs = Vec::new();
        for _ in 0..n {
            txs.push(Tx::read(r)?);
        }
        Ok(Block { header, txs })
    }
}

/// Merkle root over (txid, wtxid) pairs. Leaves and inner nodes use different
/// tags and an odd node is promoted rather than duplicated, which rules out
/// Bitcoin's CVE-2012-2459 and 64-byte transaction ambiguities.
pub fn merkle_root(txs: &[Tx]) -> Hash {
    let mut row: Vec<Hash> =
        txs.iter().map(|t| tagged("yive/leaf", &[&t.txid().0, &t.wtxid().0])).collect();
    if row.is_empty() {
        return Hash::ZERO;
    }
    while row.len() > 1 {
        row = row
            .chunks(2)
            .map(|c| if c.len() == 2 { tagged("yive/node", &[&c[0].0, &c[1].0]) } else { c[0] })
            .collect();
    }
    row[0]
}

/// An unspent output as stored in the database.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Coin {
    pub out: TxOut,
    pub height: u32,
    pub coinbase: bool,
}
impl Codec for Coin {
    fn write(&self, o: &mut Vec<u8>) {
        o.extend(self.height.to_le_bytes());
        o.push(self.coinbase as u8);
        self.out.write(o);
    }
    fn read(r: &mut Reader) -> Decoded<Self> {
        Ok(Coin { height: r.u32()?, coinbase: r.u8()? != 0, out: TxOut::read(r)? })
    }
}

pub fn format_amount(v: u64) -> String {
    let (w, f) = (v / COIN, v % COIN);
    let mut f = format!("{f:08}");
    while f.len() > 2 && f.ends_with('0') {
        f.pop();
    }
    let mut ws = w.to_string();
    let mut i = ws.len();
    while i > 3 {
        i -= 3;
        ws.insert(i, ',');
    }
    format!("{ws}.{f}")
}

/// Parse a decimal amount exactly, without floating point.
pub fn parse_amount(s: &str) -> Result<u64, String> {
    let s = s.trim().replace(',', "");
    let (w, f) = s.split_once('.').unwrap_or((&s, ""));
    let digits = |x: &str| x.bytes().all(|b| b.is_ascii_digit());
    if (w.is_empty() && f.is_empty()) || !digits(w) || !digits(f) {
        return Err("Enter an amount such as 1.5".into());
    }
    if f.len() > 8 {
        return Err("Amounts can have at most 8 decimal places".into());
    }
    let w: u64 = if w.is_empty() { 0 } else { w.parse().map_err(|_| "Amount is too large")? };
    let f: u64 = format!("{f:0<8}").parse().unwrap();
    w.checked_mul(COIN)
        .and_then(|x| x.checked_add(f))
        .filter(|&x| x <= crate::params::MAX_MONEY)
        .ok_or_else(|| "Amount is too large".into())
}

/// One connection, as the window and the control port show it.
#[derive(serde::Serialize, Clone, Debug)]
pub struct PeerInfo {
    pub addr: String,
    pub inbound: bool,
    pub agent: String,
    pub height: u32,
    pub ping_ms: Option<u64>,
    pub connected_secs: u64,
}
