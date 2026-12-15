//! Transactions waiting to be mined.
use crate::params::*;
use crate::types::*;
use crate::ser::Codec;
use std::collections::{BTreeSet, HashMap, HashSet};

pub const MAX_BYTES: usize = 100_000_000;
pub const MAX_ANCESTORS: usize = 25;
pub const EXPIRY_SECS: u64 = 14 * 24 * 60 * 60;

pub struct Entry {
    pub tx: Tx,
    pub fee: u64,
    pub size: usize,
    pub time: u64,
}

#[derive(Default)]
pub struct Mempool {
    pub txs: HashMap<Hash, Entry>,
    pub spent: HashMap<OutPoint, Hash>,
    pub bytes: usize,
}

impl Mempool {
    pub fn output(&self, o: &OutPoint) -> Option<TxOut> {
        self.txs.get(&o.txid)?.tx.outputs.get(o.vout as usize).cloned()
    }
    pub fn insert(&mut self, txid: Hash, e: Entry) {
        for i in &e.tx.inputs {
            self.spent.insert(i.prev, txid);
        }
        self.bytes += e.size;
        self.txs.insert(txid, e);
    }
    pub fn remove_one(&mut self, txid: &Hash) -> Option<Entry> {
        let e = self.txs.remove(txid)?;
        for i in &e.tx.inputs {
            self.spent.remove(&i.prev);
        }
        self.bytes -= e.size;
        Some(e)
    }
    pub fn remove_with_descendants(&mut self, txid: &Hash) {
        let mut stack = vec![*txid];
        while let Some(id) = stack.pop() {
            if let Some(e) = self.remove_one(&id) {
                for v in 0..e.tx.outputs.len() as u32 {
                    stack.extend(self.spent.get(&OutPoint { txid: id, vout: v }));
                }
            }
        }
    }
    pub fn ancestors(&self, tx: &Tx) -> HashSet<Hash> {
        let mut seen = HashSet::new();
        let mut stack: Vec<Hash> = tx.inputs.iter().map(|i| i.prev.txid).collect();
        while let Some(id) = stack.pop() {
            if let Some(e) = self.txs.get(&id) {
                if seen.insert(id) {
                    if seen.len() > MAX_ANCESTORS {
                        break;
                    }
                    stack.extend(e.tx.inputs.iter().map(|i| i.prev.txid));
                }
            }
        }
        seen
    }
    /// Evict the lowest fee rates until the pool fits.
    pub fn trim(&mut self) {
        if self.bytes <= MAX_BYTES {
            return;
        }
        let order: BTreeSet<(u64, Hash)> = self.txs.iter().map(|(h, e)| (rate(e), *h)).collect();
        for (_, h) in order {
            if self.bytes <= MAX_BYTES * 9 / 10 {
                break;
            }
            self.remove_with_descendants(&h);
        }
    }
    /// A transaction was mined: drop it and anything that conflicts with it.
    pub fn on_mined(&mut self, tx: &Tx, txid: &Hash) {
        self.remove_one(txid);
        for i in &tx.inputs {
            if let Some(c) = self.spent.get(&i.prev).copied() {
                self.remove_with_descendants(&c);
            }
        }
    }
    /// Best paying transactions first, parents always before children.
    pub fn select(&self, max_size: usize, ok: impl Fn(&Tx) -> bool) -> (Vec<Tx>, u64) {
        let mut order: Vec<_> = self.txs.iter().map(|(h, e)| (std::cmp::Reverse(rate(e)), *h)).collect();
        order.sort();
        let (mut out, mut fees, mut size) = (vec![], 0, 0);
        let mut done = HashSet::new();
        loop {
            let before = out.len();
            for (_, h) in &order {
                let e = &self.txs[h];
                if done.contains(h)
                    || size + e.size > max_size
                    || !ok(&e.tx)
                    || e.tx.inputs.iter().any(|i| self.txs.contains_key(&i.prev.txid) && !done.contains(&i.prev.txid))
                {
                    continue;
                }
                done.insert(*h);
                size += e.size;
                fees += e.fee;
                out.push(e.tx.clone());
            }
            if out.len() == before {
                return (out, fees);
            }
        }
    }
}

fn rate(e: &Entry) -> u64 {
    e.fee * 1000 / e.size as u64
}

pub fn entry(tx: Tx, fee: u64) -> Entry {
    let size = tx.encode().len();
    Entry { tx, fee, size, time: crate::now() }
}

/// Relay policy that does not need the coins being spent.
pub fn check_standard(tx: &Tx, size: usize) -> Result<(), String> {
    if tx.version != 1 {
        return Err("non-standard transaction version".into());
    }
    if size > MAX_STANDARD_TX {
        return Err("transaction too large to relay".into());
    }
    if tx.outputs.iter().any(|o| o.value < DUST) {
        return Err("output below the dust limit".into());
    }
    Ok(())
}
