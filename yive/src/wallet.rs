//! The wallet: one seed, many ML-DSA keys, and the transactions that touch them.
//!
//! Keys are derived from a 32-byte seed, so a 24-word phrase written down once
//! backs up every address the wallet will ever use. The seed is only held in
//! memory while signing if the wallet has a passphrase.
use crate::crypto::{self, KeyPair, OUTPUT_V0};
use crate::params::*;
use crate::ser::Codec;
use crate::types::*;
use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Addresses derived ahead of use. Also how far a restored wallet looks.
const POOL: usize = 1000;
/// How many recent block hashes to remember, for following reorganisations.
const TRAIL: usize = 300;

/// Format 1 stored full 32-byte key hashes, which are shortened when it is opened.
/// Format 2 stored 19 bytes, too few, so its hashes are made again from the seed.
const FORMAT: u32 = 3;
type Seed = Zeroizing<[u8; 32]>;

/// What the wallet needs from the chain it follows: the node's own chain on a
/// desktop, or checked headers and downloaded blocks in the browser.
pub trait ChainView {
    fn height(&self) -> u32;
    fn hash_at(&self, height: u32) -> Option<Hash>;
    fn is_active(&self, hash: &Hash) -> bool;
    /// The block at `height` on the active chain, or None if it is not here yet.
    fn block_at(&self, height: u32) -> Result<Option<Block>, String>;
}

/// What happened when one of our unconfirmed payments was offered again.
pub enum Submit {
    Accepted,
    /// It can no longer go into a block, for example because it was double spent.
    Refused,
    /// Could not tell right now.
    Later,
}

#[derive(Serialize, Deserialize, Clone)]
enum StoredSeed {
    Plain(String),
    Encrypted { salt: String, nonce: String, data: String, mem_kib: u32, passes: u32 },
}
impl Drop for StoredSeed {
    fn drop(&mut self) {
        if let StoredSeed::Plain(s) = self {
            zeroize::Zeroize::zeroize(s);
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct WalletTx {
    raw: String,
    /// Block height, or None while unconfirmed.
    height: Option<u32>,
    time: u64,
    /// Set for transactions this wallet created.
    #[serde(default)]
    fee: Option<u64>,
    /// Unconfirmed and no longer able to confirm, for example double spent.
    #[serde(default)]
    dead: bool,
    #[serde(default)]
    note: String,
}

#[derive(Serialize, Deserialize)]
struct Data {
    format: u32,
    network: String,
    seed: StoredSeed,
    /// Key hashes by derivation index. Index 0 receives mining rewards.
    programs: Vec<String>,
    next: u32,
    receive: u32,
    labels: BTreeMap<u32, String>,
    contacts: BTreeMap<String, String>,
    /// Recently scanned blocks, oldest first.
    trail: Vec<(u32, String)>,
    txs: BTreeMap<String, WalletTx>,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Balance {
    pub available: u64,
    /// Incoming and not yet in a block.
    pub pending: u64,
    /// Mined less than 100 blocks ago.
    pub immature: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct HistoryItem {
    pub txid: String,
    pub time: u64,
    pub confirmations: u32,
    pub kind: &'static str, // "mined", "received", "sent", "to self"
    pub counterparty: String,
    pub note: String,
    pub debit: u64,
    pub credit: u64,
    pub fee: u64,
    pub mature: bool,
    pub dead: bool,
}

#[derive(Clone, Debug)]
pub struct Prepared {
    pub tx: Tx,
    pub fee: u64,
    pub amount: u64,
    pub to: String,
    pub note: String,
}

pub struct Wallet {
    path: PathBuf,
    hrp: &'static str,
    genesis: Hash,
    d: Data,
    by_program: HashMap<crypto::Program, u32>,
    /// Decoded transactions, kept alongside `d.txs`.
    txs: HashMap<Hash, Tx>,
    dirty: bool,
    /// Changes whenever something visible to the user may have changed.
    rev: u64,
    last_save: web_time::Instant,
    /// False until a new wallet may be written. A browser wallet is only stored
    /// once it has a passphrase.
    keep: bool,
    /// Argon2id memory (KiB) and passes for a new passphrase.
    kdf: (u32, u32),
    /// Made on this visit rather than opened or restored, so it has no past to find.
    pub new: bool,
}

fn to_seed(b: &[u8]) -> Result<Seed, String> {
    let mut s = Zeroizing::new([0u8; 32]);
    if b.len() != 32 {
        return Err("wallet seed is damaged".into());
    }
    s.copy_from_slice(b);
    Ok(s)
}

fn stretch(pass: &str, salt: &[u8], mem_kib: u32, passes: u32) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut key = Zeroizing::new([0u8; 32]);
    let p = argon2::Params::new(mem_kib, passes, 1, Some(32)).map_err(|e| e.to_string())?;
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p)
        .hash_password_into(pass.as_bytes(), salt, &mut key[..])
        .map_err(|e| e.to_string())?;
    Ok(key)
}

/// Turn a 24-word phrase back into a seed. The phrase has a checksum.
pub fn seed_from_words(words: &str) -> Result<Seed, String> {
    let words = Zeroizing::new(words.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase());
    let m = bip39::Mnemonic::parse_normalized(&words)
        .map_err(|e| format!("That recovery phrase is not valid ({e})."))?;
    let e = Zeroizing::new(m.to_entropy());
    if e.len() != 32 {
        return Err("A Yive recovery phrase has 24 words.".into());
    }
    to_seed(&e)
}

impl Wallet {
    pub fn open(path: PathBuf, params: &Params) -> Result<Wallet, String> {
        Self::open_with(path, params, true)
    }
    /// Open a wallet, or make one. With `keep_new` false a new wallet is not
    /// written anywhere until it is given a passphrase.
    pub fn open_with(path: PathBuf, params: &Params, keep_new: bool) -> Result<Wallet, String> {
        let stored = crate::store::read(&path).map_err(|e| format!("Cannot read wallet: {e}"))?;
        let new = stored.is_none();
        let d = if let Some(bytes) = stored {
            let text = Zeroizing::new(String::from_utf8(bytes).map_err(|_| format!("{} is damaged.", path.display()))?);
            let d: Data = serde_json::from_str(&text).map_err(|e| {
                format!("{} is damaged ({e}). It has not been changed. Restore it from a backup.", path.display())
            })?;
            if !(1..=FORMAT).contains(&d.format) {
                return Err("This wallet was made by a newer version of Yive.".into());
            }
            if d.network != params.name {
                return Err("This wallet belongs to a different network.".into());
            }
            let mut d = d;
            // Wallets made before 0.7.3 call their first address just "Mining".
            if let Some(l) = d.labels.get_mut(&0).filter(|l| *l == "Mining") {
                *l = "Mining address".to_string();
            }
            d
        } else {
            Self::fresh(params.name, &Zeroizing::new(crypto::random_bytes::<32>()))
        };
        let mut w = Wallet {
            path,
            hrp: params.hrp,
            genesis: params.genesis_hash,
            d,
            by_program: HashMap::new(),
            txs: HashMap::new(),
            dirty: true,
            rev: 0,
            last_save: web_time::Instant::now(),
            keep: !new || keep_new,
            kdf: (256 * 1024, 3),
            new,
        };
        w.reindex()?;
        w.top_up(None)?;
        w.save()?;
        Ok(w)
    }

    /// Use a lighter passphrase stretch, for devices without memory to spare.
    pub fn set_kdf(&mut self, mem_kib: u32, passes: u32) {
        self.kdf = (mem_kib, passes);
    }
    /// Whether the wallet is written to storage yet.
    pub fn is_kept(&self) -> bool {
        self.keep
    }
    /// Start following the chain at `height` instead of at the beginning. Only for
    /// a wallet just made, which cannot have been paid in any earlier block.
    pub fn start_at(&mut self, height: u32, hash: Hash) {
        if self.new && self.d.trail.is_empty() && self.d.txs.is_empty() {
            self.d.trail.push((height, hash.to_string()));
            self.touch();
        }
    }

    fn fresh(network: &str, seed: &Seed) -> Data {
        Data {
            format: FORMAT,
            network: network.into(),
            seed: StoredSeed::Plain(hex::encode(&seed[..])),
            programs: vec![],
            next: 2,
            receive: 1,
            labels: BTreeMap::from([(0, "Mining address".to_string()), (1, "Your address".to_string())]),
            contacts: BTreeMap::new(),
            trail: vec![],
            txs: BTreeMap::new(),
        }
    }

    fn reindex(&mut self) -> Result<(), String> {
        let bad = |_| "wallet file is damaged".to_string();
        self.by_program.clear();
        if self.d.format == 1 {
            for p in &mut self.d.programs {
                let full = hex::decode(&*p).map_err(|e| bad(e.to_string()))?;
                let full: [u8; 32] = full.try_into().map_err(|_| bad(String::new()))?;
                *p = hex::encode(crypto::shorten(&full));
            }
        } else if self.d.format == 2 {
            if self.is_encrypted() {
                return Err("This wallet was made by a test version of Yive (0.2.0) and has a passphrase. \
                            Open it in 0.2.0, write down the recovery phrase, and restore from that here. \
                            The wallet file has not been changed."
                    .into());
            }
            self.d.programs.clear(); // `top_up` fills this again
        }
        self.d.format = FORMAT;
        for (i, p) in self.d.programs.iter().enumerate() {
            let p: crypto::Program =
                hex::decode(p).map_err(|e| bad(e.to_string()))?.try_into().map_err(|_| bad(String::new()))?;
            self.by_program.insert(p, i as u32);
        }
        self.txs.clear();
        for (id, t) in &self.d.txs {
            let raw = hex::decode(&t.raw).map_err(|e| bad(e.to_string()))?;
            let tx = Tx::decode(&raw).map_err(|e| bad(e.to_string()))?;
            self.txs.insert(Hash::from_hex(id).ok_or_else(|| bad(String::new()))?, tx);
        }
        Ok(())
    }

    /// Replace this wallet with one restored from a phrase. The old file is kept.
    pub fn restore(&mut self, words: &str, params: &Params) -> Result<PathBuf, String> {
        let seed = seed_from_words(words)?;
        self.save()?;
        let backup = self.path.with_file_name(format!("wallet-replaced-{}.dat", crate::now()));
        if self.keep {
            crate::store::copy(&self.path, &backup).map_err(|e| format!("Could not back up the current wallet: {e}"))?;
        }
        self.new = false;
        self.d = Self::fresh(params.name, &seed);
        self.touch();
        self.reindex()?;
        self.top_up(None)?;
        self.save()?;
        Ok(backup)
    }

    fn touch(&mut self) {
        self.dirty = true;
        self.rev += 1;
    }
    pub fn revision(&self) -> u64 {
        self.rev
    }

    // ---- storage -------------------------------------------------------------

    /// Write atomically: a crash leaves either the old file or the new one.
    pub fn save(&mut self) -> Result<(), String> {
        if !self.keep {
            return Ok(());
        }
        let text = Zeroizing::new(serde_json::to_vec(&self.d).map_err(|e| e.to_string())?);
        crate::store::write(&self.path, &text, true).map_err(|e| format!("Cannot save wallet: {e}"))?;
        self.dirty = false;
        self.last_save = web_time::Instant::now();
        Ok(())
    }
    /// Save scan progress occasionally. Losing it only means rescanning.
    pub fn save_if_due(&mut self) {
        if self.dirty && self.last_save.elapsed().as_secs() >= 5 {
            if let Err(e) = self.save() {
                eprintln!("{e}");
            }
        }
    }
    pub fn backup_to(&mut self, dest: &Path) -> Result<(), String> {
        self.save()?;
        crate::store::copy(&self.path, dest).map_err(|e| format!("Backup failed: {e}"))
    }

    // ---- seed and keys -------------------------------------------------------

    pub fn is_encrypted(&self) -> bool {
        matches!(self.d.seed, StoredSeed::Encrypted { .. })
    }

    fn seed(&self, pass: Option<&str>) -> Result<Seed, String> {
        match &self.d.seed {
            StoredSeed::Plain(h) => to_seed(&Zeroizing::new(hex::decode(h).map_err(|_| "wallet seed is damaged")?)),
            StoredSeed::Encrypted { salt, nonce, data, mem_kib, passes } => {
                let pass = pass.ok_or("The wallet is locked. Enter your passphrase.")?;
                let un = |s: &str| hex::decode(s).map_err(|_| "wallet seed is damaged".to_string());
                let (salt, nonce, data) = (un(salt)?, un(nonce)?, un(data)?);
                if nonce.len() != 24 {
                    return Err("wallet seed is damaged".into());
                }
                let key = stretch(pass, &salt, *mem_kib, *passes)?;
                let plain = XChaCha20Poly1305::new((&*key).into())
                    .decrypt(nonce.as_slice().into(), data.as_slice())
                    .map_err(|_| "Wrong passphrase.".to_string())?;
                to_seed(&Zeroizing::new(plain))
            }
        }
    }

    /// Set or change the passphrase.
    pub fn encrypt(&mut self, old: Option<&str>, new: &str) -> Result<(), String> {
        if new.chars().count() < 8 {
            return Err("Use a passphrase of at least 8 characters.".into());
        }
        let seed = self.seed(old)?;
        let (salt, nonce) = (crypto::random_bytes::<16>(), crypto::random_bytes::<24>());
        let (mem_kib, passes) = self.kdf;
        let key = stretch(new, &salt, mem_kib, passes)?;
        let data = XChaCha20Poly1305::new((&*key).into())
            .encrypt((&nonce).into(), &seed[..])
            .map_err(|_| "encryption failed".to_string())?;
        self.d.seed = StoredSeed::Encrypted {
            salt: hex::encode(salt),
            nonce: hex::encode(nonce),
            data: hex::encode(data),
            mem_kib,
            passes,
        };
        self.top_up(Some(&seed))?;
        self.keep = true;
        self.save()
    }

    pub fn recovery_phrase(&self, pass: Option<&str>) -> Result<Zeroizing<String>, String> {
        let seed = self.seed(pass)?;
        let m = bip39::Mnemonic::from_entropy(&seed[..]).map_err(|e| e.to_string())?;
        Ok(Zeroizing::new(m.to_string()))
    }

    /// Keep `POOL` unused keys ready. Does nothing if the seed is locked.
    fn top_up(&mut self, seed: Option<&Seed>) -> Result<(), String> {
        let want = self.d.next as usize + POOL;
        let have = self.d.programs.len();
        // Refill in batches, so this is not repeated for every new address.
        if have + POOL / 10 >= want {
            return Ok(());
        }
        let owned;
        let seed = match seed {
            Some(s) => s,
            None if self.is_encrypted() => return Ok(()),
            None => {
                owned = self.seed(None)?;
                &owned
            }
        };
        let range = have as u32..want as u32;
        let make = |i| KeyPair::derive(seed, i).program();
        // Spread over every core where there are threads; a browser does them in turn.
        #[cfg(feature = "node")]
        let new: Vec<crypto::Program> = rayon::prelude::ParallelIterator::collect(
            rayon::prelude::ParallelIterator::map(rayon::prelude::IntoParallelIterator::into_par_iter(range), make),
        );
        #[cfg(not(feature = "node"))]
        let new: Vec<crypto::Program> = range.map(make).collect();
        for p in new {
            self.by_program.insert(p, self.d.programs.len() as u32);
            self.d.programs.push(hex::encode(p));
        }
        self.touch();
        Ok(())
    }

    fn program(&self, i: u32) -> crypto::Program {
        hex::decode(&self.d.programs[i as usize]).unwrap().try_into().unwrap()
    }
    fn address(&self, i: u32) -> String {
        crypto::encode_address(self.hrp, OUTPUT_V0, &self.program(i))
    }
    pub fn mining_program(&self) -> crypto::Program {
        self.program(0)
    }
    pub fn receive_address(&self) -> String {
        self.address(self.d.receive)
    }
    fn take_key(&mut self) -> Result<u32, String> {
        let i = self.d.next;
        if i as usize >= self.d.programs.len() {
            return Err("No unused addresses are left. Send a payment or re-enter your passphrase to make more.".into());
        }
        self.d.next += 1;
        self.top_up(None)?;
        self.touch();
        Ok(i)
    }
    pub fn new_address(&mut self, label: &str) -> Result<String, String> {
        let i = self.take_key()?;
        self.d.receive = i;
        self.d.labels.insert(i, label.to_string());
        self.save()?;
        Ok(self.address(i))
    }
    /// Receiving addresses, newest first: (address, label).
    pub fn addresses(&self) -> Vec<(String, String)> {
        self.d.labels.iter().rev().map(|(i, l)| (self.address(*i), l.clone())).collect()
    }
    pub fn contacts(&self) -> Vec<(String, String)> {
        self.d.contacts.iter().map(|(a, n)| (a.clone(), n.clone())).collect()
    }
    pub fn set_contact(&mut self, address: &str, name: &str) -> Result<(), String> {
        crypto::decode_address(self.hrp, address)?;
        self.d.contacts.insert(address.trim().to_lowercase(), name.trim().to_string());
        self.touch();
        self.save()
    }
    pub fn remove_contact(&mut self, address: &str) -> Result<(), String> {
        self.d.contacts.remove(address);
        self.save()
    }

    // ---- following the chain -------------------------------------------------

    fn mine(&self, o: &TxOut) -> Option<u32> {
        if o.version != OUTPUT_V0 {
            return None;
        }
        self.by_program.get(<&crypto::Program>::try_from(o.program.as_slice()).ok()?).copied()
    }
    fn my_output(&self, o: &OutPoint) -> Option<&TxOut> {
        self.txs.get(&o.txid)?.outputs.get(o.vout as usize).filter(|o| self.mine(o).is_some())
    }

    /// Record a transaction if it concerns this wallet.
    fn record(&mut self, tx: &Tx, height: Option<u32>, time: u64) -> bool {
        let pays: Vec<u32> = tx.outputs.iter().filter_map(|o| self.mine(o)).collect();
        if pays.is_empty() && !tx.inputs.iter().any(|i| self.my_output(&i.prev).is_some()) {
            return false;
        }
        // A key seen on the chain is used, even if this file does not know it yet,
        // which is how a restored wallet catches up with its own past.
        if let Some(&m) = pays.iter().max() {
            if m >= self.d.next {
                self.d.next = m + 1;
                if let Err(e) = self.top_up(None) {
                    eprintln!("{e}");
                }
            }
        }
        let id = tx.txid();
        let raw = hex::encode(tx.encode());
        let e = self.d.txs.entry(id.to_string()).or_insert_with(|| WalletTx {
            raw: raw.clone(),
            height,
            time,
            fee: None,
            dead: false,
            note: String::new(),
        });
        if height.is_some() || e.dead {
            // The confirmed version is authoritative, since signatures may differ.
            e.raw = raw;
            e.height = height;
            e.dead = false;
        }
        self.txs.insert(id, tx.clone());
        self.touch();
        true
    }

    /// A transaction entered the memory pool.
    pub fn on_mempool_tx(&mut self, tx: &Tx) {
        if self.record(tx, None, crate::now()) {
            let _ = self.save();
        }
    }

    pub fn scanned_height(&self) -> Option<u32> {
        self.d.trail.last().map(|t| t.0)
    }

    /// Scan up to `max` blocks. Returns true once level with the chain tip.
    pub fn sync(&mut self, chain: &impl ChainView, max: usize) -> Result<bool, String> {
        // Step back over blocks that are no longer on the active chain.
        let before = self.d.trail.len();
        while let Some((_, h)) = self.d.trail.last() {
            if Hash::from_hex(h).is_some_and(|h| chain.is_active(&h)) {
                break;
            }
            self.d.trail.pop();
        }
        if self.d.trail.len() != before {
            let keep = self.scanned_height();
            let mut gone = vec![];
            for (id, t) in self.d.txs.iter_mut() {
                if t.height.is_some() && t.height > keep {
                    t.height = None;
                    let h = Hash::from_hex(id).unwrap();
                    if self.txs.get(&h).is_some_and(|t| t.is_coinbase()) {
                        gone.push((id.clone(), h)); // an orphaned reward no longer exists
                    }
                }
            }
            for (id, h) in gone {
                self.d.txs.remove(&id);
                self.txs.remove(&h);
            }
            self.touch();
        }
        let mut next = self.scanned_height().map_or(0, |h| h + 1);
        for _ in 0..max {
            let Some(hash) = chain.hash_at(next) else { break };
            let Some(block) = chain.block_at(next)? else { break };
            for tx in &block.txs {
                self.record(tx, Some(next), block.header.time);
            }
            self.d.trail.push((next, hash.to_string()));
            if self.d.trail.len() > TRAIL {
                self.d.trail.remove(0);
            }
            self.touch();
            next += 1;
        }
        Ok(next > chain.height())
    }

    /// Put our unconfirmed transactions back in the memory pool. Returns the ones
    /// to announce, and flags any that can no longer confirm.
    pub fn resubmit(&mut self, mut submit: impl FnMut(&Tx) -> Submit) -> Vec<Hash> {
        let mut pending: Vec<(u64, Hash)> = vec![];
        for (id, t) in &self.d.txs {
            if t.height.is_none() {
                pending.push((t.time, Hash::from_hex(id).unwrap()));
            }
        }
        pending.sort();
        let mut out = vec![];
        for (_, id) in pending {
            let dead = match submit(&self.txs[&id]) {
                Submit::Accepted => {
                    out.push(id);
                    false
                }
                Submit::Later => continue,
                Submit::Refused => true,
            };
            let t = self.d.txs.get_mut(&id.to_string()).unwrap();
            if t.dead != dead {
                t.dead = dead;
                self.touch();
            }
        }
        out
    }

    // ---- coins ---------------------------------------------------------------

    fn spent(&self) -> HashSet<OutPoint> {
        let live = self.txs.iter().filter(|(id, _)| !self.d.txs[&id.to_string()].dead);
        live.flat_map(|(_, t)| t.inputs.iter().map(|i| i.prev)).collect()
    }

    /// Unspent outputs: (outpoint, output, key index, class).
    fn coins(&self, tip: u32) -> Vec<(OutPoint, &TxOut, u32, CoinClass)> {
        let spent = self.spent();
        let mut v = vec![];
        for (id, tx) in &self.txs {
            let w = &self.d.txs[&id.to_string()];
            if w.dead {
                continue;
            }
            let class = match w.height {
                // Spendable when the *next* block is at least 100 past it.
                Some(h) if tx.is_coinbase() && tip + 1 < h + COINBASE_MATURITY => CoinClass::Immature,
                Some(_) => CoinClass::Ready,
                // Our own change is safe to spend straight away.
                None if w.fee.is_some() => CoinClass::Ready,
                None => CoinClass::Pending,
            };
            for (n, o) in tx.outputs.iter().enumerate() {
                let op = OutPoint { txid: *id, vout: n as u32 };
                if let Some(k) = self.mine(o) {
                    if !spent.contains(&op) {
                        v.push((op, o, k, class));
                    }
                }
            }
        }
        v
    }

    pub fn balance(&self, tip: u32) -> Balance {
        let mut b = Balance::default();
        for (_, o, _, class) in self.coins(tip) {
            match class {
                CoinClass::Ready => b.available += o.value,
                CoinClass::Pending => b.pending += o.value,
                CoinClass::Immature => b.immature += o.value,
            }
        }
        b
    }

    /// Build and sign a payment. Nothing is recorded or sent until `commit`.
    pub fn prepare(
        &mut self,
        tip: u32,
        to: &str,
        amount: u64,
        note: &str,
        pass: Option<&str>,
    ) -> Result<Prepared, String> {
        let (version, program) = crypto::decode_address(self.hrp, to)?;
        if amount < DUST {
            return Err(format!("The smallest payment is {} YIVE.", format_amount(DUST)));
        }
        let mut coins: Vec<(OutPoint, TxOut, u32)> = self
            .coins(tip)
            .into_iter()
            .filter(|c| c.3 == CoinClass::Ready)
            .map(|(p, o, k, _)| (p, o.clone(), k))
            .collect();
        // Largest first. Each input carries a 7 KB key and signature, so fewer
        // inputs means a noticeably smaller and cheaper transaction.
        coins.sort_by(|a, b| b.1.value.cmp(&a.1.value).then(a.0.cmp(&b.0)));
        let per_input = 40 + crypto::PUBKEY_LEN + crypto::SIG_LEN + 6;
        let size = |inputs: usize| 20 + inputs * per_input + 2 * 38;
        let mut chosen = vec![];
        let mut total = 0;
        let fee = loop {
            let fee = size(chosen.len().max(1)) as u64 * WALLET_FEE_PER_BYTE;
            if total >= amount + fee {
                break fee;
            }
            let Some(c) = coins.get(chosen.len()) else {
                return Err(format!(
                    "Not enough Yive available. You have {} YIVE and this needs {} plus a {} fee.",
                    format_amount(total),
                    format_amount(amount),
                    format_amount(fee)
                ));
            };
            total += c.1.value;
            chosen.push(c.clone());
            if size(chosen.len()) > MAX_STANDARD_TX {
                return Err("This payment is made of too many small amounts. Send it in smaller parts.".into());
            }
        };
        let seed = self.seed(pass)?;
        self.top_up(Some(&seed))?;

        let mut outputs = vec![TxOut { value: amount, version, program }];
        let change = total - amount - fee;
        let mut paid = fee;
        if change >= DUST {
            let k = self.take_key()?;
            let out = TxOut { value: change, version: OUTPUT_V0, program: self.program(k).to_vec() };
            // Random position, so the change output is not obvious.
            outputs.insert(crypto::random_bytes::<1>()[0] as usize & 1, out);
        } else {
            paid += change;
        }
        let mut tx = Tx {
            version: 1,
            inputs: chosen.iter().map(|c| TxIn { prev: c.0, sequence: u32::MAX }).collect(),
            outputs,
            lock_time: 0,
            witness: vec![Witness::default(); chosen.len()],
        };
        let outs: Vec<TxOut> = chosen.iter().map(|c| c.1.clone()).collect();
        let base = tx.sighash_base(&self.genesis, &outs);
        for (i, c) in chosen.iter().enumerate() {
            let key = KeyPair::derive(&seed, c.2);
            let msg = sighash(&base, i as u32);
            let sig = key.sign(&msg)?;
            // Catches hardware faults before anything leaves this computer.
            if key.program()[..] != c.1.program[..] || !crypto::verify(&key.public, &msg, &sig) {
                return Err("Signing failed its self-check. Nothing was sent.".into());
            }
            tx.witness[i] = Witness { pubkey: key.public.clone(), sig };
        }
        Ok(Prepared { tx, fee: paid, amount, to: to.trim().to_lowercase(), note: note.trim().to_string() })
    }

    /// Record a payment the memory pool has accepted.
    pub fn commit(&mut self, p: &Prepared) -> Result<(), String> {
        self.record(&p.tx, None, crate::now());
        if let Some(t) = self.d.txs.get_mut(&p.tx.txid().to_string()) {
            t.fee = Some(p.fee);
            t.note = p.note.clone();
        }
        self.touch();
        self.save()
    }

    pub fn history(&self, tip: u32) -> Vec<HistoryItem> {
        let mut v: Vec<HistoryItem> = self.txs.iter().map(|(id, tx)| self.describe(id, tx, tip)).collect();
        v.sort_by(|a, b| (a.confirmations, b.time, &a.txid).cmp(&(b.confirmations, a.time, &b.txid)));
        v
    }

    fn describe(&self, id: &Hash, tx: &Tx, tip: u32) -> HistoryItem {
        let w = &self.d.txs[&id.to_string()];
        let confirmations = w.height.map_or(0, |h| (tip + 1).saturating_sub(h));
        let spent: u64 = tx.inputs.iter().filter_map(|i| self.my_output(&i.prev)).map(|o| o.value).sum();
        let got: u64 = tx.outputs.iter().filter(|o| self.mine(o).is_some()).map(|o| o.value).sum();
        let total: u64 = tx.outputs.iter().map(|o| o.value).sum();
        let addr = |o: &TxOut| crypto::encode_address(self.hrp, o.version, &o.program);
        let mut item = HistoryItem {
            txid: id.to_string(),
            time: w.time,
            confirmations,
            kind: "received",
            counterparty: String::new(),
            note: w.note.clone(),
            debit: 0,
            credit: 0,
            fee: 0,
            mature: !tx.is_coinbase() || confirmations >= COINBASE_MATURITY,
            dead: w.dead,
        };
        if tx.is_coinbase() {
            item.kind = "mined";
            item.credit = got;
        } else if spent > 0 {
            item.fee = spent.saturating_sub(total);
            item.debit = spent.saturating_sub(got);
            match tx.outputs.iter().find(|o| self.mine(o).is_none()) {
                Some(o) => {
                    item.kind = "sent";
                    item.counterparty = addr(o);
                    if let Some(n) = self.d.contacts.get(&item.counterparty) {
                        item.counterparty = n.clone();
                    }
                }
                None => item.kind = "to self",
            }
        } else {
            item.credit = got;
            if let Some(k) = tx.outputs.iter().find_map(|o| self.mine(o)) {
                item.counterparty = self.d.labels.get(&k).cloned().unwrap_or_default();
            }
        }
        item
    }
}

#[derive(Clone, Copy, PartialEq)]
enum CoinClass {
    Ready,
    Pending,
    Immature,
}
