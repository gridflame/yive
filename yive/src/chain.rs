//! Block index, validation, the unspent coin set and chain selection.
//!
//! All state lives in one ACID database. Every change to the active chain,
//! including a whole reorganisation, is a single transaction, so a crash or power
//! cut can never leave the coin set half updated.
use crate::crypto::{self, OUTPUT_V0};
use crate::deploy::{self, Ancestry, State};
use crate::mempool::{self, Mempool};
use crate::params::*;
use crate::pow::{self, Parent};
use crate::ser::*;
use crate::types::*;
use primitive_types::U256;
use rayon::prelude::*;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, Table, TableDefinition};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};

type Key32 = &'static [u8; 32];
type Key36 = &'static [u8; 36];
type Bytes = &'static [u8];
const HEADERS: TableDefinition<Key32, Bytes> = TableDefinition::new("headers");
const BLOCKS: TableDefinition<Key32, Bytes> = TableDefinition::new("blocks");
const UNDO: TableDefinition<Key32, Bytes> = TableDefinition::new("undo");
const COINS: TableDefinition<Key36, Bytes> = TableDefinition::new("coins");
const META: TableDefinition<&str, Bytes> = TableDefinition::new("meta");

/// Blocks that have not arrived after this long are treated as withheld.
const WITHHELD: Duration = Duration::from_secs(180);

const HAVE_DATA: u8 = 1;
const INVALID: u8 = 2;
/// Arrived soon after it was made, rather than during a later download.
const LIVE: u8 = 4;

#[derive(Debug, Clone, PartialEq)]
pub enum Reject {
    /// Breaks the rules. The sender is misbehaving.
    Invalid(String),
    /// Cannot be accepted now, but nobody is at fault.
    Soft(String),
    /// The parent block is not known.
    Orphan,
    /// Transaction spends coins that are unknown or already spent.
    MissingInputs,
    /// Already known.
    Duplicate,
    /// Local storage failure.
    Db(String),
}
impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Reject::Invalid(s) => write!(f, "invalid: {s}"),
            Reject::Soft(s) => write!(f, "{s}"),
            Reject::Orphan => write!(f, "parent block not known"),
            Reject::MissingInputs => write!(f, "inputs missing or already spent"),
            Reject::Duplicate => write!(f, "already known"),
            Reject::Db(s) => write!(f, "database error: {s}"),
        }
    }
}
macro_rules! db_err {
    ($($t:ty),*) => { $(impl From<$t> for Reject {
        fn from(e: $t) -> Self { Reject::Db(e.to_string()) }
    })* };
}
db_err!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    redb::SetDurabilityError,
    DecodeError
);
fn invalid<T>(s: impl Into<String>) -> Result<T, Reject> {
    Err(Reject::Invalid(s.into()))
}

#[derive(Clone)]
pub struct Entry {
    pub header: Header,
    pub height: u32,
    pub work: U256,
    anchor_time: u64,
    status: u8,
    /// This block and every ancestor are stored locally.
    chain_data: bool,
    seq: u64,
}
impl Entry {
    fn parent(&self) -> Parent {
        Parent { height: self.height, time: self.header.time, anchor_time: self.anchor_time }
    }
}

pub struct Chain {
    pub params: Params,
    db: Database,
    index: HashMap<Hash, Entry>,
    /// Blocks stored before their parent's data arrived, by parent.
    waiting: HashMap<Hash, Vec<Hash>>,
    candidates: HashSet<Hash>,
    /// Active chain, indexed by height.
    active: Vec<Hash>,
    /// Most-work header chain, indexed by height.
    header_chain: Vec<Hash>,
    pub mempool: Mempool,
    /// wtxids whose signatures have already been checked.
    verified: HashSet<Hash>,
    deploy_cache: RefCell<deploy::Cache>,
    /// The last branch that had more work than ours but was refused.
    rival: Option<Hash>,
    /// When a new block was last stored.
    last_data: Instant,
    seq: u64,
    unsynced_commits: u32,
    /// Most recent blocks signal rules this version does not know.
    pub unknown_rules: bool,
}

impl Ancestry for Chain {
    fn info(&self, h: &Hash) -> (u32, u32, u64, Hash) {
        let e = &self.index[h];
        (e.height, e.header.version, self.mtp(h), e.header.prev)
    }
}

/// What `switch` did: blocks removed from and added to the active chain.
type Switched = (Vec<Block>, Vec<Block>);
/// Why `switch` failed, naming the block at fault when a rule was broken.
struct SwitchError(Option<Hash>, Reject);
impl<E: Into<Reject>> From<E> for SwitchError {
    fn from(e: E) -> Self {
        SwitchError(None, e.into())
    }
}

impl Chain {
    pub fn open(params: Params, path: &Path) -> Result<Chain, String> {
        let db = Database::builder().set_cache_size(256 << 20).create(path).map_err(|e| match e {
            redb::DatabaseError::DatabaseAlreadyOpen => "Another copy of Yive is already using this data folder.".to_string(),
            e => format!("Cannot open {}: {e}", path.display()),
        })?;
        let mut c = Chain {
            params,
            db,
            index: HashMap::new(),
            waiting: HashMap::new(),
            candidates: HashSet::new(),
            active: vec![],
            header_chain: vec![],
            mempool: Mempool::default(),
            verified: HashSet::new(),
            deploy_cache: RefCell::default(),
            rival: None,
            last_data: Instant::now(),
            seq: 0,
            unsynced_commits: 0,
            unknown_rules: false,
        };
        c.load().map_err(|e| e.to_string())?;
        Ok(c)
    }

    fn load(&mut self) -> Result<(), Reject> {
        let g = self.params.genesis_hash;
        let w = self.db.begin_write()?;
        {
            let mut headers = w.open_table(HEADERS)?;
            w.open_table(UNDO)?;
            w.open_table(COINS)?;
            let mut blocks = w.open_table(BLOCKS)?;
            let mut meta = w.open_table(META)?;
            // A test version may have left an empty chain with a different first block.
            if headers.len()? == 1 && headers.get(&g.0)?.is_none() {
                headers.retain(|_, _| false)?;
                blocks.retain(|_, _| false)?;
                meta.retain(|_, _| false)?;
            }
            if headers.is_empty()? {
                headers.insert(&g.0, header_row(&self.params.genesis.header, 0, HAVE_DATA).as_slice())?;
                blocks.insert(&g.0, self.params.genesis.encode().as_slice())?;
                meta.insert("tip", g.0.as_slice())?;
            }
            // Test versions before 0.4.0 had different rules and a different first block.
            if meta.get("format")?.is_none_or(|f| f.value() != [4u8]) {
                if headers.len()? > 1 {
                    return Err(Reject::Soft(
                        "This block chain was made by a test version of Yive from before 0.4.0 and cannot be used. \
                         Delete chain.db from the data folder and open Yive again. Keep wallet.dat."
                            .into(),
                    ));
                }
                meta.insert("format", [4u8].as_slice())?;
            }
        }
        w.commit()?;

        let mut rows = vec![];
        let tip;
        {
            let r = self.db.begin_read()?;
            for row in r.open_table(HEADERS)?.iter()? {
                let (k, v) = row?;
                let mut rd = Reader::new(v.value());
                let header = Header::read(&mut rd)?;
                rows.push((rd.u32()?, Hash(*k.value()), header, rd.u8()?));
            }
            tip = r.open_table(META)?.get("tip")?.map(|v| v.value().to_vec());
        }
        rows.sort_by_key(|x| (x.0, x.1));
        if rows.first().map(|x| x.1) != Some(g) {
            return Err(Reject::Db("this data folder belongs to a different network".into()));
        }
        for (_, hash, header, status) in rows {
            self.index_insert(hash, header, status);
        }
        let tip = tip.and_then(|t| t.try_into().ok()).map(Hash).filter(|t| self.index.contains_key(t));
        let Some(tip) = tip else { return Err(Reject::Db("chain tip is missing".into())) };
        set_tip(&self.index, &mut self.active, tip);
        self.rescan_index();
        self.activate()?;
        self.update_warning();
        Ok(())
    }

    /// Insert a validated header. The parent must be indexed already.
    fn index_insert(&mut self, hash: Hash, header: Header, status: u8) {
        let mut e = Entry {
            header,
            height: 0,
            work: pow::work_from_bits(header.bits),
            anchor_time: header.time,
            status,
            chain_data: false,
            seq: self.seq,
        };
        self.seq += 1;
        if hash != self.params.genesis_hash {
            let p = &self.index[&header.prev];
            e.height = p.height + 1;
            e.work = e.work.saturating_add(p.work);
            if e.height > 1 {
                e.anchor_time = p.anchor_time;
            }
            e.status |= p.status & INVALID;
        }
        let valid = e.status & INVALID == 0;
        let best = self.header_chain.last().copied();
        let more_work = best.is_none_or(|b| e.work > self.index[&b].work);
        self.index.insert(hash, e);
        // Extending the best chain is always fine. Anything else is a fork.
        let better = valid && more_work && (best.is_none_or(|b| b == header.prev) || !self.refuses(&hash));
        if valid && more_work && !better {
            self.rival = Some(hash);
        }
        if better {
            set_tip(&self.index, &mut self.header_chain, hash);
        }
        if status & HAVE_DATA != 0 {
            self.link_data(hash);
        }
    }

    /// Should this node stay on its current chain even though `tip` has more work?
    ///
    /// Plain most-work selection lets anyone who out-mines the network for an hour
    /// undo an hour of payments. So the deeper a switch reaches into blocks this
    /// node watched arrive, the more work it needs: from slightly more for one or
    /// two blocks, which happens naturally, to double for six. Past `FINAL_DEPTH`
    /// it is refused outright. Blocks fetched while catching up get no protection,
    /// so a new node cannot be trapped on a false chain it was shown first.
    fn refuses(&self, tip: &Hash) -> bool {
        if self.active.is_empty() {
            return false;
        }
        let mut h = *tip;
        while !self.is_active(&h) {
            h = self.index[&h].header.prev;
        }
        let fork = &self.index[&h];
        // Count from the first block that was seen live. A single block with an old
        // timestamp just above the fork must not switch the protection off.
        let lost = &self.active[fork.height as usize + 1..];
        let Some(first) = lost.iter().position(|b| self.index[b].status & LIVE != 0) else { return false };
        let depth = (lost.len() - first) as u32;
        if depth >= FINAL_DEPTH {
            return true;
        }
        let extra = depth.min(DOUBLE_WORK_DEPTH).saturating_sub(2);
        let ours = self.tip_entry().work - fork.work;
        let theirs = self.index[tip].work - fork.work;
        // theirs must exceed ours * (1 + extra / 4)
        theirs.saturating_mul(U256::from(4)) <= ours.saturating_mul(U256::from(4 + extra))
    }

    /// Propagate `chain_data` from a block whose data has just become available.
    fn link_data(&mut self, hash: Hash) {
        let prev = self.index[&hash].header.prev;
        if hash != self.params.genesis_hash && !self.index[&prev].chain_data {
            self.waiting.entry(prev).or_default().push(hash);
            return;
        }
        let mut stack = vec![hash];
        while let Some(h) = stack.pop() {
            let e = self.index.get_mut(&h).unwrap();
            e.chain_data = true;
            if e.status & INVALID == 0 {
                self.candidates.insert(h);
            }
            stack.extend(self.waiting.remove(&h).unwrap_or_default());
        }
    }

    /// Recompute the best header and chain candidates from scratch.
    fn rescan_index(&mut self) {
        let good = |e: &Entry| e.status & INVALID == 0;
        let tip_work = self.tip_entry().work;
        let mut ahead: Vec<_> = self.index.iter().filter(|(_, e)| good(e) && e.work > tip_work).collect();
        // Most work first. Usually the first one is fine, so few get the slow check.
        ahead.sort_by_key(|(_, e)| (std::cmp::Reverse(e.work), e.seq));
        let best = ahead.iter().map(|(h, _)| **h).find(|h| !self.refuses(h)).unwrap_or(self.tip());
        set_tip(&self.index, &mut self.header_chain, best);
        self.candidates =
            self.index.iter().filter(|(_, e)| good(e) && e.chain_data && e.work > tip_work).map(|(h, _)| *h).collect();
    }

    // ---- queries -------------------------------------------------------------

    pub fn tip(&self) -> Hash {
        *self.active.last().unwrap()
    }
    pub fn height(&self) -> u32 {
        self.active.len() as u32 - 1
    }
    pub fn tip_entry(&self) -> &Entry {
        &self.index[&self.tip()]
    }
    pub fn best_header_height(&self) -> u32 {
        self.header_chain.len() as u32 - 1
    }
    /// Level with the network, as far as mining and paying are concerned.
    ///
    /// A header alone proves work, not that its block exists. Someone could announce
    /// headers and keep the blocks, so being a few blocks short does not count as
    /// behind, and neither does waiting for blocks that never come.
    pub fn is_synced(&self) -> bool {
        let best = &self.index[self.header_chain.last().unwrap()];
        best.work <= self.tip_entry().work
            || best.height <= self.height() + 2
            || self.last_data.elapsed() > WITHHELD
    }
    /// The blocks needed to adopt an announced header, if it would beat our tip and
    /// is only a few blocks away. They are fetched from whoever announced it, even
    /// when some other header claims more work.
    pub fn direct_fetch(&self, hash: &Hash) -> Vec<Hash> {
        let mut need = vec![];
        let Some(e) = self.index.get(hash) else { return need };
        if e.work <= self.tip_entry().work || e.status & INVALID != 0 || self.refuses(hash) {
            return need;
        }
        let mut h = *hash;
        while !self.is_active(&h) {
            if !self.has_data(&h) {
                need.push(h);
            }
            if need.len() > 16 {
                return vec![];
            }
            h = self.index[&h].header.prev;
        }
        need.reverse();
        need
    }
    pub fn entry(&self, h: &Hash) -> Option<&Entry> {
        self.index.get(h)
    }
    pub fn has_data(&self, h: &Hash) -> bool {
        self.index.get(h).is_some_and(|e| e.status & HAVE_DATA != 0)
    }
    pub fn is_invalid(&self, h: &Hash) -> bool {
        self.index.get(h).is_some_and(|e| e.status & INVALID != 0)
    }
    pub fn hash_at(&self, height: u32) -> Option<Hash> {
        self.active.get(height as usize).copied()
    }
    /// Is there a longer chain that this node refuses to follow? Either someone is
    /// trying to reverse payments, or the network has been split for hours.
    pub fn is_contested(&self) -> bool {
        let tip = self.tip_entry().work;
        self.rival.is_some_and(|h| self.index[&h].work > tip && !self.is_active(&h) && !self.is_invalid(&h))
    }
    /// Could storing this block matter? Blocks nobody asked for on branches with less
    /// work than ours would only fill the disk.
    pub fn is_useful(&self, h: &Hash) -> bool {
        self.index.get(h).is_some_and(|e| e.work >= self.tip_entry().work)
    }
    pub fn is_active(&self, h: &Hash) -> bool {
        self.index.get(h).is_some_and(|e| self.hash_at(e.height) == Some(*h))
    }
    pub fn read_block_bytes(&self, h: &Hash) -> Result<Option<Vec<u8>>, Reject> {
        let r = self.db.begin_read()?;
        let v = r.open_table(BLOCKS)?.get(&h.0)?.map(|v| v.value().to_vec());
        Ok(v)
    }
    pub fn read_block(&self, h: &Hash) -> Result<Option<Block>, Reject> {
        Ok(self.read_block_bytes(h)?.map(|b| Block::decode(&b)).transpose()?)
    }
    pub fn coin(&self, o: &OutPoint) -> Result<Option<Coin>, Reject> {
        let r = self.db.begin_read()?;
        let v = r.open_table(COINS)?.get(&o.key())?.map(|v| Coin::decode(v.value())).transpose()?;
        Ok(v)
    }
    /// (number of unspent outputs, their total value)
    pub fn coin_stats(&self) -> Result<(u64, u64), Reject> {
        let r = self.db.begin_read()?;
        let (mut n, mut total) = (0, 0);
        for row in r.open_table(COINS)?.iter()? {
            n += 1;
            total += Coin::decode(row?.1.value())?.out.value;
        }
        Ok((n, total))
    }
    /// Median time of the last 11 blocks ending at `h`.
    pub fn mtp(&self, h: &Hash) -> u64 {
        median(&self.recent_times(h))
    }
    fn recent_times(&self, h: &Hash) -> VecDeque<u64> {
        let mut t = VecDeque::new();
        let mut h = *h;
        while t.len() < MTP_SPAN {
            let e = &self.index[&h];
            t.push_front(e.header.time);
            if e.height == 0 {
                break;
            }
            h = e.header.prev;
        }
        t
    }
    pub fn next_bits(&self) -> u32 {
        pow::next_bits(&self.params, &self.tip_entry().parent())
    }
    /// Estimated network hashes per second over the last `n` blocks.
    pub fn network_hashrate(&self, n: u32) -> f64 {
        let h = self.height();
        if h < 2 {
            return 0.0;
        }
        let a = &self.index[&self.active[h.saturating_sub(n).max(1) as usize]];
        let b = self.tip_entry();
        let secs = b.header.time.saturating_sub(a.header.time).max(1);
        (b.work - a.work).low_u128() as f64 / secs as f64
    }
    /// Seconds per block lately, measured from the last 36 blocks up to now, so a
    /// long wait since the last block counts too. None when there is too little to go on.
    pub fn block_pace(&self, now: u64) -> Option<f64> {
        let h = self.height();
        let times: Vec<u64> = (h.saturating_sub(36).max(1)..=h).map(|i| self.index[&self.active[i as usize]].header.time).collect();
        block_pace(&times, now)
    }
    pub fn deployment_state(&self, d: &deploy::Deployment, prev: Hash) -> State {
        let p = &self.params;
        deploy::state(self, d, p.signal_window, p.signal_threshold, prev, &mut self.deploy_cache.borrow_mut())
    }
    /// Is a soft fork in force for the block that follows `prev`?
    pub fn deployment_active(&self, name: &str, prev: Hash) -> bool {
        self.params.deployments.iter().any(|d| d.name == name && self.deployment_state(d, prev) == State::Active)
    }
    fn update_warning(&mut self) {
        let known = self.params.deployments.iter().fold(0u32, |a, d| a | 1 << d.bit);
        let n = self.active.iter().skip(1).rev().take(100).filter(|h| {
            let v = self.index[h].header.version;
            v & deploy::TOP_MASK != deploy::TOP_BITS || v & !deploy::TOP_MASK & !known != 0
        });
        self.unknown_rules = n.count() > 50;
    }

    // ---- synchronisation helpers ----------------------------------------------

    /// Hashes of the best header chain, dense near the tip then exponentially sparse.
    pub fn locator(&self) -> Vec<Hash> {
        let mut v = vec![];
        let mut i = self.header_chain.len() - 1;
        let mut step = 1;
        while i > 0 {
            v.push(self.header_chain[i]);
            if v.len() >= 10 {
                step *= 2;
            }
            i = i.saturating_sub(step);
        }
        v.push(self.params.genesis_hash);
        v
    }
    pub fn headers_after(&self, locator: &[Hash], max: usize) -> Vec<Header> {
        let start = locator.iter().find(|h| self.is_active(h)).map_or(0, |h| self.index[h].height);
        self.active.iter().skip(start as usize + 1).take(max).map(|h| self.index[h].header).collect()
    }
    /// Blocks on the best header chain that still need downloading, in order.
    pub fn wanted(&self, window: usize) -> Vec<(u32, Hash)> {
        let mut h = self.active.len().min(self.header_chain.len());
        while h > 0 && self.active[h - 1] != self.header_chain[h - 1] {
            h -= 1;
        }
        let chain = self.header_chain.iter().enumerate().skip(h).take(window);
        chain.filter(|(_, x)| !self.has_data(x)).map(|(i, x)| (i as u32, *x)).collect()
    }

    // ---- headers -------------------------------------------------------------

    /// Check everything about a run of linked headers except proof of work, and
    /// return the ones not yet known. Cheap, so it runs before any PoW is computed.
    pub fn check_headers(&self, headers: &[Header]) -> Result<Vec<(Hash, Header)>, Reject> {
        let mut new: Vec<(Hash, Header)> = vec![];
        let Some(first) = headers.first() else { return Ok(new) };
        let Some(p) = self.index.get(&first.prev) else { return Err(Reject::Orphan) };
        let mut parent = p.parent();
        let mut bad = p.status & INVALID != 0;
        let mut prev = first.prev;
        let mut times = self.recent_times(&prev);
        let limit = crate::now() + MAX_FUTURE_SECS;
        // Once a checkpoint block is known, nothing may branch off at or below it.
        // Old blocks become very cheap to make again as difficulty falls over the
        // years, so this stops anyone filling memory and disk with fake branches.
        let fixed = self.params.checkpoints.iter()
            .filter(|c| Hash::from_hex(c.1).is_some_and(|h| self.index.contains_key(&h)))
            .map(|c| c.0)
            .max();
        for h in headers {
            if h.prev != prev {
                return invalid("headers do not connect");
            }
            let hash = h.hash();
            let height = parent.height + 1;
            if let Some(e) = self.index.get(&hash) {
                bad |= e.status & INVALID != 0;
            } else {
                if bad {
                    return invalid("builds on an invalid block");
                }
                // Nothing that forks off below the final depth can ever be used, so do
                // not spend memory or work on it.
                if new.is_empty()
                    && self.is_active(&prev)
                    && self.height() - parent.height >= FINAL_DEPTH
                    && self.index[&self.active[parent.height as usize + 1]].status & LIVE != 0
                {
                    return Err(Reject::Soft("forks off below the final depth".into()));
                }
                if fixed.is_some_and(|f| height <= f) {
                    return Err(Reject::Soft("forks off before a checkpoint".into()));
                }
                if h.bits != pow::next_bits(&self.params, &parent) {
                    return invalid("wrong difficulty");
                }
                if h.time <= median(&times) {
                    return invalid("block time too early");
                }
                if h.time > limit {
                    return Err(Reject::Soft("block time too far in the future".into()));
                }
                let cp = self.params.checkpoints.iter().find(|c| c.0 == height);
                if cp.is_some_and(|c| Hash::from_hex(c.1) != Some(hash)) {
                    return invalid("conflicts with a checkpoint");
                }
                new.push((hash, *h));
            }
            times.push_back(h.time);
            if times.len() > MTP_SPAN {
                times.pop_front();
            }
            let anchor_time = if height == 1 { h.time } else { parent.anchor_time };
            parent = Parent { height, time: h.time, anchor_time };
            prev = hash;
        }
        Ok(new)
    }

    /// Store headers that passed `check_headers` and whose proof of work has been
    /// verified by the caller.
    pub fn add_headers(&mut self, headers: &[Header]) -> Result<(), Reject> {
        // State may have moved since the caller's check, so repeat the cheap part.
        let new = self.check_headers(headers)?;
        if new.is_empty() {
            return Ok(());
        }
        let mut w = self.db.begin_write()?;
        w.set_durability(Durability::None)?;
        {
            let mut t = w.open_table(HEADERS)?;
            let mut height = self.index[&new[0].1.prev].height;
            for (hash, h) in &new {
                height += 1;
                t.insert(&hash.0, header_row(h, height, 0).as_slice())?;
            }
        }
        w.commit()?;
        for (hash, h) in new {
            self.index_insert(hash, h, 0);
        }
        Ok(())
    }

    // ---- blocks --------------------------------------------------------------

    /// Store a block whose header has been accepted, then switch to the best chain.
    /// Returns true if the tip changed.
    pub fn add_block(&mut self, block: &Block) -> Result<bool, Reject> {
        let hash = block.header.hash();
        let Some(e) = self.index.get(&hash) else { return Err(Reject::Orphan) };
        if e.status & INVALID != 0 {
            return invalid("block is known to be invalid");
        }
        if e.status & HAVE_DATA != 0 {
            return Err(Reject::Duplicate);
        }
        let height = e.height;
        // A mismatch here says nothing about the header: the bytes may simply have
        // been altered by the peer that sent them.
        if merkle_root(&block.txs) != block.header.merkle {
            return invalid("merkle root mismatch");
        }
        if let Err(e) = check_block(block, height) {
            // The merkle root commits to every byte, so the header itself is bad.
            self.mark_invalid(hash)?;
            return Err(e);
        }
        let live = if block.header.time + LIVE_SECS > crate::now() { LIVE } else { 0 };
        let mut w = self.db.begin_write()?;
        w.set_durability(Durability::None)?;
        {
            w.open_table(BLOCKS)?.insert(&hash.0, block.encode().as_slice())?;
            w.open_table(HEADERS)?.insert(&hash.0, header_row(&block.header, height, HAVE_DATA | live).as_slice())?;
        }
        w.commit()?;
        self.index.get_mut(&hash).unwrap().status |= HAVE_DATA | live;
        self.last_data = Instant::now();
        self.link_data(hash);
        let changed = self.activate()?;
        if self.is_invalid(&hash) {
            return invalid("block failed validation");
        }
        Ok(changed)
    }

    fn mark_invalid(&mut self, hash: Hash) -> Result<(), Reject> {
        self.index.get_mut(&hash).unwrap().status |= INVALID;
        let base = self.index[&hash].height;
        let mut later: Vec<(u32, Hash)> =
            self.index.iter().filter(|(_, e)| e.height > base).map(|(h, e)| (e.height, *h)).collect();
        later.sort();
        for (_, h) in later {
            if self.index[&self.index[&h].header.prev].status & INVALID != 0 {
                self.index.get_mut(&h).unwrap().status |= INVALID;
            }
        }
        let w = self.db.begin_write()?;
        {
            // Descendants inherit the flag when the index is loaded.
            let e = &self.index[&hash];
            w.open_table(HEADERS)?.insert(&hash.0, header_row(&e.header, e.height, e.status).as_slice())?;
        }
        w.commit()?;
        self.rescan_index();
        Ok(())
    }

    /// Move to the valid chain with the most work. Ties keep the first seen.
    fn activate(&mut self) -> Result<bool, Reject> {
        let mut changed = false;
        loop {
            let tip_work = self.tip_entry().work;
            let index = &self.index;
            self.candidates.retain(|h| index[h].work > tip_work);
            let best = self.candidates.iter().filter(|h| !self.refuses(h)).max_by_key(|h| (index[h].work, std::cmp::Reverse(index[h].seq)));
            let Some(&best) = best else { break };
            let mut connect = vec![];
            let mut h = best;
            while !self.is_active(&h) {
                connect.push(h);
                h = self.index[&h].header.prev;
            }
            connect.reverse();
            let keep = self.index[&h].height as usize + 1;
            let disconnect: Vec<Hash> = self.active[keep..].iter().rev().copied().collect();
            if disconnect.is_empty() {
                connect.truncate(16);
            }
            match self.switch(&disconnect, &connect) {
                Ok((removed, added)) => {
                    self.active.truncate(keep);
                    self.active.extend(&connect);
                    changed = true;
                    self.update_mempool(removed, added);
                }
                Err(SwitchError(Some(bad), Reject::Invalid(why))) => {
                    eprintln!("block {bad} is invalid: {why}");
                    self.mark_invalid(bad)?;
                }
                Err(SwitchError(_, e)) => return Err(e),
            }
        }
        // A branch can fall behind the bar while its blocks are still downloading.
        // Go back to following our own chain instead of waiting for it.
        let goal = *self.header_chain.last().unwrap();
        if !self.is_active(&goal) && self.index[&goal].chain_data && self.refuses(&goal) {
            self.rival = Some(goal);
            self.rescan_index();
        }
        if changed {
            self.update_warning();
        }
        Ok(changed)
    }

    /// Atomically disconnect and connect blocks. On error nothing is changed.
    fn switch(&mut self, disconnect: &[Hash], connect: &[Hash]) -> Result<Switched, SwitchError> {
        let mut w = self.db.begin_write()?;
        // While catching up, sync to disk every so often instead of every block.
        // A crash then only means repeating the last few blocks.
        let durable = !disconnect.is_empty()
            || self.unsynced_commits >= 100
            || self.best_header_height() <= self.height() + connect.len() as u32;
        if !durable {
            w.set_durability(Durability::None)?;
        }
        let (mut removed, mut added) = (vec![], vec![]);
        {
            let mut coins = w.open_table(COINS)?;
            let mut undo = w.open_table(UNDO)?;
            let blocks = w.open_table(BLOCKS)?;
            let read = |h: &Hash| -> Result<Block, Reject> {
                let v = blocks.get(&h.0)?.ok_or_else(|| Reject::Db(format!("block {h} is missing")))?;
                Ok(Block::decode(v.value())?)
            };
            for h in disconnect {
                let b = read(h)?;
                disconnect_block(&mut coins, &mut undo, h, &b)?;
                removed.push(b);
            }
            for h in connect {
                let b = read(h)?;
                self.connect_block(&mut coins, &mut undo, h, &b).map_err(|e| SwitchError(Some(*h), e))?;
                added.push(b);
            }
            w.open_table(META)?.insert("tip", connect.last().unwrap().0.as_slice())?;
        }
        w.commit()?;
        self.unsynced_commits = if durable { 0 } else { self.unsynced_commits + 1 };
        Ok((removed, added))
    }

    fn connect_block(
        &self,
        coins: &mut Table<Key36, Bytes>,
        undo: &mut Table<Key32, Bytes>,
        hash: &Hash,
        block: &Block,
    ) -> Result<(), Reject> {
        let height = self.index[hash].height;
        let mtp = self.mtp(&block.header.prev);
        let mut fees = 0u64;
        let mut spent_log = vec![];
        let mut to_verify = vec![];
        for tx in &block.txs {
            if !tx.is_coinbase() {
                if !tx.is_final(height, mtp) {
                    return invalid("transaction is not final");
                }
                let mut spent = Vec::with_capacity(tx.inputs.len());
                for i in &tx.inputs {
                    let coin = match coins.remove(&i.prev.key())? {
                        Some(v) => Coin::decode(v.value())?,
                        None => return invalid("spends a missing or already spent coin"),
                    };
                    spent_log.extend(i.prev.key());
                    coin.write(&mut spent_log);
                    spent.push(coin);
                }
                fees += check_amounts(tx, &spent, height)?;
                if fees > MAX_MONEY {
                    return invalid("fees out of range");
                }
                if !self.verified.contains(&tx.wtxid()) {
                    to_verify.push((tx, spent));
                }
            }
            let txid = tx.txid();
            for (v, o) in tx.outputs.iter().enumerate() {
                let c = Coin { out: o.clone(), height, coinbase: tx.is_coinbase() };
                coins.insert(&OutPoint { txid, vout: v as u32 }.key(), c.encode().as_slice())?;
            }
        }
        let claimed: u64 = block.txs[0].outputs.iter().map(|o| o.value).sum();
        if claimed > self.params.subsidy(height) + fees {
            return invalid("coinbase pays too much");
        }
        let genesis = &self.params.genesis_hash;
        to_verify.par_iter().try_for_each(|(tx, spent)| check_witness(genesis, tx, spent))?;
        undo.insert(&hash.0, spent_log.as_slice())?;
        Ok(())
    }

    fn update_mempool(&mut self, removed: Vec<Block>, added: Vec<Block>) {
        for b in &added {
            for tx in &b.txs[1..] {
                self.mempool.on_mined(tx, &tx.txid());
                self.verified.remove(&tx.wtxid());
            }
        }
        if removed.is_empty() {
            return;
        }
        // After a reorganisation, re-check everything against the new chain.
        // Parents may come after children here, so keep passing over the rest.
        let old = std::mem::take(&mut self.mempool);
        let mut txs: Vec<Tx> = removed.into_iter().rev().flat_map(|b| b.txs.into_iter().skip(1)).collect();
        txs.extend(old.txs.into_values().map(|e| e.tx));
        loop {
            let n = txs.len();
            txs.retain(|tx| matches!(self.add_tx(tx.clone()), Err(Reject::MissingInputs)));
            if txs.len() == n || txs.is_empty() {
                break;
            }
        }
    }

    // ---- transactions --------------------------------------------------------

    /// Validate a loose transaction and add it to the memory pool.
    pub fn add_tx(&mut self, tx: Tx) -> Result<Hash, Reject> {
        let txid = tx.txid();
        if self.mempool.txs.contains_key(&txid) {
            return Err(Reject::Duplicate);
        }
        if tx.is_coinbase() {
            return invalid("loose coinbase transaction");
        }
        check_tx(&tx)?;
        let mut e = mempool::entry(tx, 0);
        mempool::check_standard(&e.tx, e.size).map_err(Reject::Soft)?;
        let height = self.height() + 1;
        if !e.tx.is_final(height, self.mtp(&self.tip())) {
            return Err(Reject::Soft("transaction is not final yet".into()));
        }
        let mut spent = vec![];
        for i in &e.tx.inputs {
            if self.mempool.spent.contains_key(&i.prev) {
                return Err(Reject::Soft("this Yive is already being spent by another payment".into()));
            }
            let coin = match self.mempool.output(&i.prev) {
                Some(out) => Coin { out, height, coinbase: false },
                None => self.coin(&i.prev)?.ok_or(Reject::MissingInputs)?,
            };
            if coin.out.version != OUTPUT_V0 {
                return Err(Reject::Soft("spends an output type this version does not know".into()));
            }
            spent.push(coin);
        }
        if let Some(c) = spent.iter().find(|c| c.coinbase && height < c.height + COINBASE_MATURITY) {
            return Err(Reject::Soft(format!("mined Yive unlocks at block {}", c.height + COINBASE_MATURITY)));
        }
        e.fee = check_amounts(&e.tx, &spent, height)?;
        if e.fee < e.size as u64 * MIN_FEE_PER_BYTE {
            return Err(Reject::Soft("fee too low".into()));
        }
        if self.mempool.ancestors(&e.tx).len() > mempool::MAX_ANCESTORS {
            return Err(Reject::Soft("too many unconfirmed ancestors".into()));
        }
        check_witness(&self.params.genesis_hash, &e.tx, &spent)?;
        if self.verified.len() > 200_000 {
            self.verified.clear();
        }
        self.verified.insert(e.tx.wtxid());
        self.mempool.insert(txid, e);
        self.mempool.trim();
        if !self.mempool.txs.contains_key(&txid) {
            return Err(Reject::Soft("memory pool is full".into()));
        }
        Ok(txid)
    }

    pub fn expire_mempool(&mut self) {
        let cut = crate::now().saturating_sub(mempool::EXPIRY_SECS);
        let old: Vec<Hash> = self.mempool.txs.iter().filter(|(_, e)| e.time < cut).map(|(h, _)| *h).collect();
        for h in old {
            self.mempool.remove_with_descendants(&h);
        }
    }

    /// An unsolved block on top of the current tip, paying `program`.
    pub fn template(&self, program: &crypto::Program) -> Block {
        let prev = self.tip();
        let height = self.height() + 1;
        let mtp = self.mtp(&prev);
        let (mut txs, fees) = self.mempool.select(MAX_BLOCK_SIZE - 2_000, |t| t.is_final(height, mtp));
        let coinbase = Tx {
            version: 1,
            inputs: vec![TxIn { prev: OutPoint::NULL, sequence: u32::MAX }],
            outputs: vec![TxOut {
                value: self.params.subsidy(height) + fees,
                version: OUTPUT_V0,
                program: program.to_vec(),
            }],
            lock_time: height,
            witness: vec![Witness { pubkey: vec![], sig: format!("yive {}", crate::VERSION).into_bytes() }],
        };
        txs.insert(0, coinbase);
        let mut version = deploy::TOP_BITS;
        for d in self.params.deployments {
            if matches!(self.deployment_state(d, prev), State::Started | State::LockedIn) {
                version |= 1 << d.bit;
            }
        }
        let header = Header {
            version,
            prev,
            merkle: merkle_root(&txs),
            time: crate::now().max(mtp + 1),
            bits: self.next_bits(),
            nonce: 0,
        };
        Block { header, txs }
    }

    /// Force everything to disk.
    pub fn flush(&self) -> Result<(), Reject> {
        self.db.begin_write()?.commit()?;
        Ok(())
    }
}

impl crate::wallet::ChainView for Chain {
    fn height(&self) -> u32 {
        Chain::height(self)
    }
    fn hash_at(&self, height: u32) -> Option<Hash> {
        Chain::hash_at(self, height)
    }
    fn is_active(&self, hash: &Hash) -> bool {
        Chain::is_active(self, hash)
    }
    fn block_at(&self, height: u32) -> Result<Option<Block>, String> {
        let Some(h) = Chain::hash_at(self, height) else { return Ok(None) };
        self.read_block(&h).map_err(|e| e.to_string())
    }
}

fn header_row(h: &Header, height: u32, status: u8) -> Vec<u8> {
    let mut v = h.encode();
    v.extend(height.to_le_bytes());
    v.push(status);
    v
}

/// Make `chain` the list of ancestors of `tip`, rewriting only what differs.
fn set_tip(index: &HashMap<Hash, Entry>, chain: &mut Vec<Hash>, tip: Hash) {
    chain.resize(index[&tip].height as usize + 1, Hash::ZERO);
    let mut h = tip;
    loop {
        let e = &index[&h];
        let i = e.height as usize;
        if chain[i] == h {
            break;
        }
        chain[i] = h;
        if i == 0 {
            break;
        }
        h = e.header.prev;
    }
}

fn median(t: &VecDeque<u64>) -> u64 {
    let mut v: Vec<u64> = t.iter().copied().collect();
    v.sort_unstable();
    v[v.len() / 2]
}

/// Checks on a transaction that need no context.
pub fn check_tx(tx: &Tx) -> Result<(), Reject> {
    if tx.inputs.is_empty() || tx.outputs.is_empty() || tx.witness.len() != tx.inputs.len() {
        return invalid("malformed transaction");
    }
    let mut total = 0u64;
    for o in &tx.outputs {
        total = match total.checked_add(o.value) {
            Some(t) if t <= MAX_MONEY => t,
            _ => return invalid("output value out of range"),
        };
        if o.version == OUTPUT_V0 && !crypto::is_program(&o.program) {
            return invalid("malformed output");
        }
    }
    if !tx.is_coinbase() {
        let mut seen = HashSet::new();
        for i in &tx.inputs {
            if i.prev == OutPoint::NULL || !seen.insert(i.prev) {
                return invalid("null or duplicate input");
            }
        }
    }
    Ok(())
}

pub fn check_block(b: &Block, height: u32) -> Result<(), Reject> {
    if b.encode().len() > MAX_BLOCK_SIZE {
        return invalid("block too large");
    }
    let Some(cb) = b.txs.first().filter(|t| t.is_coinbase()) else {
        return invalid("first transaction is not a coinbase");
    };
    if b.txs[1..].iter().any(|t| t.is_coinbase()) {
        return invalid("more than one coinbase");
    }
    // The height makes every coinbase transaction id unique.
    if cb.lock_time != height {
        return invalid("coinbase does not commit to the block height");
    }
    if !cb.witness[0].pubkey.is_empty() || cb.witness[0].sig.len() > MAX_COINBASE_DATA {
        return invalid("malformed coinbase data");
    }
    b.txs.iter().try_for_each(check_tx)
}

/// Check maturity and value conservation. Returns the fee.
fn check_amounts(tx: &Tx, spent: &[Coin], height: u32) -> Result<u64, Reject> {
    let mut total = 0u64;
    for c in spent {
        if c.coinbase && height < c.height + COINBASE_MATURITY {
            return invalid("spends an immature coinbase");
        }
        total = match total.checked_add(c.out.value) {
            Some(t) if t <= MAX_MONEY => t,
            _ => return invalid("input value out of range"),
        };
    }
    let out: u64 = tx.outputs.iter().map(|o| o.value).sum();
    total.checked_sub(out).ok_or_else(|| Reject::Invalid("spends more than its inputs".into()))
}

/// Verify that every input is authorised by the owner of the coin it spends.
fn check_witness(genesis: &Hash, tx: &Tx, spent: &[Coin]) -> Result<(), Reject> {
    let outs: Vec<TxOut> = spent.iter().map(|c| c.out.clone()).collect();
    let base = tx.sighash_base(genesis, &outs);
    tx.witness.par_iter().zip(&outs).enumerate().try_for_each(|(i, (w, o))| {
        if o.version != OUTPUT_V0 {
            // Reserved for future soft forks, so today's nodes must accept it.
            // Relay policy keeps such spends out of the memory pool.
            return Ok(());
        }
        if crypto::pubkey_program(&w.pubkey)[..] != o.program[..] {
            return invalid("public key does not match the coin");
        }
        if !crypto::verify(&w.pubkey, &sighash(&base, i as u32), &w.sig) {
            return invalid("bad signature");
        }
        Ok(())
    })
}

fn disconnect_block(
    coins: &mut Table<Key36, Bytes>,
    undo: &mut Table<Key32, Bytes>,
    hash: &Hash,
    block: &Block,
) -> Result<(), Reject> {
    let log = match undo.remove(&hash.0)? {
        Some(v) => v.value().to_vec(),
        None => return Err(Reject::Db("undo data is missing".into())),
    };
    let mut r = Reader::new(&log);
    while r.remaining() > 0 {
        let key: [u8; 36] = r.array()?;
        coins.insert(&key, Coin::read(&mut r)?.encode().as_slice())?;
    }
    // Last, so coins both created and spent in this block end up removed.
    for tx in &block.txs {
        let txid = tx.txid();
        for v in 0..tx.outputs.len() as u32 {
            coins.remove(&OutPoint { txid, vout: v }.key())?;
        }
    }
    Ok(())
}

pub use crate::pow::block_pace;
