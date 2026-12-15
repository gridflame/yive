//! Built-in CPU miner.
use crate::node::Node;
use crate::pow::{self, Hasher};
use crate::types::Block;
use parking_lot::{Mutex, RwLock};
use primitive_types::U256;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Work {
    id: u64,
    block: Block,
    target: U256,
}

pub struct Miner {
    enabled: AtomicBool,
    threads: AtomicUsize,
    solo: bool,
    refresh: AtomicBool,
    work: RwLock<Option<Arc<Work>>>,
    work_id: AtomicU64,
    hashes: AtomicU64,
    rate: Mutex<f64>,
    status: Mutex<&'static str>,
}

pub fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

impl Miner {
    pub fn new(enabled: bool, threads: Option<usize>, solo: bool) -> Miner {
        Miner {
            enabled: AtomicBool::new(enabled),
            // Memory speed is the limit, so more than half the cores rarely helps.
            threads: AtomicUsize::new(threads.unwrap_or(cores() / 2).clamp(1, cores())),
            solo,
            refresh: AtomicBool::new(false),
            work: RwLock::new(None),
            work_id: AtomicU64::new(1),
            hashes: AtomicU64::new(0),
            rate: Mutex::new(0.0),
            status: Mutex::new("Off"),
        }
    }
    pub fn enabled(&self) -> bool {
        self.enabled.load(Relaxed)
    }
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Relaxed);
    }
    pub fn threads(&self) -> usize {
        self.threads.load(Relaxed)
    }
    pub fn set_threads(&self, n: usize) {
        self.threads.store(n.clamp(1, cores()), Relaxed);
    }
    /// Hashes per second.
    pub fn rate(&self) -> f64 {
        *self.rate.lock()
    }
    pub fn status(&self) -> &'static str {
        *self.status.lock()
    }
    /// The chain moved, so current work is stale.
    pub fn refresh(&self) {
        self.work_id.fetch_add(1, Relaxed);
        self.refresh.store(true, Relaxed);
    }
}

pub fn start(node: &Arc<Node>) {
    let n = node.clone();
    std::thread::spawn(move || coordinate(n));
    for i in 0..cores() {
        let n = node.clone();
        std::thread::spawn(move || worker(n, i));
    }
}

/// Why mining cannot run right now, or None if it can.
fn blocked(node: &Node, connected: &mut Option<Instant>) -> Option<&'static str> {
    if !node.miner.enabled() {
        return Some("Off");
    }
    if node.net.ready_count() == 0 {
        *connected = None;
        // Blocks found alone would be thrown away on joining the network.
        if !node.miner.solo {
            return Some("Waiting for a connection");
        }
    } else if connected.get_or_insert_with(Instant::now).elapsed() < Duration::from_secs(3) {
        return Some("Checking for new blocks");
    }
    (!node.chain.lock().is_synced()).then_some("Waiting for the block chain")
}

fn coordinate(node: Arc<Node>) {
    let m = &node.miner;
    let mut built = Instant::now();
    let mut connected = None;
    let mut tick = Instant::now();
    while !node.stopping() {
        let why = blocked(&node, &mut connected);
        *m.status.lock() = why.unwrap_or("Generating");
        if why.is_some() {
            *m.work.write() = None;
        } else if m.refresh.swap(false, Relaxed)
            || m.work.read().is_none()
            || built.elapsed() > Duration::from_secs(30)
        {
            let program = node.wallet.lock().mining_program();
            let id = m.work_id.fetch_add(1, Relaxed) + 1;
            let block = node.chain.lock().template(&program);
            let target = pow::target_from_bits(block.header.bits).unwrap();
            *m.work.write() = Some(Arc::new(Work { id, block, target }));
            built = Instant::now();
        }
        if tick.elapsed() >= Duration::from_secs(2) {
            let r = m.hashes.swap(0, Relaxed) as f64 / tick.elapsed().as_secs_f64();
            let mut rate = m.rate.lock();
            *rate = if why.is_some() { 0.0 } else if *rate == 0.0 { r } else { *rate * 0.7 + r * 0.3 };
            tick = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn worker(node: Arc<Node>, index: usize) {
    let m = &node.miner;
    let mut hasher = None;
    while !node.stopping() {
        let work = if index < m.threads() { m.work.read().clone() } else { None };
        let Some(work) = work.filter(|w| w.id == m.work_id.load(Relaxed)) else {
            if !m.enabled() || index >= m.threads() {
                hasher = None; // give the memory back
            }
            std::thread::sleep(Duration::from_millis(if m.enabled() { 10 } else { 200 }));
            continue;
        };
        let h = hasher.get_or_insert_with(|| Hasher::new(&node.params));
        let mut header = work.block.header;
        header.nonce = u64::from_le_bytes(crate::crypto::random_bytes());
        set_low_priority(true);
        while m.work_id.load(Relaxed) == work.id && m.enabled() && index < m.threads() && !node.stopping() {
            let found = h.hash(&header) <= work.target;
            m.hashes.fetch_add(1, Relaxed);
            if found {
                set_low_priority(false);
                let block = Block { header, txs: work.block.txs.clone() };
                match node.process_block(&block, true) {
                    Ok(()) => println!("found block {}", header.hash()),
                    Err(crate::chain::Reject::Db(e)) => node.storage_failure(&e),
                    Err(e) => {
                        eprintln!("mined block rejected: {e}");
                        m.refresh();
                    }
                }
                break;
            }
            header.nonce = header.nonce.wrapping_add(1);
        }
        set_low_priority(false);
    }
}

/// Mining should never make the computer feel slow.
fn set_low_priority(low: bool) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Threading::*;
        SetThreadPriority(GetCurrentThread(), if low { THREAD_PRIORITY_LOWEST } else { THREAD_PRIORITY_NORMAL });
    }
    // Linux applies this to the calling thread only. Without special rights a
    // thread cannot raise itself again, which is fine: mining threads stay low.
    #[cfg(target_os = "linux")]
    unsafe {
        if low {
            libc::setpriority(libc::PRIO_PROCESS, 0, 19);
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = low;
}

/// Mine `n` blocks immediately. For regtest.
pub fn generate(node: &Node, n: usize) -> Result<Vec<crate::types::Hash>, String> {
    let mut h = Hasher::new(&node.params);
    let mut out = vec![];
    for _ in 0..n {
        let program = node.wallet.lock().mining_program();
        let mut b = node.chain.lock().template(&program);
        let target = pow::target_from_bits(b.header.bits).unwrap();
        while h.hash(&b.header) > target {
            b.header.nonce += 1;
        }
        node.process_block(&b, true).map_err(|e| e.to_string())?;
        out.push(b.header.hash());
    }
    Ok(out)
}
