//! Ties the chain, wallet, network and miner together.
//!
//! Lock order: chain, then wallet, then anything in `net`.
use crate::chain::{Chain, Reject};
use crate::miner::Miner;
use crate::net::{self, Net};
use crate::params::Params;
use crate::pow::{self, HasherPool};
use crate::types::*;
use crate::wallet::{Prepared, Submit, Wallet};
use parking_lot::Mutex;
use rayon::prelude::*;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct Config {
    pub params: Params,
    pub datadir: PathBuf,
    pub listen: Option<SocketAddr>,
    pub nodes: Vec<String>,
    pub connect_only: bool,
    pub mine: bool,
    pub threads: Option<usize>,
    pub solo: bool,
    /// Accept local commands. Always on for yived.
    pub server: bool,
    /// Answer browser wallets on this local port, behind an HTTPS web server.
    pub wallet_port: Option<u16>,
}

impl Config {
    pub fn default_datadir() -> PathBuf {
        #[cfg(windows)]
        let base = std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("Yive"));
        #[cfg(not(windows))]
        let base = std::env::var_os("HOME").map(|d| PathBuf::from(d).join(".yive"));
        base.unwrap_or_else(|| PathBuf::from("yive-data"))
    }

    /// Parse Bitcoin-style options such as `-datadir=D:\yive`. Returns the
    /// configuration and whatever arguments were not options.
    pub fn from_args(args: impl Iterator<Item = String>) -> Result<(Config, Vec<String>), String> {
        let args: Vec<String> = args.collect();
        let n = args.iter().take_while(|a| a.starts_with('-')).count();
        let (opts, rest) = args.split_at(n);
        let mut params = Params::mainnet();
        for o in opts {
            match o.trim_start_matches('-') {
                "testnet" => params = Params::testnet(),
                "regtest" => params = Params::regtest(),
                _ => {}
            }
        }
        let mut base = Self::default_datadir();
        let mut port = params.port;
        let mut listen = true;
        let mut c = Config {
            datadir: PathBuf::new(),
            listen: None,
            nodes: vec![],
            connect_only: false,
            mine: false,
            threads: None,
            solo: false,
            server: false,
            wallet_port: None,
            params,
        };
        for o in opts {
            let o = o.trim_start_matches('-');
            let (k, v) = o.split_once('=').unwrap_or((o, ""));
            let num = || v.parse::<u16>().map_err(|_| format!("-{k} needs a number"));
            match k {
                "testnet" | "regtest" => {}
                "datadir" => base = PathBuf::from(v),
                "port" => port = num()?,
                "rpcport" => c.params.rpc_port = num()?,
                "addnode" => c.nodes.push(v.into()),
                "connect" => {
                    c.nodes.push(v.into());
                    c.connect_only = true;
                }
                "nolisten" => listen = false,
                "gen" => c.mine = true,
                "threads" => c.threads = Some(num()? as usize),
                "server" => c.server = true,
                "walletport" => c.wallet_port = Some(num()?),
                "solo" => c.solo = true,
                _ => return Err(format!("Unknown option -{k}")),
            }
        }
        c.datadir = if c.params.name == "main" { base } else { base.join(c.params.name) };
        c.listen = listen.then(|| SocketAddr::from(([0, 0, 0, 0], port)));
        Ok((c, rest.to_vec()))
    }
}

pub struct Node {
    pub params: Params,
    pub datadir: PathBuf,
    pub chain: Mutex<Chain>,
    pub wallet: Mutex<Wallet>,
    pub net: Net,
    pub miner: Miner,
    pub error: Mutex<Option<String>>,
    hashers: HasherPool,
    stop: AtomicBool,
    done: AtomicBool,
}

impl Node {
    pub fn start(cfg: Config) -> Result<Arc<Node>, String> {
        // Start the checking threads now, so that they never inherit the low
        // priority of a mining thread.
        let _ = rayon::ThreadPoolBuilder::new().build_global();
        std::fs::create_dir_all(&cfg.datadir).map_err(|e| format!("Cannot create {}: {e}", cfg.datadir.display()))?;
        // Opening the database also locks the folder against a second copy.
        let chain = Chain::open(cfg.params.clone(), &cfg.datadir.join("chain.db"))?;
        let wallet = Wallet::open(cfg.datadir.join("wallet.dat"), &cfg.params)?;
        let node = Arc::new(Node {
            params: cfg.params,
            datadir: cfg.datadir,
            chain: Mutex::new(chain),
            wallet: Mutex::new(wallet),
            net: Net::new(cfg.nodes, cfg.connect_only),
            miner: Miner::new(cfg.mine, cfg.threads, cfg.solo),
            error: Mutex::new(None),
            hashers: HasherPool::default(),
            stop: AtomicBool::new(false),
            done: AtomicBool::new(false),
        });
        net::start(&node, cfg.listen)?;
        crate::miner::start(&node);
        let n = node.clone();
        std::thread::spawn(move || n.wallet_loop());
        Ok(node)
    }

    pub fn stopping(&self) -> bool {
        self.stop.load(Relaxed)
    }
    pub fn request_stop(&self) {
        self.stop.store(true, Relaxed);
    }
    /// Stop, then save everything. Safe to call more than once.
    pub fn shutdown(&self) {
        self.request_stop();
        if self.done.swap(true, Relaxed) {
            return;
        }
        self.net.wake_listener();
        self.net.disconnect_all();
        net::save_addrs(self);
        let chain = self.chain.lock();
        if let Err(e) = self.wallet.lock().save() {
            eprintln!("{e}");
        }
        if let Err(e) = chain.flush() {
            eprintln!("{e}");
        }
    }
    pub fn storage_failure(&self, e: &str) {
        eprintln!("storage failure: {e}");
        self.miner.set_enabled(false);
        *self.error.lock() = Some(format!("Storage problem: {e}. Check that the disk is not full, then restart."));
    }

    /// Validate and store headers. Proof of work is computed without holding the
    /// chain lock, and a bad header stops the work early.
    pub fn process_headers(&self, headers: &[Header]) -> Result<(), Reject> {
        let new = self.chain.lock().check_headers(headers)?;
        // One bad header is enough to reject the rest, so look at the first alone
        // before spending effort on many.
        let (first, rest) = new.split_at(new.len().min(1));
        for part in std::iter::once(first).chain(rest.chunks(32)).filter(|p| !p.is_empty()) {
            if !part.par_iter().all(|(_, h)| pow::check_pow(&self.params, &self.hashers, h)) {
                return Err(Reject::Invalid("insufficient proof of work".into()));
            }
            let part: Vec<Header> = part.iter().map(|x| x.1).collect();
            self.chain.lock().add_headers(&part)?;
        }
        Ok(())
    }

    /// `requested`: we asked a peer for this block, or mined it ourselves.
    pub fn process_block(&self, b: &Block, requested: bool) -> Result<(), Reject> {
        self.process_headers(std::slice::from_ref(&b.header))?;
        let changed = {
            let mut c = self.chain.lock();
            if !requested && !c.is_useful(&b.header.hash()) {
                return Err(Reject::Soft("unrequested block on a weaker branch".into()));
            }
            c.add_block(b)?
        };
        if changed {
            self.miner.refresh();
            net::announce_tip(self);
        }
        Ok(())
    }

    pub fn accept_tx(&self, tx: Tx) -> Result<Hash, Reject> {
        let id = self.chain.lock().add_tx(tx.clone())?;
        self.wallet.lock().on_mempool_tx(&tx);
        net::relay_tx(self, id, false);
        Ok(id)
    }

    /// Build and sign a payment, ready for the user to confirm.
    pub fn prepare(&self, to: &str, amount: u64, note: &str, pass: Option<&str>) -> Result<Prepared, String> {
        let c = self.chain.lock();
        if !c.is_synced() {
            return Err("Still downloading the block chain. Try again when it has finished.".into());
        }
        // Read any blocks that only just arrived, so the balance is current.
        let mut w = self.wallet.lock();
        if !w.sync(&*c, 500)? {
            return Err("Still reading the block chain for your Yive. Try again in a moment.".into());
        }
        let tip = c.height();
        drop(c);
        w.prepare(tip, to, amount, note, pass)
    }
    pub fn send(&self, p: &Prepared) -> Result<Hash, String> {
        let id = {
            let mut c = self.chain.lock();
            let id = c.add_tx(p.tx.clone()).map_err(|e| format!("Payment not sent: {e}"))?;
            // From here the payment is real. Reporting a full disk as a failed
            // payment would invite paying twice.
            if let Err(e) = self.wallet.lock().commit(p) {
                self.storage_failure(&e);
            }
            id
        };
        net::relay_tx(self, id, false);
        Ok(id)
    }
    pub fn balance(&self) -> crate::wallet::Balance {
        let tip = self.chain.lock().height();
        self.wallet.lock().balance(tip)
    }

    fn wallet_loop(self: Arc<Node>) {
        let mut last_submit = None::<Instant>;
        let mut last_expire = Instant::now();
        while !self.stopping() {
            let level = {
                let mut c = self.chain.lock();
                let mut w = self.wallet.lock();
                let level = w.sync(&*c, 25).unwrap_or_else(|e| {
                    eprintln!("{e}");
                    true
                });
                w.save_if_due();
                if level && c.is_synced() && last_submit.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
                    last_submit = Some(Instant::now());
                    let ids = w.resubmit(|tx| match c.add_tx(tx.clone()) {
                        Ok(_) | Err(Reject::Duplicate) => Submit::Accepted,
                        Err(Reject::Db(_)) => Submit::Later,
                        Err(_) => Submit::Refused,
                    });
                    drop((w, c));
                    ids.into_iter().for_each(|id| net::relay_tx(&self, id, true));
                }
                level
            };
            if last_expire.elapsed() > Duration::from_secs(600) {
                last_expire = Instant::now();
                self.chain.lock().expire_mempool();
            }
            std::thread::sleep(Duration::from_millis(if level { 200 } else { 2 }));
        }
    }
}
