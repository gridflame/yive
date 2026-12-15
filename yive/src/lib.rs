//! yive: a peer-to-peer electronic cash system with post-quantum signatures.
pub mod chain;
pub mod crypto;
pub mod deploy;
#[cfg(feature = "gui")]
pub mod gui;
pub mod mempool;
pub mod miner;
pub mod net;
pub mod node;
pub mod params;
pub mod pow;
pub mod rpc;
pub mod ser;
pub mod types;
pub mod wallet;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
