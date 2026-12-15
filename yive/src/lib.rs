//! yive: a peer-to-peer electronic cash system with post-quantum signatures.
//!
//! The core (keys, signatures, proof of work, the wallet) builds everywhere, the
//! browser included. The full node needs the `node` feature.
pub mod crypto;
pub mod deploy;
pub mod light;
pub mod params;
pub mod pow;
pub mod ser;
pub mod store;
pub mod types;
pub mod wallet;

#[cfg(feature = "node")]
pub mod chain;
#[cfg(feature = "node")]
pub mod mempool;
#[cfg(feature = "node")]
pub mod miner;
#[cfg(feature = "node")]
pub mod net;
#[cfg(feature = "node")]
pub mod node;
#[cfg(feature = "node")]
pub mod rpc;

#[cfg(any(feature = "gui", feature = "web"))]
pub mod gui;
#[cfg(feature = "web")]
pub mod web;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Seconds since 1970.
pub fn now() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0) as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }
}
