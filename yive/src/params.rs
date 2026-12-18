//! Network and monetary parameters.
use crate::deploy::Deployment;
use crate::types::*;
use primitive_types::U256;

/// One yive is 100,000,000 units.
pub const COIN: u64 = 100_000_000;
pub const MAX_MONEY: u64 = 10_000_000 * COIN;
/// Halving every 200,000 blocks, about 3.8 years, makes the total ten million.
pub const INITIAL_SUBSIDY: u64 = 25 * COIN;
pub const MAX_BLOCK_SIZE: usize = 4_000_000;
pub const MAX_COINBASE_DATA: usize = 100;
pub const COINBASE_MATURITY: u32 = 100;
pub const MAX_FUTURE_SECS: u64 = 2 * 60 * 60;
pub const MTP_SPAN: usize = 11;

// Protection against reversed payments. See `Chain::refuses`.
/// Blocks this deep are final: a node that saw them arrive never replaces them.
pub const FINAL_DEPTH: u32 = 100;
/// Replacing this many blocks needs twice their work, not just slightly more.
pub const DOUBLE_WORK_DEPTH: u32 = 6;
/// A block counts as seen live if it arrived within this time of its timestamp.
pub const LIVE_SECS: u64 = 2 * 60 * 60;

// Relay policy. These are defaults, not consensus rules.
pub const MIN_FEE_PER_BYTE: u64 = 1;
pub const WALLET_FEE_PER_BYTE: u64 = 2;
pub const DUST: u64 = 10_000;
pub const MAX_STANDARD_TX: usize = 1_000_000;

#[derive(Clone)]
pub struct Params {
    pub name: &'static str,
    pub hrp: &'static str,
    pub magic: [u8; 4],
    pub port: u16,
    pub rpc_port: u16,
    /// Easiest target the network allows.
    pub pow_limit: U256,
    /// Target of block 1.
    pub start_bits: u32,
    pub pow_mem_kib: u32,
    pub spacing: u64,
    pub half_life: u64,
    pub no_retarget: bool,
    pub halving: u32,
    pub seeds: &'static [&'static str],
    /// Known-good (height, block hash) pairs, added with new releases.
    pub checkpoints: &'static [(u32, &'static str)],
    pub deployments: &'static [Deployment],
    pub signal_window: u32,
    pub signal_threshold: u32,
    pub genesis: Block,
    pub genesis_hash: Hash,
}

/// Dates the chain: round 6728543 of the drand public randomness beacon (default
/// chain, https://api.drand.sh/public/6728543) could not be known before 14 Dec 2026.
const GENESIS_MESSAGE: &str = "yive 14/Dec/2026 drand 6728543 c5c33c79e2b81a696152682056474bb778846f09a1d2d5af8de7bcd3e89e9841";

/// The genesis block pays nothing to anyone. There is no premine.
fn genesis(time: u64, bits: u32, nonce: u64) -> Block {
    let tx = Tx {
        version: 1,
        inputs: vec![TxIn { prev: OutPoint::NULL, sequence: u32::MAX }],
        outputs: vec![TxOut { value: 0, version: 0, program: vec![0; 32] }],
        lock_time: 0,
        witness: vec![Witness { pubkey: vec![], sig: GENESIS_MESSAGE.as_bytes().to_vec() }],
    };
    let header =
        Header { version: 0x2000_0000, prev: Hash::ZERO, merkle: merkle_root(std::slice::from_ref(&tx)), time, bits, nonce };
    Block { header, txs: vec![tx] }
}

impl Params {
    pub fn mainnet() -> Params {
        let g = genesis(1_797_287_400, 0x1e3f_ffff, 0);
        Params {
            name: "main",
            hrp: "yive",
            magic: *b"\xf9yi4",
            port: 9483, // Y-I-V-E on a phone keypad
            rpc_port: 9482,
            pow_limit: U256::MAX >> 7,
            start_bits: 0x1e3f_ffff,
            pow_mem_kib: 16 * 1024,
            spacing: 600,
            half_life: 24 * 60 * 60,
            no_retarget: false,
            halving: 200_000,
            seeds: &["seed.yive.org", "seed2.yive.org"],
            // Add a settled block (over 100 deep) with each release.
            checkpoints: &[
                (50, "41ad492f57c7c988fcb4401d4d3622785bcca3eb9fa3862459ea19ff4eb55a31"),
                (75, "6e6c1ba32c60e2ea6474188c3598d2c98b5df4a68322cd7e6a8120a0de1d6b34"),
                (87, "4d24797555fc16878838bf3fe2252a5c5e13f71e4b205d23d30e48d36fbc3101"),
                (200, "49d00b01ee505ede06fa1950b82fa84c36178c6eae9f2f1c157057744ff68980"),
                (450, "0aea748881f827e9674e2d41464ab64f91861471df5605246f58051e70b1aedb"),
            ],
            deployments: &[],
            signal_window: 2016,
            signal_threshold: 1815,
            genesis_hash: g.header.hash(),
            genesis: g,
        }
    }
    pub fn testnet() -> Params {
        let g = genesis(1_797_287_401, 0x2000_ffff, 0);
        Params {
            name: "test",
            hrp: "tyive",
            magic: *b"\xfaty4",
            port: 19483,
            rpc_port: 19482,
            seeds: &["testseed.yive.org"],
            checkpoints: &[],
            start_bits: 0x2000_ffff,
            genesis_hash: g.header.hash(),
            genesis: g,
            ..Params::mainnet()
        }
    }
    /// Private network for development. Blocks are instant.
    pub fn regtest() -> Params {
        let g = genesis(1_797_287_402, 0x207f_ffff, 0);
        Params {
            name: "regtest",
            hrp: "ryive",
            magic: *b"\xfbryv",
            port: 29483,
            rpc_port: 29482,
            pow_limit: U256::MAX >> 1,
            start_bits: 0x207f_ffff,
            pow_mem_kib: 64,
            no_retarget: true,
            halving: 150,
            seeds: &[],
            checkpoints: &[],
            deployments: &[Deployment { name: "testdummy", bit: 1, start: 0, timeout: u64::MAX }],
            signal_window: 20,
            signal_threshold: 18,
            genesis_hash: g.header.hash(),
            genesis: g,
            ..Params::mainnet()
        }
    }
    pub fn is_regtest(&self) -> bool {
        self.name == "regtest"
    }

    /// New coins allowed in the block at `height`.
    pub fn subsidy(&self, height: u32) -> u64 {
        if height == 0 {
            return 0;
        }
        INITIAL_SUBSIDY.checked_shr((height - 1) / self.halving).unwrap_or(0)
    }
    /// Coins that can have been mined up to and including `height`.
    pub fn issued(&self, height: u32) -> u64 {
        let mut left = height;
        let mut total = 0;
        let mut sub = INITIAL_SUBSIDY;
        while left > 0 && sub > 0 {
            let n = left.min(self.halving);
            total += n as u64 * sub;
            left -= n;
            sub >>= 1;
        }
        total
    }
}
