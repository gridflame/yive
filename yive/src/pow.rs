//! Proof of work.
//!
//! A block's id is the double SHA-256 of its header, as in Bitcoin. Its work is
//! measured with Argon2id (RFC 9106) over the same header. Argon2id needs a block
//! of memory for every attempt, so an ordinary computer can compete, which is how
//! Bitcoin mining worked in 2009, before SHA-256 ASICs existed.
use crate::params::Params;
use crate::ser::Codec;
use crate::types::{Hash, Header};
use argon2::{Algorithm, Argon2, Block as MemBlock, Version};
use primitive_types::{U256, U512};

/// Reusable hashing memory for one thread.
pub struct Hasher {
    argon: Argon2<'static>,
    mem: Vec<MemBlock>,
}

impl Hasher {
    pub fn new(params: &Params) -> Hasher {
        let p = argon2::Params::new(params.pow_mem_kib, 1, 1, Some(32)).unwrap();
        let mem = vec![MemBlock::default(); p.block_count()];
        Hasher { argon: Argon2::new(Algorithm::Argon2id, Version::V0x13, p), mem }
    }
    pub fn hash(&mut self, header: &Header) -> U256 {
        let mut out = [0u8; 32];
        self.argon
            .hash_password_into_with_memory(&header.encode(), b"yive proof of work v1", &mut out, &mut self.mem)
            .expect("argon2 parameters are fixed and valid");
        U256::from_little_endian(&out)
    }
}

pub fn check_pow(params: &Params, h: &HasherPool, header: &Header) -> bool {
    match target_from_bits(header.bits) {
        Some(t) if t <= params.pow_limit => h.with(params, |x| x.hash(header) <= t),
        _ => false,
    }
}

/// Pool of hashers shared by the verification threads. It also bounds the
/// memory used for verification.
#[derive(Default)]
pub struct HasherPool(parking_lot::Mutex<Vec<Hasher>>);
impl HasherPool {
    fn with<R>(&self, params: &Params, f: impl FnOnce(&mut Hasher) -> R) -> R {
        let h = self.0.lock().pop();
        let mut h = h.unwrap_or_else(|| Hasher::new(params));
        let r = f(&mut h);
        let mut pool = self.0.lock();
        if pool.len() < 32 {
            pool.push(h);
        }
        r
    }
}

/// Decode a compact target. Returns None for zero, negative, overflowing or
/// non-canonical encodings.
pub fn target_from_bits(bits: u32) -> Option<U256> {
    let exp = bits >> 24;
    let mant = bits & 0x7f_ffff;
    if bits & 0x80_0000 != 0 || mant == 0 || exp > 32 {
        return None;
    }
    let t = if exp <= 3 { U256::from(mant >> (8 * (3 - exp))) } else { U256::from(mant) << (8 * (exp - 3)) };
    (!t.is_zero() && bits_from_target(t) == bits).then_some(t)
}

pub fn bits_from_target(t: U256) -> u32 {
    let mut size = t.bits().div_ceil(8) as u32;
    let mut mant = if size <= 3 { t.low_u32() << (8 * (3 - size)) } else { (t >> (8 * (size - 3))).low_u32() };
    if mant & 0x80_0000 != 0 {
        mant >>= 8;
        size += 1;
    }
    (size << 24) | mant
}

/// Expected number of hashes needed to find a block with this target.
pub fn work_from_bits(bits: u32) -> U256 {
    match target_from_bits(bits) {
        Some(t) => (!t / (t + U256::one())) + U256::one(),
        None => U256::zero(),
    }
}

/// What difficulty calculation needs to know about the parent block.
#[derive(Clone, Copy)]
pub struct Parent {
    pub height: u32,
    pub time: u64,
    /// Timestamp of block 1, where the schedule starts. Unused below height 1.
    pub anchor_time: u64,
}

/// ASERT (aserti3-2d, as used by Bitcoin Cash). The target doubles for every
/// `half_life` seconds the chain is behind schedule and halves for every
/// `half_life` ahead. It is anchored at block 1 rather than genesis, so the time
/// between creating the genesis block and launching does not matter.
pub fn next_bits(params: &Params, parent: &Parent) -> u32 {
    if params.no_retarget {
        return bits_from_target(params.pow_limit);
    }
    if parent.height == 0 {
        return params.start_bits;
    }
    let anchor = target_from_bits(params.start_bits).unwrap();
    let elapsed = parent.time as i128 - parent.anchor_time as i128;
    let ideal = params.spacing as i128 * (parent.height as i128 - 1);
    let exponent = ((elapsed - ideal) * 65536).div_euclid(params.half_life as i128);
    let shift = exponent >> 16;
    let frac = (exponent & 0xffff) as u128;
    // Cubic approximation of 2^x on [0, 1), in 16-bit fixed point.
    let factor = 65536
        + ((195_766_423_245_049 * frac + 971_821_376 * frac * frac + 5127 * frac * frac * frac + (1 << 47)) >> 48);
    if shift > 256 {
        return bits_from_target(params.pow_limit);
    }
    if shift < -256 {
        return bits_from_target(U256::one());
    }
    let product: U512 = anchor.full_mul(U256::from(factor));
    let s = shift as i32 - 16;
    let limit = U512::from(params.pow_limit);
    let t = if s >= 0 {
        // Compare before shifting so nothing can overflow.
        if product > (limit >> s as usize) { limit } else { product << s as usize }
    } else {
        product >> (-s) as usize
    };
    let t = t.clamp(U512::one(), limit);
    bits_from_target(U256::try_from(t).unwrap())
}

pub fn difficulty(params: &Params, bits: u32) -> f64 {
    let w = |b| work_from_bits(b).low_u128() as f64;
    w(bits) / w(params.start_bits)
}

pub fn display(h: &U256) -> Hash {
    Hash(h.to_little_endian())
}

/// Seconds per block, given the times of recent blocks, oldest first. Needs 6 blocks
/// spread over at least 10 minutes; a burst of blocks says little about the pace.
pub fn block_pace(times: &[u64], now: u64) -> Option<f64> {
    let (first, last) = (*times.first()?, *times.last()?);
    let span = now.max(last).saturating_sub(first);
    if times.len() < 6 || span < 600 {
        return None;
    }
    Some(span as f64 / (times.len() - 1) as f64)
}
