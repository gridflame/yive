//! Signatures (ML-DSA-87, the FIPS 204 standard form of CRYSTALS-Dilithium at
//! NIST security category 5), hashing and addresses.
use crate::types::Hash;
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub const PUBKEY_LEN: usize = ml_dsa_87::PK_LEN;
pub const SIG_LEN: usize = ml_dsa_87::SIG_LEN;
/// FIPS 204 context string. Keeps yive transaction signatures separate from any
/// other use of the same key.
const SIG_CONTEXT: &[u8] = b"yive-tx-v1";

/// Output version 0: the program is the hash of an ML-DSA-87 public key.
pub const OUTPUT_V0: u8 = 0;

/// The first 220 bits of a key's hash. 220 bits are exactly 44 address characters,
/// which makes every address 56 long. The last four bits of the array are always 0.
pub const PROGRAM_LEN: usize = 28;
pub type Program = [u8; PROGRAM_LEN];
const PROGRAM_CHARS: usize = 44;
const SPARE_BITS: u8 = 0x0f;

pub fn is_program(b: &[u8]) -> bool {
    b.len() == PROGRAM_LEN && b[PROGRAM_LEN - 1] & SPARE_BITS == 0
}
/// Shorten a full key hash to the part that goes in an address.
pub fn shorten(hash: &[u8; 32]) -> Program {
    let mut p: Program = hash[..PROGRAM_LEN].try_into().unwrap();
    p[PROGRAM_LEN - 1] &= !SPARE_BITS;
    p
}

pub fn sha256d(data: &[u8]) -> Hash {
    Hash(Sha256::digest(Sha256::digest(data)).into())
}

/// Domain separated double SHA-256.
pub fn tagged(tag: &str, parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    h.update([tag.len() as u8]);
    h.update(tag.as_bytes());
    for p in parts {
        h.update(p);
    }
    Hash(Sha256::digest(h.finalize()).into())
}

pub fn pubkey_program(pk: &[u8]) -> Program {
    shorten(&tagged("yive/pubkey", &[pk]).0)
}

pub struct KeyPair {
    pub public: Vec<u8>,
    secret: ml_dsa_87::PrivateKey, // zeroized on drop by fips204
}

impl KeyPair {
    /// Derive key number `index` from the wallet seed.
    pub fn derive(seed: &[u8; 32], index: u32) -> KeyPair {
        let mut h = Sha512::new();
        h.update(b"yive/key/v1");
        h.update(seed);
        h.update(index.to_le_bytes());
        let mut xi = Zeroizing::new([0u8; 32]);
        xi.copy_from_slice(&h.finalize()[..32]);
        Self::from_xi(&xi)
    }
    pub fn from_xi(xi: &[u8; 32]) -> KeyPair {
        let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(xi);
        KeyPair { public: pk.into_bytes().to_vec(), secret: sk }
    }
    pub fn program(&self) -> Program {
        pubkey_program(&self.public)
    }
    /// Hedged (randomized) signature, as FIPS 204 recommends.
    pub fn sign(&self, msg: &Hash) -> Result<Vec<u8>, &'static str> {
        Ok(self.secret.try_sign(&msg.0, SIG_CONTEXT)?.to_vec())
    }
}

pub fn verify(pk: &[u8], msg: &Hash, sig: &[u8]) -> bool {
    verify_raw(pk, &msg.0, sig, SIG_CONTEXT)
}

pub fn verify_raw(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; PUBKEY_LEN]>::try_from(pk), <[u8; SIG_LEN]>::try_from(sig)) else {
        return false;
    };
    match ml_dsa_87::PublicKey::try_from_bytes(pk) {
        Ok(pk) => pk.verify(msg, &sig, ctx),
        Err(_) => false,
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("operating system random number generator failed");
    b
}

/// Addresses are Bech32m: one character for the version, then the program.
pub fn encode_address(hrp: &str, version: u8, program: &[u8]) -> String {
    use bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
    let hrp = bech32::Hrp::parse(hrp).unwrap();
    // Versions above 31 have no address form yet. Show them as the last one.
    let version = bech32::Fe32::try_from(version.min(31)).unwrap();
    let chars = if is_program(program) { PROGRAM_CHARS } else { usize::MAX };
    let data = program.iter().copied().bytes_to_fes().take(chars);
    data.with_checksum::<bech32::Bech32m>(&hrp).with_witness_version(version).chars().collect()
}

pub fn decode_address(hrp: &str, s: &str) -> Result<(u8, Vec<u8>), String> {
    use bech32::primitives::decode::CheckedHrpstring;
    let p = CheckedHrpstring::new::<bech32::Bech32m>(s.trim())
        .map_err(|_| "That is not a valid Yive address. Check it for typing errors.".to_string())?;
    if p.hrp().to_lowercase() != hrp {
        return Err(format!("This address belongs to a different network (expected one starting with {hrp}1)."));
    }
    let fes: Vec<u8> =
        p.data_part_ascii_no_checksum().iter().map(|c| bech32::Fe32::from_char_unchecked(*c).to_u8()).collect();
    let Some((&version, data)) = fes.split_first() else {
        return Err("This address is empty.".into());
    };
    if version != OUTPUT_V0 {
        return Err("This address needs a newer version of Yive.".into());
    }
    if data.len() != PROGRAM_CHARS {
        return Err("This address has the wrong length.".into());
    }
    let mut program = vec![0u8; PROGRAM_LEN];
    for bit in 0..PROGRAM_CHARS * 5 {
        if data[bit / 5] >> (4 - bit % 5) & 1 == 1 {
            program[bit / 8] |= 0x80 >> (bit % 8);
        }
    }
    Ok((version, program))
}
