//! Network upgrades (BIP 9 version bits).
//!
//! To change the rules: add a `Deployment` to `params.rs`, guard the new rule
//! with `Chain::deployment_active`, and publish a release. Miners who upgrade
//! signal readiness in their block versions. Once 90% of a 2016-block window
//! signals, the rule locks in, and it becomes active one window later. Nodes that
//! have not upgraded are warned when they see signalling they do not recognise.
use crate::types::Hash;
use std::collections::HashMap;

pub const TOP_BITS: u32 = 0x2000_0000;
pub const TOP_MASK: u32 = 0xE000_0000;

#[derive(Clone, Debug)]
pub struct Deployment {
    pub name: &'static str,
    pub bit: u8,
    pub start: u64,
    pub timeout: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Defined,
    Started,
    LockedIn,
    Active,
    Failed,
}

/// The view of block ancestry the state machine needs.
pub trait Ancestry {
    /// (height, version, median time past, parent hash)
    fn info(&self, h: &Hash) -> (u32, u32, u64, Hash);
}

pub type Cache = HashMap<(u8, Hash), State>;

/// State of `d` for the block that would follow `prev`.
pub fn state(a: &impl Ancestry, d: &Deployment, window: u32, threshold: u32, prev: Hash, cache: &mut Cache) -> State {
    // Move back to the last block of the previous complete window.
    let mut h = prev;
    let (height, ..) = a.info(&h);
    for _ in 0..(height + 1) % window {
        if a.info(&h).0 == 0 {
            return State::Defined;
        }
        h = a.info(&h).3;
    }
    // Walk back over boundaries until one has a known state.
    let mut pending = vec![];
    let mut st = loop {
        if let Some(s) = cache.get(&(d.bit, h)) {
            break *s;
        }
        let (height, _, mtp, _) = a.info(&h);
        if height + 1 < window || mtp < d.start {
            cache.insert((d.bit, h), State::Defined);
            break State::Defined;
        }
        pending.push(h);
        if height + 1 == window {
            break State::Defined;
        }
        for _ in 0..window {
            h = a.info(&h).3;
        }
    };
    for b in pending.into_iter().rev() {
        let mtp = a.info(&b).2;
        st = match st {
            State::Defined if mtp >= d.timeout => State::Failed,
            State::Defined if mtp >= d.start => State::Started,
            State::Started => {
                let mut n = 0;
                let mut c = b;
                for _ in 0..window {
                    let (_, v, _, p) = a.info(&c);
                    if v & TOP_MASK == TOP_BITS && v >> d.bit & 1 == 1 {
                        n += 1;
                    }
                    c = p;
                }
                if n >= threshold {
                    State::LockedIn
                } else if mtp >= d.timeout {
                    State::Failed
                } else {
                    State::Started
                }
            }
            State::LockedIn => State::Active,
            s => s,
        };
        cache.insert((d.bit, b), st);
    }
    st
}
