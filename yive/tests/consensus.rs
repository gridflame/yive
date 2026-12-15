use std::path::PathBuf;
use yive::chain::{Chain, Reject};
use yive::crypto::{self, KeyPair};
use yive::deploy::State;
use yive::params::*;
use yive::pow::{self, Hasher, Parent};
use yive::ser::{Codec, Reader};
use yive::types::*;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("yive-test-{name}-{}", hex::encode(crypto::random_bytes::<6>())));
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn solve(p: &Params, b: &mut Block) {
    b.header.merkle = merkle_root(&b.txs);
    let t = pow::target_from_bits(b.header.bits).unwrap();
    let mut h = Hasher::new(p);
    while h.hash(&b.header) > t {
        b.header.nonce += 1;
    }
}
fn submit(c: &mut Chain, b: &Block) -> Result<bool, Reject> {
    c.add_headers(&[b.header])?;
    c.add_block(b)
}
fn mine(c: &mut Chain, k: &KeyPair) -> Block {
    let mut b = c.template(&k.program());
    solve(&c.params.clone(), &mut b);
    submit(c, &b).unwrap();
    b
}
fn out(k: &KeyPair, value: u64) -> TxOut {
    TxOut { value, version: 0, program: k.program().to_vec() }
}
fn spend(p: &Params, k: &KeyPair, coins: &[(OutPoint, TxOut)], outputs: Vec<TxOut>) -> Tx {
    let mut tx = Tx {
        version: 1,
        inputs: coins.iter().map(|c| TxIn { prev: c.0, sequence: u32::MAX }).collect(),
        outputs,
        lock_time: 0,
        witness: vec![Witness::default(); coins.len()],
    };
    sign(p, k, &mut tx, &coins.iter().map(|c| c.1.clone()).collect::<Vec<_>>());
    tx
}
fn sign(p: &Params, k: &KeyPair, tx: &mut Tx, outs: &[TxOut]) {
    let base = tx.sighash_base(&p.genesis_hash, outs);
    for i in 0..tx.inputs.len() {
        tx.witness[i] = Witness { pubkey: k.public.clone(), sig: k.sign(&sighash(&base, i as u32)).unwrap() };
    }
}
fn coinbase_coin(b: &Block) -> (OutPoint, TxOut) {
    (OutPoint { txid: b.txs[0].txid(), vout: 0 }, b.txs[0].outputs[0].clone())
}
/// A chain with one spendable coinbase.
fn funded(name: &str) -> (Chain, KeyPair, Vec<Block>, PathBuf) {
    let d = tmp(name);
    let mut c = Chain::open(Params::regtest(), &d.join("chain.db")).unwrap();
    let k = KeyPair::from_xi(&[7; 32]);
    let blocks = (0..105).map(|_| mine(&mut c, &k)).collect();
    (c, k, blocks, d)
}
fn assert_supply(c: &Chain) {
    assert_eq!(c.coin_stats().unwrap().1, c.params.issued(c.height()), "coin set does not match issuance");
}
fn assert_invalid<T: std::fmt::Debug>(r: Result<T, Reject>, why: &str) {
    match r {
        Err(Reject::Invalid(s)) => assert!(s.contains(why), "expected '{why}', got '{s}'"),
        o => panic!("expected invalid '{why}', got {o:?}"),
    }
}

// ---- cryptography ------------------------------------------------------------

/// C2SP/Wycheproof adversarial vectors, checked against two independent libraries.
#[test]
fn wycheproof_mldsa87() {
    use ml_dsa::{signature::Verifier as _, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/mldsa_87_verify_test.json")).unwrap();
    let (mut n, mut crossed) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let pk = hex::decode(g["publicKey"].as_str().unwrap()).unwrap();
        for t in g["tests"].as_array().unwrap() {
            let f = |k: &str| hex::decode(t[k].as_str().unwrap_or("")).unwrap();
            let (msg, sig, ctx) = (f("msg"), f("sig"), f("ctx"));
            let want = t["result"] == "valid";
            assert_eq!(crypto::verify_raw(&pk, &msg, &sig, &ctx), want, "case {} {}", t["tcId"], t["comment"]);
            n += 1;
            if ctx.is_empty() {
                let other = EncodedVerifyingKey::<MlDsa87>::try_from(&pk[..]).ok().is_some_and(|p| {
                    Signature::<MlDsa87>::try_from(&sig[..])
                        .is_ok_and(|s| VerifyingKey::<MlDsa87>::decode(&p).verify(&msg, &s).is_ok())
                });
                assert_eq!(other, want, "second library disagrees on {}", t["tcId"]);
                crossed += 1;
            }
        }
    }
    assert_eq!(n, 241);
    assert!(crossed > 150);
}

#[test]
fn signatures_bind_key_message_and_bytes() {
    let k = KeyPair::derive(&[1; 32], 0);
    assert_eq!(k.public, KeyPair::derive(&[1; 32], 0).public);
    assert_ne!(k.public, KeyPair::derive(&[1; 32], 1).public);
    let m = Hash([9; 32]);
    let s = k.sign(&m).unwrap();
    assert!(crypto::verify(&k.public, &m, &s));
    assert!(!crypto::verify(&k.public, &Hash([8; 32]), &s));
    assert!(!crypto::verify(&KeyPair::derive(&[1; 32], 1).public, &m, &s));
    for i in (0..s.len()).step_by(311) {
        let mut bad = s.clone();
        bad[i] ^= 1;
        assert!(!crypto::verify(&k.public, &m, &bad), "flipped byte {i} accepted");
    }
    assert!(!crypto::verify(&k.public, &m, &s[1..]));
}

/// Wallets from 0.1 stored full key hashes, and 0.2 stored 19 bytes of them. The same keys must keep working.
#[test]
fn old_wallet_is_converted() {
    let dir = std::env::temp_dir().join(format!("yive-old-{}", hex::encode(crypto::random_bytes::<6>())));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wallet.dat");
    let p = Params::mainnet();
    let want = yive::wallet::Wallet::open(path.clone(), &p).unwrap().addresses();
    let mut d: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let seed: [u8; 32] = hex::decode(d["seed"]["Plain"].as_str().unwrap()).unwrap().try_into().unwrap();
    let n = d["programs"].as_array().unwrap().len() as u32;
    let full = |i| hex::encode(crypto::tagged("yive/pubkey", &[&KeyPair::derive(&seed, i).public]).0);
    let now = d["programs"].clone();
    let full: Vec<String> = (0..n).map(full).collect();
    for (format, hex_len) in [(1, 64), (2, 38)] {
        d["programs"] = full.iter().map(|f| &f[..hex_len]).collect::<Vec<_>>().into();
        d["format"] = format.into();
        std::fs::write(&path, d.to_string()).unwrap();
        for _ in 0..2 {
            assert_eq!(yive::wallet::Wallet::open(path.clone(), &p).unwrap().addresses(), want);
        }
        let d: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!((&d["format"], &d["programs"]), (&3.into(), &now));
    }
    // A locked 0.2 wallet cannot be converted and must be left alone.
    d["seed"] = serde_json::json!({ "Encrypted": { "salt": "", "nonce": "", "data": "", "mem_kib": 8, "passes": 1 } });
    std::fs::write(&path, d.to_string()).unwrap();
    assert!(yive::wallet::Wallet::open(path.clone(), &p).err().unwrap().contains("0.2.0"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), d.to_string());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn addresses() {
    // Worked out with a separate Python implementation of BIP 350.
    let mut v: Vec<u8> = (1..28).collect();
    v.push(0xf0);
    assert_eq!(crypto::encode_address("yive", 0, &v), "yive1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergdlu5ke9m");
    let k = KeyPair::derive(&[3; 32], 0).program();
    let a = crypto::encode_address("yive", 0, &k);
    assert_eq!(a.len(), 56);
    // Addresses from the test versions 0.1 and 0.2 are refused, not misread.
    assert!(crypto::decode_address("yive", &crypto::encode_address("yive", 0, &[5; 32])).is_err());
    let v02 = "yive1qqypqxpq9qcrsszg2pvxq6rs0zqg39l5tye7g";
    assert_eq!(crypto::decode_address("yive", v02), Err("This address has the wrong length.".into()));
    for i in 0..200 {
        let p = KeyPair::derive(&[4; 32], i).program();
        let a = crypto::encode_address("yive", 0, &p);
        assert_eq!((a.len(), crypto::decode_address("yive", &a)), (56, Ok((0, p.to_vec()))));
    }
    assert!(a.starts_with("yive1"));
    assert_eq!(crypto::decode_address("yive", &a), Ok((0, k.to_vec())));
    assert_eq!(crypto::decode_address("yive", &a.to_uppercase()), Ok((0, k.to_vec())));
    assert!(crypto::decode_address("tyive", &a).is_err());
    assert!(crypto::decode_address("yive", &crypto::encode_address("yive", 1, &k)).is_err());
    let b: Vec<char> = a.chars().collect();
    for i in 5..b.len() {
        let mut c = b.clone();
        c[i] = if c[i] == 'q' { 'p' } else { 'q' };
        assert!(crypto::decode_address("yive", &c.iter().collect::<String>()).is_err());
    }
}

// ---- money and difficulty ------------------------------------------------------

#[test]
fn supply_is_ten_million() {
    let p = Params::mainnet();
    let total = p.issued(u32::MAX);
    assert!(total <= MAX_MONEY);
    assert!(MAX_MONEY - total < COIN, "short by {}", format_amount(MAX_MONEY - total));
    println!("total ever mineable: {}", format_amount(total));
    assert_eq!(p.subsidy(0), 0);
    assert_eq!(p.subsidy(1), INITIAL_SUBSIDY);
    assert_eq!(p.subsidy(200_000), INITIAL_SUBSIDY);
    assert_eq!(p.subsidy(200_001), INITIAL_SUBSIDY / 2);
    assert_eq!(p.subsidy(u32::MAX), 0);
    assert_eq!(p.issued(200_001), 200_000 * INITIAL_SUBSIDY + INITIAL_SUBSIDY / 2);
}

/// Changing any genesis or encoding rule would silently start a different network.
#[test]
fn genesis_is_frozen() {
    let p = Params::mainnet();
    assert_eq!(p.genesis_hash.to_string(), include_str!("vectors/genesis.txt").trim());
    assert_eq!(p.genesis.txs[0].outputs[0].value, 0);
}

/// An empty chain from a test version is replaced, and the wallet follows.
#[test]
fn empty_old_chain_is_replaced() {
    let dir = std::env::temp_dir().join(format!("yive-empty-{}", hex::encode(crypto::random_bytes::<6>())));
    std::fs::create_dir_all(&dir).unwrap();
    let p = Params::regtest();
    let mut old = p.clone();
    old.genesis.header.time -= 1;
    old.genesis_hash = old.genesis.header.hash();
    let mut w = yive::wallet::Wallet::open(dir.join("wallet.dat"), &p).unwrap();
    w.sync(&Chain::open(old, &dir.join("chain.db")).unwrap(), 10).unwrap();
    for _ in 0..2 {
        let c = Chain::open(p.clone(), &dir.join("chain.db")).unwrap();
        assert_eq!((c.height(), c.tip()), (0, p.genesis_hash));
        w.sync(&c, 10).unwrap();
        assert_eq!(w.scanned_height(), Some(0));
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn compact_targets() {
    for bits in [0x1e3f_ffff, 0x2001_ffff, 0x207f_ffff, 0x0312_3456, 0x1d00_ffff] {
        assert_eq!(pow::bits_from_target(pow::target_from_bits(bits).unwrap()), bits);
    }
    for bad in [0, 0x0180_0000, 0x1d80_0001, 0x2100_ffff, 0xff12_3456, 0x1d00_0000, 0x1e00_00ff] {
        assert!(pow::target_from_bits(bad).is_none(), "{bad:08x}");
    }
}

#[test]
fn difficulty_follows_asert() {
    let p = Params::mainnet();
    let f = |height: u32, elapsed: i64| {
        let t = 2_000_000_000u64;
        let b = pow::next_bits(&p, &Parent { height, time: (t as i64 + elapsed) as u64, anchor_time: t });
        pow::difficulty(&p, b)
    };
    let near = |a: f64, b: f64| assert!((a / b - 1.0).abs() < 0.001, "{a} vs {b}");
    assert_eq!(pow::next_bits(&p, &Parent { height: 0, time: 5, anchor_time: 9 }), p.start_bits);
    near(f(1, 0), 1.0);
    near(f(1001, 600_000), 1.0); // on schedule
    near(f(145, 0), 2.0); // a day ahead
    near(f(145, 2 * 86_400), 0.5); // a day behind
    for (h, e) in [(500, 100_000), (5000, 2_900_000), (3000, 1_700_000), (1500, 950_000)] {
        near(f(h, e), 2f64.powf((600.0 * (h as f64 - 1.0) - e as f64) / 86_400.0));
    }
    // Extremes clamp and never panic.
    let parent = |height, time| Parent { height, time, anchor_time: 1 };
    assert_eq!(pow::next_bits(&p, &parent(1, u64::MAX)), pow::bits_from_target(p.pow_limit));
    assert!(pow::target_from_bits(pow::next_bits(&p, &parent(u32::MAX, 1))).is_some());
}

/// 1000 times more miners joining at once must not mint a burst of coins.
#[test]
fn hashrate_shock() {
    let p = Params::mainnet();
    let (t0, mut time) = (2_000_000_000f64, 2_000_000_000f64);
    let mut fast_blocks = 0;
    for h in 1..20_000u32 {
        let b = pow::next_bits(&p, &Parent { height: h, time: time as u64, anchor_time: t0 as u64 });
        let rate = if h < 2_000 { 500.0 } else { 500_000.0 };
        let dt = pow::work_from_bits(b).low_u128() as f64 / rate;
        fast_blocks += (dt < 60.0) as u32;
        time += dt;
        if h > 5_000 {
            assert!((dt - 600.0).abs() < 60.0, "block {h} took {dt}");
        }
    }
    assert!(fast_blocks < 1200, "{fast_blocks}");
}

// ---- encoding ------------------------------------------------------------------

#[test]
fn encoding_is_canonical() {
    let g = Params::mainnet().genesis;
    let e = g.encode();
    assert_eq!(Block::decode(&e).unwrap(), g);
    assert_eq!(g.header.encode().len(), HEADER_LEN);
    assert!(Block::decode(&[&e[..], &[0]].concat()).is_err());
    for n in 0..e.len() {
        assert!(Block::decode(&e[..n]).is_err());
    }
    for bad in [&[253u8, 1, 0][..], &[254, 1, 0, 0, 0], &[255, 1, 0, 0, 0, 0, 0, 0, 0]] {
        assert!(Reader::new(bad).size().is_err());
    }
    // Garbage must never panic or allocate wildly.
    for _ in 0..20_000 {
        let r: [u8; 64] = crypto::random_bytes();
        let _ = Block::decode(&[&e[..88], &r].concat());
        let _ = Tx::decode(&r);
    }
}

#[test]
fn amounts() {
    for (s, v) in [("1", COIN), ("0.00000001", 1), (".5", COIN / 2), ("10,000,000", MAX_MONEY), ("1.10", 110_000_000)] {
        assert_eq!(parse_amount(s), Ok(v));
    }
    for s in ["", ".", "-1", "1e3", "0.000000001", "10000000.00000001", "1.2.3", "99999999999999999999"] {
        assert!(parse_amount(s).is_err(), "{s}");
    }
    assert_eq!(format_amount(123_456_789_000_000), "1,234,567.89");
}

// ---- chain rules ---------------------------------------------------------------

#[test]
fn spending_and_attacks() {
    let (mut c, k, b, _d) = funded("attacks");
    let p = c.params.clone();
    assert_supply(&c);
    let coin = coinbase_coin(&b[0]);
    let fee = 20_000;
    let good = spend(&p, &k, &[coin.clone()], vec![out(&k, coin.1.value - fee)]);

    // Every attack is tried in the memory pool and inside a mined block.
    let mut cases: Vec<(&str, Tx, &str)> = vec![];
    cases.push(("inflate", spend(&p, &k, &[coin.clone()], vec![out(&k, coin.1.value + 1)]), "more than its inputs"));
    cases.push(("overflow", spend(&p, &k, &[coin.clone()], vec![out(&k, u64::MAX), out(&k, 2)]), "out of range"));
    cases.push(("over cap", spend(&p, &k, &[coin.clone()], vec![out(&k, MAX_MONEY), out(&k, 1)]), "out of range"));
    cases.push(("same coin twice", spend(&p, &k, &[coin.clone(), coin.clone()], vec![out(&k, coin.1.value)]), "duplicate"));
    let mut t = good.clone();
    t.witness[0].sig[100] ^= 1;
    cases.push(("broken signature", t, "bad signature"));
    let mut t = good.clone();
    t.outputs[0].program = vec![0; 28];
    cases.push(("redirected output", t, "bad signature"));
    let thief = KeyPair::from_xi(&[8; 32]);
    cases.push(("wrong key", spend(&p, &thief, &[coin.clone()], vec![out(&thief, coin.1.value - fee)]), "does not match"));
    let mut other_net = p.clone();
    other_net.genesis_hash = Hash([1; 32]);
    cases.push(("replay from another network", spend(&other_net, &k, &[coin.clone()], vec![out(&k, coin.1.value - fee)]), "bad signature"));
    let lie = (coin.0, TxOut { value: coin.1.value * 2, ..coin.1.clone() });
    cases.push(("lying about input value", spend(&p, &k, &[lie], vec![out(&k, coin.1.value - fee)]), "bad signature"));
    let mut t = good.clone();
    t.witness.clear();
    cases.push(("no witness", t, "malformed"));
    for (name, tx, why) in cases {
        println!("{name}");
        assert_invalid(c.add_tx(tx.clone()), why);
        let tip = c.tip();
        let mut blk = c.template(&k.program());
        blk.txs.push(tx);
        solve(&p, &mut blk);
        assert!(matches!(submit(&mut c, &blk), Err(Reject::Invalid(_))));
        assert_eq!(c.tip(), tip, "{name} moved the tip");
        assert_supply(&c);
    }

    // Block level attacks.
    type Mutate = fn(&mut Block);
    let bad: Vec<(&str, Mutate)> = vec![
        ("greedy coinbase", |b| b.txs[0].outputs[0].value += 1),
        ("wrong height", |b| b.txs[0].lock_time += 1),
        ("two coinbases", |b| b.txs.push(b.txs[0].clone())),
        ("no coinbase", |b| b.txs.clear()),
        ("huge coinbase data", |b| b.txs[0].witness[0].sig = vec![0; 101]),
        ("bad program length", |b| b.txs[0].outputs[0].program = vec![0; 32]),
        ("stray program bits", |b| b.txs[0].outputs[0].program[27] |= 1),
    ];
    for (name, f) in bad {
        let tip = c.tip();
        let mut blk = c.template(&k.program());
        f(&mut blk);
        solve(&p, &mut blk);
        assert!(matches!(submit(&mut c, &blk), Err(Reject::Invalid(_))), "{name} accepted");
        assert_eq!(c.tip(), tip);
    }
    // Headers.
    let mut blk = c.template(&k.program());
    blk.header.time = c.mtp(&c.tip());
    solve(&p, &mut blk);
    assert_invalid(submit(&mut c, &blk), "too early");
    blk.header.time = yive::now() + MAX_FUTURE_SECS + 100;
    assert!(matches!(submit(&mut c, &blk), Err(Reject::Soft(_))));
    blk.header.bits = 0x2000_ffff;
    assert_invalid(submit(&mut c, &blk), "wrong difficulty");
    // Altering a block in transit must not poison the honest version.
    let mut blk = c.template(&k.program());
    solve(&p, &mut blk);
    let mut altered = blk.clone();
    altered.txs[0].witness[0].sig.push(0);
    assert_invalid(submit(&mut c, &altered), "merkle");
    assert!(c.add_block(&blk).unwrap());

    // Policy and the honest path.
    let cheap = spend(&p, &k, &[coin.clone()], vec![out(&k, coin.1.value - 10)]);
    assert!(matches!(c.add_tx(cheap), Err(Reject::Soft(s)) if s.contains("fee")));
    let young = coinbase_coin(&b[50]);
    assert!(matches!(c.add_tx(spend(&p, &k, &[young.clone()], vec![out(&k, young.1.value - fee)])), Err(Reject::Soft(s)) if s.contains("unlocks at block")));
    let id = c.add_tx(good.clone()).unwrap();
    let double = spend(&p, &k, &[coin.clone()], vec![out(&k, coin.1.value - 2 * fee)]);
    assert!(matches!(c.add_tx(double.clone()), Err(Reject::Soft(_))));
    // A child of an unconfirmed transaction, mined in the same block.
    let child = spend(&p, &k, &[(OutPoint { txid: id, vout: 0 }, good.outputs[0].clone())], vec![out(&thief, good.outputs[0].value - fee)]);
    c.add_tx(child.clone()).unwrap();
    let blk = mine(&mut c, &k);
    assert_eq!(blk.txs.len(), 3);
    assert_eq!(blk.txs[0].outputs[0].value, p.subsidy(c.height()) + 2 * fee);
    assert!(c.mempool.txs.is_empty() && c.mempool.spent.is_empty() && c.mempool.bytes == 0);
    assert_eq!(c.add_tx(double), Err(Reject::MissingInputs));
    assert_supply(&c);
    // Spending the same coin again in a later block.
    let mut blk = c.template(&k.program());
    blk.txs.push(good);
    solve(&p, &mut blk);
    assert!(matches!(submit(&mut c, &blk), Err(Reject::Invalid(_))));
    assert_supply(&c);
}

#[test]
fn reorganisation_and_restart() {
    let (mut a, k, blocks, da) = funded("reorg-a");
    let p = a.params.clone();
    let db = tmp("reorg-b");
    let mut b = Chain::open(p.clone(), &db.join("chain.db")).unwrap();
    for x in &blocks {
        submit(&mut b, x).unwrap();
    }
    assert_eq!(a.tip(), b.tip());
    // A confirms a payment and its child in one block. B never hears of them.
    let coin = coinbase_coin(&blocks[0]);
    let tx = spend(&p, &k, &[coin.clone()], vec![out(&k, coin.1.value - 20_000)]);
    let id = a.add_tx(tx.clone()).unwrap();
    let child = spend(&p, &k, &[(OutPoint { txid: id, vout: 0 }, tx.outputs[0].clone())], vec![out(&k, coin.1.value - 40_000)]);
    let child_id = a.add_tx(child).unwrap();
    mine(&mut a, &k);
    let a_tip = a.tip();
    let kb = KeyPair::from_xi(&[9; 32]);
    let side: Vec<Block> = (0..3).map(|_| mine(&mut b, &kb)).collect();

    // Equal work does not displace the first seen block.
    submit(&mut a, &side[0]).unwrap();
    assert_eq!(a.tip(), a_tip);
    // Blocks arriving out of order connect once the gap is filled.
    a.add_headers(&[side[1].header, side[2].header]).unwrap();
    a.add_block(&side[2]).unwrap();
    assert_eq!(a.tip(), a_tip);
    assert!(a.add_block(&side[1]).unwrap());
    assert_eq!(a.tip(), b.tip());
    assert_supply(&a);
    // The payments went back to the pool and can be mined again.
    assert!(a.mempool.txs.contains_key(&id) && a.mempool.txs.contains_key(&child_id));
    let redo = mine(&mut a, &k);
    assert_eq!(redo.txs.len(), 3);
    assert_supply(&a);

    // A longer branch containing an invalid block is refused as a whole.
    let tip = a.tip();
    let good = mine(&mut b, &kb);
    let mut evil = b.template(&kb.program());
    evil.txs[0].outputs[0].value += 5;
    solve(&p, &mut evil);
    let mut top = evil.clone();
    top.header.prev = evil.header.hash();
    top.header.time += 1;
    top.txs[0].lock_time += 1;
    top.txs[0].outputs[0].value -= 5;
    solve(&p, &mut top);
    a.add_headers(&[good.header, evil.header, top.header]).unwrap();
    let _ = a.add_block(&good);
    let _ = a.add_block(&top);
    let _ = a.add_block(&evil);
    assert_eq!(a.tip(), tip);
    assert!(a.is_invalid(&evil.header.hash()) && a.is_invalid(&top.header.hash()));
    assert!(a.is_synced());
    assert_supply(&a);

    // Everything survives a restart, with no clean shutdown.
    let (h, stats) = (a.height(), a.coin_stats().unwrap());
    drop(a);
    let mut a = Chain::open(p.clone(), &da.join("chain.db")).unwrap();
    assert_eq!((a.tip(), a.height(), a.coin_stats().unwrap()), (tip, h, stats));
    assert!(a.is_invalid(&top.header.hash()));
    assert!(Chain::open(p, &da.join("chain.db")).err().unwrap().contains("already using this data folder"));
    mine(&mut a, &k);
    assert_supply(&a);
}

#[test]
fn halving_reaches_the_coinbase() {
    let d = tmp("halving");
    let mut c = Chain::open(Params::regtest(), &d.join("chain.db")).unwrap();
    let k = KeyPair::from_xi(&[3; 32]);
    for _ in 0..301 {
        mine(&mut c, &k);
    }
    let reward = |h| c.read_block(&c.hash_at(h).unwrap()).unwrap().unwrap().txs[0].outputs[0].value;
    assert_eq!((reward(150), reward(151), reward(301)), (INITIAL_SUBSIDY, INITIAL_SUBSIDY / 2, INITIAL_SUBSIDY / 4));
    assert_supply(&c);
}

/// The upgrade path: miners signal, the rule locks in, then activates.
#[test]
fn soft_fork_activation() {
    let d = tmp("softfork");
    let mut c = Chain::open(Params::regtest(), &d.join("chain.db")).unwrap();
    let k = KeyPair::from_xi(&[3; 32]);
    let dep = c.params.deployments[0].clone();
    let mut seen = vec![];
    for _ in 0..65 {
        mine(&mut c, &k);
        let s = c.deployment_state(&dep, c.tip());
        if seen.last().map(|x: &(u32, State)| x.1) != Some(s) {
            seen.push((c.height(), s));
        }
    }
    assert_eq!(seen, [(1, State::Defined), (19, State::Started), (39, State::LockedIn), (59, State::Active)]);
    assert!(c.deployment_active("testdummy", c.tip()));
    assert!(!c.unknown_rules);
    // A future upgrade this version does not know about raises a warning.
    for _ in 0..55 {
        let mut b = c.template(&k.program());
        b.header.version |= 1 << 5;
        solve(&c.params.clone(), &mut b);
        submit(&mut c, &b).unwrap();
    }
    assert!(c.unknown_rules);
}

/// New output types can be introduced later without splitting the network.
#[test]
fn future_output_versions() {
    let (mut c, k, b, _d) = funded("future");
    let p = c.params.clone();
    let coin = coinbase_coin(&b[0]);
    let future = TxOut { value: coin.1.value - 20_000, version: 1, program: vec![4; 48] };
    let id = c.add_tx(spend(&p, &k, &[coin], vec![future.clone()])).unwrap();
    mine(&mut c, &k);
    let mut s = spend(&p, &k, &[(OutPoint { txid: id, vout: 0 }, future.clone())], vec![out(&k, future.value - 100_000)]);
    s.witness[0] = Witness { pubkey: vec![1; 5000], sig: vec![2; 9000] };
    // Old nodes will not relay it but do accept it in a block.
    assert!(matches!(c.add_tx(s.clone()), Err(Reject::Soft(_))));
    let mut blk = c.template(&k.program());
    blk.txs.push(s);
    solve(&p, &mut blk);
    assert!(submit(&mut c, &blk).unwrap());
}

// ---- reversing payments ----------------------------------------------------------

fn twins(name: &str, common: usize) -> (Chain, Chain, KeyPair, KeyPair) {
    let p = Params::regtest();
    let mut a = Chain::open(p.clone(), &tmp(name).join("chain.db")).unwrap();
    let mut b = Chain::open(p, &tmp(name).join("chain.db")).unwrap();
    let (ka, kb) = (KeyPair::from_xi(&[7; 32]), KeyPair::from_xi(&[9; 32]));
    for _ in 0..common {
        let x = mine(&mut a, &ka);
        submit(&mut b, &x).unwrap();
    }
    (a, b, ka, kb)
}

/// Out-mining the network slightly must not undo payments that have settled.
#[test]
fn settled_payments_resist_reversal() {
    let (mut a, mut b, ka, kb) = twins("reverse", 5);
    (0..6).for_each(|_| drop(mine(&mut a, &ka)));
    let honest = a.tip();
    // The attacker needs more than double the work of six blocks, so over twelve.
    for n in 1..=12 {
        let x = mine(&mut b, &kb);
        let _ = submit(&mut a, &x);
        assert_eq!(a.tip(), honest, "{n} secret blocks reversed 6 confirmations");
        assert!(a.is_synced(), "a refused branch must not stop mining or payments");
        assert_eq!(a.is_contested(), n > 6);
    }
    // Honest blocks keep being accepted while the rival is ahead.
    mine(&mut a, &ka);
    assert_eq!(a.height(), 12);
    assert_supply(&a);
    // A clear majority still wins, so a real network split can heal.
    for _ in 0..3 {
        let x = mine(&mut b, &kb);
        let _ = submit(&mut a, &x);
    }
    assert_eq!(a.tip(), b.tip());
    assert!(!a.is_contested());
    assert_supply(&a);
}

#[test]
fn deep_blocks_are_final() {
    let (mut a, mut b, ka, kb) = twins("final", 5);
    (0..100).for_each(|_| drop(mine(&mut a, &ka)));
    let honest = a.tip();
    for _ in 0..350 {
        let x = mine(&mut b, &kb);
        assert!(matches!(submit(&mut a, &x), Err(Reject::Soft(_)) | Err(Reject::Orphan)));
    }
    assert_eq!(a.tip(), honest);
    assert!(a.is_synced());
}

/// Finality must not trap a new node on a false chain it happens to see first.
#[test]
fn old_blocks_seen_first_are_not_final() {
    let mut p = Params::regtest();
    p.genesis.header.time -= 30 * 86_400;
    p.genesis_hash = p.genesis.header.hash();
    let start = p.genesis.header.time;
    let make = |n: u64, k: &KeyPair| -> Vec<Block> {
        let mut c = Chain::open(p.clone(), &tmp("old").join("chain.db")).unwrap();
        (1..=n)
            .map(|i| {
                let mut b = c.template(&k.program());
                b.header.time = start + i * 600;
                solve(&p, &mut b);
                submit(&mut c, &b).unwrap();
                b
            })
            .collect()
    };
    let (fake, real) = (make(150, &KeyPair::from_xi(&[9; 32])), make(160, &KeyPair::from_xi(&[7; 32])));
    let mut c = Chain::open(p.clone(), &tmp("new").join("chain.db")).unwrap();
    fake.iter().chain(&real).for_each(|b| drop(submit(&mut c, b)));
    assert_eq!(c.tip(), real[159].header.hash());
}

/// Random forks and payments: afterwards the coin set must equal a clean replay.
#[test]
fn random_forks_match_a_clean_replay() {
    let p = Params::regtest();
    let k = KeyPair::from_xi(&[7; 32]);
    let dirs: Vec<PathBuf> = (0..3).map(|_| tmp("fuzz")).collect();
    let mut nodes: Vec<Chain> = dirs.iter().map(|d| Chain::open(p.clone(), &d.join("chain.db")).unwrap()).collect();
    let mut coins: Vec<(OutPoint, TxOut)> = vec![];
    let mut all: Vec<Block> = vec![];
    let rnd = |n: usize| u32::from_le_bytes(crypto::random_bytes()) as usize % n;
    for step in 0..420 {
        let i = if step < 110 { 0 } else { rnd(3) };
        if step > 105 && !coins.is_empty() {
            for _ in 0..rnd(3) {
                // Often tries to spend the same coin on different branches.
                let (op, o): (OutPoint, TxOut) = coins[rnd(coins.len())].clone();
                let tx = spend(&p, &k, &[(op, o.clone())], vec![out(&k, o.value / 2), out(&k, o.value / 2 - 20_000 - rnd(1000) as u64)]);
                let _ = nodes[i].add_tx(tx);
            }
        }
        let b = mine(&mut nodes[i], &k);
        for t in &b.txs {
            coins.extend(t.outputs.iter().enumerate().map(|(v, o)| (OutPoint { txid: t.txid(), vout: v as u32 }, o.clone())));
        }
        all.push(b);
        if step < 110 || rnd(3) == 0 {
            for c in nodes.iter_mut() {
                all.iter().for_each(|b| drop(submit(c, b)));
                assert_supply(c);
            }
        }
    }
    for (c, d) in nodes.into_iter().zip(dirs) {
        let blocks: Vec<Block> = (1..=c.height()).map(|h| c.read_block(&c.hash_at(h).unwrap()).unwrap().unwrap()).collect();
        let mut clean = Chain::open(p.clone(), &tmp("replay").join("chain.db")).unwrap();
        blocks.iter().for_each(|b| assert!(submit(&mut clean, b).unwrap()));
        let set = |c: &Chain| coins.iter().map(|x| c.coin(&x.0).unwrap()).collect::<Vec<_>>();
        assert_eq!(clean.tip(), c.tip());
        assert!(set(&clean) == set(&c), "coin sets differ");
        assert_eq!(clean.coin_stats().unwrap(), c.coin_stats().unwrap());
        let before = c.tip();
        drop(c);
        assert_eq!(Chain::open(p.clone(), &d.join("chain.db")).unwrap().tip(), before);
    }
}

#[test]
fn block_pace() {
    use yive::chain::block_pace;
    // Too few blocks, or a burst of blocks: no estimate.
    assert_eq!(block_pace(&[0, 60, 120], 200), None);
    assert_eq!(block_pace(&[0, 1, 2, 3, 4, 5, 6], 7), None);
    // A block every 4 minutes.
    let times: Vec<u64> = (0..37).map(|i| i * 240).collect();
    assert_eq!(block_pace(&times, 36 * 240), Some(240.0));
    // Blocks stop: the wait since the last one slows the pace.
    assert_eq!(block_pace(&times, 72 * 240), Some(480.0));
}

/// Branches that start before a known checkpoint are refused before any proof of
/// work is checked, so cheap fake history cannot pile up.
#[test]
fn no_branches_before_a_checkpoint() {
    let (mut a, mut b, ka, kb) = twins("checkpoint", 2);
    (0..3).for_each(|_| drop(mine(&mut a, &ka)));
    let cp = a.hash_at(4).unwrap().to_string();
    a.params.checkpoints = Box::leak(Box::new([(4, &*Box::leak(cp.into_boxed_str()))]));
    let x = mine(&mut b, &kb);
    assert!(matches!(a.check_headers(&[x.header]), Err(Reject::Soft(s)) if s.contains("checkpoint")));
    // Building on top of the checkpoint is fine.
    mine(&mut a, &ka);
    assert_eq!(a.height(), 6);
}
