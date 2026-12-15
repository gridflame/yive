//! JSON-RPC over HTTP on localhost, in the style of bitcoind. Every request must
//! carry the random password in `<datadir>/.cookie`, so only programs that can
//! read the user's files can use it.
use crate::node::Node;
use crate::params::*;
use crate::types::*;
use crate::{crypto, pow, ser::Codec};
use serde_json::{json, Value};
use std::sync::Arc;

pub const HELP: &str = "\
getinfo                              overview of this node
getblockcount                        height of the best chain
getblockhash <height>
getblock <hash>
gettransaction <txid>                a wallet or memory pool transaction
gettxoutsetinfo                      count and total of all unspent coins
getmininginfo
getpeerinfo
getdeploymentinfo                    state of network upgrades
getbalance
getnewaddress [label]
listaddresses
validateaddress <address>
listtransactions [count]
sendtoaddress <address> <amount> [note] [passphrase]
sendrawtransaction <hex>
setgenerate <true|false> [threads]   turn mining on or off
encryptwallet <new passphrase> [old passphrase]
dumpphrase [passphrase]              show the 24-word recovery phrase
restorewallet <24 words>             replace the wallet (the old file is kept)
backupwallet <file>
addnode <host[:port]>
generate <count>                     mine instantly (regtest only)
stop";

pub fn start(node: &Arc<Node>) -> Result<(), String> {
    let addr = format!("127.0.0.1:{}", node.params.rpc_port);
    let server = tiny_http::Server::http(&addr).map_err(|e| format!("Cannot open RPC port {addr}: {e}"))?;
    let cookie = hex::encode(crypto::random_bytes::<32>());
    let path = node.datadir.join(".cookie");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::io::Write::write_all(&mut o.open(&path).map_err(|e| e.to_string())?, cookie.as_bytes())
        .map_err(|e| e.to_string())?;
    let node = node.clone();
    std::thread::spawn(move || {
        while !node.stopping() {
            let Ok(Some(mut req)) = server.recv_timeout(std::time::Duration::from_millis(250)) else { continue };
            let want = format!("Bearer {cookie}");
            let ok = req.headers().iter().any(|h| {
                h.field.equiv("Authorization") && crypto::sha256d(h.value.as_bytes()) == crypto::sha256d(want.as_bytes())
            });
            let (code, body) = if !ok {
                (401, json!({"error": "unauthorized"}))
            } else {
                let mut text = String::new();
                let read = std::io::Read::take(req.as_reader(), 10_000_000);
                let parsed = std::io::Read::read_to_string(&mut { read }, &mut text)
                    .map_err(|e| e.to_string())
                    .and_then(|_| serde_json::from_str::<Value>(&text).map_err(|e| e.to_string()));
                let result = parsed.and_then(|v| {
                    let params: Vec<String> = match &v["params"] {
                        Value::Array(a) => {
                            a.iter().map(|x| x.as_str().map_or_else(|| x.to_string(), Into::into)).collect()
                        }
                        _ => vec![],
                    };
                    call(&node, v["method"].as_str().unwrap_or(""), &params)
                });
                match result {
                    Ok(r) => (200, json!({"result": r, "error": null})),
                    Err(e) => (200, json!({"result": null, "error": e})),
                }
            };
            let json = tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap();
            let _ = req.respond(tiny_http::Response::from_string(body.to_string()).with_status_code(code).with_header(json));
        }
    });
    Ok(())
}

fn amount(v: u64) -> String {
    format_amount(v).replace(',', "")
}

pub fn call(node: &Arc<Node>, method: &str, p: &[String]) -> Result<Value, String> {
    let arg = |i: usize, name: &str| p.get(i).map(|s| s.as_str()).ok_or(format!("missing <{name}>"));
    let opt = |i: usize| p.get(i).map(|s| s.as_str()).filter(|s| !s.is_empty());
    Ok(match method {
        "help" => json!(HELP),
        "getinfo" => {
            let b = node.balance();
            let c = node.chain.lock();
            json!({
                "version": crate::VERSION,
                "network": node.params.name,
                "blocks": c.height(),
                "headers": c.best_header_height(),
                "bestblockhash": c.tip().to_string(),
                "synced": c.is_synced(),
                "connections": node.net.ready_count(),
                "difficulty": pow::difficulty(&node.params, c.next_bits()),
                "issued": amount(node.params.issued(c.height())),
                "balance": amount(b.available),
                "pending": amount(b.pending),
                "immature": amount(b.immature),
                "mining": node.miner.status(),
                "contested": c.is_contested(),
                "upgrade_needed": c.unknown_rules,
                "error": *node.error.lock(),
            })
        }
        "getblockcount" => json!(node.chain.lock().height()),
        "getblockhash" => {
            let h = arg(0, "height")?.parse().map_err(|_| "height must be a number")?;
            json!(node.chain.lock().hash_at(h).ok_or("no block at that height")?.to_string())
        }
        "getblock" => {
            let h = Hash::from_hex(arg(0, "hash")?).ok_or("not a block hash")?;
            let c = node.chain.lock();
            let b = c.read_block(&h).map_err(|e| e.to_string())?.ok_or("block not found")?;
            let height = c.entry(&h).unwrap().height;
            json!({
                "hash": h.to_string(), "height": height, "active": c.is_active(&h),
                "version": b.header.version, "previous": b.header.prev.to_string(),
                "merkleroot": b.header.merkle.to_string(), "time": b.header.time,
                "bits": format!("{:08x}", b.header.bits), "nonce": b.header.nonce,
                "size": b.encode().len(), "tx": b.txs.iter().map(|t| tx_json(node, t)).collect::<Vec<_>>(),
            })
        }
        "gettransaction" => {
            let id = arg(0, "txid")?;
            let h = Hash::from_hex(id).ok_or("not a transaction id")?;
            let tip = {
                let c = node.chain.lock();
                if let Some(e) = c.mempool.txs.get(&h) {
                    return Ok(json!({"confirmations": 0, "fee": amount(e.fee), "size": e.size, "tx": tx_json(node, &e.tx)}));
                }
                c.height()
            };
            let hist = node.wallet.lock().history(tip);
            json!(hist.into_iter().find(|t| t.txid == id).ok_or("transaction not found")?)
        }
        "gettxoutsetinfo" => {
            let c = node.chain.lock();
            let (n, total) = c.coin_stats().map_err(|e| e.to_string())?;
            json!({"height": c.height(), "coins": n, "total": amount(total), "limit": amount(node.params.issued(c.height()))})
        }
        "getmininginfo" => {
            let c = node.chain.lock();
            json!({
                "status": node.miner.status(), "threads": node.miner.threads(), "hashrate": node.miner.rate(),
                "networkhashrate": c.network_hashrate(120), "difficulty": pow::difficulty(&node.params, c.next_bits()),
                "reward": amount(node.params.subsidy(c.height() + 1)), "pooledtx": c.mempool.txs.len(),
            })
        }
        "getpeerinfo" => json!(node.net.peer_info()),
        "getdeploymentinfo" => {
            let c = node.chain.lock();
            let d = node.params.deployments.iter();
            json!(d.map(|d| (d.name, format!("{:?}", c.deployment_state(d, c.tip())))).collect::<std::collections::BTreeMap<_, _>>())
        }
        "getbalance" => json!(amount(node.balance().available)),
        "getnewaddress" => json!(node.wallet.lock().new_address(opt(0).unwrap_or(""))?),
        "listaddresses" => json!(node.wallet.lock().addresses()),
        "validateaddress" => match crypto::decode_address(node.params.hrp, arg(0, "address")?) {
            Ok(_) => json!({"valid": true}),
            Err(e) => json!({"valid": false, "reason": e}),
        },
        "listtransactions" => {
            let n = opt(0).map_or(Ok(10), |s| s.parse()).map_err(|_| "count must be a number")?;
            let tip = node.chain.lock().height();
            json!(node.wallet.lock().history(tip).into_iter().take(n).collect::<Vec<_>>())
        }
        "sendtoaddress" => {
            let v = parse_amount(arg(1, "amount")?)?;
            let p = node.prepare(arg(0, "address")?, v, opt(2).unwrap_or(""), opt(3))?;
            json!(node.send(&p)?.to_string())
        }
        "sendrawtransaction" => {
            let raw = hex::decode(arg(0, "hex")?).map_err(|_| "not hexadecimal")?;
            let tx = Tx::decode(&raw).map_err(|e| e.to_string())?;
            json!(node.accept_tx(tx).map_err(|e| e.to_string())?.to_string())
        }
        "setgenerate" => {
            if let Some(n) = opt(1) {
                node.miner.set_threads(n.parse().map_err(|_| "threads must be a number")?);
            }
            node.miner.set_enabled(arg(0, "true|false")? == "true");
            json!(node.miner.enabled())
        }
        "encryptwallet" => {
            node.wallet.lock().encrypt(opt(1), arg(0, "new passphrase")?)?;
            json!("Wallet encrypted. If you forget the passphrase, only the 24-word recovery phrase can bring it back.")
        }
        "dumpphrase" => json!(node.wallet.lock().recovery_phrase(opt(0))?.as_str()),
        "restorewallet" => {
            let old = node.wallet.lock().restore(&p.join(" "), &node.params)?;
            json!(format!("Wallet restored. The previous wallet was saved as {}", old.display()))
        }
        "backupwallet" => {
            node.wallet.lock().backup_to(std::path::Path::new(arg(0, "file")?))?;
            json!("ok")
        }
        "addnode" => {
            node.net.add_node(arg(0, "host")?);
            json!("ok")
        }
        "generate" => {
            if !node.params.is_regtest() {
                return Err("generate only works with -regtest. Use setgenerate true.".into());
            }
            let n = arg(0, "count")?.parse().map_err(|_| "count must be a number")?;
            json!(crate::miner::generate(node, n)?.iter().map(|h| h.to_string()).collect::<Vec<_>>())
        }
        "stop" => {
            node.request_stop();
            json!("Yive is stopping")
        }
        _ => return Err(format!("Unknown command '{method}'. Try help.")),
    })
}

fn tx_json(node: &Node, t: &Tx) -> Value {
    json!({
        "txid": t.txid().to_string(),
        "coinbase": t.is_coinbase(),
        "inputs": t.inputs.iter().map(|i| json!({"txid": i.prev.txid.to_string(), "vout": i.prev.vout})).collect::<Vec<_>>(),
        "outputs": t.outputs.iter().map(|o| json!({
            "value": amount(o.value),
            "address": crypto::encode_address(node.params.hrp, o.version, &o.program),
        })).collect::<Vec<_>>(),
    })
}

/// Send one command to a running node.
pub fn client(params: &Params, datadir: &std::path::Path, args: &[String]) -> Result<Value, String> {
    use std::io::{Read, Write};
    let cookie = std::fs::read_to_string(datadir.join(".cookie")).map_err(|_| "Yive does not seem to be running.")?;
    let body = json!({"method": args[0], "params": &args[1..]}).to_string();
    let mut s = std::net::TcpStream::connect(("127.0.0.1", params.rpc_port)).map_err(|_| "Yive does not seem to be running.")?;
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(|e| e.to_string())?;
    let mut text = String::new();
    s.read_to_string(&mut text).map_err(|e| e.to_string())?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or("bad reply from Yive")?;
    // Large replies may arrive in chunks.
    let body = if head.to_lowercase().contains("transfer-encoding: chunked") { dechunk(body) } else { body.to_string() };
    let v: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    match &v["error"] {
        Value::Null => Ok(v["result"].clone()),
        e => Err(e.as_str().map_or_else(|| e.to_string(), Into::into)),
    }
}
fn dechunk(mut s: &str) -> String {
    let mut out = String::new();
    while let Some((n, rest)) = s.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(n.trim(), 16) else { break };
        let Some(part) = rest.get(..n) else { break };
        if n == 0 {
            break;
        }
        out.push_str(part);
        s = rest.get(n + 2..).unwrap_or("");
    }
    out
}
