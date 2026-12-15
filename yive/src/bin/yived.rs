//! yived: yive without a window, for servers, plus a command line client.
use std::time::Duration;
use yive::node::{Config, Node};
use yive::rpc;

const USAGE: &str = "\
Run a node:        yived [options]
Send a command:    yived [options] <command> [arguments]      (try: yived help)

Options
  -datadir=<dir>       where to keep the block chain and wallet
  -addnode=<host>      also connect to this peer
  -connect=<host>      connect only to this peer
  -port=<n>            listen on this port (default 9483)
  -rpcport=<n>         local command port (default 9482)
  -nolisten            do not accept incoming connections
  -gen                 mine
  -threads=<n>         number of mining threads
  -solo                mine even with no connections (to start a new network)
  -walletport=<n>      answer browser wallets on 127.0.0.1:<n>, behind an HTTPS proxy
  -testnet, -regtest   use a test network";

fn main() {
    if std::env::args().skip(1).any(|a| matches!(a.trim_start_matches('-'), "?" | "h" | "version") || a == "--help") {
        println!("yived {}\n\n{USAGE}", yive::VERSION);
        return;
    }
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let (cfg, command) = Config::from_args(std::env::args().skip(1)).map_err(|e| format!("{e}\n\n{USAGE}"))?;
    if let Some(c) = command.first() {
        let out = if c == "help" { rpc::HELP.into() } else { rpc::client(&cfg.params, &cfg.datadir, &command)? };
        match out.as_str() {
            Some(s) => println!("{s}"),
            None => println!("{}", serde_json::to_string_pretty(&out).unwrap()),
        }
        return Ok(());
    }
    let wallet_port = cfg.wallet_port;
    let node = Node::start(cfg)?;
    rpc::start(&node)?;
    if let Some(p) = wallet_port {
        yive::light::serve(&node, std::net::SocketAddr::from(([127, 0, 0, 1], p)))?;
        println!("answering browser wallets on 127.0.0.1:{p}");
    }
    println!("yived {} running on the {} network", yive::VERSION, node.params.name);
    println!("data folder: {}", node.datadir.display());
    let n = node.clone();
    ctrlc::set_handler(move || n.request_stop()).map_err(|e| e.to_string())?;
    while !node.stopping() {
        std::thread::sleep(Duration::from_millis(100));
    }
    node.shutdown();
    Ok(())
}
