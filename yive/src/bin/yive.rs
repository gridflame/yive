//! yive.exe: wallet, node and miner in one window.
#![windows_subsystem = "windows"]
use yive::node::{Config, Node};

fn main() {
    if let Err(e) = run() {
        yive::gui::alert(&e);
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let (cfg, rest) = Config::from_args(std::env::args().skip(1))?;
    if !rest.is_empty() {
        return Err("This program takes no commands. Use yived for the command line.".into());
    }
    let server = cfg.server;
    let node = Node::start(cfg)?;
    if server {
        yive::rpc::start(&node)?;
    }
    yive::gui::run(node)
}
