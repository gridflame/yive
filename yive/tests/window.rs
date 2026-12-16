//! Drives the real window without a screen. Set YIVE_SHOTS to a folder to save
//! 2x pictures of the main steps instead.
use egui_kittest::{
    kittest::{self, Queryable},
    Harness,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use yive::gui::App;
use yive::miner::generate;
use yive::node::{Config, Node};
use yive::{crypto, params::*};

fn node(name: &str, peer: Option<u16>) -> Arc<Node> {
    Node::start(Config {
        // Real-looking addresses, because this test makes the picture on the site.
        params: Params { hrp: "yive", ..Params::regtest() },
        datadir: std::env::temp_dir().join(format!("yive-gui-{name}-{}", hex::encode(crypto::random_bytes::<6>()))),
        listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        nodes: peer.iter().map(|p| format!("127.0.0.1:{p}")).collect(),
        connect_only: true,
        mine: false,
        threads: Some(2),
        solo: false,
        server: false,
        wallet_port: None,
    })
    .unwrap()
}

type Win<'a> = Harness<'a, App<Node>>;

fn shot(h: &mut Win, name: &str) {
    if let Ok(dir) = std::env::var("YIVE_SHOTS") {
        h.render().unwrap().save(format!("{dir}/{name}.png")).unwrap();
    }
}
/// Let frames pass until `label` is on screen.
fn until(h: &mut Win, label: &str) {
    let t = Instant::now();
    while h.query_all_by_label_contains(label).next().is_none() {
        assert!(t.elapsed() < Duration::from_secs(20), "never saw '{label}'");
        std::thread::sleep(Duration::from_millis(50));
        h.run_steps(2);
    }
    h.run_steps(4);
}
fn click(h: &mut Win, label: &str) {
    let t = Instant::now();
    while h.query_by_label(label).is_none() {
        assert!(t.elapsed() < Duration::from_secs(20), "never saw button '{label}'");
        std::thread::sleep(Duration::from_millis(50));
        h.run_steps(2);
    }
    press(h.get_by_label(label));
    h.run_steps(4);
}
/// Pointer clicks normally. The harness misplaces them at 2x, so captures use
/// accessibility clicks.
fn press(n: egui_kittest::Node) {
    if std::env::var_os("YIVE_SHOTS").is_some() {
        n.click_accesskit()
    } else {
        n.click()
    }
}
/// Type into the nth text box on screen.
fn fill(h: &mut Win, index: usize, text: &str) {
    use eframe::egui::accesskit::Role::*;
    let inputs = || kittest::by().predicate(|n| matches!(n.role(), TextInput | PasswordInput | MultilineTextInput));
    h.query_all(inputs()).nth(index).unwrap().focus();
    h.run_steps(2);
    h.query_all(inputs()).nth(index).unwrap().type_text(text);
    h.run_steps(3);
}

#[test]
fn a_day_with_yive() {
    let b = node("shop", None);
    let a = node("me", Some(b.net.port()));
    let mut h: Win = Harness::builder()
        .with_size([900.0, 620.0])
        .with_pixels_per_point(if std::env::var_os("YIVE_SHOTS").is_some() { 2.0 } else { 1.0 })
        .wgpu()
        .build_eframe(|cc| App::new(cc, a.clone()));
    until(&mut h, "Nothing here yet");
    until(&mut h, "1 connection");
    shot(&mut h, "1-empty");

    generate(&a, 103).unwrap();
    until(&mut h, "103 blocks");
    // Blocks 1 to 4 have 100 blocks on top and are spendable. 99 are still locked,
    // and block 5 needs one more block, about 10 minutes.
    // The balance counts all of it at once.
    until(&mut h, "2,575.00");
    until(&mut h, "(2,475.00 pending)   Next payment in about 10 minutes");
    until(&mut h, "Pending 17h left");
    until(&mut h, "Write down your recovery phrase");
    shot(&mut h, "2-mined");

    // Recovery phrase.
    click(&mut h, "Show phrase");
    shot(&mut h, "3-ask");
    click(&mut h, "Show the words");
    until(&mut h, "Write these words down");
    shot(&mut h, "4-phrase");
    click(&mut h, "I have written them down");
    h.run_steps(3);
    assert!(h.query_by_label("Show phrase").is_none());

    // Passphrase.
    click(&mut h, "Settings");
    shot(&mut h, "5-menu");
    click(&mut h, "Set a passphrase…");
    fill(&mut h, 0, "correct horse");
    fill(&mut h, 1, "correct horsf");
    press(h.get_by_role_and_label(eframe::egui::accesskit::Role::Button, "Set passphrase"));
    h.run_steps(3);
    until(&mut h, "passphrases are different");
    shot(&mut h, "6-passphrase");
    fill(&mut h, 0, "correct horse");
    fill(&mut h, 1, "correct horse");
    press(h.get_by_role_and_label(eframe::egui::accesskit::Role::Button, "Set passphrase"));
    h.run_steps(3);
    until(&mut h, "You will need it every time");
    click(&mut h, "OK");

    // Send.
    let shop = b.wallet.lock().receive_address();
    click(&mut h, "Send Yive");
    fill(&mut h, 0, &shop);
    fill(&mut h, 1, "12.5");
    fill(&mut h, 2, "Coffee beans");
    fill(&mut h, 3, "wrong horse");
    click(&mut h, "Review payment");
    until(&mut h, "Wrong passphrase");
    shot(&mut h, "7-send");
    fill(&mut h, 3, "correct horse");
    click(&mut h, "Review payment");
    until(&mut h, "Check this payment");
    shot(&mut h, "8-confirm");
    assert_eq!(b.balance().pending, 0, "nothing may be sent before confirmation");
    click(&mut h, "Send now");
    until(&mut h, "on its way");
    shot(&mut h, "9-sent");
    click(&mut h, "Done");
    until(&mut h, "104 transactions");
    until(&mut h, "Processing");
    let t = Instant::now();
    while b.balance().pending != 25 * COIN / 2 {
        assert!(t.elapsed() < Duration::from_secs(10));
    }
    b.wallet.lock().new_address("").unwrap();
    let mine = a.wallet.lock().new_address("Savings").unwrap();
    generate(&b, 101).unwrap();
    let p = b.prepare(&mine, 3 * COIN, "", None).unwrap();
    b.send(&p).unwrap();
    until(&mut h, "204 blocks");
    until(&mut h, "pending)");
    h.key_press(eframe::egui::Key::Escape); // in captures a menu can still be open
    h.run_steps(4);
    shot(&mut h, "10-main");
    if std::env::var_os("YIVE_SHOTS").is_some() {
        // The harness cannot reopen menus with accessibility clicks, so start
        // mining directly to show the status bar while generating.
        a.miner.set_enabled(true);
        until(&mut h, "Mining for");
        shot(&mut h, "11-mining");
        a.miner.set_enabled(false);
        return;
    }

    // Address book, mining, about, connections.
    click(&mut h, "Address book");
    fill(&mut h, 0, "Corner shop");
    fill(&mut h, 1, &shop);
    click(&mut h, "Save");
    until(&mut h, "Corner shop");
    shot(&mut h, "11-book");
    click(&mut h, "Close");
    click(&mut h, "Settings");
    click(&mut h, "Options…");
    shot(&mut h, "12-options");
    click(&mut h, "Mine Yive");
    click(&mut h, "Done");
    until(&mut h, "Mining for");
    let t = Instant::now();
    while a.chain.lock().height() < 206 {
        assert!(t.elapsed() < Duration::from_secs(30), "mining from the window does nothing");
        std::thread::sleep(Duration::from_millis(20));
    }
    a.miner.set_enabled(false);
    click(&mut h, "Help");
    click(&mut h, "About Yive");
    shot(&mut h, "13-about");
    click(&mut h, "Done");
    click(&mut h, "Help");
    click(&mut h, "Connections");
    shot(&mut h, "14-peers");
    a.shutdown();
    b.shutdown();
}
