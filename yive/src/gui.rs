//! The yive window. The layout: your address, your
//! balance, a list of transactions, and a status bar that shows the node working.
//!
//! The same window runs on the desktop, on top of a full node, and in the
//! browser at wallet.yive.org, on top of a light client. Whatever differs between
//! the two is behind [`Host`].
use crate::params::Params;
use crate::types::*;
use crate::wallet::{Balance, HistoryItem, Prepared, Wallet};
use eframe::egui::{self, pos2, vec2, Align2, Color32, FontFamily, FontId, RichText, Sense, Stroke, StrokeKind};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use web_time::Instant;
use zeroize::{Zeroize, Zeroizing};

const WHITE: Color32 = Color32::WHITE;
const BLACK: Color32 = Color32::BLACK;
const DIM: Color32 = Color32::from_gray(150);
const LINE: Color32 = Color32::from_gray(58);
const HOVER: Color32 = Color32::from_gray(30);

/// Window preferences. Nothing here affects the wallet or the chain.
#[derive(Serialize, Deserialize, Default)]
struct Settings {
    generate: bool,
    threads: Option<usize>,
    phrase_seen: bool,
}

/// What the window shows. Filled in away from drawing, so that drawing never
/// waits for the chain or the wallet.
#[derive(Default, Clone)]
pub struct Snapshot {
    pub height: u32,
    pub headers: u32,
    pub tip: Hash,
    pub synced: bool,
    pub connections: usize,
    pub peers: Vec<PeerInfo>,
    pub balance: Balance,
    pub address: String,
    pub addresses: Vec<(String, String)>,
    pub contacts: Vec<(String, String)>,
    pub history: Arc<Vec<HistoryItem>>,
    pub encrypted: bool,
    pub scanned: bool,
    /// "Mining", "Off", a reason mining is waiting, or "Web" in the browser.
    pub mining: &'static str,
    /// When mining last started. Short pauses, such as checking a new block, keep it.
    pub mining_since: Option<Instant>,
    pub rate: f64,
    pub net_rate: f64,
    /// Seconds per block lately, for unlock times. None while blocks have stopped.
    pub pace: Option<f64>,
    pub difficulty: f64,
    pub upgrade: bool,
    pub contested: bool,
    pub error: Option<String>,
    /// A newer version of Yive that connected peers are running.
    pub newer: Option<String>,
}

/// A text field handed to the platform: its text, kept in step both ways.
pub struct NativeField<'a> {
    pub text: &'a mut String,
    pub hint: &'a str,
    pub password: bool,
    /// Fill-in hint for password managers, such as "new-password".
    pub autocomplete: &'a str,
    pub multiline: bool,
}

/// "0.7.0" from a peer's "/yive:0.7.0/".
fn peer_version(agent: &str) -> Option<[u32; 3]> {
    let v = agent.strip_prefix("/yive:")?.strip_suffix('/')?;
    let mut p = v.split('.').map(|x| x.parse::<u32>().ok());
    let out = [p.next()??, p.next()??, p.next()??];
    p.next().is_none().then_some(out)
}
fn newer_version(peers: &[PeerInfo]) -> Option<String> {
    let ours = peer_version(&format!("/yive:{}/", crate::VERSION))?;
    let best = peers.iter().filter_map(|p| peer_version(&p.agent)).max()?;
    (best > ours).then(|| format!("{}.{}.{}", best[0], best[1], best[2]))
}

/// Unlock times use how fast blocks have been coming, or None once they stop.
pub fn pace(synced: bool, measured: Option<f64>, tip_time: u64) -> Option<f64> {
    // Without recent blocks to measure, assume the 10 minutes Yive aims for.
    let pace = measured.unwrap_or(600.0);
    let since = crate::now().saturating_sub(tip_time);
    let stopped = synced && since as f64 > (6.0 * pace).max(3600.0);
    (!stopped).then_some(pace)
}

/// What the window runs on: a full node on the desktop, a light client in the browser.
pub trait Host: Send + Sync + 'static {
    fn params(&self) -> &Params;
    fn wallet(&self) -> &Mutex<Wallet>;
    /// Fill in the chain, network and mining figures.
    fn status(&self, s: &mut Snapshot);
    /// Do waiting work. Called before each snapshot.
    fn tick(&self) {}
    fn prepare(&self, to: &str, amount: u64, note: &str, pass: Option<&str>) -> Result<Prepared, String>;
    /// Send a payment, then call `done` with the result, now or later.
    fn send(&self, p: &Prepared, done: Box<dyn FnOnce(Result<Hash, String>) + Send>);
    fn stopping(&self) -> bool {
        false
    }
    /// Where the window keeps its preferences.
    fn settings_path(&self) -> PathBuf;
    fn data_folder(&self) -> Option<PathBuf> {
        None
    }
    fn can_mine(&self) -> bool {
        false
    }
    fn mining(&self) -> bool {
        false
    }
    fn set_mining(&self, _on: bool) {}
    fn threads(&self) -> usize {
        1
    }
    fn set_threads(&self, _n: usize) {}
    fn cores(&self) -> usize {
        1
    }
    /// The wallet still needs a passphrase before it can be kept. Only in the browser.
    fn must_secure(&self) -> bool {
        false
    }
    /// Show a real text box from the platform over `rect` instead of drawing one, so
    /// the system's own copy and paste menus work. Returns whether it has focus, or
    /// None where there are no such boxes. `rect` is in points.
    fn native_field(&self, _ctx: &egui::Context, _id: egui::Id, _rect: egui::Rect, _f: NativeField<'_>) -> Option<bool> {
        None
    }
    /// Before and after each frame's fields, so boxes no longer shown are hidden.
    fn fields_begin(&self) {}
    fn fields_end(&self, _hide_all: bool) {}
    /// Read the clipboard and call `done` with its text, now or later, for Paste in
    /// a text field's menu.
    fn read_clipboard(&self, done: Box<dyn FnOnce(String) + Send>) {
        #[cfg(feature = "gui")]
        if let Ok(text) = arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
            done(text);
        }
        #[cfg(not(feature = "gui"))]
        drop(done);
    }
}

#[cfg(feature = "node")]
impl Host for crate::node::Node {
    fn params(&self) -> &Params {
        &self.params
    }
    fn wallet(&self) -> &Mutex<Wallet> {
        &self.wallet
    }
    fn status(&self, s: &mut Snapshot) {
        {
            let c = self.chain.lock();
            s.height = c.height();
            s.headers = c.best_header_height();
            s.synced = c.is_synced();
            s.net_rate = c.network_hashrate(120);
            s.difficulty = crate::pow::difficulty(&self.params, c.next_bits());
            s.upgrade = c.unknown_rules;
            s.pace = pace(s.synced, c.block_pace(crate::now()), c.tip_entry().header.time);
            s.contested = c.is_contested();
            s.tip = c.tip();
        }
        s.peers = self.net.peer_info();
        s.connections = s.peers.len();
        s.mining = self.miner.status();
        s.rate = self.miner.rate();
        s.error = self.error.lock().clone();
    }
    fn prepare(&self, to: &str, amount: u64, note: &str, pass: Option<&str>) -> Result<Prepared, String> {
        crate::node::Node::prepare(self, to, amount, note, pass)
    }
    fn send(&self, p: &Prepared, done: Box<dyn FnOnce(Result<Hash, String>) + Send>) {
        done(crate::node::Node::send(self, p))
    }
    fn stopping(&self) -> bool {
        crate::node::Node::stopping(self)
    }
    fn settings_path(&self) -> PathBuf {
        self.datadir.join("settings.json")
    }
    fn data_folder(&self) -> Option<PathBuf> {
        Some(self.datadir.clone())
    }
    fn can_mine(&self) -> bool {
        true
    }
    fn mining(&self) -> bool {
        self.miner.enabled()
    }
    fn set_mining(&self, on: bool) {
        self.miner.set_enabled(on)
    }
    fn threads(&self) -> usize {
        self.miner.threads()
    }
    fn set_threads(&self, n: usize) {
        self.miner.set_threads(n)
    }
    fn cores(&self) -> usize {
        crate::miner::cores()
    }
}

fn snapshot<H: Host>(host: &H, last: &mut Option<(Hash, u64)>, old: &Snapshot) -> Snapshot {
    let mut s = Snapshot { history: old.history.clone(), balance: old.balance, ..Default::default() };
    host.status(&mut s);
    let tip = s.tip;
    {
        let w = host.wallet().lock();
        s.address = w.receive_address();
        s.addresses = w.addresses();
        s.contacts = w.contacts();
        s.encrypted = w.is_encrypted();
        s.scanned = w.scanned_height().is_some_and(|h| h >= s.height);
        // Listing a long history is slow, so only do it when something changed.
        let key = (tip, w.revision());
        if *last != Some(key) {
            *last = Some(key);
            s.balance = w.balance(s.height);
            s.history = Arc::new(w.history(s.height));
        }
    }
    s.newer = newer_version(&s.peers);
    s.mining_since = match s.mining {
        "Off" | "Waiting for a connection" | "Web" => None,
        _ => old.mining_since.or_else(|| Some(Instant::now())),
    };
    s
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    All,
    Sent,
    Received,
    Mined,
}

#[derive(Default)]
struct SendForm {
    to: String,
    amount: String,
    note: String,
}

enum Dialog {
    None,
    Send,
    Confirm(Box<Prepared>),
    Sent(String),
    Book,
    Options,
    Peers,
    About,
    Detail(Box<HistoryItem>),
    AskPhrase,
    Phrase(Zeroizing<String>),
    Encrypt,
    Restore,
    Message(String, String),
    /// The browser wallet's first screen: make a wallet or restore one.
    Welcome,
    /// Check before replacing the address shown.
    NewAddress,
}

enum Done {
    Prepared(Result<Prepared, String>),
    Sent(Result<Hash, String>),
    Phrase(Result<Zeroizing<String>, String>),
    Encrypted(Result<(), String>),
    Restored(Result<std::path::PathBuf, String>),
    /// Clipboard text for a field, to replace the characters in the range.
    Pasted(Slot, String, (usize, usize), egui::Id),
}

#[derive(Clone, Copy)]
enum Edit {
    Cut,
    Copy,
    Paste,
    SelectAll,
}

/// A text field with an edit menu.
#[derive(Clone, Copy, Hash)]
enum Slot {
    To,
    Amount,
    Pass,
    Pass2,
    Pass3,
    Words,
    NewAddr,
    NewName,
    Note,
}

pub struct App<H: Host> {
    host: Arc<H>,
    snap: Arc<Mutex<Snapshot>>,
    /// For hosts without threads: when the snapshot was last made, and of what.
    #[allow(dead_code)]
    made: (Instant, Option<(Hash, u64)>),
    s: Snapshot,
    settings: Settings,
    tab: Tab,
    dialog: Dialog,
    form: SendForm,
    pass: String,
    pass2: String,
    pass3: String,
    words: String,
    new_name: String,
    new_addr: String,
    error: String,
    busy: bool,
    tx: mpsc::Sender<Done>,
    rx: mpsc::Receiver<Done>,
    copied: Option<(String, Instant)>,
    /// A phone-sized screen: fewer columns, buttons on their own rows.
    narrow: bool,
    /// The balance's side notes, moved below it on a narrow screen.
    more: String,
    ctx: Option<egui::Context>,
    /// Without threads, a job waits here for the frame that shows it started.
    #[cfg(target_arch = "wasm32")]
    later: Option<(u64, Box<dyn FnOnce()>)>,
}

#[cfg(feature = "gui")]
pub fn run(node: Arc<crate::node::Node>) -> Result<(), String> {
    // Linux panels shrink one picture, so give them the one drawn for small sizes.
    let png: &[u8] = if cfg!(target_os = "linux") {
        include_bytes!("../assets/icon-64.png")
    } else {
        include_bytes!("../assets/coin-256.png")
    };
    let icon = eframe::icon_data::from_png_bytes(png).map_err(|e| e.to_string())?;
    let title = if node.params.name == "main" { "Yive".to_string() } else { format!("Yive [{}]", node.params.name) };
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(&title)
            .with_inner_size([900.0, 620.0])
            .with_min_inner_size([720.0, 440.0])
            .with_icon(icon),
        ..Default::default()
    };
    let n = node.clone();
    let r = eframe::run_native(&title, opts, Box::new(move |cc| Ok(Box::new(App::new(cc, n)))));
    node.shutdown();
    r.map_err(|e| format!("Cannot open a window: {e}"))
}

/// How far the header coin is lowered to line up with the wordmark.
const COIN_DROP: f32 = 7.0;
/// Extra room between the header coin and the wordmark.
const LOGO_GAP: f32 = 5.0;

fn black(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("black".into()))
}
fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}
fn text(size: f32) -> FontId {
    FontId::proportional(size)
}

fn style(ctx: &egui::Context) {
    let mut f = egui::FontDefinitions::default();
    let fallback = f.families[&FontFamily::Proportional].clone();
    for (name, data, family) in [
        ("rhd", &include_bytes!("../assets/fonts/RedHatDisplay-500.ttf")[..], FontFamily::Proportional),
        ("rhd-bold", &include_bytes!("../assets/fonts/RedHatDisplay-700.ttf")[..], FontFamily::Name("bold".into())),
        ("rhd-black", &include_bytes!("../assets/fonts/RedHatDisplay-900.ttf")[..], FontFamily::Name("black".into())),
    ] {
        f.font_data.insert(name.into(), Arc::new(egui::FontData::from_static(data)));
        let mut list = vec![name.to_string()];
        list.extend(fallback.clone());
        f.families.insert(family, list);
    }
    ctx.set_fonts(f);
    ctx.set_theme(egui::Theme::Dark);
    ctx.all_styles_mut(|s| {
        let v = &mut s.visuals;
        v.panel_fill = BLACK;
        v.window_fill = BLACK;
        v.extreme_bg_color = BLACK;
        v.window_stroke = Stroke::new(1.0, WHITE);
        v.window_shadow = egui::Shadow::NONE;
        v.popup_shadow = egui::Shadow::NONE;
        v.override_text_color = None;
        v.selection.bg_fill = Color32::from_gray(90);
        v.selection.stroke = Stroke::new(1.0, WHITE);
        v.hyperlink_color = WHITE;
        let r = egui::CornerRadius::same(4);
        v.window_corner_radius = egui::CornerRadius::same(8);
        v.menu_corner_radius = egui::CornerRadius::same(6);
        for (w, bg, line, fg) in [
            (&mut v.widgets.noninteractive, BLACK, LINE, WHITE),
            (&mut v.widgets.inactive, BLACK, Color32::from_gray(110), WHITE),
            (&mut v.widgets.hovered, HOVER, WHITE, WHITE),
            (&mut v.widgets.active, WHITE, WHITE, BLACK),
            (&mut v.widgets.open, HOVER, WHITE, WHITE),
        ] {
            w.bg_fill = bg;
            w.weak_bg_fill = bg;
            w.bg_stroke = Stroke::new(1.0, line);
            w.fg_stroke = Stroke::new(1.0, fg);
            w.corner_radius = r;
            w.expansion = 0.0;
        }
        s.spacing.item_spacing = vec2(8.0, 8.0);
        s.spacing.button_padding = vec2(14.0, 7.0);
        s.spacing.interact_size.y = 30.0;
        s.spacing.menu_margin = egui::Margin::same(6);
        s.interaction.selectable_labels = false;
        for (k, size) in [
            (egui::TextStyle::Body, 14.5),
            (egui::TextStyle::Button, 14.5),
            (egui::TextStyle::Small, 12.0),
            (egui::TextStyle::Monospace, 14.0),
        ] {
            s.text_styles.insert(k, text(size));
        }
        s.text_styles.insert(egui::TextStyle::Heading, black(24.0));
    });
}

/// The one button per dialog that moves things forward.
fn primary(ui: &mut egui::Ui, enabled: bool, label: &str) -> bool {
    let b = egui::Button::new(RichText::new(label).color(BLACK).font(bold(14.5))).fill(WHITE).stroke(Stroke::NONE);
    ui.add_enabled(enabled, b).clicked()
}
fn field<'a>(s: &'a mut String, hint: &str) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(s)
        .hint_text(RichText::new(hint).color(Color32::from_gray(110)))
        .margin(egui::Margin::symmetric(10, 8))
        .desired_width(f32::INFINITY)
}
fn dim(s: impl Into<String>) -> RichText {
    RichText::new(s).color(DIM)
}
fn para(ui: &mut egui::Ui, s: &str) {
    ui.add(egui::Label::new(dim(s)).wrap());
}

fn rate(r: f64) -> String {
    match r {
        r if r >= 1e9 => format!("{:.2} GH/s", r / 1e9),
        r if r >= 1e6 => format!("{:.2} MH/s", r / 1e6),
        r if r >= 1e3 => format!("{:.2} kH/s", r / 1e3),
        r => format!("{r:.0} H/s"),
    }
}
/// When a mined coin with `confirmations` can be spent, short and long:
/// ("in 16h", "in about 16 hours"). Coins unlock once 100 blocks are built on them,
/// so the time is a guess from how fast blocks have been coming.
fn until_unlock(confirmations: u32, pace: Option<f64>) -> (String, String) {
    let Some(pace) = pace else {
        return ("when mining resumes".into(), "when mining resumes".into());
    };
    let secs = 100u32.saturating_sub(confirmations).max(1) as f64 * pace;
    let mins = ((secs / 60.0).round() as u32).max(1);
    if mins < 60 {
        (format!("in {mins}m"), format!("in about {mins} minute{}", if mins == 1 { "" } else { "s" }))
    } else if mins < 48 * 60 {
        let h = (mins + 30) / 60;
        (format!("in {h}h"), format!("in about {h} hour{}", if h == 1 { "" } else { "s" }))
    } else {
        let d = (mins + 720) / 1440;
        (format!("in {d}d"), format!("in about {d} days"))
    }
}
/// A small pickaxe swinging at a block, shown while mining. It is raised slowly and
/// brought down quickly, with a few chips flying off when it lands.
fn pickaxe(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(28.0, 20.0), Sense::hover());
    let t = ui.input(|i| i.time);
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(30));
    let at = |x: f32, y: f32| rect.left_top() + vec2(x, y);
    let p = ui.painter();
    // The block.
    p.rect(egui::Rect::from_min_max(at(19.0, 11.5), at(26.0, 18.5)), 1.0, DIM, Stroke::NONE, egui::StrokeKind::Inside);
    // Swing: the handle turns about its end, from raised to landing on the block.
    let phase = (t / 0.9).fract() as f32;
    let (down, up) = (-0.62f32, -1.95f32);
    let k = if phase < 0.65 { let x = phase / 0.65; x * x * (3.0 - 2.0 * x) } else { 1.0 - ((phase - 0.65) / 0.35).powi(2) };
    let angle = down + (up - down) * k;
    let pivot = at(9.4, 13.6);
    let dir = vec2(angle.cos(), angle.sin());
    let side = vec2(-dir.y, dir.x);
    let head = pivot + dir * 12.5;
    let line = Stroke::new(1.6, WHITE);
    p.line_segment([pivot, head], Stroke::new(1.4, DIM));
    // The head: a curved blade across the handle, pointed at both ends.
    let tip = |sgn: f32| head + side * (5.0 * sgn) - dir * 1.8;
    p.add(egui::Shape::line(vec![tip(1.0), head + dir * 0.6, tip(-1.0)], line));
    // Chips, just after it lands.
    if phase < 0.18 {
        let r = phase / 0.18;
        let hit = at(21.0, 11.5);
        for (dx, dy) in [(-1.0, -1.6), (0.6, -2.0), (1.6, -1.0)] {
            let q = hit + vec2(dx, dy) * (2.0 + 5.0 * r);
            p.circle_filled(q, 0.9 * (1.0 - r) + 0.3, WHITE);
        }
    }
}

/// "45s", "12m", "3h 05m", "2d 04h".
fn duration(secs: u64) -> String {
    let (m, h, d) = (secs / 60, secs / 3600, secs / 86400);
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{m}m"),
        3600..86400 => format!("{h}h {:02}m", m % 60),
        _ => format!("{d}d {:02}h", h % 24),
    }
}
fn when(t: u64) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(t as i64, 0).single().map(|d| d.format("%d %b %Y  %H:%M").to_string()).unwrap_or_default()
}
fn status(t: &HistoryItem, pace: Option<f64>) -> String {
    match t.confirmations {
        _ if t.dead => "Failed".into(),
        0 => "Processing".into(),
        _ if !t.mature && pace.is_none() => "Pending".into(),
        n if !t.mature => format!("Pending {} left", until_unlock(n, pace).0.trim_start_matches("in ")),
        n if n < 6 => format!("{n}/6 confirmed"),
        _ => "Confirmed".into(),
    }
}
fn describe(t: &HistoryItem) -> String {
    let who = if t.counterparty.len() > 40 {
        format!("{}…{}", &t.counterparty[..14], &t.counterparty[t.counterparty.len() - 8..])
    } else {
        t.counterparty.clone()
    };
    let mut s = match t.kind {
        "mined" => "Mined".to_string(),
        "sent" => format!("To {who}"),
        "received" if who.is_empty() => "Received".to_string(),
        "received" if who == "Your address" => "Received".to_string(),
        "received" => format!("Received in {who}"),
        _ => "Payment to yourself".to_string(),
    };
    if !t.note.is_empty() {
        s += &format!("  ·  {}", t.note);
    }
    s
}

impl<H: Host> App<H> {
    pub fn new(cc: &eframe::CreationContext, host: Arc<H>) -> App<H> {
        style(&cc.egui_ctx);
        let settings: Settings = crate::store::read(&host.settings_path())
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if host.can_mine() {
            if let Some(n) = settings.threads {
                host.set_threads(n);
            }
            if settings.generate {
                host.set_mining(true);
            }
        }

        let mut last = None;
        let first = snapshot(&*host, &mut last, &Snapshot::default());
        let snap = Arc::new(Mutex::new(first.clone()));
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (n, out, ctx) = (host.clone(), snap.clone(), cc.egui_ctx.clone());
            std::thread::spawn(move || {
                let mut last = None;
                while !n.stopping() {
                    let old = out.lock().clone();
                    let new = snapshot(&*n, &mut last, &old);
                    *out.lock() = new;
                    ctx.request_repaint();
                    std::thread::sleep(Duration::from_millis(400));
                }
                // Stopped from outside the window, for example by RPC.
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            });
        }
        let (tx, rx) = mpsc::channel();
        App {
            host,
            snap,
            made: (Instant::now(), last),
            s: first,
            settings,
            tab: Tab::All,
            dialog: Dialog::None,
            form: SendForm::default(),
            pass: String::new(),
            pass2: String::new(),
            pass3: String::new(),
            words: String::new(),
            new_name: String::new(),
            new_addr: String::new(),
            error: String::new(),
            busy: false,
            tx,
            rx,
            copied: None,
            narrow: false,
            more: String::new(),
            ctx: Some(cc.egui_ctx.clone()),
            #[cfg(target_arch = "wasm32")]
            later: None,
        }
    }

    fn save_settings(&self) {
        let _ = crate::store::write(&self.host.settings_path(), &serde_json::to_vec_pretty(&self.settings).unwrap(), false);
    }
    fn set_generate(&mut self, on: bool) {
        self.host.set_mining(on);
        self.settings.generate = on;
        self.save_settings();
    }

    /// Run slow work off the drawing thread, where there are threads. `f` reports
    /// back through the sender, now or later.
    fn job(&mut self, ctx: &egui::Context, f: impl FnOnce(&H, mpsc::Sender<Done>) + Send + 'static) {
        self.busy = true;
        self.error.clear();
        let (host, tx, repaint) = (self.host.clone(), self.tx.clone(), ctx.clone());
        let run = move || {
            f(&host, tx);
            repaint.request_repaint();
        };
        #[cfg(not(target_arch = "wasm32"))]
        std::thread::spawn(run);
        // No threads: run it after the next frame, so "Encrypting…" and the like show first.
        #[cfg(target_arch = "wasm32")]
        {
            self.later = Some((ctx.cumulative_frame_nr(), Box::new(run)));
            ctx.request_repaint();
        }
    }
    fn secret(&mut self) -> Zeroizing<String> {
        Zeroizing::new(std::mem::take(&mut self.pass))
    }
    fn open(&mut self, d: Dialog) {
        self.clear_secrets();
        self.error.clear();
        self.dialog = d;
    }
    fn clear_secrets(&mut self) {
        for s in [&mut self.pass, &mut self.pass2, &mut self.pass3, &mut self.words] {
            s.zeroize();
        }
    }

    fn finish_jobs(&mut self) {
        while let Ok(d) = self.rx.try_recv() {
            if let Done::Pasted(slot, text, (a, b), id) = d {
                // Addresses and passphrases copied from elsewhere often end in a line break.
                let text = match slot {
                    Slot::Words => text.split_whitespace().collect::<Vec<_>>().join(" "),
                    _ => text.trim().replace(['\n', '\r'], ""),
                };
                let s = self.slot(slot);
                let (a, b) = (char_to_byte(s, a), char_to_byte(s, b));
                let mut new = Zeroizing::new(String::with_capacity(s.len() + text.len()));
                new.push_str(&s[..a]);
                new.push_str(&text);
                new.push_str(&s[b..]);
                s.zeroize();
                *s = std::mem::take(&mut *new);
                // Leave the cursor after what was pasted.
                let end = s[..a].chars().count() + text.chars().count();
                if let Some(ctx) = &self.ctx {
                    let mut st = egui::TextEdit::load_state(ctx, id).unwrap_or_default();
                    st.cursor.set_char_range(Some(egui::text::CCursorRange::one(egui::text::CCursor::new(end))));
                    egui::TextEdit::store_state(ctx, id, st);
                }
                continue;
            }
            self.busy = false;
            match d {
                Done::Prepared(Ok(p)) => self.open(Dialog::Confirm(Box::new(p))),
                Done::Sent(Ok(id)) => {
                    self.form = SendForm::default();
                    self.open(Dialog::Sent(id.to_string()));
                }
                Done::Phrase(Ok(p)) => self.open(Dialog::Phrase(p)),
                Done::Encrypted(Ok(())) if self.host.data_folder().is_none() && !self.settings.phrase_seen => {
                    self.open(Dialog::AskPhrase);
                    self.error = "Wallet made. Now write down its recovery phrase. Enter the passphrase you just chose.".into();
                }
                Done::Restored(Ok(_)) if self.host.must_secure() => {
                    self.settings.phrase_seen = true;
                    self.save_settings();
                    self.open(Dialog::Encrypt);
                    self.error = "Recovery phrase accepted. Now choose a passphrase for this browser.".into();
                }
                Done::Encrypted(Ok(())) => self.open(Dialog::Message(
                    "Passphrase set".into(),
                    "You will need it every time you send Yive. If you forget it, only your 24-word recovery phrase can get your Yive back.".into(),
                )),
                Done::Restored(Ok(old)) => {
                    let kept = match self.host.data_folder() {
                        Some(_) => format!("The wallet you had before was saved as {}.", old.display()),
                        None => "The wallet you had before is still kept in this browser.".into(),
                    };
                    self.open(Dialog::Message(
                        "Wallet restored".into(),
                        format!("Yive is now looking through the block chain for your Yive. {kept}"),
                    ))
                }
                Done::Prepared(Err(e))
                | Done::Sent(Err(e))
                | Done::Phrase(Err(e))
                | Done::Encrypted(Err(e))
                | Done::Restored(Err(e)) => self.error = e,
                Done::Pasted(..) => {}
            }
        }
    }

    fn copy(&mut self, ctx: &egui::Context, s: &str) {
        ctx.copy_text(s.to_string());
        self.copied = Some((s.to_string(), Instant::now()));
    }
    fn copy_button(&mut self, ui: &mut egui::Ui, s: &str) {
        let done = self.copied.as_ref().is_some_and(|(c, t)| c == s && t.elapsed().as_secs_f32() < 1.5);
        if ui.add(egui::Button::new(if done { "Copied" } else { "Copy" }).min_size(vec2(76.0, 0.0))).clicked() {
            self.copy(ui.ctx(), s);
        }
    }

    // ---- main window ---------------------------------------------------------

    fn menu(&mut self, ui: &mut egui::Ui) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui.button("Show recovery phrase…").clicked() {
                    self.open(Dialog::AskPhrase);
                }
                if ui.button("Restore from recovery phrase…").clicked() {
                    self.open(Dialog::Restore);
                }
                if let Some(dir) = self.host.data_folder() {
                    if ui.button("Open data folder").clicked() {
                        open_folder(&dir);
                    }
                    ui.separator();
                    if ui.button("Exit").clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            });
            ui.menu_button("Settings", |ui| {
                if self.host.can_mine() {
                    let on = self.host.mining();
                    if ui.button(if on { "Stop mining" } else { "Start mining" }).clicked() {
                        self.set_generate(!on);
                    }
                    ui.separator();
                }
                if ui.button(if self.s.encrypted { "Change passphrase…" } else { "Set a passphrase…" }).clicked() {
                    self.open(Dialog::Encrypt);
                }
                if self.host.can_mine() && ui.button("Options…").clicked() {
                    self.open(Dialog::Options);
                }
            });
            ui.menu_button("Help", |ui| {
                if ui.button("Connections").clicked() {
                    self.open(Dialog::Peers);
                }
                if ui.button("About Yive").clicked() {
                    self.open(Dialog::About);
                }
            });
        });
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            // The coin is centred on the lowercase letters of the wordmark, not on
            // the whole line of text, so it sits beside "yive" rather than above it.
            let (spot, _) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::hover());
            paint_coin(ui.painter(), spot.translate(vec2(0.0, COIN_DROP)));
            ui.add_space(LOGO_GAP);
            ui.label(RichText::new("yive").font(black(36.0)).color(WHITE));
            if !self.narrow {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Address book").clicked() {
                        self.open(Dialog::Book);
                    }
                    if primary(ui, true, "Send Yive") {
                        self.open(Dialog::Send);
                    }
                });
            }
        });
        if self.narrow {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if primary(ui, true, "Send Yive") {
                    self.open(Dialog::Send);
                }
                if ui.button("Address book").clicked() {
                    self.open(Dialog::Book);
                }
            });
        }
        ui.add_space(10.0);
        ui.label(dim("Balance"));
        ui.add_space(-6.0);
        let b = self.s.balance;
        ui.horizontal(|ui| {
            // Everything mined or received counts at once; the line beside it says
            // how much of that cannot be spent yet.
            let total = b.available + b.immature + b.pending;
            ui.label(RichText::new(format_amount(total)).font(black(38.0)).color(WHITE));
            ui.label(RichText::new("YIVE").font(bold(15.0)).color(DIM));
            let mut more = vec![];
            // Pending: mined Yive that is not 100 blocks deep yet, and payments to
            // you that are not in a block yet.
            if b.immature + b.pending > 0 {
                more.push(format!("({} pending)", format_amount(b.immature + b.pending)));
            }
            if b.immature > 0 {
                let locked: Vec<u32> =
                    self.s.history.iter().filter(|t| t.kind == "mined" && !t.mature && !t.dead).map(|t| t.confirmations).collect();
                let next = until_unlock(locked.iter().copied().max().unwrap_or(0), self.s.pace).1;
                more.push(format!("Next payment {next}"));
            }
            if !more.is_empty() && !self.narrow {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(dim(more.join("   ")))
                        .on_hover_text("Your balance includes all Yive you have mined or received. Pending Yive cannot be sent yet: newly mined Yive is paid out after 100 more blocks are mined, and a payment to you once it is in a block.");
                });
            }
            if !more.is_empty() && self.narrow {
                self.more = more.join("\n");
            }
        });
        if self.narrow && !self.more.is_empty() {
            ui.add_space(-6.0);
            ui.add(egui::Label::new(dim(std::mem::take(&mut self.more))).wrap());
        }
        ui.add_space(4.0);
        ui.label(dim("Your Yive address"));
        let addr = self.s.address.clone();
        if self.narrow {
            // The whole address, wrapped, since a phone has no room for one line.
            let r = egui::Frame::new()
                .stroke(Stroke::new(1.0, Color32::from_gray(110)))
                .corner_radius(4.0)
                .inner_margin(egui::Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(&addr).font(text(14.0)).color(WHITE)).wrap_mode(egui::TextWrapMode::Wrap))
                })
                .response
                .interact(Sense::click());
            if r.clicked() {
                self.copy(ui.ctx(), &addr);
            }
        }
        ui.horizontal(|ui| {
            if !self.narrow {
                let w = ui.available_width() - 76.0 - 76.0 - 16.0;
                let (rect, resp) = ui.allocate_exact_size(vec2(w, 34.0), Sense::click());
                let line = if resp.hovered() { WHITE } else { Color32::from_gray(110) };
                ui.painter().rect(rect, 4.0, BLACK, Stroke::new(1.0, line), StrokeKind::Inside);
                let clip = ui.painter().with_clip_rect(rect.shrink(8.0));
                clip.text(rect.left_center() + vec2(10.0, 0.0), Align2::LEFT_CENTER, &addr, text(14.0), WHITE);
                if resp.on_hover_text("Click to copy").clicked() {
                    self.copy(ui.ctx(), &addr);
                }
            }
            self.copy_button(ui, &addr);
            let new = ui.add(egui::Button::new("New").min_size(vec2(76.0, 0.0)));
            if new.on_hover_text("Make a fresh address. Old ones keep working.").clicked() {
                self.open(Dialog::NewAddress);
            }
        });
    }

    fn notices(&mut self, ui: &mut egui::Ui) {
        let narrow = self.narrow;
        let show = |ui: &mut egui::Ui, msg: &str, button: Option<&str>| {
            let mut hit = false;
            egui::Frame::new().stroke(Stroke::new(1.0, WHITE)).corner_radius(4.0).inner_margin(egui::Margin::symmetric(12, 8)).show(
                ui,
                |ui| {
                    ui.set_min_width(ui.available_width());
                    // Wrapped, so a long notice never makes the window wider than a phone.
                    let text = egui::Label::new(RichText::new(msg).color(WHITE)).wrap();
                    match button {
                        None => drop(ui.add(text)),
                        Some(b) if narrow => {
                            // A phone has no room beside the text, so the button goes under it.
                            ui.add(text);
                            ui.add_space(4.0);
                            hit = ui.button(b).clicked();
                        }
                        Some(b) => {
                            // Inside a row, so the box is only as tall as its text and
                            // does not stretch over the transactions below it.
                            ui.horizontal(|ui| {
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    hit = ui.button(b).clicked();
                                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true), |ui| {
                                        ui.add(text);
                                    });
                                });
                            });
                        }
                    }
                },
            );
            hit
        };
        if let Some(e) = &self.s.error {
            show(ui, e, None);
        }
        if self.s.upgrade {
            show(ui, "Miners are switching to new rules. Get the latest version at yive.org.", None);
        }
        if let Some(v) = &self.s.newer {
            show(ui, &format!("Yive {v} is out. Download it at yive.org."), None);
        }
        if self.s.contested {
            show(ui, "Someone may be trying to reverse payments. Wait before accepting any, and check yive.org.", None);
        }
        if !self.settings.phrase_seen && !self.s.history.is_empty()
            && show(ui, "Write down your recovery phrase. Without it, a broken disk means lost Yive.", Some("Show phrase"))
        {
            self.open(Dialog::AskPhrase);
        }
    }

    fn transactions(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let all = if self.narrow { "All" } else { "All transactions" };
            for (t, name) in [(Tab::All, all), (Tab::Sent, "Sent"), (Tab::Received, "Received"), (Tab::Mined, "Mined")] {
                let on = self.tab == t;
                let font = if on { bold(14.5) } else { text(14.5) };
                let galley = ui.painter().layout_no_wrap(name.into(), font, WHITE);
                let (rect, resp) = ui.allocate_exact_size(vec2(galley.size().x + 4.0, 30.0), Sense::click());
                let col = if on || resp.hovered() { WHITE } else { DIM };
                ui.painter().galley_with_override_text_color(rect.left_center() - vec2(0.0, galley.size().y / 2.0), galley, col);
                if on {
                    ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(2.0, WHITE));
                }
                ui.add_space(12.0);
                if resp.clicked() {
                    self.tab = t;
                }
            }
        });
        ui.add_space(-7.0);
        ui.separator();

        let hist = self.s.history.clone();
        let items: Vec<&HistoryItem> = hist
            .iter()
            .filter(|t| match self.tab {
                Tab::All => true,
                Tab::Sent => t.debit > 0,
                Tab::Received => t.kind == "received",
                Tab::Mined => t.kind == "mined",
            })
            .collect();
        let w = ui.available_width();
        // Left edges of the columns; amounts are right aligned.
        let narrow = self.narrow;
        let cols = if narrow { [0.0, 0.0, 112.0, w - 4.0, w - 4.0] } else { [0.0, 130.0, 290.0, w - 130.0, w - 12.0] };
        let (head, _) = ui.allocate_exact_size(vec2(w, 22.0), Sense::hover());
        let heads: &[(f32, &str, bool)] = if narrow {
            &[(cols[0], "Status", false), (cols[2], "Description", false), (cols[4], "Amount", true)]
        } else {
            &[(cols[0], "Status", false), (cols[1], "Date", false), (cols[2], "Description", false), (cols[3], "Debit", true), (cols[4], "Credit", true)]
        };
        for &(x, name, right) in heads {
            let a = if right { Align2::RIGHT_CENTER } else { Align2::LEFT_CENTER };
            ui.painter().text(pos2(head.left() + x, head.center().y), a, name, text(12.5), DIM);
        }
        if items.is_empty() {
            ui.add_space(36.0);
            ui.vertical_centered(|ui| {
                let m = if !self.s.scanned { "Reading the block chain…" } else { "Nothing here yet." };
                ui.label(RichText::new(m).font(bold(16.0)).color(WHITE));
                if self.s.scanned {
                    ui.label(dim(if self.host.can_mine() {
                        "Share your address to get paid, or choose Settings > Start mining."
                    } else {
                        "Share your address to get paid."
                    }));
                }
            });
            return;
        }
        let mut clicked = None;
        let pace = self.s.pace;
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 32.0, items.len(), |ui, range| {
            for t in &items[range] {
                let (rect, resp) = ui.allocate_exact_size(vec2(w, 32.0), Sense::click());
                if resp.hovered() {
                    ui.painter().rect_filled(rect, 0.0, HOVER);
                }
                let faded = t.confirmations == 0 || !t.mature || t.dead;
                let col = if faded { DIM } else { WHITE };
                let y = rect.center().y;
                let p = ui.painter();
                let cell = |x: f32, a: Align2, s: String, max: f32| {
                    let clip = if a == Align2::LEFT_CENTER {
                        egui::Rect::from_x_y_ranges(rect.left() + x..=rect.left() + max, rect.y_range())
                    } else {
                        rect
                    };
                    p.with_clip_rect(clip.intersect(ui.clip_rect())).text(pos2(rect.left() + x, y), a, s, text(14.0), col);
                };
                if narrow {
                    let amount = if t.debit > t.credit {
                        format!("-{}", format_amount(t.debit - t.credit))
                    } else {
                        format!("+{}", format_amount(t.credit - t.debit))
                    };
                    let room = p.layout_no_wrap(amount.clone(), text(14.0), col).size().x;
                    cell(cols[0], Align2::LEFT_CENTER, status(t, pace), cols[2] - 6.0);
                    cell(cols[2], Align2::LEFT_CENTER, describe(t), cols[4] - room - 10.0);
                    cell(cols[4], Align2::RIGHT_CENTER, amount, 0.0);
                } else {
                cell(cols[0], Align2::LEFT_CENTER, status(t, pace), cols[1] - 6.0);
                cell(cols[1], Align2::LEFT_CENTER, when(t.time), cols[2] - 6.0);
                cell(cols[2], Align2::LEFT_CENTER, describe(t), cols[3] - 110.0);
                if t.debit > 0 {
                    cell(cols[3], Align2::RIGHT_CENTER, format!("-{}", format_amount(t.debit)), 0.0);
                }
                if t.credit > 0 {
                    cell(cols[4], Align2::RIGHT_CENTER, format!("+{}", format_amount(t.credit)), 0.0);
                }
                }
                p.hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, HOVER));
                // The row is painted, so describe it for screen readers.
                resp.widget_info(|| {
                    let change = if t.debit > t.credit { format!("-{}", format_amount(t.debit)) } else { format!("+{}", format_amount(t.credit)) };
                    let row = format!("{}, {}, {}, {change} YIVE", status(t, pace), when(t.time), describe(t));
                    egui::WidgetInfo::labeled(egui::WidgetType::Button, true, row)
                });
                if resp.clicked() {
                    clicked = Some((*t).clone());
                }
            }
        });
        if let Some(t) = clicked {
            self.open(Dialog::Detail(Box::new(t)));
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let s = &self.s;
            if s.mining == "Mining" {
                pickaxe(ui);
            }
            let mining = match s.mining {
                "Mining" => match s.mining_since {
                    Some(t) => format!("Mining for {}   {}", duration(t.elapsed().as_secs()), rate(s.rate)),
                    None => format!("Mining   {}", rate(s.rate)),
                },
                "Off" => "Not mining".into(),
                "Web" => format!("Web wallet {}", crate::VERSION),
                why => why.to_string(),
            };
            ui.label(RichText::new(mining).font(text(13.0)).color(if s.rate > 0.0 { WHITE } else { DIM }));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let n = s.history.len();
                let blocks = if s.headers > s.height && !s.synced {
                    format!("{} of {} blocks", s.height, s.headers)
                } else {
                    format!("{} block{}", s.height, if s.height == 1 { "" } else { "s" })
                };
                let mut items = vec![
                    format!("{n} transaction{}", if n == 1 { "" } else { "s" }),
                    blocks,
                    format!("{} connection{}", s.connections, if s.connections == 1 { "" } else { "s" }),
                ];
                if self.narrow {
                    items.remove(0);
                }
                for t in items {
                    ui.label(RichText::new(t).font(text(13.0)).color(DIM));
                    ui.add_space(14.0);
                }
            });
        });
        ui.add_space(2.0);
    }

    // ---- dialogs -------------------------------------------------------------

    fn error_line(&self, ui: &mut egui::Ui) {
        if !self.error.is_empty() {
            ui.add(egui::Label::new(RichText::new(&self.error).color(WHITE).font(bold(14.0))).wrap());
        }
    }
    fn pass_field(&mut self, ui: &mut egui::Ui) {
        if self.s.encrypted {
            ui.label(dim("Wallet passphrase"));
            self.input(ui, Slot::Pass, "", true);
        }
    }

    fn slot(&mut self, s: Slot) -> &mut String {
        match s {
            Slot::To => &mut self.form.to,
            Slot::Amount => &mut self.form.amount,
            Slot::Pass => &mut self.pass,
            Slot::Pass2 => &mut self.pass2,
            Slot::Pass3 => &mut self.pass3,
            Slot::Words => &mut self.words,
            Slot::NewAddr => &mut self.new_addr,
            Slot::NewName => &mut self.new_name,
            Slot::Note => &mut self.form.note,
        }
    }
    /// A one-line text field with a Cut, Copy, Paste and Select all menu, opened by
    /// right-clicking, or by a long press on a touch screen.
    fn input(&mut self, ui: &mut egui::Ui, s: Slot, hint: &str, password: bool) {
        let id = egui::Id::new(("field", s));
        if self.native(ui, s, id, hint, password, false) {
            return;
        }
        let r = ui.add(field(self.slot(s), hint).password(password).id(id));
        self.with_menu(ui, &r, s, password);
    }
    /// A platform text box in place of a drawn one, where the host has them.
    fn native(&mut self, ui: &mut egui::Ui, s: Slot, id: egui::Id, hint: &str, password: bool, multiline: bool) -> bool {
        let h = if multiline { 78.0 } else { 34.0 };
        let rect = egui::Rect::from_min_size(ui.cursor().min, vec2(ui.available_width(), h));
        let autocomplete = match s {
            Slot::Pass2 | Slot::Pass3 => "new-password",
            Slot::Pass => "current-password",
            _ => "off",
        };
        let ctx = ui.ctx().clone();
        let host = self.host.clone();
        let f = NativeField { text: self.slot(s), hint, password, autocomplete, multiline };
        let Some(focused) = host.native_field(&ctx, id, rect, f) else { return false };
        ui.allocate_rect(rect, Sense::hover());
        let line = if focused { WHITE } else { Color32::from_gray(110) };
        ui.painter().rect(rect, 4.0, BLACK, Stroke::new(1.0, line), StrokeKind::Inside);
        true
    }
    /// Open the edit menu on a right-click or long press, keeping the selection the
    /// click would otherwise clear, so Cut and Copy have something to work on.
    fn with_menu(&mut self, ui: &egui::Ui, r: &egui::Response, s: Slot, password: bool) {
        let ctx = ui.ctx();
        let kept = r.id.with("selection");
        let right = ctx.input(|i| {
            use egui::PointerButton::Secondary;
            i.pointer.button_down(Secondary) || i.pointer.button_pressed(Secondary) || i.pointer.button_released(Secondary)
        });
        if r.secondary_clicked() {
            let last: Option<egui::text::CCursorRange> = ctx.data(|d| d.get_temp(kept));
            if let Some(b) = last.filter(|b| b.primary.index != b.secondary.index) {
                let mut st = egui::TextEdit::load_state(ctx, r.id).unwrap_or_default();
                st.cursor.set_char_range(Some(b));
                egui::TextEdit::store_state(ctx, r.id, st);
            }
        } else if !right && !r.context_menu_opened() {
            if let Some(sel) = selection(ctx, r.id) {
                ctx.data_mut(|d| d.insert_temp(kept, sel));
            }
        }
        #[cfg(all(windows, feature = "gui"))]
        if r.secondary_clicked() {
            self.windows_menu(ui.ctx(), s, r.id, password);
            return;
        }
        r.context_menu(|ui| self.edit_menu(ui, s, r.id, password));
    }

    /// The real Windows Cut / Copy / Paste menu, at the mouse.
    #[cfg(all(windows, feature = "gui"))]
    fn windows_menu(&mut self, ctx: &egui::Context, s: Slot, id: egui::Id, password: bool) {
        use windows_sys::Win32::Foundation::POINT;
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetActiveWindow;
        use windows_sys::Win32::UI::WindowsAndMessaging::*;
        let (chars, range) = self.range(ctx, s, id);
        let selected = range.0 < range.1 && !password;
        let w = |t: &str| t.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let choice = unsafe {
            let menu = CreatePopupMenu();
            let grey = |on: bool| if on { MF_STRING } else { MF_STRING | MF_GRAYED };
            AppendMenuW(menu, grey(selected), 1, w("Cu&t\tCtrl+X").as_ptr());
            AppendMenuW(menu, grey(selected), 2, w("&Copy\tCtrl+C").as_ptr());
            AppendMenuW(menu, MF_STRING, 3, w("&Paste\tCtrl+V").as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, grey(chars > 0), 4, w("Select &All\tCtrl+A").as_ptr());
            let mut at = POINT { x: 0, y: 0 };
            GetCursorPos(&mut at);
            let win = GetActiveWindow();
            let c = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, at.x, at.y, 0, win, std::ptr::null());
            DestroyMenu(menu);
            c
        };
        match choice {
            1 => self.edit(ctx, s, id, range, Edit::Cut),
            2 => self.edit(ctx, s, id, range, Edit::Copy),
            3 => self.edit(ctx, s, id, range, Edit::Paste),
            4 => self.edit(ctx, s, id, range, Edit::SelectAll),
            _ => {}
        }
    }
    /// (characters in the field, selection or cursor as a character range).
    fn range(&mut self, ctx: &egui::Context, s: Slot, id: egui::Id) -> (usize, (usize, usize)) {
        let chars = self.slot(s).chars().count();
        // The selection, or where the cursor is; the end if the field was never used.
        let range = selection(ctx, id)
            .map(|r| (r.primary.index.min(r.secondary.index).min(chars), r.primary.index.max(r.secondary.index).min(chars)))
            .unwrap_or((chars, chars));
        (chars, range)
    }
    fn edit(&mut self, ctx: &egui::Context, s: Slot, id: egui::Id, range: (usize, usize), what: Edit) {
        use egui::text::{CCursor, CCursorRange};
        let set_cursor = |r: CCursorRange| {
            let mut st = egui::TextEdit::load_state(ctx, id).unwrap_or_default();
            st.cursor.set_char_range(Some(r));
            egui::TextEdit::store_state(ctx, id, st);
            ctx.memory_mut(|m| m.request_focus(id));
        };
        let t = self.slot(s);
        let (a, b) = (char_to_byte(t, range.0), char_to_byte(t, range.1));
        match what {
            Edit::Cut => {
                ctx.copy_text(t[a..b].to_string());
                t.replace_range(a..b, "");
                set_cursor(CCursorRange::one(CCursor::new(range.0)));
            }
            Edit::Copy => ctx.copy_text(t[a..b].to_string()),
            Edit::Paste => {
                let (tx, repaint) = (self.tx.clone(), ctx.clone());
                self.host.read_clipboard(Box::new(move |text| {
                    let _ = tx.send(Done::Pasted(s, text, range, id));
                    repaint.request_repaint();
                }));
                ctx.memory_mut(|m| m.request_focus(id));
            }
            Edit::SelectAll => set_cursor(CCursorRange::two(CCursor::new(0), CCursor::new(t.chars().count()))),
        }
    }
    fn edit_menu(&mut self, ui: &mut egui::Ui, s: Slot, id: egui::Id, password: bool) {
        let ctx = ui.ctx().clone();
        let (chars, range) = self.range(&ctx, s, id);
        // A passphrase can be pasted in but not copied out.
        let can_copy = range.0 < range.1 && !password;
        for (label, on, what) in [
            ("Cut", can_copy, Edit::Cut),
            ("Copy", can_copy, Edit::Copy),
            ("Paste", true, Edit::Paste),
            ("Select all", chars > 0, Edit::SelectAll),
        ] {
            if ui.add_enabled(on, egui::Button::new(label)).clicked() {
                self.edit(&ctx, s, id, range, what);
                ui.close();
            }
        }
    }


    fn dialogs(&mut self, ctx: &egui::Context) {
        if matches!(self.dialog, Dialog::None) {
            return;
        }
        let mut d = std::mem::replace(&mut self.dialog, Dialog::None);
        let mut next: Option<Dialog> = None;
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::new("dialog"))
            .backdrop_color(Color32::from_black_alpha(190))
            .frame(egui::Frame::window(&ctx.style()).inner_margin(if self.narrow { 16.0 } else { 24.0 }).stroke(Stroke::new(1.0, WHITE)));
        let width = (ctx.content_rect().width() - if self.narrow { 58.0 } else { 96.0 }).min(520.0);
        let resp = modal.show(ctx, |ui| {
            ui.set_width(width);
            ui.set_max_width(width);
            match &mut d {
                Dialog::None => {}
                Dialog::Send => {
                    ui.heading("Send Yive");
                    let hint = format!("{}1…", self.host.params().hrp);
                    let book = |this: &mut Self, ui: &mut egui::Ui| {
                        ui.menu_button("Address book", |ui| {
                            if this.s.contacts.is_empty() {
                                ui.label(dim("No saved addresses"));
                            }
                            for (a, n) in this.s.contacts.clone() {
                                if ui.button(n).clicked() {
                                    this.form.to = a;
                                }
                            }
                        });
                    };
                    if self.narrow {
                        // A phone has no room for the book, the address and Paste on one line.
                        ui.horizontal(|ui| {
                            ui.label(dim("Pay to"));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| book(self, ui));
                        });
                        self.input(ui, Slot::To, &hint, false);
                    } else {
                        ui.label(dim("Pay to"));
                        ui.horizontal(|ui| {
                            book(self, ui);
                            self.input(ui, Slot::To, &hint, false);
                        });
                    }
                    ui.label(dim("Amount in YIVE"));
                    self.input(ui, Slot::Amount, "0.00", false);
                    let b = self.s.balance;
                    if b.immature + b.pending > 0 {
                        ui.label(dim(format!("{} YIVE can be sent now.", format_amount(b.available))));
                    }
                    ui.label(dim("Note (optional, only you can see it)"));
                    self.input(ui, Slot::Note, "", false);
                    self.pass_field(ui);
                    self.error_line(ui);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        let label = if self.busy { "Signing…" } else { "Review payment" };
                        if primary(ui, !self.busy, label) {
                            match parse_amount(&self.form.amount) {
                                Err(e) => self.error = e,
                                Ok(v) => {
                                    let (to, note, pass) = (self.form.to.clone(), self.form.note.clone(), self.secret());
                                    self.job(ctx, move |h, tx| {
                                        let pass = (!pass.is_empty()).then_some(pass.as_str());
                                        let _ = tx.send(Done::Prepared(h.prepare(&to, v, &note, pass)));
                                    });
                                }
                            }
                        }
                        close |= ui.button("Cancel").clicked();
                    });
                }
                Dialog::Confirm(p) => {
                    ui.heading("Check this payment");
                    let name = self.s.contacts.iter().find(|c| c.0 == p.to).map(|c| c.1.as_str());
                    let rows = [
                        ("Pay", format!("{} YIVE", format_amount(p.amount))),
                        ("Fee", format!("{} YIVE", format_amount(p.fee))),
                        ("Total", format!("{} YIVE", format_amount(p.amount + p.fee))),
                    ];
                    ui.label(dim(name.map_or("To".to_string(), |n| format!("To {n}"))));
                    ui.add(egui::Label::new(RichText::new(&p.to).color(WHITE)).wrap_mode(egui::TextWrapMode::Wrap));
                    ui.add_space(4.0);
                    egui::Grid::new("sum").spacing([40.0, 8.0]).show(ui, |ui| {
                        for (k, v) in rows {
                            ui.label(dim(k));
                            ui.label(RichText::new(v).font(bold(16.0)).color(WHITE));
                            ui.end_row();
                        }
                    });
                    para(ui, "Payments cannot be undone.");
                    self.error_line(ui);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary(ui, !self.busy, "Send now") {
                            let p = p.clone();
                            self.job(ctx, move |h, tx| {
                                h.send(&p, Box::new(move |r| drop(tx.send(Done::Sent(r)))));
                            });
                        }
                        if ui.add_enabled(!self.busy, egui::Button::new("Back")).clicked() {
                            next = Some(Dialog::Send);
                        }
                    });
                }
                Dialog::Sent(id) => {
                    ui.heading("Sent");
                    para(ui, "Your payment is on its way through the network. It is confirmed once it is in a block, usually within about ten minutes.");
                    ui.label(dim("Transaction"));
                    ui.add(egui::Label::new(RichText::new(id.as_str()).color(WHITE)).wrap_mode(egui::TextWrapMode::Wrap).selectable(true));
                    ui.add_space(6.0);
                    close = primary(ui, true, "Done");
                }
                Dialog::Book => {
                    ui.heading("Address book");
                    egui::ScrollArea::vertical().max_height(260.0).auto_shrink([false, true]).show(ui, |ui| {
                        let contacts = self.s.contacts.clone();
                        if contacts.is_empty() {
                            para(ui, "Save the addresses of people you pay often.");
                        }
                        for (a, n) in contacts {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&n).font(bold(15.0)).color(WHITE));
                                    ui.add_space(-6.0);
                                    ui.label(dim(if self.narrow { short(&a, 12, 6) } else { short(&a, 18, 10) }));
                                });
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button("Remove").clicked() {
                                        let _ = self.host.wallet().lock().remove_contact(&a);
                                    }
                                    if ui.button("Pay").clicked() {
                                        self.form.to = a.clone();
                                        next = Some(Dialog::Send);
                                    }
                                });
                            });
                            ui.separator();
                        }
                        ui.collapsing("Your own addresses", |ui| {
                            let narrow = self.narrow;
                            for (a, l) in self.s.addresses.clone() {
                                ui.horizontal(|ui| {
                                    self.copy_button(ui, &a);
                                    if narrow {
                                        // A phone has no room for the name beside the address.
                                        ui.vertical(|ui| {
                                            ui.label(short(&a, 12, 6));
                                            if !l.is_empty() {
                                                ui.add_space(-8.0);
                                                ui.label(dim(l));
                                            }
                                        });
                                    } else {
                                        ui.label(short(&a, 18, 10));
                                        ui.label(dim(l));
                                    }
                                });
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(dim("Add an address"));
                    self.input(ui, Slot::NewName, "Name", false);
                    let hint = format!("{}1…", self.host.params().hrp);
                    self.input(ui, Slot::NewAddr, &hint, false);
                    self.error_line(ui);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary(ui, !self.new_name.trim().is_empty() && !self.new_addr.trim().is_empty(), "Save") {
                            match self.host.wallet().lock().set_contact(&self.new_addr, &self.new_name) {
                                Ok(()) => {
                                    self.error.clear();
                                    self.new_addr.clear();
                                    self.new_name.clear();
                                }
                                Err(e) => self.error = e,
                            }
                        }
                        close = ui.button("Close").clicked();
                    });
                }
                Dialog::Options => {
                    ui.heading("Options");
                    let mut on = self.host.mining();
                    if ui.checkbox(&mut on, "Mine Yive").changed() {
                        self.set_generate(on);
                    }
                    para(ui, "Your computer competes to find the next block. Whoever finds it earns the new Yive and the fees in it.");
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("Processor threads");
                        let mut n = self.host.threads();
                        if ui.add(egui::DragValue::new(&mut n).range(1..=self.host.cores())).changed() {
                            self.host.set_threads(n);
                            self.settings.threads = Some(n);
                            self.save_settings();
                        }
                        ui.label(dim(format!("of {}", self.host.cores())));
                    });
                    para(ui, "Each thread uses 16 MB of memory. Memory speed sets the limit, so about half your threads is usually fastest.");
                    ui.add_space(6.0);
                    close = primary(ui, true, "Done");
                }
                Dialog::Peers => {
                    ui.heading("Connections");
                    egui::ScrollArea::vertical().max_height(320.0).auto_shrink([false, true]).show(ui, |ui| {
                        if self.s.peers.is_empty() {
                            para(ui, "Looking for other Yive users. If this takes long, check your internet connection and firewall.");
                        }
                        for p in &self.s.peers {
                            ui.label(RichText::new(&p.addr).color(WHITE));
                            ui.add_space(-6.0);
                            let dir = if p.inbound { "incoming" } else { "outgoing" };
                            let ping = p.ping_ms.map_or(String::new(), |m| format!("  ·  {m} ms"));
                            ui.label(dim(format!("{dir}  ·  {}  ·  block {}{ping}", p.agent.trim_matches('/'), p.height)));
                        }
                    });
                    ui.add_space(6.0);
                    close = primary(ui, true, "Done");
                }
                Dialog::About => {
                    ui.horizontal(|ui| {
                        coin(ui, 56.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new("yive").font(black(30.0)).color(WHITE));
                            ui.add_space(-8.0);
                            ui.label(dim(format!("version {}", crate::VERSION)));
                        });
                    });
                    ui.add_space(6.0);
                    egui::Grid::new("about").spacing([30.0, 6.0]).show(ui, |ui| {
                        let p = self.host.params();
                        for (k, v) in [
                            ("Mined so far", format!("{} of 10,000,000", format_amount(p.issued(self.s.height)))),
                            ("Block reward", format!("{} YIVE", format_amount(p.subsidy(self.s.height + 1)))),
                            ("Difficulty", format!("{:.4}", self.s.difficulty)),
                            ("Network speed", rate(self.s.net_rate)),
                            ("Signatures", "ML-DSA-87 (FIPS 204)".into()),
                            ("Proof of work", "Argon2id, 16 MiB".into()),
                        ] {
                            ui.label(dim(k));
                            ui.label(v);
                            ui.end_row();
                        }
                    });
                    para(ui, "This is experimental software. It is released under the MIT license with no warranty. Check for new versions at yive.org.");
                    ui.add_space(6.0);
                    close = primary(ui, true, "Done");
                }
                Dialog::Detail(t) => {
                    ui.heading(match t.kind {
                        "mined" => "Mined Yive",
                        "sent" => "Payment sent",
                        "received" => "Payment received",
                        _ => "Payment to yourself",
                    });
                    let mut rows = vec![("Status", format!("{} ({} confirmations)", status(t, self.s.pace), t.confirmations)), ("Date", when(t.time))];
                    if t.debit > 0 {
                        rows.push(("Paid", format!("{} YIVE", format_amount(t.debit - t.fee))));
                        rows.push(("Fee", format!("{} YIVE", format_amount(t.fee))));
                    } else {
                        rows.push(("Amount", format!("{} YIVE", format_amount(t.credit))));
                    }
                    if !t.counterparty.is_empty() {
                        rows.push((if t.kind == "sent" { "To" } else { "Address" }, t.counterparty.clone()));
                    }
                    if !t.note.is_empty() {
                        rows.push(("Note", t.note.clone()));
                    }
                    rows.push(("Transaction", t.txid.clone()));
                    for (k, v) in rows {
                        ui.horizontal_top(|ui| {
                            ui.add_sized(vec2(100.0, 20.0), |ui: &mut egui::Ui| {
                                ui.with_layout(egui::Layout::left_to_right(egui::Align::Min), |ui| ui.label(dim(k))).response
                            });
                            ui.add(egui::Label::new(v).wrap_mode(egui::TextWrapMode::Wrap).selectable(true));
                        });
                    }
                    if !t.dead && t.kind == "received" && t.confirmations < 6 {
                        para(ui, "Wait for 6 confirmations before you hand anything over. Until then this payment could still be replaced.");
                    }
                    if t.dead {
                        para(ui, "The Yive in this payment was spent by another payment, so this one can no longer go through.");
                    }
                    ui.add_space(6.0);
                    close = primary(ui, true, "Done");
                }
                Dialog::AskPhrase => {
                    ui.heading("Recovery phrase");
                    para(ui, "The next screen shows 24 words. Anyone who sees them can take your Yive, so make sure nobody is watching and your screen is not being shared.");
                    self.pass_field(ui);
                    self.error_line(ui);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary(ui, !self.busy, "Show the words") {
                            let pass = self.secret();
                            self.job(ctx, move |h, tx| {
                                let p = h.wallet().lock().recovery_phrase((!pass.is_empty()).then_some(pass.as_str()));
                                let _ = tx.send(Done::Phrase(p));
                            });
                        }
                        close |= ui.button("Cancel").clicked();
                    });
                }
                Dialog::Phrase(p) => {
                    ui.heading("Write these words down");
                    para(ui, "Write them on paper now, in order, and keep it somewhere safe. Do not photograph them or save them on a computer or online. Anyone who has these words can take your Yive, and nobody can recover them for you.");
                    ui.add_space(4.0);
                    let (rows, cols) = if self.narrow { (12, 2) } else { (6, 4) };
                    egui::Grid::new("words").spacing([34.0, 10.0]).show(ui, |ui| {
                        let w: Vec<&str> = p.split(' ').collect();
                        for row in 0..rows {
                            for col in 0..cols {
                                let i = col * rows + row;
                                ui.horizontal(|ui| {
                                    ui.label(dim(format!("{:>2}", i + 1)));
                                    ui.label(RichText::new(w[i]).font(bold(16.0)).color(WHITE));
                                });
                            }
                            ui.end_row();
                        }
                    });
                    ui.add_space(6.0);
                    if primary(ui, true, "I have written them down") {
                        self.settings.phrase_seen = true;
                        self.save_settings();
                        close = true;
                    }
                }
                Dialog::Encrypt => {
                    ui.heading(if self.s.encrypted { "Change passphrase" } else { "Set a passphrase" });
                    para(ui, if self.host.must_secure() {
                        "The passphrase encrypts your wallet in this browser and is needed to send. Use one you do not use anywhere else."
                    } else {
                        "The passphrase encrypts your wallet file and is needed to send. Write down your recovery phrase first, in case you forget it."
                    });
                    if self.s.encrypted {
                        ui.label(dim("Current passphrase"));
                        self.input(ui, Slot::Pass, "", true);
                    }
                    ui.label(dim("New passphrase"));
                    self.input(ui, Slot::Pass2, "", true);
                    ui.label(dim("New passphrase again"));
                    self.input(ui, Slot::Pass3, "", true);
                    self.error_line(ui);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary(ui, !self.busy && !self.pass2.is_empty(), if self.busy { "Encrypting…" } else { "Set passphrase" }) {
                            if self.pass2 != self.pass3 {
                                self.error = "The two new passphrases are different.".into();
                                self.pass2.zeroize();
                                self.pass3.zeroize();
                            } else {
                                let old = self.secret();
                                let new = Zeroizing::new(std::mem::take(&mut self.pass2));
                                self.pass3.zeroize();
                                self.job(ctx, move |h, tx| {
                                    let old = (!old.is_empty()).then_some(old.as_str());
                                    let _ = tx.send(Done::Encrypted(h.wallet().lock().encrypt(old, &new)));
                                });
                            }
                        }
                        close |= ui.button("Cancel").clicked();
                    });
                }
                Dialog::Restore => {
                    ui.heading("Restore a wallet");
                    para(ui, if self.host.must_secure() {
                        "Enter the 24 words, separated by spaces. A phrase from the Yive program works here too."
                    } else if self.host.data_folder().is_none() {
                        "Enter the 24 words, separated by spaces. The wallet you have now will be replaced, and a copy kept in this browser."
                    } else {
                        "Enter the 24 words, separated by spaces. The wallet you have now will be replaced, and its file kept in the data folder."
                    });
                    let id = egui::Id::new(("field", Slot::Words));
                    if !self.native(ui, Slot::Words, id, "", false, true) {
                        let r = ui.add(
                            egui::TextEdit::multiline(&mut self.words)
                                .id(id)
                                .desired_rows(3)
                                .desired_width(f32::INFINITY)
                                .margin(egui::Margin::symmetric(10, 8)),
                        );
                        self.with_menu(ui, &r, Slot::Words, false);
                    }
                    self.error_line(ui);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary(ui, !self.busy && !self.words.trim().is_empty(), "Restore") {
                            let w = Zeroizing::new(self.words.clone());
                            self.job(ctx, move |h, tx| {
                                let _ = tx.send(Done::Restored(h.wallet().lock().restore(&w, h.params())));
                            });
                        }
                        close |= ui.button("Cancel").clicked();
                    });
                }
                Dialog::NewAddress => {
                    ui.heading("Make a new address?");
                    para(ui, "Your address will change to a new one. Your current address keeps working: anything sent to it still arrives in this wallet, and you can find it under Address book > Your own addresses.");
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary(ui, true, "Make a new address") {
                            match self.host.wallet().lock().new_address("") {
                                Ok(a) => {
                                    self.s.address = a;
                                    close = true;
                                }
                                Err(e) => next = Some(Dialog::Message("No new address".into(), e)),
                            }
                        }
                        close |= ui.button("Cancel").clicked();
                    });
                }
                Dialog::Welcome => {
                    ui.horizontal(|ui| {
                        coin(ui, 44.0);
                        ui.add_space(LOGO_GAP);
                        ui.label(RichText::new("yive").font(black(30.0)).color(WHITE));
                    });
                    ui.add_space(4.0);
                    ui.label(RichText::new(format!("Web wallet {}", crate::VERSION)).font(bold(17.0)).color(WHITE));
                    para(ui, "Send and receive Yive in your browser. Your keys are made and kept on this device, encrypted with a passphrase you choose, and never sent anywhere.");
                    para(ui, "For larger amounts, use the Yive program from yive.org.");
                    ui.add_space(6.0);
                    if primary(ui, true, "Make a new wallet") {
                        next = Some(Dialog::Encrypt);
                    }
                    if ui.button("Restore from a recovery phrase").clicked() {
                        next = Some(Dialog::Restore);
                    }
                }
                Dialog::Message(title, body) => {
                    ui.heading(title.as_str());
                    para(ui, body);
                    ui.add_space(6.0);
                    close = primary(ui, true, "OK");
                }
            }
        });
        // Clicking away must not lose the phrase screen or interrupt a job.
        close |= resp.should_close() && !self.busy && !matches!(d, Dialog::Phrase(_) | Dialog::Welcome);
        if let Some(n) = next {
            self.open(n);
        } else if close {
            self.open(Dialog::None);
        } else {
            self.dialog = d;
        }
    }
}

impl<H: Host> eframe::App for App<H> {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        // Without threads, do the background work between frames.
        #[cfg(target_arch = "wasm32")]
        {
            if self.later.as_ref().is_some_and(|(n, _)| ctx.cumulative_frame_nr() > n + 1) {
                (self.later.take().unwrap().1)();
            } else if self.later.is_some() {
                ctx.request_repaint();
            }
            if self.made.0.elapsed() > Duration::from_millis(300) {
                self.host.tick();
                let old = self.snap.lock().clone();
                let new = snapshot(&*self.host, &mut self.made.1, &old);
                *self.snap.lock() = new;
                self.made.0 = Instant::now();
            }
            ctx.request_repaint_after(Duration::from_millis(300));
        }
        self.s = self.snap.lock().clone();
        self.finish_jobs();
        self.narrow = ctx.content_rect().width() < 640.0;
        if matches!(self.dialog, Dialog::None) && self.host.must_secure() {
            self.open(Dialog::Welcome);
        }
        self.host.fields_begin();
        let pad = |l| egui::Frame::new().fill(BLACK).inner_margin(egui::Margin::symmetric(l, 4));
        egui::TopBottomPanel::top("menu").frame(pad(12)).show_separator_line(false).show(ctx, |ui| self.menu(ui));
        egui::TopBottomPanel::bottom("status").frame(pad(20)).show(ctx, |ui| self.status_bar(ui));
        egui::CentralPanel::default().frame(pad(20)).show(ctx, |ui| {
            self.header(ui);
            self.notices(ui);
            self.transactions(ui);
        });
        self.dialogs(ctx);
        // A platform text box would cover an open menu, so hide them while one is.
        self.host.fields_end(egui::Popup::is_any_open(ctx));
    }
    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 1.0]
    }
}

/// The Yive coin, drawn as shapes so it is sharp at any size and screen.
/// Same design as assets/coin.svg, whose 512-unit coordinates are used here.
fn paint_coin(p: &egui::Painter, rect: egui::Rect) {
    let k = rect.width() / 512.0;
    let at = |x: f32, y: f32| rect.min + vec2(x, y) * k;
    let c = rect.center();
    p.circle_filled(c, 256.0 * k, WHITE);
    p.circle_stroke(c, 219.0 * k, Stroke::new(22.0 * k, BLACK));
    // The Y, in convex pieces: the stem with the fork, then the two arms. The
    // arms run a little into the stem so no seam shows where they meet.
    let (dl, dr) = (vec2(91.9, 139.2).normalized() * 12.0, vec2(-91.9, 139.2).normalized() * 12.0);
    let poly = |pts: Vec<egui::Pos2>| egui::Shape::convex_polygon(pts, BLACK, Stroke::NONE);
    p.add(poly(vec![at(228.7, 284.2), at(257.6, 236.0), at(283.3, 284.2), at(283.3, 367.0), at(228.7, 367.0)]));
    p.add(poly(vec![at(136.8, 145.0), at(199.5, 145.0), at(257.6, 236.0) + dl * k, at(228.7, 284.2) + dl * k]));
    p.add(poly(vec![at(315.9, 145.0), at(375.2, 145.0), at(283.3, 284.2) + dr * k, at(257.6, 236.0) + dr * k]));
}
fn coin(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    paint_coin(ui.painter(), rect);
}

/// The start and end of an address, for lists.
fn short(a: &str, head: usize, tail: usize) -> String {
    if a.len() <= head + tail + 1 {
        return a.to_string();
    }
    format!("{}…{}", &a[..head], &a[a.len() - tail..])
}
fn selection(ctx: &egui::Context, id: egui::Id) -> Option<egui::text::CCursorRange> {
    egui::TextEdit::load_state(ctx, id).and_then(|st| st.cursor.char_range())
}
fn char_to_byte(s: &str, chars: usize) -> usize {
    s.char_indices().nth(chars).map_or(s.len(), |(i, _)| i)
}

#[cfg_attr(target_arch = "wasm32", allow(unused_variables))]
fn open_folder(p: &std::path::Path) {
    #[cfg(not(target_arch = "wasm32"))]
    {
    let cmd = if cfg!(windows) { "explorer" } else if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    let _ = std::process::Command::new(cmd).arg(p).spawn();
    }
}

/// Show a startup error. There is no console to print to.
#[cfg(feature = "gui")]
pub fn alert(msg: &str) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::*;
        let w = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        MessageBoxW(std::ptr::null_mut(), w(msg).as_ptr(), w("Yive").as_ptr(), MB_OK | MB_ICONERROR);
    }
    #[cfg(target_os = "linux")]
    for (cmd, args) in [
        ("zenity", vec!["--error", "--no-markup", "--title=Yive", "--text", msg]),
        ("kdialog", vec!["--title", "Yive", "--error", msg]),
        ("xmessage", vec!["-center", msg]),
    ] {
        if std::process::Command::new(cmd).args(args).status().is_ok() {
            break;
        }
    }
    eprintln!("{msg}");
}
