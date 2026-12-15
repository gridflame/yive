//! The browser wallet at wallet.yive.org: the desktop window on top of a light
//! client instead of a full node.
//!
//! The page talks to one Yive server over a WebSocket (see [`crate::light`]). It
//! does not take the server's word for anything it can check: headers are checked
//! like a full node checks them, proof of work included, and every block is
//! checked against its header before the wallet reads it. Keys never leave the
//! page, and the wallet is only stored, in the browser, once it has a passphrase.
use crate::gui::{self, Host, Snapshot};
use crate::light::{self, HeaderChain, Reply, Request, TxStatus};
use crate::params::Params;
use crate::types::*;
use crate::wallet::{ChainView, Prepared, Submit, Wallet};
use parking_lot::Mutex;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use wasm_bindgen::prelude::*;
use web_time::Instant;
use zeroize::Zeroize;

/// The server the page talks to. The page's security policy allows only this one.
const SERVER: &str = "wss://seed2.yive.org/light";
const SERVER_NAME: &str = "seed2.yive.org";
/// The server for a copy of the page opened on this computer, for testing.
const LOCAL_SERVER: &str = "ws://127.0.0.1:9484/light";

fn local_page() -> bool {
    let host = web_sys::window().and_then(|w| w.location().hostname().ok()).unwrap_or_default();
    host == "localhost" || host == "127.0.0.1"
}
fn server() -> String {
    if local_page() { LOCAL_SERVER } else { SERVER }.to_string()
}

/// Passphrase stretch in the browser: 64 MiB, which phones can spare.
const KDF: (u32, u32) = (64 * 1024, 3);

type Done = Box<dyn FnOnce(Result<Hash, String>) + Send>;

enum Waiting {
    Headers,
    Blocks,
    Mempool,
    /// One of our unconfirmed payments, offered again.
    Resubmit(Hash),
    Send(Box<Prepared>, Done),
}

struct State {
    headers: HeaderChain,
    /// Checked blocks not yet read by the wallet, by height.
    blocks: BTreeMap<u32, Block>,
    next_id: u32,
    waiting: HashMap<u32, (Waiting, Instant)>,
    connected: Option<Instant>,
    /// When the connection was last lost or refused, to retry and to warn.
    down_since: Option<Instant>,
    retry_at: Option<Instant>,
    last_headers: Option<Instant>,
    /// The last headers reply was full, so there are more to fetch.
    more_headers: bool,
    last_mempool: Option<Instant>,
    last_resubmit: Option<Instant>,
    problem: Option<String>,
}

/// The light client. Everything here is touched only from the page's one thread.
pub struct Light {
    params: Params,
    wallet: Mutex<Wallet>,
    st: Mutex<State>,
}

/// The socket and what has arrived on it. A browser object, so it stays out of
/// `Light`, which the window wants to be able to share between threads.
struct Socket {
    ws: web_sys::WebSocket,
    inbox: Rc<RefCell<VecDeque<Vec<u8>>>>,
    open: Rc<RefCell<bool>>,
    closed: Rc<RefCell<bool>>,
    _handlers: Vec<Closure<dyn FnMut(JsValue)>>,
}

thread_local! {
    static SOCKET: RefCell<Option<Socket>> = const { RefCell::new(None) };
}

fn connect() -> Result<(), String> {
    let ws = web_sys::WebSocket::new(&server()).map_err(|_| "cannot open a connection".to_string())?;
    ws.set_binary_type(web_sys::BinaryType::Arraybuffer);
    let inbox = Rc::new(RefCell::new(VecDeque::new()));
    let open = Rc::new(RefCell::new(false));
    let closed = Rc::new(RefCell::new(false));
    let on_message = {
        let inbox = inbox.clone();
        Closure::<dyn FnMut(JsValue)>::new(move |e: JsValue| {
            let e: web_sys::MessageEvent = e.unchecked_into();
            if let Ok(buf) = e.data().dyn_into::<js_sys::ArrayBuffer>() {
                inbox.borrow_mut().push_back(js_sys::Uint8Array::new(&buf).to_vec());
            }
        })
    };
    let on_open = {
        let open = open.clone();
        Closure::<dyn FnMut(JsValue)>::new(move |_| *open.borrow_mut() = true)
    };
    let on_close = {
        let closed = closed.clone();
        Closure::<dyn FnMut(JsValue)>::new(move |_| *closed.borrow_mut() = true)
    };
    ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));
    ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));
    ws.set_onerror(Some(on_close.as_ref().unchecked_ref()));
    SOCKET.with(|s| {
        if let Some(old) = s.borrow_mut().take() {
            let _ = old.ws.close();
        }
        *s.borrow_mut() = Some(Socket { ws, inbox, open, closed, _handlers: vec![on_message, on_open, on_close] });
    });
    Ok(())
}

/// (open, closed) for the current socket.
fn socket_state() -> Option<(bool, bool)> {
    SOCKET.with(|s| s.borrow().as_ref().map(|s| (*s.open.borrow(), *s.closed.borrow())))
}
fn take_messages() -> Vec<Vec<u8>> {
    SOCKET.with(|s| s.borrow().as_ref().map(|s| s.inbox.borrow_mut().drain(..).collect()).unwrap_or_default())
}
fn send_bytes(b: &[u8]) -> bool {
    SOCKET.with(|s| s.borrow().as_ref().is_some_and(|s| s.ws.send_with_u8_array(b).is_ok()))
}
fn close_socket() {
    SOCKET.with(|s| {
        if let Some(old) = s.borrow_mut().take() {
            let _ = old.ws.close();
        }
    });
}

/// The checked part of the header chain, with downloaded blocks, as the wallet sees it.
struct View<'a>(&'a State);

impl View<'_> {
    /// Headers up to here have had their proof of work checked.
    fn top(&self) -> u32 {
        let (checked, _) = self.0.headers.progress();
        checked.saturating_sub(1)
    }
}

impl ChainView for View<'_> {
    fn height(&self) -> u32 {
        self.top()
    }
    fn hash_at(&self, height: u32) -> Option<Hash> {
        (height <= self.top()).then(|| self.0.headers.hash_at(height)).flatten()
    }
    fn is_active(&self, hash: &Hash) -> bool {
        // The wallet asks about its latest blocks, so search from the top.
        (0..=self.top()).rev().take(2000).any(|h| self.0.headers.hash_at(h).as_ref() == Some(hash))
    }
    fn block_at(&self, height: u32) -> Result<Option<Block>, String> {
        let Some(hash) = self.hash_at(height) else { return Ok(None) };
        Ok(self.0.blocks.get(&height).filter(|b| b.header.hash() == hash).cloned())
    }
}

impl Light {
    pub fn new(params: Params) -> Result<Light, String> {
        let mut wallet = Wallet::open_with(PathBuf::from("wallet.dat"), &params, false)?;
        wallet.set_kdf(KDF.0, KDF.1);
        Ok(Light {
            wallet: Mutex::new(wallet),
            st: Mutex::new(State {
                headers: HeaderChain::new(params.clone()),
                blocks: BTreeMap::new(),
                next_id: 1,
                waiting: HashMap::new(),
                connected: None,
                down_since: Some(Instant::now()),
                retry_at: None,
                last_headers: None,
                more_headers: false,
                last_mempool: None,
                last_resubmit: None,
                problem: None,
            }),
            params,
        })
    }

    fn request(st: &mut State, r: &Request, what: Waiting) -> bool {
        let id = st.next_id;
        st.next_id = st.next_id.wrapping_add(1).max(1);
        if !send_bytes(&light::encode_request(id, r)) {
            if let Waiting::Send(_, done) = what {
                done(Err("Not connected to the Yive network. Try again in a moment.".into()));
            }
            return false;
        }
        st.waiting.insert(id, (what, Instant::now()));
        true
    }
    fn busy(st: &State, f: fn(&Waiting) -> bool) -> bool {
        st.waiting.values().any(|(w, _)| f(w))
    }

    fn drop_connection(&self, st: &mut State, why: Option<&str>) {
        close_socket();
        st.connected = None;
        st.down_since.get_or_insert_with(Instant::now);
        st.retry_at = Some(Instant::now() + Duration::from_secs(5));
        if let Some(w) = why {
            st.problem = Some(w.to_string());
        }
        for (_, (w, _)) in st.waiting.drain() {
            if let Waiting::Send(_, done) = w {
                done(Err("The connection dropped before the payment was confirmed as sent. \
                          Check your transactions in a minute before trying again."
                    .into()));
            }
        }
    }

    fn handle(&self, st: &mut State, msg: &[u8]) -> Result<(), String> {
        let (id, reply) = light::decode_reply(msg).map_err(|_| "the server sent something unreadable".to_string())?;
        let Some((what, _)) = st.waiting.remove(&id) else { return Ok(()) };
        match (what, reply) {
            (Waiting::Headers, Reply::Headers { start, headers }) => {
                st.more_headers = headers.len() >= light::MAX_HEADERS;
                if !headers.is_empty() {
                    st.headers.offer(start, &headers, crate::now())?;
                }
            }
            (Waiting::Blocks, Reply::Blocks { start, blocks }) => {
                for (i, b) in blocks.into_iter().enumerate() {
                    let h = start + i as u32;
                    // Anything that does not match its checked header is thrown away.
                    if st.headers.hash_at(h) != Some(b.header.hash()) {
                        break;
                    }
                    if merkle_root(&b.txs) != b.header.merkle {
                        return Err("the server sent a damaged block".into());
                    }
                    st.blocks.insert(h, b);
                }
            }
            (Waiting::Mempool, Reply::Mempool(txs)) => {
                let mut w = self.wallet.lock();
                for tx in &txs {
                    w.on_mempool_tx(tx);
                }
            }
            (Waiting::Resubmit(txid), Reply::Tx(status, _)) => {
                let s = match status {
                    TxStatus::Accepted => Submit::Accepted,
                    TxStatus::Refused => Submit::Refused,
                    TxStatus::Later => Submit::Later,
                };
                let mut s = Some(s);
                self.wallet.lock().resubmit(|tx| if tx.txid() == txid { s.take().unwrap_or(Submit::Later) } else { Submit::Later });
            }
            (Waiting::Send(p, done), Reply::Tx(status, why)) => match status {
                TxStatus::Accepted => {
                    let r = self.wallet.lock().commit(&p);
                    if let Err(e) = r {
                        st.problem = Some(format!("Your payment was sent, but this browser could not save it: {e}"));
                    }
                    done(Ok(p.tx.txid()));
                }
                TxStatus::Refused => done(Err(format!("Payment not sent: {why}"))),
                TxStatus::Later => done(Err("The server could not take the payment just now. Try again in a minute.".into())),
            },
            (Waiting::Send(_, done), Reply::Error(e)) => done(Err(format!("Payment not sent: {e}"))),
            (_, Reply::Error(e)) => return Err(e),
            (Waiting::Send(_, done), _) => done(Err("The server gave an unexpected answer.".into())),
            _ => return Err("the server gave an unexpected answer".into()),
        }
        Ok(())
    }

    /// Feed blocks the wallet has not read yet, and ask for more.
    fn follow(&self, st: &mut State) {
        let tip = st.headers.height();
        {
            let mut w = self.wallet.lock();
            if w.new && w.scanned_height().is_none() && st.headers.is_checked() && !st.more_headers {
                // A wallet made just now has no past: start at the tip.
                if let Some(h) = st.headers.hash_at(tip) {
                    w.start_at(tip, h);
                }
            }
            if let Err(e) = w.sync(&View(st), 500) {
                st.problem = Some(e);
            }
            w.save_if_due();
            let next = w.scanned_height().map_or(0, |h| h + 1);
            st.blocks = st.blocks.split_off(&next);
            let top = View(st).top();
            let have = st.blocks.contains_key(&next);
            if next <= top && !have && !Self::busy(st, |w| matches!(w, Waiting::Blocks)) {
                let count = (top - next + 1).min(light::MAX_BLOCKS as u32) as u16;
                drop(w);
                Self::request(st, &Request::Blocks { start: next, count }, Waiting::Blocks);
            }
        }
    }

    fn resubmit(&self, st: &mut State) {
        let mut pending = vec![];
        self.wallet.lock().resubmit(|tx| {
            pending.push(tx.clone());
            Submit::Later
        });
        for tx in pending {
            let id = tx.txid();
            Self::request(st, &Request::Tx(tx), Waiting::Resubmit(id));
        }
    }
}

impl Host for Light {
    fn params(&self) -> &Params {
        &self.params
    }
    fn wallet(&self) -> &Mutex<Wallet> {
        &self.wallet
    }
    fn tick(&self) {
        let mut st = self.st.lock();
        let st = &mut *st;
        let now = Instant::now();
        // Connect, or notice the connection has gone.
        match socket_state() {
            None if st.retry_at.is_none_or(|t| now >= t) => {
                if let Err(e) = connect() {
                    st.problem = Some(e);
                    st.retry_at = Some(now + Duration::from_secs(5));
                }
            }
            Some((_, true)) => self.drop_connection(st, None),
            Some((true, false)) if st.connected.is_none() => {
                st.connected = Some(now);
                st.down_since = None;
                st.problem = None;
                st.last_headers = None;
                st.last_mempool = None;
                st.last_resubmit = None;
            }
            _ => {}
        }
        for m in take_messages() {
            if let Err(e) = self.handle(st, &m) {
                // A server that sends bad data is dropped; the next one may be fine.
                self.drop_connection(st, Some(&format!("Disconnected: {e}.")));
                return;
            }
        }
        if st.connected.is_none() {
            return;
        }
        if st.waiting.values().any(|(_, t)| t.elapsed() > Duration::from_secs(60)) {
            self.drop_connection(st, Some("The server stopped answering. Reconnecting…"));
            return;
        }
        let due = |t: Option<Instant>, secs: u64| t.is_none_or(|t| t.elapsed() >= Duration::from_secs(secs));
        if (st.more_headers || due(st.last_headers, 15)) && !Self::busy(st, |w| matches!(w, Waiting::Headers)) {
            st.last_headers = Some(now);
            let loc = st.headers.locator();
            Self::request(st, &Request::Headers(loc), Waiting::Headers);
        }
        // Check proof of work a little at a time, so the page stays responsive.
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(120) {
            let (checked, total) = st.headers.progress();
            if checked >= total {
                break;
            }
            if let Err(e) = st.headers.check_some(1) {
                self.drop_connection(st, Some(&format!("Disconnected: {e}.")));
                return;
            }
        }
        self.follow(st);
        let synced = st.headers.is_checked() && !st.more_headers;
        if synced && due(st.last_mempool, 30) && !Self::busy(st, |w| matches!(w, Waiting::Mempool)) {
            st.last_mempool = Some(now);
            Self::request(st, &Request::Mempool, Waiting::Mempool);
        }
        if synced && due(st.last_resubmit, 120) {
            st.last_resubmit = Some(now);
            self.resubmit(st);
        }
    }
    fn status(&self, s: &mut Snapshot) {
        let st = self.st.lock();
        let view = View(&st);
        s.height = view.top();
        s.headers = st.headers.height();
        s.tip = st.headers.hash_at(s.height).unwrap_or_default();
        s.synced = st.headers.is_checked() && !st.more_headers && st.connected.is_some();
        s.net_rate = st.headers.hashrate(120);
        s.difficulty = crate::pow::difficulty(&self.params, st.headers.next_bits());
        let from = s.height.saturating_sub(36).max(1);
        let times = if s.height >= 1 { st.headers.times(from)[..=(s.height - from) as usize].to_vec() } else { vec![] };
        let tip_time = st.headers.header_at(s.height).map_or(0, |h| h.time);
        s.pace = gui::pace(s.synced, crate::pow::block_pace(&times, crate::now()), tip_time);
        s.mining = "Web";
        if let Some(t) = st.connected {
            s.connections = 1;
            s.peers = vec![PeerInfo {
                addr: if local_page() { "127.0.0.1:9484".into() } else { SERVER_NAME.into() },
                inbound: false,
                agent: "wallet server".into(),
                height: st.headers.height(),
                ping_ms: None,
                connected_secs: t.elapsed().as_secs(),
            }];
        }
        s.error = st.problem.clone().or_else(|| match st.down_since {
            Some(t) if t.elapsed() > Duration::from_secs(12) => {
                Some("Cannot reach the Yive network. Check your internet connection. Retrying…".into())
            }
            _ => None,
        });
    }
    fn prepare(&self, to: &str, amount: u64, note: &str, pass: Option<&str>) -> Result<Prepared, String> {
        let st = self.st.lock();
        if st.connected.is_none() {
            return Err("Not connected to the Yive network. Try again in a moment.".into());
        }
        if !(st.headers.is_checked() && !st.more_headers) {
            return Err("Still checking the block chain. Try again when it has finished.".into());
        }
        let view = View(&st);
        let mut w = self.wallet.lock();
        if !w.sync(&view, 500)? {
            return Err("Still reading the block chain for your Yive. Try again in a moment.".into());
        }
        w.prepare(view.top(), to, amount, note, pass)
    }
    fn send(&self, p: &Prepared, done: Done) {
        let mut st = self.st.lock();
        if st.connected.is_none() {
            return done(Err("Not connected to the Yive network. Try again in a moment.".into()));
        }
        Self::request(&mut st, &Request::Tx(p.tx.clone()), Waiting::Send(Box::new(p.clone()), done));
    }
    fn settings_path(&self) -> PathBuf {
        PathBuf::from("settings.json")
    }
    fn must_secure(&self) -> bool {
        !self.wallet.lock().is_kept()
    }
    fn native_field(&self, ctx: &eframe::egui::Context, id: eframe::egui::Id, rect: eframe::egui::Rect, f: gui::NativeField<'_>) -> Option<bool> {
        Some(fields::show(ctx, id, rect, f))
    }
    fn fields_begin(&self) {
        fields::begin();
    }
    fn fields_end(&self, hide_all: bool) {
        fields::end(hide_all);
    }
    fn read_clipboard(&self, done: Box<dyn FnOnce(String) + Send>) {
        let Some(w) = web_sys::window() else { return };
        // The browser may ask first. Nothing happens if it is refused.
        let read = w.navigator().clipboard().read_text();
        wasm_bindgen_futures::spawn_local(async move {
            if let Ok(v) = wasm_bindgen_futures::JsFuture::from(read).await {
                if let Some(text) = v.as_string() {
                    done(text);
                }
            }
        });
    }
}

/// Start the wallet on the page's canvas.
#[wasm_bindgen]
pub async fn start(canvas_id: &str) -> Result<(), JsValue> {
    console_panic();
    let doc = web_sys::window().and_then(|w| w.document()).ok_or("no document")?;
    let canvas: web_sys::HtmlCanvasElement =
        doc.get_element_by_id(canvas_id).ok_or("no canvas")?.dyn_into().map_err(|_| "not a canvas")?;
    let host = Arc::new(Light::new(Params::mainnet()).map_err(|e| JsValue::from_str(&e))?);
    eframe::WebRunner::new()
        .start(canvas, eframe::WebOptions::default(), Box::new(move |cc| Ok(Box::new(gui::App::new(cc, host)))))
        .await
}

/// Report panics in the browser console rather than failing silently.
fn console_panic() {
    std::panic::set_hook(Box::new(|info| {
        web_sys::console::error_1(&JsValue::from_str(&info.to_string()));
    }));
}

/// Real browser text boxes laid over the window's fields. A field drawn on the
/// canvas gets none of the system's own text handling: no long-press Paste on a
/// phone, no right-click menu, no password manager. These boxes have all of it.
mod fields {
    use super::*;
    use eframe::egui;
    use std::collections::HashMap;

    struct Field {
        el: web_sys::HtmlElement,
        /// The value last seen in, or put in, the box.
        last: String,
        used: bool,
    }

    thread_local! {
        static FIELDS: RefCell<HashMap<u64, Field>> = RefCell::new(HashMap::new());
    }

    fn value(el: &web_sys::HtmlElement) -> String {
        js_sys::Reflect::get(el, &"value".into()).ok().and_then(|v| v.as_string()).unwrap_or_default()
    }
    fn set_value(el: &web_sys::HtmlElement, v: &str) {
        let _ = js_sys::Reflect::set(el, &"value".into(), &v.into());
    }

    fn make(multiline: bool) -> Option<web_sys::HtmlElement> {
        let doc = web_sys::window()?.document()?;
        let el: web_sys::HtmlElement = doc.create_element(if multiline { "textarea" } else { "input" }).ok()?.dyn_into().ok()?;
        el.set_class_name("yf");
        for (k, v) in [("autocapitalize", "off"), ("autocorrect", "off"), ("spellcheck", "false")] {
            let _ = el.set_attribute(k, v);
        }
        doc.body()?.append_child(&el).ok()?;
        Some(el)
    }

    pub fn begin() {
        FIELDS.with(|f| f.borrow_mut().values_mut().for_each(|x| x.used = false));
    }

    /// Place and update the box for `id`. Returns whether it has focus.
    pub fn show(ctx: &egui::Context, id: egui::Id, rect: egui::Rect, f: gui::NativeField<'_>) -> bool {
        let key = id.value();
        FIELDS.with(|all| {
            let mut all = all.borrow_mut();
            if !all.contains_key(&key) {
                let Some(el) = make(f.multiline) else { return false };
                all.insert(key, Field { el, last: String::new(), used: false });
            }
            let x = all.get_mut(&key).unwrap();
            x.used = true;
            let el = &x.el;
            let _ = el.set_attribute("type", if f.password { "password" } else { "text" });
            let _ = el.set_attribute("autocomplete", f.autocomplete);
            let _ = el.set_attribute("placeholder", f.hint);
            // Typing in the box wins; otherwise the window may have changed the text.
            let now = value(el);
            if now != x.last {
                f.text.zeroize();
                *f.text = now.clone();
                x.last = now;
            } else if *f.text != x.last {
                set_value(el, f.text);
                x.last = f.text.clone();
            }
            // One point is one CSS pixel at the browser's own zoom.
            let k = ctx.zoom_factor();
            let st = el.style();
            for (p, v) in [
                ("left", rect.left() * k),
                ("top", rect.top() * k),
                ("width", rect.width() * k),
                ("height", rect.height() * k),
            ] {
                let _ = st.set_property(p, &format!("{v}px"));
            }
            let _ = st.set_property("display", "block");
            let doc = web_sys::window().and_then(|w| w.document());
            let focused = doc.and_then(|d| d.active_element()).is_some_and(|a| a == **el);
            if focused {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
            focused
        })
    }

    /// Hide boxes not shown this frame, and empty them: they may hold a passphrase.
    pub fn end(hide_all: bool) {
        FIELDS.with(|all| {
            for x in all.borrow_mut().values_mut() {
                if !x.used || hide_all {
                    let _ = x.el.style().set_property("display", "none");
                }
                if !x.used && !x.last.is_empty() {
                    set_value(&x.el, "");
                    x.last.zeroize();
                }
            }
        })
    }
}
