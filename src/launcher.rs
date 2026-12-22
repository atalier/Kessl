//! The launcher window (`kessl` without arguments), in three tabs: **Remote access** (the
//! account's computers, through the kessl server, and letting them reach this one), **Local
//! network** (links and one-time codes: connect with one, recent hosts, and letting people on this
//! network connect with this computer's link or a code) and **Settings**. Sessions run in this process: a client session on its own thread (its windows
//! have their own message loop), the host on a tokio runtime. Server calls block: they run on
//! threads of their own.

use crate::account;
use crate::service;
use crate::store::{self, Account, Settings, Store};
use crate::update::Channel;
use anyhow::Result;
use kessl_net::rendezvous::HostLink;
use kessl_proto::link::ShareLink;
use kessl_proto::media::VideoCodec;
use kessl_proto::server::Computer;
use kessl_ui::egui::{self, Align, Color32, Layout, RichText, Vec2};
use kessl_ui::style;
use kessl_ui::tray::TrayItem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The computer list is fetched again this often while the window is open.
const REFRESH: Duration = Duration::from_secs(10);

/// What reports hold (the question at the first start, and the checkbox).
const REPORTS_CONTENT: &str = "When Kessl crashes or hits an error, the details go to its developers: the error, \
     the recent log, this computer's name and its network addresses. Your Kessl server also learns how each \
     connection went (direct, relayed or failed) and how each session ran (latency, bitrate, losses). Nothing \
     you see or type is sent.";

#[derive(Default)]
enum Phase {
    #[default]
    Idle,
    Connecting(String),
    Connected(String),
}

/// Written by the session thread.
#[derive(Default)]
struct SessionState {
    phase: Phase,
    /// Set when the session ends (`Err`: why).
    ended: Option<Result<(), String>>,
}

/// The launcher's tabs.
#[derive(Clone, Copy, Default, PartialEq)]
enum Tab {
    #[default]
    Remote,
    Local,
    Settings,
}

/// What this computer lets in: the account's computers through the server (`remote`), anyone on
/// this network holding its link (`link`), and whoever has a one-time code (`codes`, while one
/// waits or its guest is connected). The host runs while any is on.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
struct Sharing {
    remote: bool,
    link: bool,
    codes: bool,
}

impl Sharing {
    fn any(self) -> bool {
        self.remote || self.link || self.codes
    }
}

#[derive(Default)]
struct HostState {
    /// The host runs with these (set by its thread once the previous host is gone).
    running: Sharing,
    /// Listening (the share link, if it is accepted, is known then).
    ready: bool,
    link: Option<ShareLink>,
    guests: Vec<String>,
    error: Option<String>,
    /// Sharing through the server: (ok, text).
    server: Option<(bool, String)>,
}

/// The kessl service, as last seen, and its install or removal (by an elevated process).
struct ServiceUi {
    state: service::State,
    checked: Instant,
    /// Installing (`Some(true)`) or removing it.
    changing: Option<bool>,
    error: Option<String>,
    /// What the service's host said last (`Err`: why it could not), asked on a thread.
    status: Option<Result<service::AgentStatus, String>>,
    asking: bool,
    asked: Option<Instant>,
    /// The service's link, when it accepts it and shares with this user's identity (they
    /// installed it).
    link: Option<ShareLink>,
    /// A one-time code asked of the service's host, once it answered.
    code: Option<Result<String, String>>,
    code_pending: bool,
    /// Why the service could not be shown on, or hidden from, the network.
    visible_error: Option<String>,
}

impl Default for ServiceUi {
    fn default() -> Self {
        Self {
            state: service::state(),
            checked: Instant::now(),
            changing: None,
            error: None,
            status: None,
            asking: false,
            asked: None,
            link: None,
            code: None,
            code_pending: false,
            visible_error: None,
        }
    }
}

/// A newer kessl, as the update thread last saw it.
#[derive(Default)]
struct UpdateUi {
    available: Option<crate::update::Available>,
    /// The last check, and the channel it was on.
    checked: Option<(Instant, Channel)>,
    checking: bool,
    /// Why the last check failed.
    check_error: Option<String>,
    /// Downloading and starting the installer.
    installing: bool,
    error: Option<String>,
    /// Setting the service's channel (Windows asks for administrator rights), and why that
    /// failed.
    service_changing: bool,
    service_error: Option<String>,
}

/// Asks the service's host how it is, and works out whether its link is this user's (and
/// accepted).
fn service_status() -> (Result<service::AgentStatus, String>, Option<ShareLink>) {
    let status = match service::ask(&service::Request::Status) {
        Ok(service::Reply::Status(s)) => s,
        Ok(service::Reply::Refused(why)) => return (Err(why), None),
        Ok(_) => return (Err("unexpected answer from the service's host".into()), None),
        Err(e) => return (Err(format!("{e:#}")), None),
    };
    let dir = kessl_net::identity::default_config_dir();
    let link = (status.share_link && dir.join("host-cert.der").exists())
        .then(|| kessl_net::identity::HostIdentity::load_or_create(&dir, false).ok())
        .flatten()
        .filter(|own| own.fingerprint == status.fingerprint && kessl_net::rendezvous::token_id(&own.token) == status.token_id)
        .and_then(|_| service::link(&dir).ok());
    (Ok(status), link)
}

/// Signing in, written by its thread.
#[derive(Default)]
struct LoginState {
    code: Option<String>,
    url: Option<String>,
    done: Option<Result<Account, String>>,
}

/// The account's computers, written by the fetching thread.
#[derive(Default)]
struct ComputerList {
    loading: bool,
    list: Vec<Computer>,
    error: Option<String>,
    fetched: Option<Instant>,
    /// The server no longer knows this app.
    signed_out: bool,
}

struct AccountUi {
    server: String,
    login: Option<(Arc<Mutex<LoginState>>, Arc<AtomicBool>)>,
    computers: Arc<Mutex<ComputerList>>,
    error: Option<String>,
}

impl Default for AccountUi {
    fn default() -> Self {
        Self {
            // kessl's public server, unless the user types their own
            server: kessl_proto::DEFAULT_SERVER.to_string(),
            login: None,
            computers: Arc::default(),
            error: None,
        }
    }
}

struct Launcher {
    store: Store,
    link: String,
    error: Option<String>,
    session: Arc<Mutex<SessionState>>,
    /// Link of the session being opened (saved to the recent list once connected).
    pending: Option<ShareLink>,
    host: Arc<Mutex<HostState>>,
    stop_host: Option<tokio::sync::oneshot::Sender<()>>,
    /// The host's thread: the next host waits for it (the port must be free).
    host_thread: Option<std::thread::JoinHandle<()>>,
    /// What the user asked for; the host follows ([`Launcher::apply_sharing`]).
    sharing: Sharing,
    /// What the host was last started with.
    started: Sharing,
    tab: Tab,
    /// The warning shown before local hosting starts is open.
    confirm_local: bool,
    copied: Option<Instant>,
    account: AccountUi,
    /// A link the app was opened with (clicked in a browser or a chat): connects at once.
    open: Option<String>,
    service: Arc<Mutex<ServiceUi>>,
    /// Start sharing at the first frame (started at sign-in).
    start_sharing: bool,
    update: Arc<Mutex<UpdateUi>>,
    /// What the Restart Manager starts after an update: hosting or not.
    restart_as: Option<bool>,
    /// One-time codes of the hosts this launcher runs (kept from one host to the next).
    codes: Arc<kessl_net::lan::CodeBook>,
    /// The code shown, and when it was made.
    code: Option<(String, Instant)>,
    code_error: Option<String>,
    /// The computers this network shows.
    around: Arc<Mutex<Around>>,
    /// The one the user wants to connect to, and the code they type.
    joining: Option<(kessl_net::lan::Found, String)>,
}

/// The computers on this network, written by the thread looking for them.
#[derive(Default)]
struct Around {
    looking: bool,
    looked: Option<Instant>,
    list: Vec<kessl_net::lan::Found>,
    error: Option<String>,
}

/// How often the launcher looks for computers on this network, while it shows them.
const LOOK_AROUND: Duration = Duration::from_secs(8);

/// Tray menu entries.
const TRAY_OPEN: u32 = 1;
const TRAY_SHARE: u32 = 2;
const TRAY_COPY: u32 = 3;
const TRAY_QUIT: u32 = 4;

/// How the launcher starts.
#[derive(Clone, Copy, PartialEq)]
pub enum Start {
    /// Its window shows.
    Window,
    /// In the notification area (at sign-in, after an update): hosting if "Host when Kessl
    /// starts" is on, or if `host`.
    Background { host: bool },
}

/// With a launcher already open in this session, hands it what this start is for (`open`: a
/// link to connect to; else `start`) and returns true: this process has nothing more to do.
/// Called before logging starts, so that the open launcher's log is left alone.
pub fn forward(open: Option<&str>, start: Start) -> bool {
    let message = match (open, start) {
        (Some(link), _) => format!("open {link}"),
        (None, Start::Background { host: true }) => "host".to_string(),
        (None, Start::Background { host: false }) => "background".to_string(),
        (None, Start::Window) => "show".to_string(),
    };
    // isolated setups (tests: two launchers with their own settings) do not share the window
    std::env::var_os("KESSL_CONFIG_DIR").is_none() && kessl_ui::app::forward_to_running(&message)
}

/// The launcher window; `open`: a link to connect to at once.
pub fn run(open: Option<String>, start: Start) -> Result<()> {
    kessl_media::capture::set_dpi_awareness();
    crate::protocol::register();
    let store = Store::load();
    let background = start != Start::Window;
    let mut app = Launcher {
        start_sharing: start == Start::Background { host: true } || host_at_start(&store),
        update: Arc::default(),
        restart_as: None,
        open,
        store,
        link: String::new(),
        error: None,
        session: Arc::default(),
        pending: None,
        host: Arc::default(),
        stop_host: None,
        host_thread: None,
        sharing: Sharing::default(),
        started: Sharing::default(),
        tab: Tab::default(),
        confirm_local: false,
        copied: None,
        account: AccountUi::default(),
        service: Arc::default(),
        codes: Arc::default(),
        code: None,
        code_error: None,
        around: Arc::default(),
        joining: None,
    };
    app.codes.set_visible(app.store.visible_on_network);
    let options = kessl_ui::app::Options { tray: Some("Kessl".into()), hidden: background };
    kessl_ui::app::run_with("Kessl", (540.0, 720.0), options, |ui, frame| app.ui(ui, frame))?;
    if let Some((_, cancel)) = &app.account.login {
        cancel.store(true, Ordering::Relaxed);
    }
    if let Some(stop) = app.stop_host.take() {
        let _ = stop.send(());
    }
    if let Some(thread) = app.host_thread.take() {
        let _ = thread.join();
    }
    Ok(())
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(18.0);
    ui.label(RichText::new(title).size(13.0).strong().color(style::MUTED));
    ui.add_space(6.0);
}

fn ago(t: u64) -> String {
    let s = store::now().saturating_sub(t);
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86400 => format!("{} h ago", s / 3600),
        _ => format!("{} days ago", s / 86400),
    }
}

fn primary_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).strong().color(Color32::WHITE)).fill(style::ACCENT).min_size(Vec2::new(96.0, 32.0))
}

impl Launcher {
    fn busy(&self) -> bool {
        !matches!(self.session.lock().unwrap().phase, Phase::Idle)
    }

    /// Account threads → UI: a finished sign-in, an app the server no longer knows.
    fn poll_account(&mut self, ctx: &egui::Context) {
        let done = self.account.login.as_ref().and_then(|(state, _)| state.lock().unwrap().done.take());
        if let Some(done) = done {
            self.account.login = None;
            match done {
                Ok(acc) => {
                    if let Some(old) = self.store.account.replace(acc)
                        && old.server != self.store.account.as_ref().map_or("", |a| a.server.as_str())
                    {
                        std::thread::spawn(move || account::logout(&old));
                    }
                    self.save_settings();
                    *self.account.computers.lock().unwrap() = ComputerList::default();
                    self.refresh_computers(ctx);
                }
                Err(e) => self.account.error = Some(e),
            }
        }
        let signed_out = std::mem::take(&mut self.account.computers.lock().unwrap().signed_out);
        if signed_out {
            self.store.account = None;
            self.save_settings();
            self.account.error = Some("This computer was signed out of the server: sign in again.".into());
        }
    }

    fn sign_in(&mut self, ctx: &egui::Context) {
        let server = match account::normalize_url(&self.account.server) {
            Ok(s) => s,
            Err(e) => {
                self.account.error = Some(format!("{e:#}"));
                return;
            }
        };
        self.account.error = None;
        let state = Arc::new(Mutex::new(LoginState::default()));
        let cancel = Arc::new(AtomicBool::new(false));
        self.account.login = Some((state.clone(), cancel.clone()));
        let machine_id = self.store.machine_id();
        self.save_settings();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let pending = |p: &kessl_proto::server::LoginPending| {
                let mut s = state.lock().unwrap();
                s.code = Some(p.user_code.clone());
                s.url = Some(p.verification_url.clone());
                ctx.request_repaint();
            };
            let res = account::login(&server, &machine_id, &crate::hostname(), pending, &cancel);
            state.lock().unwrap().done = Some(res.map_err(|e| format!("{e:#}")));
            ctx.request_repaint();
        });
    }

    fn sign_out(&mut self) {
        if let Some(acc) = self.store.account.take() {
            std::thread::spawn(move || account::logout(&acc));
            self.save_settings();
        }
        *self.account.computers.lock().unwrap() = ComputerList::default();
    }

    /// Fetches the computer list (in the background).
    fn refresh_computers(&self, ctx: &egui::Context) {
        let Some(acc) = self.store.account.clone() else { return };
        let list = self.account.computers.clone();
        {
            let mut l = list.lock().unwrap();
            if l.loading {
                return;
            }
            l.loading = true;
        }
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let res = account::computers(&acc);
            let mut l = list.lock().unwrap();
            l.loading = false;
            l.fetched = Some(Instant::now());
            match res {
                Ok(computers) => {
                    l.list = computers;
                    l.error = None;
                }
                Err(e) if e.is::<account::SignedOut>() => l.signed_out = true,
                Err(e) => l.error = Some(format!("{e:#}")),
            }
            ctx.request_repaint();
        });
    }

    /// Session thread → UI: save the host once connected, show the window again at the end.
    fn poll(&mut self, frame: &kessl_ui::app::AppFrame) {
        let mut s = self.session.lock().unwrap();
        if let Phase::Connected(name) = &s.phase
            && let Some(link) = self.pending.take()
        {
            self.store.remember(name, &link);
            if let Err(e) = self.store.save() {
                tracing::warn!("cannot save recent hosts: {e:#}");
            }
            frame.minimize();
        }
        if let Some(end) = s.ended.take() {
            self.pending = None;
            self.error = end.err();
            // hidden in the notification area: it stays there
            if frame.is_visible() {
                frame.restore();
            }
        }
    }

    fn save_settings(&self) {
        if let Err(e) = self.store.save() {
            tracing::warn!("cannot save settings: {e:#}");
        }
    }

    fn connect(&mut self, ctx: &egui::Context, link: &str) {
        if !link.trim().starts_with(crate::protocol::PREFIX)
            && let Some(code) = kessl_net::lan::normalize_code(link)
        {
            // the link it finds works once: not saved
            self.pending = None;
            let label = "the computer with this code".to_string();
            self.start_session(ctx, label, move || Ok(kessl_client::Target::Code(code)));
            return;
        }
        let link = match ShareLink::parse(link.trim()) {
            Ok(l) => l,
            Err(e) => {
                self.error = Some(format!("{e:#}"));
                return;
            }
        };
        let label = format!("{}:{}", link.host, link.port);
        self.pending = Some(link.clone());
        self.start_session(ctx, label, move || Ok(kessl_client::Target::Link(link)));
    }

    fn connect_computer(&mut self, ctx: &egui::Context, computer: &Computer) {
        let Some(acc) = self.store.account.clone() else { return };
        let id = computer.id;
        self.pending = None;
        // another account's computer: the person there accepts first (unless a co-owner)
        let label = match &computer.owner {
            Some(_) if !computer.co_owner => format!("{}: waiting for the person there to accept", computer.name),
            _ => computer.name.clone(),
        };
        self.start_session(ctx, label, move || {
            let (server, token) = account::server_account(&acc)?;
            Ok(kessl_client::Target::Computer { server, token, computer_id: id })
        });
    }

    /// Runs a client session on a thread of its own; `target` is resolved there (it may block).
    fn start_session(
        &mut self,
        ctx: &egui::Context,
        label: String,
        target: impl FnOnce() -> Result<kessl_client::Target> + Send + 'static,
    ) {
        self.error = None;
        let s: Settings = self.store.settings.clone();
        let reports = self.store.reports;
        let config = move |target| kessl_client::ClientConfig {
            target,
            client_name: crate::hostname(),
            codecs: if s.hevc { vec![VideoCodec::Hevc, VideoCodec::H264] } else { vec![VideoCodec::H264, VideoCodec::Hevc] },
            bitrate_kbps: s.bitrate_mbps * 1000,
            adaptive: s.adaptive,
            max_fps: s.fps,
            audio: true,
            input: s.input,
            displays: if s.all_displays { kessl_client::DisplaySelection::All } else { kessl_client::DisplaySelection::Primary },
            fullscreen: s.fullscreen,
            files: true,
            send_files: Vec::new(),
            record: false,
            reports,
        };
        self.session.lock().unwrap().phase = Phase::Connecting(label);
        let state = self.session.clone();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new().name("kessl-session".into()).spawn(move || {
            let connected = std::cell::Cell::new(false);
            let res = target().and_then(|target| {
                kessl_client::run_with(
                    config(target),
                    |host| {
                        connected.set(true);
                        state.lock().unwrap().phase = Phase::Connected(host.to_string());
                        ctx.request_repaint();
                    },
                    // in the background: the launcher shows the end of the session at once
                    |report| drop(std::thread::Builder::new().name("kessl-report".into()).spawn(|| crate::report::session_quality(report))),
                )
            });
            if let Err(e) = &res {
                crate::report::failure(if connected.get() { "Session ended with an error" } else { "Connection failed" }, e);
            }
            let mut s = state.lock().unwrap();
            s.phase = Phase::Idle;
            s.ended = Some(res.map_err(|e| format!("{e:#}")));
            ctx.request_repaint();
        });
        if let Err(e) = spawned {
            self.session.lock().unwrap().phase = Phase::Idle;
            self.error = Some(e.to_string());
        }
    }

    /// Starts, restarts or stops the host so that it follows [`Self::sharing`]. A change restarts
    /// it: guests connected are let go (turning the link off ends the sessions it let in).
    fn apply_sharing(&mut self, ctx: &egui::Context) {
        let mut wanted = self.sharing;
        // through the server needs an account; the service shares instead of this launcher
        wanted.remote &= self.store.account.is_some();
        if self.service_installed() {
            wanted = Sharing::default();
        }
        if wanted == self.started {
            return;
        }
        // codes only need a host running: one that runs already keeps its guests
        if self.started.any() && wanted.any() && (wanted.remote, wanted.link) == (self.started.remote, self.started.link) {
            self.started = wanted;
            self.host.lock().unwrap().running.codes = wanted.codes;
            return;
        }
        if let Some(stop) = self.stop_host.take() {
            let _ = stop.send(());
        }
        let previous = self.host_thread.take();
        let new_link = wanted.link && !self.started.link;
        self.started = wanted;
        if !wanted.any() {
            // the stopping host resets the state when it ends
            if let Some(thread) = previous {
                self.host_thread = Some(thread);
            }
            return;
        }
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        self.stop_host = Some(stop);
        let state = self.host.clone();
        let ctx = ctx.clone();
        let mut cfg = kessl_host::HostConfig {
            bind: std::net::SocketAddr::from(([0u16; 8], kessl_proto::DEFAULT_PORT)),
            config_dir: kessl_net::identity::default_config_dir(),
            // each time the link is turned on, a new one: links given before stay refused
            rotate_token: new_link,
            allow_link: wanted.link,
            public_addr: None,
            host_name: crate::hostname(),
            test_pattern: false,
            allow_input: true,
            files: kessl_host::FileAccess::Here,
            server: None,
            codes: self.codes.clone(),
            confirm: Some(crate::confirm::here(false)),
        };
        let acc = self.store.account.clone().filter(|_| wanted.remote);
        let spawned = std::thread::Builder::new().name("kessl-host".into()).spawn(move || {
            if let Some(previous) = previous {
                let _ = previous.join();
            }
            *state.lock().unwrap() = HostState { running: wanted, ..Default::default() };
            ctx.request_repaint();
            if let Some(acc) = acc {
                match account::server_account(&acc) {
                    Ok((info, token)) => cfg.server = Some(kessl_host::ServerAccount { info, token }),
                    Err(e) => state.lock().unwrap().server = Some((false, format!("{e:#}"))),
                }
            }
            let events = {
                let state = state.clone();
                let ctx = ctx.clone();
                Arc::new(move |e: kessl_host::HostEvent| {
                    let mut s = state.lock().unwrap();
                    match e {
                        kessl_host::HostEvent::Ready(link) => {
                            s.ready = true;
                            s.link = link;
                        }
                        kessl_host::HostEvent::GuestConnected(g) => s.guests.push(g),
                        kessl_host::HostEvent::GuestLeft(g) => {
                            if let Some(i) = s.guests.iter().position(|x| *x == g) {
                                s.guests.remove(i);
                            }
                        }
                        kessl_host::HostEvent::Server(HostLink::Online { email, .. }) => {
                            s.server = Some((true, format!("Your computers ({email}) can connect through the server")))
                        }
                        kessl_host::HostEvent::Server(HostLink::Offline { reason, retrying }) => {
                            let retry = if retrying { " (retrying)" } else { "" };
                            s.server = Some((false, format!("Server unreachable: {reason}{retry}")))
                        }
                        kessl_host::HostEvent::Server(HostLink::NotShared { reason }) => {
                            s.server = Some((false, format!("Not shared through the server: {reason}")))
                        }
                        kessl_host::HostEvent::Server(HostLink::Incoming { .. }) => {}
                    }
                    ctx.request_repaint();
                })
            };
            let res = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_name("kessl-net")
                .enable_all()
                .build()
                .map_err(anyhow::Error::from)
                .and_then(|rt| {
                    rt.block_on(kessl_host::serve(cfg, events, async {
                        let _ = stopped.await;
                    }))
                });
            if let Err(e) = &res {
                crate::report::failure("Hosting stopped with an error", e);
            }
            let mut s = state.lock().unwrap();
            *s = HostState { error: res.err().map(|e| format!("{e:#}")), ..Default::default() };
            ctx.request_repaint();
        });
        match spawned {
            Ok(thread) => self.host_thread = Some(thread),
            Err(e) => *self.host.lock().unwrap() = HostState { error: Some(e.to_string()), ..Default::default() },
        }
    }

    /// The host stopped on an error: what the user asked for is off again (they turn it back on).
    fn host_failed(&mut self) {
        let failed = {
            let h = self.host.lock().unwrap();
            h.error.is_some() && !h.running.any() && self.started.any() && self.stop_host.is_some()
                && self.host_thread.as_ref().is_some_and(|t| t.is_finished())
        };
        if failed {
            // not again and again: the user turns it on again
            self.codes.set_visible(false);
            self.sharing = Sharing::default();
            self.started = Sharing::default();
            self.stop_host = None;
            self.host_thread = None;
        }
    }

    /// The window's close button, the tray icon, and other starts of the app.
    fn window(&mut self, ctx: &egui::Context, frame: &mut kessl_ui::app::AppFrame) {
        for message in frame.received() {
            if let Some(link) = message.strip_prefix("open ") {
                frame.show();
                self.link = link.to_string();
                self.connect(ctx, link);
            } else if message == "host" {
                self.start_sharing = true;
            } else if message == "background" {
                // started at sign-in while open already: host, if asked to
                self.start_sharing = host_at_start(&self.store);
            } else {
                frame.show();
            }
        }
        if std::mem::take(&mut self.start_sharing) {
            // the account's computers can connect (never the link: it is for now only)
            self.sharing.remote = true;
        }
        self.host_failed();
        // a code used, expired or cancelled, and its guest gone: no more hosting for codes
        if self.service_installed() {
            self.codes.set_visible(false); // the service does it
        }
        if self.codes.is_visible() {
            // seen while it hosts: a host runs, and lets in only who has a code
            self.sharing.codes = true;
        } else if self.sharing.codes && self.codes.is_empty() && self.host.lock().unwrap().guests.is_empty() {
            self.sharing.codes = false;
        }
        if !self.codes.is_empty() {
            // codes expire without anything else happening
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        self.apply_sharing(ctx);
        if frame.close_requested() {
            if self.store.quit_on_close {
                frame.close();
            } else {
                frame.hide();
                if !self.store.tray_explained {
                    frame.notify("Kessl is still running", "Its icon stays here. Right-click it to quit.");
                    self.store.tray_explained = true;
                    self.save_settings();
                }
            }
        }
        while let Some(command) = frame.tray_command() {
            match command {
                TRAY_OPEN => frame.show(),
                TRAY_SHARE => {
                    self.sharing.remote = !self.sharing.remote;
                    self.apply_sharing(ctx);
                }
                TRAY_COPY => {
                    if let Some(link) = self.host.lock().unwrap().link.clone() {
                        kessl_ui::clipboard::set_text(&link.to_string());
                        self.copied = Some(Instant::now());
                    }
                }
                TRAY_QUIT => frame.close(),
                _ => {}
            }
        }
        let (running, guests, has_link) = {
            let h = self.host.lock().unwrap();
            (h.running.any(), h.guests.len(), h.link.is_some())
        };
        let tooltip = match (running, guests) {
            (false, _) => "Kessl".to_string(),
            (true, 0) => "Kessl: sharing this computer".to_string(),
            (true, 1) => "Kessl: sharing this computer, 1 guest".to_string(),
            (true, n) => format!("Kessl: sharing this computer, {n} guests"),
        };
        let mut items = vec![TrayItem::entry(TRAY_OPEN, "Open Kessl"), TrayItem::Separator];
        if !self.service_installed() {
            let remote = self.host.lock().unwrap().running.remote;
            items.push(TrayItem::entry(TRAY_SHARE, "Hosting").checked(remote).enabled(self.store.account.is_some()));
            if has_link {
                items.push(TrayItem::entry(TRAY_COPY, "Copy the link to this computer"));
            }
            items.push(TrayItem::Separator);
        }
        items.push(TrayItem::entry(TRAY_QUIT, "Quit Kessl"));
        frame.set_tray(&tooltip, items);

        // an update closes this launcher: started again as it is now (the link stays off)
        let remote = self.sharing.remote;
        if self.restart_as != Some(remote) {
            crate::update::register_restart(remote);
            self.restart_as = Some(remote);
        }
        self.check_update(ctx, false);
    }

    /// Looks for a newer version at start, then twice a day, on the user's channel; again when
    /// the channel changes, or `now`.
    fn check_update(&self, ctx: &egui::Context, now: bool) {
        let channel = self.store.update_channel;
        let mut u = self.update.lock().unwrap();
        let recent = u.checked.is_some_and(|(t, c)| c == channel && t.elapsed() < crate::update::CHECK_EVERY);
        if u.checking || u.installing || (recent && !now) {
            return;
        }
        u.checking = true;
        let state = self.update.clone();
        let ctx = ctx.clone();
        let _ = std::thread::Builder::new().name("kessl-update".into()).spawn(move || {
            let found = crate::update::check(channel);
            let mut u = state.lock().unwrap();
            u.checking = false;
            u.checked = Some((Instant::now(), channel));
            match found {
                Ok(available) => {
                    if let Some(a) = &available {
                        tracing::info!("Kessl {} is available ({} channel)", a.label(), channel.name());
                    }
                    u.available = available;
                    u.check_error = None;
                }
                Err(e) => {
                    tracing::info!("cannot check for updates: {e:#}");
                    u.check_error = Some(format!("{e:#}"));
                }
            }
            ctx.request_repaint();
        });
    }

    fn update_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let (available, installing, error) = {
            let u = self.update.lock().unwrap();
            (u.available.clone(), u.installing, u.error.clone())
        };
        let Some(available) = available else { return };
        ui.add_space(12.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!("Kessl {} is available.", available.label()));
                if installing {
                    ui.spinner();
                    ui.label(RichText::new("Downloading…").color(style::MUTED));
                } else if crate::update::installed_by_msi() {
                    if ui.add(primary_button("Update")).on_hover_text("Windows asks for administrator rights").clicked() {
                        self.install_update(ctx, available.clone());
                    }
                } else if ui.button("Download").clicked()
                    && let Err(e) = account::open_browser(&available.page)
                {
                    self.update.lock().unwrap().error = Some(format!("{e:#}"));
                }
            });
            if let Some(e) = error {
                ui.label(RichText::new(e).size(12.0).color(style::DANGER));
            }
        });
    }

    /// The channel, and a check now (Settings). The banner above the tabs offers what it finds.
    fn updates_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        section(ui, "UPDATES");
        let mut channel = self.store.update_channel;
        ui.horizontal(|ui| {
            ui.label("Channel");
            ui.radio_value(&mut channel, Channel::Stable, "Stable");
            ui.radio_value(&mut channel, Channel::Canary, "Canary");
        });
        if channel != self.store.update_channel {
            self.store.update_channel = channel;
            self.save_settings();
            self.update.lock().unwrap().available = None;
            self.check_update(ctx, true);
        }
        match channel {
            Channel::Stable => hint(ui, "The releases."),
            Channel::Canary => hint(ui, "The pre-releases too: changes sooner, but less tested."),
        }
        if channel == Channel::Stable && crate::VERSION.contains('-') {
            hint(ui, "This is a pre-release: you keep it until a release is newer.");
        }
        let (checking, checked, error, available) = {
            let u = self.update.lock().unwrap();
            (u.checking, u.checked, u.check_error.clone(), u.available.clone())
        };
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.add_enabled(!checking, egui::Button::new("Check for updates")).clicked() {
                self.check_update(ctx, true);
            }
            if checking {
                ui.spinner();
                ui.label(RichText::new("Checking…").color(style::MUTED));
            } else if let Some(a) = &available {
                ui.label(format!("Kessl {} is available.", a.label()));
            } else if error.is_none()
                && let Some((t, _)) = checked
            {
                let when = ago(store::now().saturating_sub(t.elapsed().as_secs()));
                ui.label(RichText::new(format!("Up to date · checked {when}")).color(style::MUTED));
            }
        });
        if let Some(e) = error.filter(|_| !checking) {
            ui.label(RichText::new(format!("Cannot check for updates: {e}")).size(12.0).color(style::DANGER));
        }
        self.service_channel_ui(ui, ctx);
    }

    /// The channel the service installs updates from, when it differs (Settings).
    fn service_channel_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if !self.service_installed() {
            return;
        }
        let ours = self.store.update_channel;
        let theirs = match &self.service.lock().unwrap().status {
            Some(Ok(s)) => Some(s.update_channel),
            _ => None,
        };
        let (changing, error) = {
            let u = self.update.lock().unwrap();
            (u.service_changing, u.service_error.clone())
        };
        ui.add_space(4.0);
        match theirs {
            Some(c) if c == ours => hint(ui, "The Kessl service installs updates by itself, from the same channel."),
            Some(c) => {
                hint(ui, &format!("The Kessl service installs updates by itself, from the {} channel.", c.name()));
                ui.horizontal(|ui| {
                    let button = egui::Button::new(format!("Use {} for the service too", ours.name()));
                    if ui.add_enabled(!changing, button).on_hover_text("Windows asks for administrator rights").clicked() {
                        self.set_service_channel(ctx, ours);
                    }
                    if changing {
                        ui.spinner();
                    }
                });
            }
            None => hint(ui, "The Kessl service installs updates by itself."),
        }
        if let Some(e) = error {
            ui.label(RichText::new(e).size(12.0).color(style::DANGER));
        }
    }

    fn set_service_channel(&self, ctx: &egui::Context, channel: Channel) {
        {
            let mut u = self.update.lock().unwrap();
            u.service_changing = true;
            u.service_error = None;
        }
        let state = self.update.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            // the service's status shows the new channel at its next poll
            let result = service::run_elevated(&format!("service channel {}", channel.id()));
            let mut u = state.lock().unwrap();
            u.service_changing = false;
            if let Err(e) = result {
                u.service_error = Some(format!("Cannot change the service's channel: {e:#}"));
            }
            ctx.request_repaint();
        });
    }

    fn install_update(&self, ctx: &egui::Context, available: crate::update::Available) {
        {
            let mut u = self.update.lock().unwrap();
            u.installing = true;
            u.error = None;
        }
        let state = self.update.clone();
        let ctx = ctx.clone();
        let _ = std::thread::Builder::new().name("kessl-update".into()).spawn(move || {
            // the installer closes this launcher, then starts it again
            let result = crate::update::download(&available).and_then(|msi| crate::update::install_interactive(&msi));
            let mut u = state.lock().unwrap();
            u.installing = false;
            if let Err(e) = result {
                tracing::warn!("update: {e:#}");
                u.error = Some(format!("{e:#}"));
            }
            ctx.request_repaint();
        });
    }

    /// The kessl service shares this computer (instead of this app).
    fn service_installed(&self) -> bool {
        self.service.lock().unwrap().state != service::State::NotInstalled
    }

    fn ui(&mut self, root: &mut egui::Ui, frame: &mut kessl_ui::app::AppFrame) {
        self.poll(frame);
        let ctx = root.ctx().clone();
        self.window(&ctx, frame);
        self.poll_account(&ctx);
        if let Some(link) = self.open.take() {
            self.tab = Tab::Local;
            self.link = link.clone();
            self.connect(&ctx, &link);
        }
        self.poll_service(&ctx);
        // the version, always in view (outside the scrolled content); selectable, for bug reports
        egui::Panel::bottom("version")
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::NONE.inner_margin(egui::Margin { left: 28, right: 28, top: 2, bottom: 8 }))
            .show(root, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(format!("Kessl {}", crate::VERSION)).size(11.0).color(style::MUTED));
                });
            });
        egui::Frame::NONE.inner_margin(egui::Margin { left: 28, right: 28, top: 22, bottom: 0 }).show(root, |ui| {
            ui.label(RichText::new("Kessl").size(26.0).strong().color(Color32::WHITE));
            ui.label(RichText::new("Low-latency remote desktop").color(style::MUTED));
            self.update_ui(ui, &ctx);
            self.session_ui(ui);
            ui.add_space(14.0);
            self.tabs_ui(ui);
        });
        egui::Frame::NONE.inner_margin(egui::Margin { left: 28, right: 28, top: 4, bottom: 12 }).show(root, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
                Tab::Remote => self.remote_tab(ui, &ctx),
                Tab::Local => self.local_tab(ui, &ctx),
                Tab::Settings => self.settings_tab(ui, &ctx),
            });
        });
        self.reports_question(&ctx);
    }

    fn tabs_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for (tab, name) in [(Tab::Remote, "Remote access"), (Tab::Local, "Local network"), (Tab::Settings, "Settings")] {
                let selected = self.tab == tab;
                let text = RichText::new(name).size(15.0).strong().color(if selected { Color32::WHITE } else { style::MUTED });
                let button = egui::Button::new(text)
                    .fill(if selected { style::PANEL } else { Color32::TRANSPARENT })
                    .min_size(Vec2::new(0.0, 34.0));
                if ui.add(button).clicked() {
                    self.tab = tab;
                }
            }
        });
        let rect = ui.available_rect_before_wrap();
        ui.painter().hline(rect.x_range(), rect.top(), egui::Stroke::new(1.0, style::PANEL));
    }

    /// The session being opened or open, and why the last one ended: whatever the tab.
    fn session_ui(&mut self, ui: &mut egui::Ui) {
        match &self.session.lock().unwrap().phase {
            Phase::Idle => {}
            Phase::Connecting(to) => {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!("Connecting to {to}…"));
                });
            }
            Phase::Connected(name) => {
                ui.add_space(10.0);
                ui.label(RichText::new(format!("Connected to {name}")).color(style::ACCENT));
                ui.label(
                    RichText::new("Use the button at the top of the stream window to disconnect.")
                        .size(12.0)
                        .color(style::MUTED),
                );
            }
        }
        if let Some(e) = &self.error {
            ui.add_space(10.0);
            ui.label(RichText::new(e).color(style::DANGER));
        }
    }

    // ---------------------------------------------------------------------------------------
    // Remote access: the account's computers, through the server

    fn remote_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if self.store.account.is_none() {
            section(ui, "YOUR COMPUTERS");
            self.sign_in_ui(ui, ctx);
            return;
        }
        self.computers_ui(ui, ctx);
        section(ui, "THIS COMPUTER");
        if self.service_installed() {
            self.service_status_ui(ui);
            return;
        }
        let (running, ready, guests, server, error) = {
            let h = self.host.lock().unwrap();
            (h.running, h.ready, h.guests.clone(), h.server.clone(), h.error.clone())
        };
        let changing = self.sharing.remote != running.remote;
        let on = self.sharing.remote;
        ui.horizontal(|ui| {
            let text = if on { "Disable hosting" } else { "Enable hosting" };
            let button = if on { egui::Button::new(RichText::new(text).strong()).min_size(Vec2::new(150.0, 32.0)) } else { primary_button(text).min_size(Vec2::new(150.0, 32.0)) };
            if ui.add_enabled(!changing, button).clicked() {
                self.sharing.remote = !on;
                self.apply_sharing(ctx);
            }
            if changing {
                ui.spinner();
            } else if running.remote && ready {
                ui.label(RichText::new("Hosting").color(style::OK));
            }
        });
        hint(ui, "Allow connections to this computer, from your own computers only.");
        if running.remote && ready && !changing {
            if let Some((ok, text)) = &server {
                ui.label(RichText::new(text).size(12.0).color(if *ok { style::OK } else { style::DANGER }));
            }
            guests_ui(ui, &guests);
            driver_ui(ui);
        }
        if let Some(e) = error {
            ui.label(RichText::new(e).color(style::DANGER));
        }
        ui.add_space(8.0);
        let mut at_start = host_at_start(&self.store);
        if ui.checkbox(&mut at_start, "Host when Kessl starts").changed() {
            self.store.host_at_start = Some(at_start);
            self.save_settings();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Local network: links

    fn local_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        section(ui, "CONNECT WITH A LINK OR A CODE");
        hint(ui, "Paste the link to someone's computer, or type the one-time code they read out.");
        ui.add_space(4.0);
        let busy = self.busy();
        ui.horizontal(|ui| {
            let width = ui.available_width() - 104.0;
            let edit = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut self.link)
                    .hint_text("kessl://…  or  XXXX-XXXX-XX")
                    .desired_width(width)
                    .margin(egui::Margin::symmetric(8, 8)),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let click = ui.add_enabled(!busy && !self.link.trim().is_empty(), primary_button("Connect")).clicked();
            if (enter || click) && !busy {
                let link = self.link.clone();
                self.connect(ctx, &link);
            }
        });
        self.around_ui(ui, ctx);
        self.recent_ui(ui, ctx);
        section(ui, "THIS COMPUTER");
        if self.service_installed() {
            self.service_link_ui(ui, ctx);
            self.code_ui(ui, ctx);
            self.visible_ui(ui, ctx);
            return;
        }
        let (running, ready, link, guests, error) = {
            let h = self.host.lock().unwrap();
            (h.running, h.ready, h.link.clone(), h.guests.clone(), h.error.clone())
        };
        let changing = self.sharing.link != running.link;
        let on = self.sharing.link;
        ui.horizontal(|ui| {
            let text = if on { "Disable local hosting" } else { "Enable local hosting" };
            let button = if on { egui::Button::new(RichText::new(text).strong()).min_size(Vec2::new(150.0, 32.0)) } else { primary_button(text).min_size(Vec2::new(150.0, 32.0)) };
            if ui.add_enabled(!changing, button).clicked() {
                if on {
                    self.sharing.link = false;
                    self.apply_sharing(ctx);
                } else {
                    self.confirm_local = true;
                }
            }
            if changing {
                ui.spinner();
            } else if running.link && ready {
                ui.label(RichText::new("Hosting").color(style::OK));
            }
        });
        hint(ui, "Anyone on this network with the link can connect. A new link each time.");
        if let (true, true, false, Some(link)) = (running.link, ready, changing, &link) {
            ui.add_space(6.0);
            let text = link.to_string();
            ui.horizontal(|ui| {
                if ui.add(primary_button("Copy the link")).clicked() {
                    kessl_ui::clipboard::set_text(&text);
                    self.copied = Some(Instant::now());
                }
                self.copied_ui(ui, ctx);
            });
            ui.add(egui::Label::new(RichText::new(&text).monospace().size(11.0).color(style::MUTED)).wrap());
            guests_ui(ui, &guests);
        }
        if let Some(e) = error {
            ui.label(RichText::new(e).color(style::DANGER));
        }
        self.code_ui(ui, ctx);
        self.visible_ui(ui, ctx);
        self.confirm_local_ui(ctx);
    }

    /// The computers this network shows, looked for while this is on screen.
    fn around_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        section(ui, "ON THIS NETWORK");
        let (looked, list, error) = {
            let a = self.around.lock().unwrap();
            (a.looked, a.list.clone(), a.error.clone())
        };
        match looked {
            Some(t) if t.elapsed() < LOOK_AROUND => ctx.request_repaint_after(LOOK_AROUND - t.elapsed()),
            _ => self.look_around(ctx),
        }
        let others: Vec<_> = list.into_iter().filter(|f| !f.here).collect();
        if others.is_empty() {
            match (looked, error) {
                (None, _) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Looking…");
                    });
                }
                (_, Some(e)) => {
                    ui.label(RichText::new(e).color(style::DANGER));
                }
                _ => hint(ui, "No computer found. On the other one, turn on \"Show this computer on the network\" (Local network)."),
            }
        }
        let busy = self.busy();
        let mut code = None;
        for f in &others {
            let joining = self.joining.as_ref().is_some_and(|(j, _)| j.fingerprint == f.fingerprint);
            egui::Frame::NONE.fill(style::PANEL).corner_radius(8.0).inner_margin(egui::Margin::symmetric(12, 8)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&f.name).strong().color(Color32::WHITE));
                        let state = if f.code { format!("{} · has a code waiting", f.ip) } else { f.ip.to_string() };
                        ui.label(RichText::new(state).size(12.0).color(style::MUTED));
                    });
                    if !joining {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.add_enabled(!busy, primary_button("Connect")).clicked() {
                                self.joining = Some((f.clone(), String::new()));
                            }
                        });
                    }
                });
                if joining && let Some((_, typed)) = &mut self.joining {
                    ui.add_space(4.0);
                    hint(ui, "Type its one-time code: on that computer, Local network, Get a code.");
                    ui.horizontal(|ui| {
                        let edit = ui.add(
                            egui::TextEdit::singleline(typed)
                                .hint_text("XXXX-XXXX-XX")
                                .desired_width(170.0)
                                .margin(egui::Margin::symmetric(8, 8)),
                        );
                        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let valid = kessl_net::lan::normalize_code(typed).is_some();
                        let click = ui.add_enabled(!busy && valid, primary_button("Connect")).clicked();
                        if (enter || click) && valid && !busy {
                            code = Some(typed.clone());
                        }
                    });
                }
            });
            ui.add_space(4.0);
        }
        if let Some(code) = code {
            self.joining = None;
            self.connect(ctx, &code);
        }
    }

    fn look_around(&self, ctx: &egui::Context) {
        {
            let mut a = self.around.lock().unwrap();
            if std::mem::replace(&mut a.looking, true) {
                return;
            }
        }
        let (around, ctx) = (self.around.clone(), ctx.clone());
        std::thread::spawn(move || {
            let found = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(anyhow::Error::from)
                .and_then(|rt| rt.block_on(kessl_net::lan::discover()));
            let mut a = around.lock().unwrap();
            a.looking = false;
            a.looked = Some(Instant::now());
            match found {
                Ok(list) => (a.list, a.error) = (list, None),
                Err(e) => a.error = Some(format!("{e:#}")),
            }
            ctx.request_repaint();
        });
    }

    /// "Show this computer on the network": this launcher's host, or the service's.
    fn visible_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        const LABEL: &str = "Show this computer on the network";
        ui.add_space(10.0);
        if self.service_installed() {
            let (status, error) = {
                let s = self.service.lock().unwrap();
                (s.status.as_ref().and_then(|s| s.as_ref().ok()).map(|s| s.visible), s.visible_error.clone())
            };
            let mut visible = status.unwrap_or_default();
            if ui.add_enabled(status.is_some(), egui::Checkbox::new(&mut visible, LABEL)).changed() {
                let (service, ctx) = (self.service.clone(), ctx.clone());
                // shown at once; the next status says what the service did
                if let Some(Ok(s)) = &mut service.lock().unwrap().status {
                    s.visible = visible;
                }
                std::thread::spawn(move || {
                    let error = match service::ask(&service::Request::Visible(visible)) {
                        Ok(service::Reply::Done) => None,
                        Ok(service::Reply::Refused(why)) => Some(why),
                        Ok(_) => Some("unexpected answer from the Kessl service".into()),
                        Err(e) => Some(format!("{e:#}")),
                    };
                    let mut s = service.lock().unwrap();
                    s.visible_error = error;
                    s.asked = None;
                    ctx.request_repaint();
                });
            }
            if let Some(e) = error {
                ui.label(RichText::new(e).color(style::DANGER));
            }
        } else {
            let mut visible = self.codes.is_visible();
            if ui.checkbox(&mut visible, LABEL).changed() {
                self.store.visible_on_network = visible;
                self.codes.set_visible(visible);
                self.save_settings();
            }
        }
        hint(ui, "The others on this network see its name in Kessl. They still need a code to connect.");
        driver_ui(ui);
    }

    /// One-time codes: read out to someone on this network, who types it in Kessl. Made by this
    /// launcher's host, or by the service's when it shares this computer.
    fn code_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let service = self.service_installed();
        ui.add_space(10.0);
        ui.label(RichText::new("One-time code").strong());
        let answer = self.service.lock().unwrap().code.take();
        match answer {
            Some(Ok(code)) => self.code = Some((code, Instant::now())),
            Some(Err(e)) => self.code_error = Some(e),
            None => {}
        }
        // used, expired or cancelled (the service's: until it expires)
        let gone = self.code.as_ref().is_some_and(|(_, at)| {
            at.elapsed() >= kessl_net::lan::CODE_LIFETIME || (!service && self.codes.is_empty())
        });
        if gone {
            self.code = None;
        }
        match self.code.clone() {
            None => {
                let pending = self.service.lock().unwrap().code_pending;
                ui.horizontal(|ui| {
                    if ui.add_enabled(!pending, primary_button("Get a code").min_size(Vec2::new(150.0, 32.0))).clicked() {
                        self.code_error = None;
                        if service {
                            self.ask_service_code(ctx);
                        } else {
                            self.code = Some((self.codes.create(), Instant::now()));
                            self.sharing.codes = true;
                            self.apply_sharing(ctx);
                        }
                    }
                    if pending {
                        ui.spinner();
                    }
                });
                hint(ui, "Lets one person on this network see and control this computer: they type the code in Kessl, within 10 minutes.");
            }
            Some((code, at)) => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&code).monospace().size(26.0).strong().color(Color32::WHITE));
                    ui.add_space(8.0);
                    if ui.button("Copy").clicked() {
                        kessl_ui::clipboard::set_text(&code);
                        self.copied = Some(Instant::now());
                    }
                    if ui.button("Cancel").clicked() {
                        self.code = None;
                        if service {
                            std::thread::spawn(|| {
                                if let Err(e) = service::ask(&service::Request::Revoke) {
                                    tracing::warn!("cannot cancel the service's code: {e:#}");
                                }
                            });
                        } else {
                            self.codes.revoke_all();
                        }
                    }
                    self.copied_ui(ui, ctx);
                });
                let left = kessl_net::lan::CODE_LIFETIME.saturating_sub(at.elapsed()).as_secs();
                hint(ui, &format!("Read it out to the person connecting: it works once, for {}:{:02} more.", left / 60, left % 60));
                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }
        if !service {
            let (running, guests) = {
                let h = self.host.lock().unwrap();
                (h.running, h.guests.clone())
            };
            // the link's part shows them otherwise
            if running.codes && !running.link {
                guests_ui(ui, &guests);
            }
        }
        if let Some(e) = &self.code_error {
            ui.label(RichText::new(e).color(style::DANGER));
        }
    }

    /// Asks the service's host for a one-time code (on a thread: it may wait).
    fn ask_service_code(&self, ctx: &egui::Context) {
        let service = self.service.clone();
        service.lock().unwrap().code_pending = true;
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let code = match service::ask(&service::Request::Code) {
                Ok(service::Reply::Code(code)) => Ok(code),
                Ok(service::Reply::Refused(why)) => Err(why),
                Ok(_) => Err("The Kessl service runs an older version: update Kessl to get codes from it.".into()),
                Err(e) => Err(format!("Cannot get a code from the Kessl service: {e:#}")),
            };
            let mut s = service.lock().unwrap();
            s.code = Some(code);
            s.code_pending = false;
            ctx.request_repaint();
        });
    }

    /// The warning before local hosting starts.
    fn confirm_local_ui(&mut self, ctx: &egui::Context) {
        if !self.confirm_local {
            return;
        }
        let mut answer = None;
        let frame = egui::Frame::popup(&ctx.global_style()).inner_margin(egui::Margin::same(22));
        let modal = egui::Modal::new(egui::Id::unique("confirm-local")).frame(frame).show(ctx, |ui| {
            ui.set_max_width(400.0);
            ui.label(RichText::new("Enable local hosting?").size(18.0).strong().color(Color32::WHITE));
            ui.add_space(10.0);
            ui.label("Anyone on your local network who has the link will be able to see and control this computer.");
            ui.add_space(6.0);
            ui.label("Give the link only to people you trust. Disable local hosting to stop it.");
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                let danger = egui::Button::new(RichText::new("Enable").strong().color(Color32::WHITE))
                    .fill(style::DANGER)
                    .min_size(Vec2::new(120.0, 34.0));
                if ui.add(danger).clicked() {
                    answer = Some(true);
                }
                if ui.add(egui::Button::new(RichText::new("Cancel").strong()).min_size(Vec2::new(120.0, 34.0))).clicked() {
                    answer = Some(false);
                }
            });
        });
        if modal.should_close() {
            answer.get_or_insert(false);
        }
        if let Some(yes) = answer {
            self.confirm_local = false;
            if yes {
                self.sharing.link = true;
                self.apply_sharing(ctx);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Settings

    fn settings_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.options_ui(ui);
        section(ui, "STARTUP");
        let mut autostart = crate::protocol::autostart();
        if ui
            .add_enabled(!self.service_installed(), egui::Checkbox::new(&mut autostart, "Start Kessl when I sign in to Windows"))
            .changed()
            && let Err(e) = crate::protocol::set_autostart(autostart)
        {
            self.error = Some(format!("{e:#}"));
        }
        hint(ui, "Kessl opens in the notification area.");
        hint(ui, "It hosts too if \"Host when Kessl starts\" is on (Remote access).");
        ui.add_space(6.0);
        self.service_setting_ui(ui, ctx);
        self.app_ui(ui);
        self.updates_ui(ui, ctx);
        self.reports_ui(ui);
    }

    fn computers_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        section(ui, "YOUR COMPUTERS");
        let Some(acc) = self.store.account.clone() else {
            self.sign_in_ui(ui, ctx);
            return;
        };
        let (fetched, loading, list, error) = {
            let l = self.account.computers.lock().unwrap();
            (l.fetched, l.loading, l.list.clone(), l.error.clone())
        };
        match fetched {
            Some(t) if t.elapsed() < REFRESH => ctx.request_repaint_after(REFRESH - t.elapsed()),
            _ => self.refresh_computers(ctx),
        }
        if fetched.is_none() && loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Loading…");
            });
        }
        let busy = self.busy();
        let mut connect = None;
        let mut shared_header = false;
        for c in &list {
            if c.owner.is_some() && !shared_header {
                shared_header = true;
                ui.add_space(6.0);
                section(ui, "SHARED WITH YOU");
            }
            let this = c.id == acc.computer_id;
            egui::Frame::NONE.fill(style::PANEL).corner_radius(8.0).inner_margin(egui::Margin::symmetric(12, 8)).show(
                ui,
                |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let color = match (c.online, c.guests) {
                            (true, 0) => style::OK,
                            (true, _) => style::ACCENT,
                            (false, _) => style::MUTED,
                        };
                        let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot.center(), 4.0, color);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&c.name).strong().color(Color32::WHITE));
                            let state = match (this, c.online) {
                                _ if c.owner.is_some() => {
                                    let owner = c.owner.as_ref().map_or("", |o| o.name.as_str());
                                    match (c.online, c.co_owner) {
                                        (true, false) => format!("{owner} · online · they accept each session"),
                                        (true, true) if c.guests > 0 => format!("{owner} · online · {}", in_use(c.guests)),
                                        (true, true) => format!("{owner} · online"),
                                        (false, _) => format!("{owner} · offline"),
                                    }
                                }
                                (true, true) if c.guests > 0 => "This computer · online · in use".to_string(),
                                (true, true) => "This computer · online".to_string(),
                                (true, false) => "This computer".to_string(),
                                (false, true) if c.guests > 0 => format!("Online · {}", in_use(c.guests)),
                                (false, true) => "Online".to_string(),
                                (false, false) => match c.last_seen {
                                    Some(t) => format!("Offline · seen {}", ago(t.max(0) as u64)),
                                    None => "Offline".to_string(),
                                },
                            };
                            ui.label(RichText::new(state).size(12.0).color(style::MUTED));
                        });
                        if c.online && !this {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add_enabled(!busy, primary_button("Connect")).clicked() {
                                    connect = Some(c.clone());
                                }
                            });
                        }
                    });
                },
            );
            ui.add_space(4.0);
        }
        if let Some(e) = error {
            ui.label(RichText::new(e).color(style::DANGER));
        }
        if list.iter().filter(|c| c.owner.is_none()).count() == 1 && fetched.is_some() {
            ui.label(
                RichText::new("Sign in on your other computers with the same account: they appear here.")
                    .size(12.0)
                    .color(style::MUTED),
            );
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{} · {}", acc.email, acc.server)).size(12.0).color(style::MUTED));
            if ui.small_button("Sign out").clicked() {
                self.sign_out();
            }
        });
        if let Some(c) = connect {
            self.connect_computer(ctx, &c);
        }
    }

    fn sign_in_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if let Some((state, cancel)) = &self.account.login {
            let (code, url) = {
                let s = state.lock().unwrap();
                (s.code.clone(), s.url.clone())
            };
            ui.horizontal(|ui| {
                ui.spinner();
                match &code {
                    Some(code) => ui.label(format!("Approve in your browser: check it shows {code}")),
                    None => ui.label("Contacting the server…"),
                };
            });
            ui.horizontal(|ui| {
                if let Some(url) = &url
                    && ui.button("Open the page again").clicked()
                    && let Err(e) = account::open_browser(url)
                {
                    tracing::warn!("{e:#}");
                }
                if ui.button("Cancel").clicked() {
                    cancel.store(true, Ordering::Relaxed);
                }
            });
            return;
        }
        ui.label(
            RichText::new("Sign in to reach your computers from anywhere: on Kessl's server, or on your own.").color(style::MUTED),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let width = ui.available_width() - 104.0;
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.account.server)
                    .hint_text("Server address (kessl.example.org)")
                    .desired_width(width)
                    .margin(egui::Margin::symmetric(8, 8)),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let click = ui.add_enabled(!self.account.server.trim().is_empty(), primary_button("Sign in")).clicked();
            if enter || click {
                self.sign_in(ctx);
            }
        });
        if let Some(e) = &self.account.error {
            ui.add_space(4.0);
            ui.label(RichText::new(e).color(style::DANGER));
        }
    }

    fn recent_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        section(ui, "RECENT");
        if self.store.recent.is_empty() {
            ui.label(RichText::new("Computers you connect to with a link appear here.").color(style::MUTED));
            return;
        }
        let busy = self.busy();
        let mut connect = None;
        let mut forget = None;
        for r in &self.store.recent {
            egui::Frame::NONE.fill(style::PANEL).corner_radius(8.0).inner_margin(egui::Margin::symmetric(12, 8)).show(
                ui,
                |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&r.name).strong().color(Color32::WHITE));
                            ui.label(
                                RichText::new(format!("{} · {}", r.address, ago(r.last_used))).size(12.0).color(style::MUTED),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button(RichText::new("×").size(16.0)).on_hover_text("Remove from the list").clicked() {
                                forget = Some(r.address.clone());
                            }
                            if ui.add_enabled(!busy, primary_button("Connect")).clicked() {
                                connect = Some(r.clone());
                            }
                        });
                    });
                },
            );
            ui.add_space(4.0);
        }
        if let Some(address) = forget {
            self.store.forget(&address);
            self.save_settings();
        }
        if let Some(r) = connect {
            match r.link() {
                Some(link) => self.connect(ctx, &link.to_string()),
                None => self.error = Some("This saved link cannot be read (saved by another Windows user?)".into()),
            }
        }
    }

    fn options_ui(&mut self, ui: &mut egui::Ui) {
        section(ui, "CLIENT STREAM");
        hint(ui, "When you connect to another computer.");
        ui.add_space(4.0);
        let before = self.store.settings.clone();
        let s = &mut self.store.settings;
        {
            egui::Grid::new("options").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
                ui.label("Bitrate (most)");
                ui.add(egui::Slider::new(&mut s.bitrate_mbps, 2..=100).suffix(" Mbit/s"));
                ui.end_row();
                ui.label("Frame rate");
                ui.horizontal(|ui| {
                    for fps in [30, 60, 120, 144, 240] {
                        ui.selectable_value(&mut s.fps, fps, fps.to_string());
                    }
                });
                ui.end_row();
                ui.label("Codec");
                ui.horizontal(|ui| {
                    ui.radio_value(&mut s.hevc, false, "H.264");
                    ui.radio_value(&mut s.hevc, true, "H.265");
                });
                ui.end_row();
            });
            ui.add_space(4.0);
            ui.checkbox(&mut s.adaptive, "Lower the bitrate when the network is slow")
                .on_hover_text("Keeps the picture fluid on a weak connection (Wi-Fi, 4G); off: always the bitrate above");
            ui.checkbox(&mut s.input, "Control the keyboard and mouse");
            ui.checkbox(&mut s.all_displays, "Show every display (one window each)");
            ui.checkbox(&mut s.fullscreen, "Start in fullscreen");
        }
        if self.store.settings != before {
            self.save_settings();
        }
    }

    fn app_ui(&mut self, ui: &mut egui::Ui) {
        section(ui, "APP");
        let mut keep = !self.store.quit_on_close;
        if ui
            .checkbox(&mut keep, "Keep Kessl running in the notification area when I close this window")
            .on_hover_text("This computer stays reachable, and the icon's menu opens Kessl or quits")
            .changed()
        {
            self.store.quit_on_close = !keep;
            self.save_settings();
        }
    }

    /// Consent to send reports: off until the user checks it, applied at once.
    fn reports_ui(&mut self, ui: &mut egui::Ui) {
        section(ui, "REPORTS");
        let mut on = self.store.reports;
        ui.checkbox(&mut on, "Send crash and connection reports");
        hint(ui, "Errors and connection quality go to Kessl's developers. Never what you see or type.");
        if on != self.store.reports {
            self.set_reports(on);
        }
    }

    /// The first start: whether to send reports, until the user answers (closing the window
    /// leaves the question for the next start). Both answers look alike: no nudge (GDPR).
    fn reports_question(&mut self, ctx: &egui::Context) {
        if self.store.reports_asked || self.store.reports {
            return;
        }
        let answer_button = |text| egui::Button::new(RichText::new(text).strong()).min_size(Vec2::new(140.0, 34.0));
        let mut answer = None;
        let frame = egui::Frame::popup(&ctx.global_style()).inner_margin(egui::Margin::same(22));
        egui::Modal::new(egui::Id::unique("reports-question")).frame(frame).show(ctx, |ui| {
            ui.set_max_width(420.0);
            ui.label(RichText::new("Send crash and connection reports?").size(18.0).strong().color(Color32::WHITE));
            ui.add_space(10.0);
            ui.label(format!("They help fix Kessl. {REPORTS_CONTENT}"));
            ui.add_space(8.0);
            ui.label(
                RichText::new("You can change this at any time under Settings, then Reports.")
                    .size(12.0)
                    .color(style::MUTED),
            );
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                if ui.add(answer_button("Send reports")).clicked() {
                    answer = Some(true);
                }
                if ui.add(answer_button("Don't send")).clicked() {
                    answer = Some(false);
                }
            });
        });
        if let Some(on) = answer {
            self.set_reports(on);
        }
    }

    fn set_reports(&mut self, on: bool) {
        self.store.reports = on;
        self.store.reports_asked = true;
        crate::report::set_consent(on);
        self.save_settings();
    }

    /// Installs (`on`) or removes the service, as administrator (Windows asks), on a thread.
    fn set_service(&mut self, ctx: &egui::Context, on: bool) {
        // the service takes the port and the account this launcher's host has
        if on {
            self.sharing = Sharing::default();
            self.apply_sharing(ctx);
        }
        {
            let mut s = self.service.lock().unwrap();
            s.changing = Some(on);
            s.error = None;
        }
        let args = if on {
            format!("service install --from \"{}\"", kessl_net::identity::default_config_dir().display())
        } else {
            "service uninstall".to_string()
        };
        let state = self.service.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = service::run_elevated(&args);
            let mut s = state.lock().unwrap();
            s.changing = None;
            s.state = service::state();
            s.checked = Instant::now();
            if let Err(e) = result {
                let what = if on { "Cannot install the service" } else { "Cannot remove the service" };
                s.error = Some(format!("{what}: {e:#}"));
            }
            ctx.request_repaint();
        });
    }

    /// Asks the service's state now and then (and its host's, every 2 s while it runs).
    fn poll_service(&mut self, ctx: &egui::Context) {
        let mut s = self.service.lock().unwrap();
        if s.changing.is_none() && s.checked.elapsed() > Duration::from_secs(2) {
            s.state = service::state();
            s.checked = Instant::now();
        }
        if s.state != service::State::Running {
            s.status = None;
            s.link = None;
        } else if !s.asking && s.asked.is_none_or(|t| t.elapsed() > Duration::from_secs(2)) {
            s.asking = true;
            let (state, ctx) = (self.service.clone(), ctx.clone());
            std::thread::spawn(move || {
                let (status, link) = service_status();
                let mut s = state.lock().unwrap();
                (s.status, s.link, s.asking, s.asked) = (Some(status), link, false, Some(Instant::now()));
                ctx.request_repaint();
            });
        }
        if s.state != service::State::NotInstalled || s.changing.is_some() {
            ctx.request_repaint_after(Duration::from_secs(2));
        }
    }

    /// The service checkbox (Settings).
    fn service_setting_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let (state, changing, error) = {
            let s = self.service.lock().unwrap();
            (s.state, s.changing, s.error.clone())
        };
        let mut on = changing.unwrap_or(state != service::State::NotInstalled);
        let checkbox = egui::Checkbox::new(&mut on, "Host from Windows startup (Kessl service)");
        if ui.add_enabled(changing.is_none() && self.store.account.is_some(), checkbox).changed() {
            self.set_service(ctx, on);
        }
        hint(ui, "Your computers can connect even when nobody is signed in.");
        hint(ui, "They can use the sign-in screen, UAC prompts and Ctrl+Alt+Del.");
        hint(ui, "Needs administrator rights.");
        if self.store.account.is_none() && state == service::State::NotInstalled {
            hint(ui, "Sign in first, under Remote access.");
        }
        if let Some(installing) = changing {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(if installing { "Installing the service…" } else { "Removing the service…" });
            });
        }
        if let Some(e) = error {
            ui.label(RichText::new(e).color(style::DANGER));
        }
    }

    /// This computer, shared by the service (Remote access).
    fn service_status_ui(&mut self, ui: &mut egui::Ui) {
        let (state, status) = {
            let s = self.service.lock().unwrap();
            (s.state, s.status.clone())
        };
        let text = match state {
            service::State::Running => "The Kessl service lets your computers in, from Windows startup.",
            service::State::Starting => "The Kessl service is starting…",
            _ => "The Kessl service is installed, but stopped (Services, or kessl-cli service status).",
        };
        ui.label(RichText::new(text).color(if state == service::State::Running { style::OK } else { style::MUTED }));
        hint(ui, "It hosts this computer from Windows startup. Change it under Settings.");
        match &status {
            Some(Ok(s)) => {
                if let Some((ok, text)) = &s.server {
                    ui.label(RichText::new(text).size(12.0).color(if *ok { style::OK } else { style::DANGER }));
                }
                guests_ui(ui, &s.guests);
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).size(12.0).color(style::MUTED));
            }
            None => {}
        }
    }

    /// The service's link, if it was installed to accept one (Local network).
    fn service_link_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let (accepts, link) = {
            let s = self.service.lock().unwrap();
            (matches!(&s.status, Some(Ok(st)) if st.share_link), s.link.clone())
        };
        match (accepts, link) {
            (_, Some(link)) => {
                ui.label("The Kessl service lets anyone with this computer's link connect, on this network.");
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.add(primary_button("Copy the link")).clicked() {
                        kessl_ui::clipboard::set_text(&link.to_string());
                        self.copied = Some(Instant::now());
                    }
                    self.copied_ui(ui, ctx);
                });
            }
            (true, None) => hint(ui, "The Kessl service accepts a link, set up by another user (kessl-cli service status)."),
            (false, None) => hint(ui, "The Kessl service shares this computer with your computers only: no link."),
        }
    }

    /// "Copied", for two seconds after a copy.
    fn copied_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if let Some(t) = self.copied {
            if t.elapsed() < Duration::from_secs(2) {
                ui.label(RichText::new("Copied").color(style::ACCENT));
                ctx.request_repaint_after(Duration::from_secs(2) - t.elapsed());
            } else {
                self.copied = None;
            }
        }
    }
}

/// "Host when Kessl starts".
fn host_at_start(store: &Store) -> bool {
    store.host_at_start.unwrap_or_else(crate::protocol::autostart)
}

/// A short explanation under a setting.
fn hint(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).size(12.0).color(style::MUTED));
}

/// Who is connected to this computer.
fn guests_ui(ui: &mut egui::Ui, guests: &[String]) {
    if guests.is_empty() {
        hint(ui, "No one is connected.");
    } else {
        ui.label(RichText::new(format!("Connected now: {}", guests.join(", "))).strong().color(style::ACCENT));
    }
}

/// The gamepad driver, looked for now and then while its state shows.
#[derive(Default)]
struct DriverUi {
    looked: Option<Instant>,
    missing: bool,
    installing: bool,
    /// What the last installation said.
    told: Option<String>,
}

/// Says that guests' gamepads need a driver, when it is missing, and installs it.
fn driver_ui(ui: &mut egui::Ui) {
    static DRIVER: Mutex<DriverUi> =
        Mutex::new(DriverUi { looked: None, missing: false, installing: false, told: None });
    let mut d = DRIVER.lock().unwrap();
    if d.looked.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
        d.missing = !kessl_host::gamepads_available();
        d.looked = Some(Instant::now());
    }
    if !d.missing {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        if d.installing {
            ui.spinner();
            hint(ui, "Installing the gamepad driver…");
            return;
        }
        hint(ui, "Your guests' gamepads need the ViGEmBus driver on this computer.");
        if crate::driver::setup().is_none() {
            // the zip comes without it
            if ui.small_button("Get it").clicked()
                && let Err(e) = account::open_browser(crate::driver::DOWNLOAD)
            {
                tracing::warn!("{e:#}");
            }
        } else if ui.small_button("Install").clicked() {
            (d.installing, d.told) = (true, None);
            let ctx = ui.ctx().clone();
            std::thread::spawn(move || {
                let told = match crate::driver::install() {
                    Ok(false) => None,
                    Ok(true) => Some("Restart Windows to finish installing the gamepad driver.".to_string()),
                    Err(e) => Some(format!("The gamepad driver was not installed: {e:#}")),
                };
                let mut d = DRIVER.lock().unwrap();
                (d.installing, d.told, d.looked) = (false, told, None);
                ctx.request_repaint();
            });
        }
    });
    if let Some(told) = &d.told {
        ui.label(RichText::new(told).size(12.0).color(style::DANGER));
    }
}

/// Guests a computer has now.
fn in_use(guests: u32) -> String {
    if guests == 1 { "someone is connected".into() } else { format!("{guests} people are connected") }
}
