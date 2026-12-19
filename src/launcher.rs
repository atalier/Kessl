//! The launcher window (`kessl` without arguments): connect with a pasted link, to a computer
//! of the account (through the kessl server) or to a recent host, client options, and sharing
//! this computer. Sessions run in this process: a client session on its own thread (its windows
//! have their own message loop), the host on a tokio runtime. Server calls block: they run on
//! threads of their own.

use crate::account;
use crate::service;
use crate::store::{self, Account, Settings, Store};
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

#[derive(Default)]
struct HostState {
    running: bool,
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
    /// The service's links, when it shares with this user's identity (they installed it).
    links: Option<Links>,
    /// A one-time code asked of the service's host, once it answered.
    code: Option<Result<String, String>>,
    code_pending: bool,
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
            links: None,
            code: None,
            code_pending: false,
        }
    }
}

/// A newer kessl, as the update thread last saw it.
#[derive(Default)]
struct UpdateUi {
    available: Option<crate::update::Available>,
    checked: Option<Instant>,
    checking: bool,
    /// Downloading and starting the installer.
    installing: bool,
    error: Option<String>,
}

/// The direct link, and the one through the server.
type Links = (ShareLink, Option<ShareLink>);

/// Asks the service's host how it is, and works out whether its links are this user's.
fn service_status(account: Option<Account>) -> (Result<service::AgentStatus, String>, Option<Links>) {
    let status = match service::ask(&service::Request::Status) {
        Ok(service::Reply::Status(s)) => s,
        Ok(service::Reply::Refused(why)) => return (Err(why), None),
        Ok(other) => return (Err(format!("unexpected answer: {other:?}")), None),
        Err(e) => return (Err(format!("{e:#}")), None),
    };
    let dir = kessl_net::identity::default_config_dir();
    let links = dir
        .join("host-cert.der")
        .exists()
        .then(|| kessl_net::identity::HostIdentity::load_or_create(&dir, false).ok())
        .flatten()
        .filter(|own| own.fingerprint == status.fingerprint && kessl_net::rendezvous::share_id(&own.token) == status.share_id)
        .and_then(|_| service::links(&dir, account.as_ref()).ok());
    (Ok(status), links)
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
    copied: Option<Instant>,
    account: AccountUi,
    /// A link the app was opened with (clicked in a browser or a chat): connects at once.
    open: Option<String>,
    /// One-time codes of the host this launcher runs.
    codes: Arc<kessl_net::rendezvous::CodeBook>,
    /// The last code made, and when.
    code: Option<(String, Instant)>,
    service: Arc<Mutex<ServiceUi>>,
    /// Start sharing at the first frame (started at sign-in).
    start_sharing: bool,
    update: Arc<Mutex<UpdateUi>>,
    /// What the Restart Manager starts after an update: sharing (`background`) or not.
    restart_as: Option<bool>,
}

/// Tray menu entries.
const TRAY_OPEN: u32 = 1;
const TRAY_SHARE: u32 = 2;
const TRAY_COPY: u32 = 3;
const TRAY_QUIT: u32 = 4;

/// With a launcher already open in this session, hands it what this start is for (`open`: a
/// link to connect to; `background`: share; else: show the window) and returns true: this
/// process has nothing more to do. Called before logging starts, so that the open launcher's
/// log is left alone.
pub fn forward(open: Option<&str>, background: bool) -> bool {
    let message = match (open, background) {
        (Some(link), _) => format!("open {link}"),
        (None, true) => "background".to_string(),
        (None, false) => "show".to_string(),
    };
    // isolated setups (tests: two launchers with their own settings) do not share the window
    std::env::var_os("KESSL_CONFIG_DIR").is_none() && kessl_ui::app::forward_to_running(&message)
}

/// The launcher window; `open`: a link to connect to at once; `background`: start in the
/// notification area, sharing (at sign-in).
pub fn run(open: Option<String>, background: bool) -> Result<()> {
    kessl_media::capture::set_dpi_awareness();
    crate::protocol::register();
    let mut app = Launcher {
        start_sharing: background,
        update: Arc::default(),
        restart_as: None,
        open,
        codes: Arc::default(),
        code: None,
        store: Store::load(),
        link: String::new(),
        error: None,
        session: Arc::default(),
        pending: None,
        host: Arc::default(),
        stop_host: None,
        copied: None,
        account: AccountUi::default(),
        service: Arc::default(),
    };
    let options = kessl_ui::app::Options { tray: Some("Kessl".into()), hidden: background };
    kessl_ui::app::run_with("Kessl", (540.0, 720.0), options, |ui, frame| app.ui(ui, frame))?;
    if let Some((_, cancel)) = &app.account.login {
        cancel.store(true, Ordering::Relaxed);
    }
    if let Some(stop) = app.stop_host.take() {
        let _ = stop.send(());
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
        if !link.trim().starts_with(crate::protocol::PREFIX) && kessl_net::rendezvous::normalize_code(link).is_some() {
            let code = link.trim().to_string();
            let server = self.store.account.as_ref().map(|a| a.server.clone());
            self.pending = None;
            self.start_session(ctx, "a computer with its code".into(), move || {
                crate::code_target(&code, server.as_deref())
            });
            return;
        }
        let link = match ShareLink::parse(link.trim()) {
            Ok(l) => l,
            Err(e) => {
                self.error = Some(format!("{e:#}"));
                return;
            }
        };
        let label = match &link.via {
            Some(_) => format!("a computer shared through {}", link.host),
            None => format!("{}:{}", link.host, link.port),
        };
        self.pending = Some(link.clone());
        self.start_session(ctx, label, move || Ok(kessl_client::Target::Link(link)));
    }

    fn connect_computer(&mut self, ctx: &egui::Context, computer: &Computer) {
        let Some(acc) = self.store.account.clone() else { return };
        let id = computer.id;
        self.pending = None;
        self.start_session(ctx, computer.name.clone(), move || {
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

    fn start_hosting(&mut self, ctx: &egui::Context) {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        self.stop_host = Some(stop);
        *self.host.lock().unwrap() = HostState { running: true, ..Default::default() };
        let state = self.host.clone();
        let ctx = ctx.clone();
        let mut cfg = kessl_host::HostConfig {
            bind: std::net::SocketAddr::from(([0u16; 8], kessl_proto::DEFAULT_PORT)),
            config_dir: kessl_net::identity::default_config_dir(),
            rotate_token: false,
            public_addr: None,
            host_name: crate::hostname(),
            test_pattern: false,
            allow_input: true,
            files: kessl_host::FileAccess::Here,
            server: None,
            codes: self.codes.clone(),
        };
        let acc = self.store.account.clone();
        let spawned = std::thread::Builder::new().name("kessl-host".into()).spawn(move || {
            if let Some(acc) = acc {
                match account::server_account(&acc) {
                    Ok((info, token)) => cfg.server = Some(kessl_host::ServerAccount { info, token, url: acc.server.clone() }),
                    Err(e) => state.lock().unwrap().server = Some((false, format!("{e:#}"))),
                }
            }
            let events = {
                let state = state.clone();
                let ctx = ctx.clone();
                Arc::new(move |e: kessl_host::HostEvent| {
                    let mut s = state.lock().unwrap();
                    match e {
                        kessl_host::HostEvent::Ready(link) => s.link = Some(link),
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
        if let Err(e) = spawned {
            *self.host.lock().unwrap() = HostState { error: Some(e.to_string()), ..Default::default() };
        }
    }

    /// The window's close button, the tray icon, and other starts of the app.
    fn window(&mut self, ctx: &egui::Context, frame: &mut kessl_ui::app::AppFrame) {
        for message in frame.received() {
            if let Some(link) = message.strip_prefix("open ") {
                frame.show();
                self.link = link.to_string();
                self.connect(ctx, link);
            } else if message == "background" {
                // started at sign-in while open already: share, as asked
                self.start_sharing = true;
            } else {
                frame.show();
            }
        }
        if std::mem::take(&mut self.start_sharing) && !self.host.lock().unwrap().running && !self.service_installed() {
            self.start_hosting(ctx);
        }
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
                    if self.host.lock().unwrap().running {
                        if let Some(stop) = self.stop_host.take() {
                            let _ = stop.send(());
                        }
                    } else {
                        self.start_hosting(ctx);
                    }
                }
                TRAY_COPY => {
                    if let Some(text) = self.link_to_share() {
                        kessl_ui::clipboard::set_text(&text);
                        self.copied = Some(Instant::now());
                    }
                }
                TRAY_QUIT => frame.close(),
                _ => {}
            }
        }
        let (running, guests, has_link) = {
            let h = self.host.lock().unwrap();
            (h.running, h.guests.len(), h.link.is_some())
        };
        let tooltip = match (running, guests) {
            (false, _) => "Kessl".to_string(),
            (true, 0) => "Kessl: sharing this computer".to_string(),
            (true, 1) => "Kessl: sharing this computer, 1 guest".to_string(),
            (true, n) => format!("Kessl: sharing this computer, {n} guests"),
        };
        let mut items = vec![TrayItem::entry(TRAY_OPEN, "Open Kessl"), TrayItem::Separator];
        if !self.service_installed() {
            items.push(TrayItem::entry(TRAY_SHARE, "Share this computer").checked(running));
            items.push(TrayItem::entry(TRAY_COPY, "Copy share link").enabled(has_link));
            items.push(TrayItem::Separator);
        }
        items.push(TrayItem::entry(TRAY_QUIT, "Quit Kessl"));
        frame.set_tray(&tooltip, items);

        // an update closes this launcher: started again as it is now
        if self.restart_as != Some(running) {
            crate::update::register_restart(running);
            self.restart_as = Some(running);
        }
        self.check_update(ctx);
    }

    /// Looks for a newer version at start, then twice a day.
    fn check_update(&self, ctx: &egui::Context) {
        let mut u = self.update.lock().unwrap();
        if u.checking || u.installing || u.checked.is_some_and(|t| t.elapsed() < crate::update::CHECK_EVERY) {
            return;
        }
        u.checking = true;
        let state = self.update.clone();
        let ctx = ctx.clone();
        let _ = std::thread::Builder::new().name("kessl-update".into()).spawn(move || {
            let found = crate::update::check();
            let mut u = state.lock().unwrap();
            u.checking = false;
            u.checked = Some(Instant::now());
            match found {
                Ok(available) => {
                    if let Some(a) = &available {
                        tracing::info!("Kessl {} is available", a.version);
                    }
                    u.available = available;
                }
                Err(e) => tracing::info!("cannot check for updates: {e:#}"),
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
                ui.label(format!("Kessl {} is available.", available.version));
                if installing {
                    ui.spinner();
                    ui.label(RichText::new("Downloading…").color(style::MUTED));
                } else if crate::update::installed_by_msi() {
                    if ui.add(primary_button("Update")).on_hover_text("Windows asks for administrator rights").clicked() {
                        self.install_update(ctx, available.clone());
                    }
                } else if ui.button("Download").clicked()
                    && let Err(e) = account::open_browser(crate::update::DOWNLOAD_PAGE)
                {
                    self.update.lock().unwrap().error = Some(format!("{e:#}"));
                }
            });
            if let Some(e) = error {
                ui.label(RichText::new(e).size(12.0).color(style::DANGER));
            }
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

    /// What to send a guest: the web page of a link through the server (it opens the app, or
    /// offers it), else the link.
    fn link_to_share(&self) -> Option<String> {
        let link = self.host.lock().unwrap().link.clone()?;
        Some(match (&link.via, &self.store.account) {
            (Some(_), Some(acc)) => format!("{}/join#{link}", acc.server.trim_end_matches('/')),
            _ => link.to_string(),
        })
    }

    fn ui(&mut self, root: &mut egui::Ui, frame: &mut kessl_ui::app::AppFrame) {
        self.poll(frame);
        let ctx = root.ctx().clone();
        self.window(&ctx, frame);
        self.poll_account(&ctx);
        if let Some(link) = self.open.take() {
            self.link = link.clone();
            self.connect(&ctx, &link);
        }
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
        egui::Frame::NONE.inner_margin(egui::Margin::symmetric(28, 22)).show(root, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.label(RichText::new("Kessl").size(26.0).strong().color(Color32::WHITE));
                ui.label(RichText::new("Low-latency remote desktop").color(style::MUTED));
                self.update_ui(ui, &ctx);
                self.connect_ui(ui, &ctx);
                self.computers_ui(ui, &ctx);
                self.recent_ui(ui, &ctx);
                self.options_ui(ui);
                self.share_ui(ui, &ctx);
                self.app_ui(ui);
                self.reports_ui(ui);
            });
        });
        self.reports_question(&ctx);
    }

    fn connect_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        section(ui, "CONNECT");
        let busy = self.busy();
        ui.horizontal(|ui| {
            let width = ui.available_width() - 104.0;
            let edit = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut self.link)
                    .hint_text("Paste a kessl:// link, or type a one-time code")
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
        match &self.session.lock().unwrap().phase {
            Phase::Idle => {}
            Phase::Connecting(to) => {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!("Connecting to {to}…"));
                });
            }
            Phase::Connected(name) => {
                ui.add_space(6.0);
                ui.label(RichText::new(format!("Connected to {name}")).color(style::ACCENT));
                ui.label(
                    RichText::new("Use the button at the top of the stream window to disconnect.")
                        .size(12.0)
                        .color(style::MUTED),
                );
            }
        }
        if let Some(e) = &self.error {
            ui.add_space(6.0);
            ui.label(RichText::new(e).color(style::DANGER));
        }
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
        for c in &list {
            let this = c.id == acc.computer_id;
            egui::Frame::NONE.fill(style::PANEL).corner_radius(8.0).inner_margin(egui::Margin::symmetric(12, 8)).show(
                ui,
                |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let color = if c.online { style::OK } else { style::MUTED };
                        let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot.center(), 4.0, color);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&c.name).strong().color(Color32::WHITE));
                            let state = match (this, c.online) {
                                (true, true) => "This computer · shared".to_string(),
                                (true, false) => "This computer".to_string(),
                                (false, true) => "Shared".to_string(),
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
        if list.len() == 1 && fetched.is_some() {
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
            ui.label(RichText::new("Computers you connect to appear here.").color(style::MUTED));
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
        ui.add_space(12.0);
        let before = self.store.settings.clone();
        let s = &mut self.store.settings;
        egui::CollapsingHeader::new(RichText::new("Options").strong()).default_open(false).show(ui, |ui| {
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
        });
        if self.store.settings != before {
            self.save_settings();
        }
    }

    fn app_ui(&mut self, ui: &mut egui::Ui) {
        section(ui, "APP");
        let mut keep = !self.store.quit_on_close;
        if ui
            .checkbox(&mut keep, "Keep Kessl running in the notification area when I close this window")
            .on_hover_text("Sharing goes on, and the icon's menu shares, copies the link or quits")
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
        ui.label(
            RichText::new(format!("Helps fix Kessl. {REPORTS_CONTENT} Uncheck it to stop at once."))
                .size(12.0)
                .color(style::MUTED),
        );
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
                RichText::new("You can change this at any time under Reports, at the bottom of this window.")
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

    /// One-time codes: to read out over the phone, for a guest without the link. Made by this
    /// launcher's host, or asked of the service's (`service`).
    fn code_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, service: bool) {
        let lifetime = kessl_net::rendezvous::CODE_LIFETIME;
        if self.code.as_ref().is_some_and(|(_, at)| at.elapsed() >= lifetime) {
            self.code = None;
        }
        ui.add_space(6.0);
        let mut failed = None;
        if service {
            let mut s = self.service.lock().unwrap();
            match s.code.take() {
                Some(Ok(code)) => self.code = Some((code, Instant::now())),
                Some(Err(e)) => failed = Some(e),
                None => {}
            }
            if s.code_pending {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Asking the service for a code…");
                });
                return;
            }
        }
        match &self.code {
            None => {
                let hint = "A code that lets one guest in, once, within 10 minutes: they type it in Connect";
                if ui.button("One-time code").on_hover_text(hint).clicked() {
                    if service {
                        self.service.lock().unwrap().code_pending = true;
                        let (state, ctx) = (self.service.clone(), ctx.clone());
                        std::thread::spawn(move || {
                            let code = match service::ask(&service::Request::Code) {
                                Ok(service::Reply::Code(code)) => Ok(code),
                                Ok(service::Reply::Refused(why)) => Err(why),
                                Ok(other) => Err(format!("unexpected answer: {other:?}")),
                                Err(e) => Err(format!("{e:#}")),
                            };
                            let mut s = state.lock().unwrap();
                            s.code = Some(code);
                            s.code_pending = false;
                            ctx.request_repaint();
                        });
                    } else {
                        self.code = Some((self.codes.create(), Instant::now()));
                    }
                }
                if let Some(e) = failed {
                    ui.label(RichText::new(e).color(style::DANGER));
                }
            }
            Some((code, at)) => {
                let code = code.clone();
                let left = lifetime.saturating_sub(at.elapsed());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&code).monospace().size(20.0).strong());
                    if ui.small_button("Copy").clicked() {
                        kessl_ui::clipboard::set_text(&code);
                    }
                    if ui.small_button("Cancel").clicked() {
                        if service {
                            std::thread::spawn(|| {
                                if let Err(e) = service::ask(&service::Request::Revoke) {
                                    tracing::warn!("cannot revoke the code: {e:#}");
                                }
                            });
                        } else {
                            self.codes.revoke_all();
                        }
                        self.code = None;
                    }
                });
                let text = format!("Valid once, for {} more min. The guest types it in Connect.", left.as_secs().div_ceil(60));
                ui.label(RichText::new(text).size(12.0).color(style::MUTED));
                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }
    }

    /// Installs (`on`) or removes the service, as administrator (Windows asks), on a thread.
    fn set_service(&mut self, ctx: &egui::Context, on: bool) {
        // the service takes the port and the account this launcher's host has
        if on && let Some(stop) = self.stop_host.take() {
            let _ = stop.send(());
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

    /// The service checkbox; returns whether the service shares this computer (then the rest of
    /// the section is about it).
    fn service_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) -> bool {
        let (state, changing, error, status, links) = {
            let mut s = self.service.lock().unwrap();
            if s.changing.is_none() && s.checked.elapsed() > Duration::from_secs(2) {
                s.state = service::state();
                s.checked = Instant::now();
            }
            // the host's state, every 2 s while the service runs
            if s.state != service::State::Running {
                s.status = None;
                s.links = None;
            } else if !s.asking && s.asked.is_none_or(|t| t.elapsed() > Duration::from_secs(2)) {
                s.asking = true;
                let (state, account, ctx) = (self.service.clone(), self.store.account.clone(), ctx.clone());
                std::thread::spawn(move || {
                    let (status, links) = service_status(account);
                    let mut s = state.lock().unwrap();
                    (s.status, s.links, s.asking, s.asked) = (Some(status), links, false, Some(Instant::now()));
                    ctx.request_repaint();
                });
            }
            (s.state, s.changing, s.error.clone(), s.status.clone(), s.links.clone())
        };
        ctx.request_repaint_after(Duration::from_secs(2));
        let mut on = changing.unwrap_or(state != service::State::NotInstalled);
        let checkbox = egui::Checkbox::new(&mut on, "Share from Windows startup, sign-in screen included (service)");
        if ui
            .add_enabled(changing.is_none(), checkbox)
            .on_hover_text(
                "Installs the Kessl service (Windows asks for administrator rights): guests reach this computer \
                 even when nobody is signed in, and can use UAC prompts and Ctrl+Alt+Del",
            )
            .changed()
        {
            self.set_service(ctx, on);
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
        if state == service::State::NotInstalled || changing == Some(false) {
            return false;
        }
        let text = match state {
            service::State::Running => "The Kessl service shares this computer, from Windows startup.",
            service::State::Starting => "The Kessl service is starting…",
            _ => "The Kessl service is installed, but stopped (Services, or kessl-cli service status).",
        };
        ui.label(RichText::new(text).color(if state == service::State::Running { style::OK } else { style::MUTED }));
        if state != service::State::Running {
            return true;
        }
        // the service got the identity of the user who installed it: their links are its links
        let account = self.store.account.clone();
        ui.add_space(4.0);
        match &links {
            Some((direct, through)) => {
                ui.horizontal(|ui| {
                    if let (Some(acc), Some(through)) = (&account, through) {
                        let hint = "A web page that opens Kessl, or offers it to download. It holds the access key";
                        if ui.add(primary_button("Copy web link")).on_hover_text(hint).clicked() {
                            kessl_ui::clipboard::set_text(&format!("{}/join#{through}", acc.server.trim_end_matches('/')));
                            self.copied = Some(Instant::now());
                        }
                    }
                    let copy = if through.is_some() { egui::Button::new("Copy link") } else { primary_button("Copy link") };
                    if ui.add(copy).on_hover_text("The link holds the access key").clicked() {
                        kessl_ui::clipboard::set_text(&through.as_ref().unwrap_or(direct).to_string());
                        self.copied = Some(Instant::now());
                    }
                    if let Some(t) = self.copied {
                        if t.elapsed() < Duration::from_secs(2) {
                            ui.label(RichText::new("Copied").color(style::ACCENT));
                            ctx.request_repaint_after(Duration::from_secs(2) - t.elapsed());
                        } else {
                            self.copied = None;
                        }
                    }
                });
            }
            None if matches!(status, Some(Ok(_))) => {
                ui.label(
                    RichText::new("Another user installed the service: its link is theirs (kessl-cli service status, as administrator).")
                        .size(12.0)
                        .color(style::MUTED),
                );
            }
            None => {}
        }
        match &status {
            Some(Ok(s)) => {
                let guests = match s.guests.len() {
                    0 => "No guest connected".to_string(),
                    _ => format!("Connected: {}", s.guests.join(", ")),
                };
                ui.label(RichText::new(guests).size(12.0).color(style::MUTED));
                if let Some((ok, text)) = &s.server {
                    ui.label(RichText::new(text).size(12.0).color(if *ok { style::OK } else { style::DANGER }));
                }
                if s.codes {
                    self.code_ui(ui, ctx, true);
                }
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).size(12.0).color(style::MUTED));
            }
            None => {}
        }
        ui.add_space(4.0);
        ui.label(
            RichText::new("Your computers and anyone with the link can see and control this computer. Files are exchanged \
                           as the user signed in at the screen (not at the sign-in screen).")
                .size(12.0)
                .color(style::MUTED),
        );
        true
    }

    fn share_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        section(ui, "SHARE THIS COMPUTER");
        if self.service_ui(ui, ctx) {
            return;
        }
        let (running, link, guests, error, server) = {
            let h = self.host.lock().unwrap();
            (h.running, h.link.clone(), h.guests.clone(), h.error.clone(), h.server.clone())
        };
        let mut autostart = crate::protocol::autostart();
        if ui
            .checkbox(&mut autostart, "Share this computer when I sign in to Windows")
            .on_hover_text("Starts Kessl in the notification area, sharing, so you can reach this computer unattended")
            .changed()
            && let Err(e) = crate::protocol::set_autostart(autostart)
        {
            self.error = Some(format!("{e:#}"));
        }
        if !running && crate::protocol::autostart() {
            ui.label(
                RichText::new("It shares in the background from the next sign-in; Start sharing below is for now.")
                    .size(12.0)
                    .color(style::MUTED),
            );
        }
        if !running {
            let text = match &self.store.account {
                Some(_) => "While sharing is on, your computers and anyone with the link can see and control this computer.",
                None => "Anyone with the link can see and control this computer while sharing is on.",
            };
            ui.label(RichText::new(text).color(style::MUTED));
            ui.add_space(6.0);
            if ui.add(primary_button("Start sharing")).clicked() {
                self.start_hosting(ctx);
            }
            if let Some(e) = error {
                ui.label(RichText::new(e).color(style::DANGER));
            }
            return;
        }
        match &link {
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Starting…");
                });
            }
            Some(link) => {
                match &link.via {
                    Some(_) => ui.label(format!("Sharing through {}: the link works from anywhere", link.host)),
                    None => ui.label(format!("Sharing on {}:{}", link.host, link.port)),
                };
                // through a server, a web page opens the link: chats and emails make it clickable,
                // and it offers the app to a guest who does not have it
                let web = link.via.as_ref().and(self.store.account.as_ref()).map(|acc| {
                    format!("{}/join#{link}", acc.server.trim_end_matches('/'))
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if let Some(web) = &web {
                        let hint = "A web page that opens Kessl, or offers it to download. It holds the access key";
                        if ui.add(primary_button("Copy web link")).on_hover_text(hint).clicked() {
                            kessl_ui::clipboard::set_text(web);
                            self.copied = Some(Instant::now());
                        }
                    }
                    let copy = if web.is_some() { egui::Button::new("Copy link") } else { primary_button("Copy link") };
                    if ui.add(copy).on_hover_text("The link holds the access key").clicked() {
                        kessl_ui::clipboard::set_text(&link.to_string());
                        self.copied = Some(Instant::now());
                    }
                    if ui.button("Stop sharing").clicked()
                        && let Some(stop) = self.stop_host.take()
                    {
                        let _ = stop.send(());
                    }
                    if let Some(t) = self.copied {
                        if t.elapsed() < Duration::from_secs(2) {
                            ui.label(RichText::new("Copied").color(style::ACCENT));
                            ctx.request_repaint_after(Duration::from_secs(2) - t.elapsed());
                        } else {
                            self.copied = None;
                        }
                    }
                });
                ui.add_space(4.0);
                let text = match guests.len() {
                    0 => "No guest connected".to_string(),
                    _ => format!("Connected: {}", guests.join(", ")),
                };
                ui.label(RichText::new(text).size(12.0).color(style::MUTED));
                if let Some((ok, text)) = &server {
                    ui.label(RichText::new(text).size(12.0).color(if *ok { style::OK } else { style::DANGER }));
                }
                if server.as_ref().is_some_and(|(ok, _)| *ok) {
                    self.code_ui(ui, ctx, false);
                }
            }
        }
    }
}
