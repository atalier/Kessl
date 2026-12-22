//! kessl host: accepts guests over Kyber (kyproto/QUIC) and streams this machine to them.

mod audio;
pub mod files;
pub mod floor;
mod input;
#[cfg(target_os = "linux")]
mod input_x11;
mod rate;
mod session;
mod video;

use anyhow::Result;
use kessl_net::identity::HostIdentity;
use kessl_net::lan::CodeBook;
use kessl_net::rendezvous::{HostLink, OneTimeTokens, RelayBinds};
pub use kessl_net::rendezvous::{Confirm, GuestRequest};
use kessl_proto::link::ShareLink;
use kessl_proto::server::ServerInfo;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub bind: SocketAddr,
    pub config_dir: PathBuf,
    /// Revoke previously shared links.
    pub rotate_token: bool,
    /// Accept guests holding the share link (its permanent access token): anyone with it can
    /// see and control this computer. Off by default: guests come through the server, as
    /// accounts.
    pub allow_link: bool,
    /// Address to put in the share link (defaults to the primary LAN address).
    pub public_addr: Option<String>,
    pub host_name: String,
    /// Stream a synthetic pattern instead of the desktop.
    pub test_pattern: bool,
    /// Accept keyboard/mouse/clipboard from guests.
    pub allow_input: bool,
    /// File transfer with the guest in control.
    pub files: FileAccess,
    /// Also share through a kessl server, with the account the app is signed in to: the
    /// account's other computers can connect.
    pub server: Option<ServerAccount>,
    /// One-time codes for guests on the local network: the UI makes them; while one waits, the
    /// host answers guests looking for it ([`kessl_net::lan`]), and accepts each code once.
    pub codes: Arc<CodeBook>,
    /// How the person at this computer's screen is asked before another account connects
    /// through the server (accounts that put it on its allow list). None: they cannot be
    /// asked, and only this computer's own account connects.
    pub confirm: Option<Confirm>,
}

/// Who reads and writes the files guests exchange.
#[derive(Clone)]
pub enum FileAccess {
    Off,
    /// This process: received files go to its user's `Downloads\kessl`, the picker opens
    /// on its desktop.
    Here,
    /// Another process, for each guest in control: the service's host runs as LocalSystem, and
    /// its file picker would let a guest open anything, even at the sign-in screen; files are
    /// exchanged as the signed-in user instead. Called with the guest's name when the guest
    /// first sends or asks for files: the stream to a process running [`files::serve`], or
    /// `None` when there is none now (nobody signed in).
    Delegate(OpenFiles),
}

pub type OpenFiles = Arc<
    dyn Fn(String) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Box<dyn kessl_net::files::Duplex>>> + Send>>
        + Send
        + Sync,
>;

impl std::fmt::Debug for FileAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FileAccess::Off => "Off",
            FileAccess::Here => "Here",
            FileAccess::Delegate(_) => "Delegate",
        })
    }
}

/// A kessl server and this app's token there.
#[derive(Debug, Clone)]
pub struct ServerAccount {
    pub info: ServerInfo,
    pub token: String,
}

/// What a running host reports (for a UI).
#[derive(Debug, Clone)]
pub enum HostEvent {
    /// Listening. With the share link guests can use, when the host accepts links.
    Ready(Option<ShareLink>),
    /// `NAME (address)`, for the person at the screen; the same text when it leaves.
    GuestConnected(String),
    GuestLeft(String),
    /// Sharing through the server: state changes.
    Server(HostLink),
}

/// Runs the host until Ctrl+C, printing who can connect (and the share link, if it accepts it).
/// `one_time_code`: also print a one-time code, for a guest on the local network.
pub async fn run(cfg: HostConfig, one_time_code: bool) -> Result<()> {
    if cfg.server.is_none() && !cfg.allow_link && !one_time_code {
        tracing::warn!(
            "nobody can connect: sign in to a Kessl server (kessl-cli login), let people connect with a link \
             (--share-link), or give a one-time code (--code)"
        );
    }
    let codes = cfg.codes.clone();
    let events = Arc::new(move |e: HostEvent| match e {
        HostEvent::Ready(link) => {
            if let Some(link) = link {
                println!(
                    "\nAnyone with this link can see and control this computer (on this network, or through an open \
                     port):\n\n    {link}\n"
                );
            }
            if one_time_code {
                println!(
                    "\nOne-time code, for one person on this network, within {} minutes:\n\n    {}\n\nThey type it in \
                     Kessl (kessl-cli connect --code …) and can then see and control this computer.\n",
                    kessl_net::lan::CODE_LIFETIME.as_secs() / 60,
                    codes.create()
                );
            }
        }
        HostEvent::Server(HostLink::Online { email, .. }) => {
            println!("Shared through the server: your computers signed in as {email} can connect, from anywhere.\n");
        }
        HostEvent::Server(HostLink::NotShared { reason }) => {
            println!("Not shared through the server: {reason}\nAsking again every 30 seconds.\n");
        }
        _ => {}
    });
    serve(cfg, events, async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down");
    })
    .await
}

/// Runs the host until `shutdown` completes.
pub async fn serve(
    cfg: HostConfig,
    events: Arc<dyn Fn(HostEvent) + Send + Sync>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    kessl_net::init();
    #[cfg(windows)]
    kessl_media::capture::set_dpi_awareness();
    let identity = HostIdentity::load_or_create(&cfg.config_dir, cfg.rotate_token)?;
    let (endpoint, raw) = kessl_net::endpoint::server_endpoint(cfg.bind, identity.cert.clone(), identity.key())?;
    let port = endpoint.local_addr()?.port();

    let link_host = cfg
        .public_addr
        .clone()
        .or_else(|| kessl_net::rendezvous::primary_lan_ip().map(|ip| ip.to_string()))
        .unwrap_or_else(|| "127.0.0.1".into());
    let link = ShareLink {
        host: link_host,
        port,
        token: identity.token.clone(),
        fingerprint: identity.fingerprint.clone(),
    };
    tracing::info!("host '{}' listening on UDP {}", cfg.host_name, endpoint.local_addr()?);
    if cfg.allow_link {
        tracing::warn!("the share link is accepted: anyone holding it can see and control this computer");
    }
    events(HostEvent::Ready(cfg.allow_link.then_some(link)));
    // guests with a one-time code find this host on the local network, while one waits
    let announce = kessl_net::lan::Announce { name: cfg.host_name.clone(), port, fingerprint: identity.fingerprint.clone() };
    let lan = tokio::spawn(kessl_net::lan::serve(cfg.codes.clone(), announce, lan_ip(cfg.bind)));

    let displays = kessl_media::display::enumerate()?;
    log_displays(&displays);
    if kessl_media::display::in_remote_session() {
        tracing::warn!(
            "the host runs inside a Remote Desktop session: Windows does not allow screen capture or \
             hardware encoding there. Start it from the machine's own console (or another remote tool)."
        );
    }
    let input = if cfg.allow_input {
        match input::InputHub::new(&displays) {
            Ok(hub) => Some(Arc::new(hub)),
            Err(e) => {
                tracing::warn!("input disabled: {e:#}");
                None
            }
        }
    } else {
        tracing::info!("view-only host: guest input disabled");
        None
    };
    match &cfg.files {
        FileAccess::Off => tracing::info!("file transfer disabled on this host"),
        FileAccess::Here => {}
        FileAccess::Delegate(_) => tracing::info!("files are exchanged as the signed-in user"),
    }
    let ctx = Arc::new(session::HostContext::new(cfg.host_name.clone(), cfg.test_pattern, displays, input, cfg.files.clone()));
    // monitors get connected, disconnected, rearranged or change mode while the host runs
    let display_watch = {
        let ctx = Arc::downgrade(&ctx);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Some(ctx) = ctx.upgrade() else { break };
                if tokio::task::spawn_blocking(move || ctx.poll_displays()).await.is_err() {
                    break;
                }
            }
        })
    };
    // the link's token, when links are accepted
    let token: Option<Arc<str>> = cfg.allow_link.then(|| identity.token.clone().into());
    let one_time = Arc::new(OneTimeTokens::default());
    let relays = Arc::new(RelayBinds::default());
    // told to the server: the account's other computers see that this one is in use
    let guests = Arc::new(tokio::sync::watch::channel(0u32).0);
    let registration = cfg.server.clone().map(|account| {
        let events = events.clone();
        let reg = kessl_net::rendezvous::HostRegistration {
            server: account.info,
            app_token: account.token,
            fingerprint: identity.fingerprint.clone(),
            tokens: one_time.clone(),
            relays: relays.clone(),
            events: Arc::new(move |state| events(HostEvent::Server(state))),
            confirm: cfg.confirm.clone(),
            guests: guests.subscribe(),
        };
        tokio::spawn(kessl_net::rendezvous::host_loop(endpoint.clone(), raw, reg))
    });

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let ctx = ctx.clone();
                let token = token.clone();
                let one_time = one_time.clone();
                let codes = cfg.codes.clone();
                let fingerprint = identity.fingerprint.clone();
                let relays = relays.clone();
                let events = events.clone();
                let guests = guests.clone();
                tokio::spawn(async move {
                    let authorize = |t: &str| {
                        one_time.take(t)
                            || codes.take(t, &fingerprint)
                            || token.as_ref().is_some_and(|token| kessl_net::endpoint::ring_constant_time_eq(t.as_bytes(), token.as_bytes()))
                    };
                    match kessl_net::endpoint::accept_guest(incoming, authorize).await {
                        Ok((conn, remote, quic)) => {
                            // through the relay: keep binding to it until the guest leaves
                            let relay = relays.claim(remote);
                            let relay_kbps = relay.as_ref().and_then(|r| r.max_kbps);
                            tracing::info!("guest {remote} authenticated");
                            let mut present = None;
                            let connected = |name: &str| {
                                present = Some(Present::new(format!("{name} ({})", remote.ip().to_canonical()), events, guests));
                            };
                            if let Err(e) = session::run_guest(ctx, conn, quic, remote, relay_kbps, connected).await {
                                tracing::warn!("guest {remote} session ended with error: {e:#}");
                            } else {
                                tracing::info!("guest {remote} disconnected");
                            }
                            drop(present);
                            drop(relay);
                        }
                        Err(e) => tracing::warn!("{e:#}"),
                    }
                });
            }
            _ = &mut shutdown => break,
        }
    }
    if let Some(task) = registration {
        task.abort();
    }
    display_watch.abort();
    lan.abort();
    endpoint.close(0u32.into(), b"host shutdown");
    Ok(())
}

/// A guest that is connected: announced, counted, and said to have left when dropped.
struct Present {
    label: String,
    events: Arc<dyn Fn(HostEvent) + Send + Sync>,
    guests: Arc<tokio::sync::watch::Sender<u32>>,
}

impl Present {
    fn new(label: String, events: Arc<dyn Fn(HostEvent) + Send + Sync>, guests: Arc<tokio::sync::watch::Sender<u32>>) -> Self {
        guests.send_modify(|n| *n += 1);
        events(HostEvent::GuestConnected(label.clone()));
        Self { label, events, guests }
    }
}

impl Drop for Present {
    fn drop(&mut self) {
        self.guests.send_modify(|n| *n -= 1);
        (self.events)(HostEvent::GuestLeft(self.label.clone()));
    }
}

/// Whether guests' gamepads work on this computer (on Windows: the ViGEmBus driver is there).
#[cfg(windows)]
pub fn gamepads_available() -> bool {
    vigem_client::Client::connect().is_ok()
}

/// The IPv4 address guests with a code find the host at: the one it listens on (any for a
/// host listening on every address).
fn lan_ip(bind: SocketAddr) -> Ipv4Addr {
    match bind.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) if ip.is_loopback() => Ipv4Addr::LOCALHOST,
        IpAddr::V6(ip) => ip.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED),
    }
}

/// Logs the displays, and why some cannot be streamed.
fn log_displays(displays: &[kessl_media::display::Display]) {
    for d in displays {
        tracing::info!("display {d:?}");
        #[cfg(windows)]
        log_adapter(d);
    }
}

/// Why a display on a basic adapter (VMs) may not stream, and where it will be encoded.
#[cfg(windows)]
fn log_adapter(d: &kessl_media::display::Display) {
    let Some(hint) = kessl_media::display::adapter_hint(&d.adapter_name) else { return };
    {
        if !kessl_media::display::is_basic_adapter(&d.adapter_name) {
            tracing::warn!("display #{} cannot be streamed: {hint}", d.id);
            return;
        }
        let encoder = kessl_media::d3d::video_adapters()
            .into_iter()
            .find(|a| kessl_media::encoder::has_hardware_encoder(a, kessl_proto::media::VideoCodec::H264));
        match encoder {
            Some(gpu) => tracing::info!(
                "display #{} is on {hint}: it will be encoded on '{}', copying frames through system memory. \
                 For full speed and resolution give that GPU a display (virtual display driver or dummy plug).",
                d.id, gpu.adapter_name
            ),
            None => tracing::warn!(
                "display #{} cannot be streamed: {hint}, and no GPU with a hardware encoder was found: \
                 install the GPU driver",
                d.id
            ),
        }
    }
}
