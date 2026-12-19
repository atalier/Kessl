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
use kessl_net::rendezvous::{CodeBook, HostLink, OneTimeTokens, RelayBinds};
use kessl_proto::link::ShareLink;
use kessl_proto::server::ServerInfo;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub bind: SocketAddr,
    pub config_dir: PathBuf,
    /// Revoke previously shared links.
    pub rotate_token: bool,
    /// Address to put in the share link (defaults to the primary LAN address).
    pub public_addr: Option<String>,
    pub host_name: String,
    /// Stream a synthetic pattern instead of the desktop.
    pub test_pattern: bool,
    /// Accept keyboard/mouse/clipboard from guests.
    pub allow_input: bool,
    /// File transfer with the guest in control.
    pub files: FileAccess,
    /// Also share through a kessl server, with the account the app is signed in to.
    pub server: Option<ServerAccount>,
    /// One-time codes for guests (through the server): the UI makes them, the host accepts
    /// each once.
    pub codes: Arc<CodeBook>,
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
    /// The server's web address (its join page opens links through it).
    pub url: String,
}

/// What a running host reports (for a UI).
#[derive(Debug, Clone)]
pub enum HostEvent {
    /// Guests can connect with this link. Sent again with the link through the server once
    /// shared there (it works from anywhere, with no port to open), and with the direct link
    /// if the server refuses this computer.
    Ready(ShareLink),
    GuestConnected(String),
    GuestLeft(String),
    /// Sharing through the server: state changes.
    Server(HostLink),
}

/// Runs the host until Ctrl+C, printing the share link (and a one-time code, if asked).
pub async fn run(cfg: HostConfig, one_time_code: bool) -> Result<()> {
    let web = cfg.server.as_ref().map(|s| format!("{}/join#", s.url.trim_end_matches('/')));
    let codes = cfg.codes.clone();
    let code_shown = std::sync::atomic::AtomicBool::new(false);
    if one_time_code && cfg.server.is_none() {
        anyhow::bail!("one-time codes go through a Kessl server: sign in first (kessl-cli login <server>)");
    }
    let events = Arc::new(move |e: HostEvent| match e {
        HostEvent::Ready(link) => match (&link.via, &web) {
            (Some(_), Some(web)) => println!(
                "\nShare this link with your guest (it works from anywhere):\n\n    {link}\n\n\
                 or this web page, which opens it (or offers the app to download):\n\n    {web}{link}\n"
            ),
            _ => println!("\nShare this link with your guest:\n\n    {link}\n"),
        },
        HostEvent::Server(HostLink::Online { email, .. }) => {
            println!(
                "Shared through the server: computers signed in as {email} can connect, and so can anyone \
                 with the link above, from anywhere (no port to open).\n"
            );
            if one_time_code && !code_shown.swap(true, std::sync::atomic::Ordering::Relaxed) {
                let code = codes.create();
                println!(
                    "One-time code: {code}\n\nValid once, for {} minutes: kessl-cli connect --code {code}\n",
                    kessl_net::rendezvous::CODE_LIFETIME.as_secs() / 60
                );
            }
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
        via: None,
    };
    tracing::info!("host '{}' listening on UDP {}", cfg.host_name, endpoint.local_addr()?);
    events(HostEvent::Ready(link.clone()));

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
    let token: Arc<str> = identity.token.clone().into();
    let one_time = Arc::new(OneTimeTokens::default());
    let relays = Arc::new(RelayBinds::default());
    let registration = cfg.server.clone().map(|account| {
        let events = events.clone();
        let server_link = kessl_net::rendezvous::server_link(&account.info, &link);
        let direct_link = link.clone();
        let reg = kessl_net::rendezvous::HostRegistration {
            server: account.info,
            app_token: account.token,
            fingerprint: identity.fingerprint.clone(),
            share: server_link.via.as_ref().map(|v| v.share.clone()),
            codes: cfg.codes.clone(),
            tokens: one_time.clone(),
            relays: relays.clone(),
            events: Arc::new(move |state| {
                match &state {
                    HostLink::Online { .. } => events(HostEvent::Ready(server_link.clone())),
                    HostLink::Offline { retrying: false, .. } => events(HostEvent::Ready(direct_link.clone())),
                    _ => {}
                }
                events(HostEvent::Server(state))
            }),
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
                tokio::spawn(async move {
                    let authorize = |t: &str| {
                        kessl_net::endpoint::ring_constant_time_eq(t.as_bytes(), token.as_bytes())
                            || one_time.take(t)
                            || codes.take(t, &fingerprint)
                    };
                    match kessl_net::endpoint::accept_guest(incoming, authorize).await {
                        Ok((conn, remote, quic)) => {
                            // through the relay: keep binding to it until the guest leaves
                            let _relay_binder = relays.claim(remote);
                            tracing::info!("guest {remote} authenticated");
                            events(HostEvent::GuestConnected(remote.to_string()));
                            if let Err(e) = session::run_guest(ctx, conn, quic, remote).await {
                                tracing::warn!("guest {remote} session ended with error: {e:#}");
                            } else {
                                tracing::info!("guest {remote} disconnected");
                            }
                            events(HostEvent::GuestLeft(remote.to_string()));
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
    endpoint.close(0u32.into(), b"host shutdown");
    Ok(())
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
