//! kessl — low-latency remote desktop built on the Kyber SDK.
//!
//! `kessl`                      the launcher window (connect, recent hosts, share this computer)
//! `kessl host`                 share this machine (with your account's computers)
//! `kessl connect <link>`       connect to a host that accepts its share link
//! `kessl login <server>`       sign in to a kessl server (your computers, from anywhere)
//! `kessl connect --computer X` connect to a computer of the account
//! `kessl connect --code CODE`  connect to the computer on this network that gave the code
//! `kessl reports on|off`       send crash and connection reports, or not (off by default)
//! `kessl service install`      share from Windows startup, sign-in screen included (admin)
//!
//! A Windows program, not a console one: no console window opens when it starts from Explorer.
//! In a terminal, `kessl-cli` (src/bin/kessl-cli.rs) runs it and waits for it.

// not for the unit tests, whose output `cargo test` shows
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod account;
mod confirm;
mod console;
mod driver;
mod launcher;
mod protocol;
mod report;
mod service;
mod store;
mod update;

use anyhow::Result;
use clap::{Parser, Subcommand};
use kessl_proto::media::VideoCodec;
use std::net::SocketAddr;
use std::path::PathBuf;

/// The version and the commit of this build: "0.4.2 (a1b2c3d)" (see build.rs).
pub(crate) const VERSION: &str = env!("KESSL_BUILD_VERSION");

/// Usage lines name `kessl-cli`, the command for terminals.
#[derive(Parser)]
#[command(name = "kessl", bin_name = "kessl-cli", version = VERSION, about = "Low-latency remote desktop built on the Kyber SDK")]
struct Cli {
    /// Without a command: the launcher window.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Share this computer: your computers signed in to the same Kessl server can connect (and,
    /// with --share-link, anyone holding the link; with --code, one person on this network).
    Host {
        /// UDP address to listen on.
        #[arg(long, default_value_t = SocketAddr::from(([0u16; 8], kessl_proto::DEFAULT_PORT)))]
        bind: SocketAddr,
        /// Host name or IP written into the share link (default: primary LAN address).
        #[arg(long)]
        public_addr: Option<String>,
        /// Generate a new access token, revoking every link shared before.
        #[arg(long)]
        new_token: bool,
        /// Let people connect with this computer's link, and print it. Anyone who has the link can
        /// see and control this computer (on this network, or through an open port).
        #[arg(long)]
        share_link: bool,
        /// Directory holding the host certificate and token.
        #[arg(long)]
        config_dir: Option<PathBuf>,
        /// Stream a synthetic moving pattern instead of the desktop.
        #[arg(long)]
        test_pattern: bool,
        /// View only: ignore keyboard, mouse and clipboard from guests.
        #[arg(long)]
        view_only: bool,
        /// Do not share through the kessl server this computer is signed in to (with
        /// --share-link: link only).
        #[arg(long)]
        no_server: bool,
        /// Print a one-time code: one person on this network can connect with it, within 10
        /// minutes.
        #[arg(long)]
        code: bool,
        /// Show this computer's name to the others on this network (they still need a code, the
        /// link or your account to connect).
        #[arg(long)]
        visible: bool,
    },
    /// Connect to a host.
    Connect {
        /// Share link printed by `kessl host --share-link` (kessl://...), or a one-time code.
        #[arg(required_unless_present_any = ["computer", "code"])]
        link: Option<String>,
        /// A computer of your account (name or id), through the kessl server.
        #[arg(long, conflicts_with = "link")]
        computer: Option<String>,
        /// The one-time code a computer on this network gave (XXXX-XXXX-XX).
        #[arg(long, conflicts_with_all = ["link", "computer"])]
        code: Option<String>,
        /// Video bitrate in Mbit/s: the most the host sends (less when the network carries less).
        #[arg(long, default_value_t = 20)]
        bitrate: u32,
        /// Always send the bitrate given, whatever the network carries (no adaptation).
        #[arg(long)]
        fixed_bitrate: bool,
        /// Maximum frame rate.
        #[arg(long, default_value_t = 60)]
        fps: u32,
        /// Do not stream audio.
        #[arg(long)]
        no_audio: bool,
        /// Send these files to the host once connected (repeatable; they go to its
        /// Downloads\kessl folder; not with --no-input).
        #[arg(long, value_name = "FILE")]
        send: Vec<std::path::PathBuf>,
        /// Record every window from the start, to Videos\kessl (the menu stops it).
        #[arg(long)]
        record: bool,
        /// View only: do not send keyboard/mouse/gamepad (also for host and client on one machine).
        #[arg(long)]
        no_input: bool,
        /// Host display to show, one window each (repeatable; see the host log for ids).
        /// Default: the host's main display.
        #[arg(long)]
        display: Vec<u32>,
        /// Show every host display, one window each.
        #[arg(long, conflicts_with = "display")]
        all_displays: bool,
        /// Start in fullscreen.
        #[arg(long)]
        fullscreen: bool,
        /// Preferred video codec.
        #[arg(long, value_enum, default_value_t = CodecArg::H264)]
        codec: CodecArg,
    },
    /// Sign this computer in to a kessl server (you approve it in your browser).
    Login {
        /// Server address, e.g. https://kessl.example.org (default: kessl's public server)
        #[arg(default_value = kessl_proto::DEFAULT_SERVER)]
        server: String,
    },
    /// Sign this computer out of its kessl server.
    Logout,
    /// List the computers of your account.
    Computers,
    /// Show whether crash and connection reports are sent, or turn them on or off (off until
    /// you turn them on).
    Reports {
        #[arg(value_enum)]
        switch: Option<Switch>,
    },
    /// Share this computer as a Windows service: from Windows startup, with the sign-in
    /// screen, UAC prompts and Ctrl+Alt+Del.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Checks crash reporting: error, failure, panic or native (a real crash).
    #[command(hide = true)]
    CrashTest { kind: String },
    /// Look for a newer kessl and install it (Windows asks for administrator rights).
    Update {
        /// Only say whether there is one.
        #[arg(long)]
        check: bool,
        /// The releases to update to from now on: stable, or canary (pre-releases too).
        #[arg(long, value_enum)]
        channel: Option<update::Channel>,
    },
    /// The gamepad driver, for the installer.
    #[command(hide = true)]
    Driver {
        #[command(subcommand)]
        action: DriverAction,
    },
    /// Asks the person at the screen whether another account may connect (started by the host,
    /// which kills it when nobody answers in time).
    #[command(hide = true)]
    Ask,
    /// The launcher in the notification area: what Windows starts at sign-in when the launcher's
    /// "Start Kessl when I sign in to Windows" is on. It hosts if "Host when Kessl starts" is on.
    #[command(hide = true)]
    Background {
        /// Host whatever the setting (started again after an update while hosting).
        #[arg(long)]
        host: bool,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Install the service and start it (administrator). It shares with your host identity
    /// through the server you are signed in to.
    Install {
        /// View only: ignore keyboard, mouse and clipboard from guests.
        #[arg(long)]
        view_only: bool,
        /// Do not share through the kessl server this computer is signed in to (with
        /// --share-link: link only).
        #[arg(long)]
        no_server: bool,
        /// Let people connect with this computer's link. Anyone who has it can see and control this
        /// computer, at the sign-in screen too.
        #[arg(long)]
        share_link: bool,
        /// The user settings to take the identity and account from (default: yours).
        #[arg(long, hide = true)]
        from: Option<PathBuf>,
    },
    /// Stop the service and remove it (administrator).
    Uninstall,
    /// Whether the service is installed and running, its guests (and its link, for
    /// administrators, when it accepts it).
    Status,
    /// A one-time code from the service's host, for one person on this network (only for the
    /// user at this computer's screen).
    Code,
    /// The releases the service updates this computer to by itself; with a channel, sets it
    /// (administrator).
    Channel {
        #[arg(value_enum)]
        channel: Option<update::Channel>,
    },
    /// Start the service if it is installed (the installer runs this after an update).
    #[command(hide = true)]
    Start,
    /// The service itself, started by the service manager.
    #[command(hide = true)]
    Run,
    /// The host the service starts in the console session.
    #[command(hide = true)]
    Agent,
    /// File transfer with a guest of the service's host, as the signed-in user (started by
    /// that host).
    #[command(hide = true)]
    Files,
}

/// The gamepad driver (ViGEmBus): run by the installer (packaging/windows/kessl.wxs).
#[derive(Subcommand)]
enum DriverAction {
    /// Install it (the installer's last page).
    Install,
    /// Ask whether to remove it too (while Kessl is being removed).
    OfferRemoval,
    /// Remove it, once this kessl.exe is gone.
    Remove {
        #[arg(long)]
        after: PathBuf,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum CodecArg {
    H264,
    Hevc,
}

#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
enum Switch {
    On,
    Off,
}

/// Logs to standard output, or to `file` when given (and creatable); the reports keep the last lines.
fn init_logging(file: Option<PathBuf>) {
    use tracing_subscriber::prelude::*;
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,quinn=warn,kyproto=off".into());
    let file = file.and_then(|path| {
        std::fs::create_dir_all(path.parent()?).ok()?;
        std::fs::File::create(path).ok()
    });
    let (to_file, to_stderr) = match file {
        Some(f) => (Some(tracing_subscriber::fmt::layer().with_ansi(false).with_writer(std::sync::Mutex::new(f))), None),
        None => (None, Some(tracing_subscriber::fmt::layer())),
    };
    tracing_subscriber::registry().with(filter).with(to_file).with(to_stderr).with(report::layer()).init();
}

/// The log without a terminal (started from Explorer, or the launcher started otherwise than by
/// kessl-cli): `%LOCALAPPDATA%\kessl\kessl.log` for the launcher, `kessl-<mode>.log`
/// for a command.
fn log_file(mode: &str) -> PathBuf {
    let dir = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let name = if mode == "launcher" { "kessl.log".to_string() } else { format!("kessl-{mode}.log") };
    dir.join("kessl").join(name)
}

fn main() -> Result<()> {
    // a clicked kessl:// link (registered by the launcher): the launcher, connecting to it
    let mut args = std::env::args_os().skip(1);
    if let (Some(arg), None) = (args.next(), args.next())
        && let Some(link) = arg.to_str().filter(|a| a.starts_with(protocol::PREFIX))
    {
        if launcher::forward(Some(link), launcher::Start::Window) {
            return Ok(());
        }
        init_logging(Some(log_file("launcher")));
        tracing::info!("Kessl {VERSION} (launcher, opening a link)");
        let _reports = report::init("launcher");
        return launcher::run(Some(link.to_string()), launcher::Start::Window);
    }
    let awaited = console::awaited();
    let cli = Cli::try_parse().unwrap_or_else(|e| {
        console::attach(); // --help, --version, a wrong argument: say so in the terminal
        e.exit()
    });
    let launcher = match &cli.command {
        None if !awaited => Some(launcher::Start::Window),
        Some(Command::Background { host }) => Some(launcher::Start::Background { host: *host }),
        _ => None,
    };
    if let Some(start) = launcher
        && launcher::forward(None, start)
    {
        return Ok(());
    }
    let mode = match &cli.command {
        None | Some(Command::Background { .. }) => "launcher",
        Some(Command::Host { .. }) => "host",
        Some(Command::Connect { .. }) => "connect",
        Some(Command::CrashTest { .. }) => "test",
        Some(Command::Update { .. }) => "update",
        Some(Command::Service { action: ServiceAction::Run }) => "service",
        Some(Command::Service { action: ServiceAction::Agent }) => "service-host",
        Some(Command::Service { action: ServiceAction::Files }) => "service-files",
        Some(Command::Ask) => "ask",
        Some(Command::Driver { .. }) => "driver",
        Some(Command::Service { .. }) => "service-setup",
        Some(_) => "account",
    };
    if let Some(Command::Service { action: action @ (ServiceAction::Run | ServiceAction::Agent) }) = &cli.command {
        // no terminal, no user profile: logs next to the service's identity
        init_logging(Some(service::log_file(matches!(action, ServiceAction::Agent))));
    } else if matches!(mode, "service-files" | "ask" | "driver") {
        // no terminal: in the user's profile
        init_logging(Some(log_file(mode)));
    } else {
        // Commands write to the terminal they are started from. The launcher only when it is
        // waited for (kessl-cli, redirected output): a shell starting it directly has its
        // prompt back already.
        let terminal = (cli.command.is_some() || awaited) && console::attach();
        init_logging((!terminal).then(|| log_file(if mode == "service-setup" { "service" } else { mode })));
    }
    tracing::info!("Kessl {VERSION} ({mode})");
    let _reports = report::init(mode);
    let Some(command) = cli.command else {
        return launcher::run(None, launcher::Start::Window);
    };
    match command {
        Command::Background { host } => launcher::run(None, launcher::Start::Background { host }),
        Command::Ask => confirm::dialog(),
        Command::Update { check, channel } => {
            let mut store = store::Store::load();
            if let Some(channel) = channel
                && channel != store.update_channel
            {
                store.update_channel = channel;
                store.save()?;
            }
            let channel = store.update_channel;
            let Some(available) = update::check(channel)? else {
                println!("Kessl {VERSION} is up to date ({} channel).", channel.name());
                return Ok(());
            };
            println!("Kessl {} is available (this is {VERSION}; {} channel).", available.label(), channel.name());
            if check {
                return Ok(());
            }
            if !update::installed_by_msi() {
                println!("This copy was not installed with the installer: download the new one from {}", available.page);
                return Ok(());
            }
            let msi = update::download(&available)?;
            update::install_interactive(&msi)?;
            println!("Installing Kessl {}…", available.version);
            Ok(())
        }
        Command::Host { bind, public_addr, new_token, share_link, config_dir, test_pattern, view_only, no_server, code, visible } => {
            if bind.port() == kessl_proto::DEFAULT_PORT && service::state() == service::State::Running {
                anyhow::bail!(
                    "the Kessl service shares this computer already (kessl-cli service status, or kessl-cli service \
                     code for a one-time code); kessl-cli service uninstall to share it yourself"
                );
            }
            let server = if no_server { None } else { server_account() };
            if server.is_none() && !share_link && !code {
                anyhow::bail!(
                    "nobody could connect: sign in to a Kessl server (kessl-cli login) so that your computers can, \
                     let people connect with a link (--share-link), or give a one-time code (--code)"
                );
            }
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_name("kessl-net")
                .enable_all()
                .build()?;
            let codes = std::sync::Arc::new(kessl_net::lan::CodeBook::default());
            codes.set_visible(visible);
            let hosted = runtime.block_on(kessl_host::run(kessl_host::HostConfig {
                bind,
                config_dir: config_dir.unwrap_or_else(kessl_net::identity::default_config_dir),
                rotate_token: new_token,
                allow_link: share_link,
                public_addr,
                host_name: hostname(),
                test_pattern,
                allow_input: !view_only,
                files: kessl_host::FileAccess::Here,
                server,
                codes,
                confirm: Some(confirm::here(view_only)),
            }, code));
            if let Err(e) = &hosted {
                report::failure("Hosting stopped with an error", e);
            }
            hosted
        }
        Command::Connect {
            link,
            computer,
            code,
            bitrate,
            fixed_bitrate,
            fps,
            no_audio,
            send,
            record,
            no_input,
            display,
            all_displays,
            fullscreen,
            codec,
        } => {
            if no_input && !send.is_empty() {
                anyhow::bail!("--send needs control of the host: not with --no-input");
            }
            // a code typed where the link goes
            let (link, code) = match link {
                Some(l) if !l.trim().starts_with(protocol::PREFIX) && kessl_net::lan::normalize_code(&l).is_some() => (None, Some(l)),
                l => (l, code),
            };
            let (target, saved) = match (link, computer, code) {
                // the link a code finds works once: not saved
                (_, _, Some(code)) => {
                    println!("Looking for the computer with this code on the network…");
                    (kessl_client::Target::Code(code), None)
                }
                (Some(link), _, _) => {
                    let link = kessl_proto::link::ShareLink::parse(&link)?;
                    (kessl_client::Target::Link(link.clone()), Some(link))
                }
                (None, Some(name), _) => (computer_target(&name)?, None),
                (None, None, None) => anyhow::bail!("give a link, --computer or --code"),
            };
            let codecs = match codec {
                CodecArg::H264 => vec![VideoCodec::H264, VideoCodec::Hevc],
                CodecArg::Hevc => vec![VideoCodec::Hevc, VideoCodec::H264],
            };
            let connected = std::cell::Cell::new(false);
            let on_connected = |host: &str| {
                connected.set(true);
                if let Some(link) = &saved {
                    store::remember(host, link);
                }
            };
            let session = kessl_client::run_with(kessl_client::ClientConfig {
                target,
                client_name: hostname(),
                codecs,
                bitrate_kbps: bitrate * 1000,
                adaptive: !fixed_bitrate,
                max_fps: fps,
                audio: !no_audio,
                input: !no_input,
                displays: if all_displays {
                    kessl_client::DisplaySelection::All
                } else if display.is_empty() {
                    kessl_client::DisplaySelection::Primary
                } else {
                    kessl_client::DisplaySelection::These(display)
                },
                fullscreen,
                files: true,
                send_files: send,
                record,
                reports: report::consent(),
            }, on_connected, report::session_quality);
            if let Err(e) = &session {
                report::failure(if connected.get() { "Session ended with an error" } else { "Connection failed" }, e);
            }
            session
        }
        Command::Login { server } => {
            let server = account::normalize_url(&server)?;
            let mut store = store::Store::load();
            let machine_id = store.machine_id();
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let signed_in = account::login(
                &server,
                &machine_id,
                &hostname(),
                |p| {
                    println!("\nApprove this computer in your browser (opened for you):\n\n    {}\n", p.verification_url);
                    println!("Check that the page shows the code {}. Waiting…", p.user_code);
                },
                &cancel,
            )?;
            println!("\nSigned in to {} as {} ({}).", signed_in.server, signed_in.user_name, signed_in.email);
            if let Some(old) = store.account.replace(signed_in)
                && old.server != server
            {
                account::logout(&old);
            }
            store.save()
        }
        Command::Logout => {
            let mut store = store::Store::load();
            match store.account.take() {
                Some(acc) => {
                    account::logout(&acc);
                    store.save()?;
                    println!("Signed out of {}.", acc.server);
                }
                None => println!("Not signed in."),
            }
            Ok(())
        }
        Command::Computers => {
            let acc = signed_in()?;
            println!("{} · {}\n", acc.server, acc.email);
            for c in account::computers(&acc)? {
                let this = if c.id == acc.computer_id { " (this computer)" } else { "" };
                let state = match (c.online, c.guests) {
                    (true, 0) => "shared",
                    (true, _) => "shared, in use",
                    (false, _) => "offline",
                };
                let owner = match &c.owner {
                    Some(o) if c.co_owner => format!(" (shared by {} <{}>)", o.name, o.email),
                    Some(o) => format!(" (shared by {} <{}>: they accept each session)", o.name, o.email),
                    None => String::new(),
                };
                println!("  {:>4}  {:<24} {state}{this}{owner}", c.id, c.name);
            }
            Ok(())
        }
        Command::Reports { switch } => {
            let mut store = store::Store::load();
            if let Some(switch) = switch {
                store.reports = switch == Switch::On;
                store.reports_asked = true;
                store.save()?;
            }
            if store.reports {
                println!("Crash and connection reports are sent (kessl-cli reports off to stop).");
            } else {
                println!("Crash and connection reports are off (kessl-cli reports on to send them).");
            }
            if switch.is_some() {
                println!("Kessl windows and hosts already running keep the previous choice until they restart.");
            }
            Ok(())
        }
        Command::Driver { action } => match action {
            DriverAction::Install => driver::install_with_dialogs(),
            DriverAction::OfferRemoval => driver::offer_removal(),
            DriverAction::Remove { after } => driver::remove(&after),
        },
        Command::Service { action } => match action {
            ServiceAction::Install { view_only, no_server, share_link, from } => {
                let from = from.unwrap_or_else(kessl_net::identity::default_config_dir);
                service::install(&from, view_only, no_server, share_link)?;
                println!("The Kessl service shares this computer, from Windows startup and at the sign-in screen.");
                Ok(())
            }
            ServiceAction::Uninstall => {
                service::uninstall()?;
                println!("The Kessl service is removed.");
                Ok(())
            }
            ServiceAction::Start => service::start_if_installed(),
            ServiceAction::Channel { channel: Some(channel) } => {
                service::set_update_channel(channel)?;
                println!("The Kessl service now updates this computer from the {} channel.", channel.name());
                Ok(())
            }
            ServiceAction::Channel { channel: None } => {
                if service::state() == service::State::NotInstalled {
                    anyhow::bail!("the Kessl service is not installed");
                }
                // its settings are for administrators: everyone else asks its host
                let channel = match service::ask(&service::Request::Status) {
                    Ok(service::Reply::Status(status)) => status.update_channel,
                    _ => service::read_update_channel()?,
                };
                println!("The Kessl service updates this computer from the {} channel.", channel.name());
                Ok(())
            }
            ServiceAction::Code => match service::ask(&service::Request::Code) {
                Ok(service::Reply::Code(code)) => {
                    println!(
                        "One-time code, for one person on this network, within {} minutes:\n\n    {code}\n\nThey type it in \
                         Kessl and can then see and control this computer.",
                        kessl_net::lan::CODE_LIFETIME.as_secs() / 60
                    );
                    Ok(())
                }
                Ok(service::Reply::Refused(why)) => anyhow::bail!("{why}"),
                Ok(_) => anyhow::bail!("the Kessl service runs an older version: it makes no codes"),
                Err(e) => Err(e),
            },
            ServiceAction::Status => {
                let state = service::state();
                println!("Kessl service: {}", match state {
                    service::State::NotInstalled => "not installed (kessl-cli service install)",
                    service::State::Stopped => "stopped",
                    service::State::Starting => "starting",
                    service::State::Running => "running",
                    service::State::Stopping => "stopping",
                });
                if state == service::State::Running {
                    match service::ask(&service::Request::Status) {
                        Ok(service::Reply::Status(s)) => {
                            if let Some((_, text)) = &s.server {
                                println!("{text}");
                            }
                            match s.guests.len() {
                                0 => println!("No guest connected"),
                                _ => println!("Connected: {}", s.guests.join(", ")),
                            }
                        }
                        Ok(service::Reply::Refused(why)) => println!("{why}"),
                        Ok(_) => println!("unexpected answer from the service's host"),
                        Err(e) => println!("{e:#}"),
                    }
                }
                if state != service::State::NotInstalled {
                    match service::status_link() {
                        Ok(Some(link)) => println!("\nLink (anyone holding it can control this computer): {link}"),
                        Ok(None) => println!("\nThe share link is not accepted (kessl-cli service install --share-link)"),
                        Err(e) => println!("{e:#}"),
                    }
                }
                Ok(())
            }
            ServiceAction::Run => service::run(),
            ServiceAction::Files => {
                let done = service::files();
                if let Err(e) = &done {
                    tracing::warn!("file transfer ended: {e:#}");
                }
                done
            }
            ServiceAction::Agent => {
                let hosted = service::agent();
                if let Err(e) = &hosted {
                    report::failure("The service's host stopped with an error", e);
                }
                hosted
            }
        },
        Command::CrashTest { kind } => report::test(&kind),
    }
}

fn signed_in() -> Result<store::Account> {
    store::Store::load().account.ok_or_else(|| anyhow::anyhow!("not signed in: kessl-cli login <server>"))
}

/// The server and token to share through, if this computer is signed in.
fn server_account() -> Option<kessl_host::ServerAccount> {
    let acc = store::Store::load().account?;
    match account::server_account(&acc) {
        Ok((info, token)) => Some(kessl_host::ServerAccount { info, token }),
        Err(e) => {
            tracing::warn!("not sharing through {}: {e:#}", acc.server);
            None
        }
    }
}

/// A computer of the account, by name or id, to connect to through the server.
fn computer_target(name: &str) -> Result<kessl_client::Target> {
    let acc = signed_in()?;
    let computers = account::computers(&acc)?;
    let found = computers
        .iter()
        .find(|c| c.id.to_string() == name)
        .or_else(|| computers.iter().find(|c| c.name.eq_ignore_ascii_case(name)))
        .ok_or_else(|| anyhow::anyhow!("no computer {name} you can connect to (kessl-cli computers)"))?;
    if !found.online {
        anyhow::bail!("{} is not shared right now", found.name);
    }
    if let Some(owner) = found.owner.as_ref().filter(|_| !found.co_owner) {
        println!("Waiting for the person at {} ({}'s computer) to accept…", found.name, owner.name);
    }
    let (server, token) = account::server_account(&acc)?;
    Ok(kessl_client::Target::Computer { server, token, computer_id: found.id })
}

pub(crate) fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Kessl".into())
}
