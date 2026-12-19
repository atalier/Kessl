//! Crash and error reports, sent to a Sentry-compatible server (GlitchTip): panics, native
//! crashes ([`native`]: access violations and other fatal Windows exceptions), errors logged
//! with `tracing::error!` (rate limited), and failed connections and sessions. Each report
//! carries the last log lines ([`recent`]). Nothing runs while things work: no performance
//! tracing, nothing per frame (the log layer keeps the lines it is given, at the log level).
//!
//! Only with the user's consent: reports are off until they turn them on (the launcher's
//! checkbox, `kessl reports on`, saved as [`Store::reports`]); off, nothing is sent and the
//! app does not tell the kessl server how its connections went either.
//!
//! The server (a DSN) is built in by the release workflow, from `KESSL_SENTRY_DSN` at build
//! time; the same variable at run time replaces it, empty to send nothing. A native crash
//! leaves a minidump in `%LOCALAPPDATA%\kessl\crashes` either way (for a report by hand);
//! with consent, also the record to send, sent once there is a server.
//!
//! [`Store::reports`]: crate::store::Store::reports
//!
//! Symbols: function names and lines come from `kessl.pdb`, next to `kessl.exe` (shipped in
//! the release zip); without it, frames are module offsets.

mod native;
mod recent;

pub use recent::layer;

use sentry::protocol::{Event, Level, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Our crates: their frames are the issue's own ("in app").
const OUR_CRATES: [&str; 7] = ["kessl", "kessl_client", "kessl_host", "kessl_media", "kessl_net", "kessl_proto", "kessl_ui"];

/// A function of ours (by its path).
fn ours(function: &str) -> bool {
    OUR_CRATES.iter().any(|c| function.strip_prefix(c).is_some_and(|rest| rest.starts_with("::")))
}

/// The commit of this build (empty: unknown), a tag of every report (see build.rs).
const COMMIT: &str = env!("KESSL_BUILD_COMMIT");

/// There is a server to send reports to.
static ENABLED: AtomicBool = AtomicBool::new(false);
/// The user agreed to send them.
static CONSENT: AtomicBool = AtomicBool::new(false);
/// How the app runs (launcher, host, connect…), a tag of every report.
static MODE: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// The user agreed to send reports (whether or not there is a server).
pub fn consent() -> bool {
    CONSENT.load(Ordering::Relaxed)
}

/// The user turned reports on or off (the launcher; the caller saves it): applies at once.
pub fn set_consent(on: bool) {
    CONSENT.store(on, Ordering::Relaxed);
    tracing::info!("crash and connection reports {}", if on { "on" } else { "off" });
}

/// Reports go out: there is a server and the user agreed.
fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed) && consent()
}

/// Keeps the reporting client alive: hold it for the life of the process (dropping it sends
/// what is pending, for up to 2 s).
pub struct Guard(#[allow(dead_code)] Option<sentry::ClientInitGuard>);

fn dsn() -> Option<String> {
    let dsn = match std::env::var("KESSL_SENTRY_DSN") {
        Ok(dsn) => dsn,
        Err(_) => option_env!("KESSL_SENTRY_DSN")?.to_string(),
    };
    Some(dsn.trim().to_string()).filter(|d| !d.is_empty())
}

/// Where native crashes are written.
fn crash_dir() -> PathBuf {
    let dir = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    dir.join("kessl").join("crashes")
}

/// Starts reporting, right after logging: `mode` tags the reports (launcher, host, connect…).
pub fn init(mode: &'static str) -> Guard {
    let client = dsn().and_then(|dsn| match dsn.parse::<sentry::types::Dsn>() {
        Ok(dsn) => {
            kessl_net::init(); // the transport's TLS: the process's rustls provider (ring)
            let mut options = sentry::ClientOptions::new();
            options.dsn = Some(dsn);
            options.release = sentry::release_name!();
            options.before_send = Some(Arc::new(before_send));
            // breadcrumbs come from `recent` (every thread's), added in before_send
            options.max_breadcrumbs = 0;
            options.in_app_include.extend(OUR_CRATES);
            // KESSL_SENTRY_DEBUG: the client says what it sends, and how it went (stderr)
            options.debug = std::env::var_os("KESSL_SENTRY_DEBUG").is_some();
            Some(sentry::init(options))
        }
        Err(e) => {
            tracing::warn!("crash reports are off: bad KESSL_SENTRY_DSN ({e})");
            None
        }
    });
    let _ = MODE.set(mode);
    let store = crate::store::Store::load();
    CONSENT.store(store.reports, Ordering::Relaxed);
    if client.is_some() {
        ENABLED.store(true, Ordering::Relaxed);
        // anonymous: the id this app gives the servers it signs in to (none before signing in)
        if let Some(id) = store.existing_machine_id() {
            sentry::configure_scope(|scope| scope.set_user(Some(sentry::User { id: Some(id), ..Default::default() })));
        }
    }
    native::install(crash_dir(), mode);
    log_panics();
    if enabled() {
        // crashes of earlier runs that could not be sent then
        let _ = std::thread::Builder::new().name("kessl-reports".into()).spawn(|| native::send_pending(&crash_dir()));
    }
    Guard(client)
}

/// Panics also go to the log (in the launcher, stderr goes nowhere): before the report, which
/// then carries the line, and the default message.
fn log_panics() {
    let next = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let message = sentry::integrations::panic::message_from_panic_info(info);
        let at = info.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
        tracing::error!(target: recent::PANIC_TARGET, "thread {} panicked{at}: {message}", thread.name().unwrap_or("?"));
        next(info);
    }));
}

/// Every report: the recent log lines as breadcrumbs, and the mode (unless it brings its own:
/// a native crash of an earlier run). None leaves without the user's consent (panics, too).
fn before_send(mut event: Event<'static>) -> Option<Event<'static>> {
    if !consent() {
        return None;
    }
    for exception in event.exception.values.iter_mut() {
        if exception.mechanism.as_ref().is_some_and(|m| m.ty == "panic")
            && let Some(stacktrace) = &mut exception.stacktrace
        {
            trim_panic(&mut stacktrace.frames);
        }
    }
    if event.breadcrumbs.is_empty() {
        event.breadcrumbs = recent::breadcrumbs().into();
    }
    if let Some(mode) = MODE.get() {
        event.tags.entry("mode".into()).or_insert_with(|| mode.to_string());
    }
    if !COMMIT.is_empty() {
        event.tags.entry("commit".into()).or_insert_with(|| COMMIT.to_string());
    }
    Some(event)
}

/// A panic's frames end in the panic machinery (formatting, the hooks, the report's own
/// backtrace): cut them, so that the panicking function is the top frame.
fn trim_panic(frames: &mut Vec<sentry::protocol::Frame>) {
    let machinery = |f: &sentry::protocol::Frame| {
        f.function.as_deref().is_some_and(|n| n.starts_with("core::panicking::") || n.starts_with("std::panicking::begin_panic"))
    };
    // frames go from the outermost to the innermost
    if let Some(mut start) = frames.iter().rposition(machinery) {
        while start > 0 && machinery(&frames[start - 1]) {
            start -= 1;
        }
        frames.truncate(start);
    }
}

/// An error message without its numbers (addresses, ports, ids): similar errors make one issue.
fn generic(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut digits = false;
    for c in message.chars().take(200) {
        if c.is_ascii_digit() {
            if !digits {
                out.push('#');
            }
            digits = true;
        } else {
            out.push(c);
            digits = false;
        }
    }
    out
}

/// Sends a logged error (`tracing::error!`), at most once per kind of message every 10
/// minutes, and 20 per run: an error repeating in a loop must not flood the network.
fn error_logged(target: &str, message: &str) {
    const PER_RUN: u32 = 20;
    const AGAIN_AFTER: Duration = Duration::from_secs(600);
    static SENT: AtomicU32 = AtomicU32::new(0);
    static LAST: std::sync::Mutex<Option<HashMap<String, Instant>>> = std::sync::Mutex::new(None);
    if !enabled() || SENT.load(Ordering::Relaxed) >= PER_RUN {
        return;
    }
    let key = format!("{target} {}", generic(message));
    {
        let Ok(mut last) = LAST.try_lock() else { return };
        let last = last.get_or_insert_with(HashMap::new);
        if last.get(&key).is_some_and(|at| at.elapsed() < AGAIN_AFTER) {
            return;
        }
        last.insert(key, Instant::now());
    }
    SENT.fetch_add(1, Ordering::Relaxed);
    sentry::capture_event(Event {
        level: Level::Error,
        message: Some(message.to_string()),
        logger: Some(target.to_string()),
        ..Default::default()
    });
}

/// A connection, session or hosting that ended with an error: logged, and sent as a warning.
/// `what` says what failed ("Connection failed"…); similar errors make one issue.
pub fn failure(what: &str, error: &anyhow::Error) {
    let full = format!("{error:#}");
    tracing::warn!("{what}: {full}");
    if !enabled() {
        return;
    }
    let mut extra = sentry::protocol::Map::new();
    extra.insert("error".into(), Value::from(full.clone()));
    sentry::capture_event(Event {
        level: Level::Warning,
        message: Some(format!("{what}: {}", generic(&full))),
        logger: Some("kessl::failure".into()),
        extra,
        ..Default::default()
    });
}

/// A session's quality, when it ended: to the kessl server this app is signed in to (signed
/// out, nowhere). Blocks for up to 5 s. Only if reports are still on.
pub fn session_quality(report: kessl_proto::server::SessionReport) {
    if !consent() {
        return;
    }
    let Some(account) = crate::store::Store::load().account else {
        tracing::debug!("session report dropped: not signed in to a server");
        return;
    };
    match crate::account::report_session(&account, &report) {
        Ok(()) => tracing::info!("session report sent to {}", account.server),
        Err(e) => tracing::info!("session report not sent: {e:#}"),
    }
}

/// `kessl crash-test <kind>`: checks the reports end to end.
pub fn test(kind: &str) -> anyhow::Result<()> {
    if !consent() {
        tracing::warn!("reports are off (kessl-cli reports on): nothing is sent; a native crash leaves a minidump in {}", crash_dir().display());
    } else if !enabled() {
        tracing::warn!("no report server (KESSL_SENTRY_DSN): a native crash is only written to {}", crash_dir().display());
    }
    match kind {
        "error" => {
            tracing::error!("crash test: an error, as logged");
            Ok(())
        }
        "failure" => {
            failure("Connection failed", &anyhow::anyhow!("crash test: the host at 192.0.2.1:9420 does not answer"));
            Ok(())
        }
        "panic" => std::thread::Builder::new()
            .name("kessl-crash-test".into())
            .spawn(|| panic!("crash test: a panic"))?
            .join()
            .map_err(|_| anyhow::anyhow!("the test thread panicked")),
        "native" => std::thread::Builder::new()
            .name("kessl-crash-test".into())
            .spawn(|| {
                tracing::info!("crash test: writing to an invalid address");
                // an access violation, like a bad pointer in the encoder bridge or a driver
                unsafe { std::ptr::without_provenance_mut::<u32>(0x10).write_volatile(1) }
            })?
            .join()
            .map_err(|_| anyhow::anyhow!("the test thread panicked")),
        other => anyhow::bail!("unknown test {other:?}: error, failure, panic or native"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_frames_are_trimmed() {
        let frame = |name: &str| sentry::protocol::Frame { function: Some(name.into()), ..Default::default() };
        let mut frames = vec![
            frame("std::panicking::catch_unwind"),
            frame("kessl::work"),
            frame("core::option::unwrap_failed"),
            frame("core::panicking::panic"),
            frame("core::panicking::panic_fmt"),
            frame("std::panicking::panic_handler"),
            frame("sentry_panic::panic_handler"),
        ];
        trim_panic(&mut frames);
        let names: Vec<_> = frames.iter().map(|f| f.function.as_deref().unwrap()).collect();
        assert_eq!(names, ["std::panicking::catch_unwind", "kessl::work", "core::option::unwrap_failed"]);
    }

    #[test]
    fn generic_messages() {
        assert_eq!(generic("cannot reach 192.168.1.20:9421 (os error 10060)"), "cannot reach #.#.#.#:# (os error #)");
        assert_eq!(generic("no number"), "no number");
    }
}
