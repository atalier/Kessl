//! The last log lines, kept for the reports (their breadcrumbs, and native crash records), and
//! logged errors handed to [`super::error_logged`]. A tracing layer: it gets what the log
//! filter lets through (info and up by default), never a line per frame.

use sentry::protocol::{Breadcrumb, Level as ReportLevel};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::{Mutex, TryLockError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// Lines kept.
const KEPT: usize = 200;
/// Target of a panic's log line (the panic has a report of its own).
pub const PANIC_TARGET: &str = "kessl::panic";

/// A log line (owned when read back from a crash record).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Line {
    /// Unix time, in seconds.
    pub time: f64,
    pub level: Cow<'static, str>,
    pub target: Cow<'static, str>,
    pub message: String,
}

static LINES: Mutex<VecDeque<Line>> = Mutex::new(VecDeque::new());

/// The layer to add to the log subscriber.
pub fn layer() -> Recent {
    Recent
}

pub struct Recent;

impl<S: Subscriber> Layer<S> for Recent {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let meta = event.metadata();
        let mut message = Message(String::new());
        event.record(&mut message);
        let message = scrub(message.0);
        if *meta.level() == Level::ERROR && meta.target() != PANIC_TARGET {
            super::error_logged(meta.target(), &message);
        }
        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let line = Line { time, level: Cow::Borrowed(meta.level().as_str()), target: Cow::Borrowed(meta.target()), message };
        let mut lines = LINES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if lines.len() == KEPT {
            lines.pop_front();
        }
        lines.push_back(line);
    }
}

/// The message and the fields of an event, as the log shows them.
struct Message(String);

impl Visit for Message {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }
}

/// Email addresses replaced by `<email>`: reports go to a third-party server. (IP addresses
/// stay: they are what network problems are about.)
fn scrub(text: String) -> String {
    if !text.contains('@') {
        return text;
    }
    let b = text.as_bytes();
    let local = |c: u8| c.is_ascii_alphanumeric() || b"._%+-".contains(&c);
    let domain = |c: u8| c.is_ascii_alphanumeric() || b".-".contains(&c);
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut from) = (0, 0);
    while let Some(at) = text[from..].find('@').map(|i| i + from) {
        let mut start = at;
        while start > copied && local(b[start - 1]) {
            start -= 1;
        }
        let mut end = at + 1;
        while end < b.len() && domain(b[end]) {
            end += 1;
        }
        // not the full stop of a sentence
        let host = text[at + 1..end].trim_end_matches(['.', '-']);
        let end = at + 1 + host.len();
        let tld = host.rsplit_once('.').map(|(_, tld)| tld);
        if start < at && tld.is_some_and(|t| t.len() >= 2 && t.bytes().all(|c| c.is_ascii_alphabetic())) {
            out.push_str(&text[copied..start]);
            out.push_str("<email>");
            copied = end;
        }
        from = end.max(at + 1);
    }
    out.push_str(&text[copied..]);
    out
}

/// The kept lines. Waits at most 100 ms for them: a crashed thread may hold them for good.
pub fn snapshot() -> Vec<Line> {
    for _ in 0..20 {
        match LINES.try_lock() {
            Ok(lines) => return lines.iter().cloned().collect(),
            Err(TryLockError::Poisoned(poisoned)) => return poisoned.into_inner().iter().cloned().collect(),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    Vec::new()
}

pub fn to_breadcrumbs(lines: &[Line]) -> Vec<Breadcrumb> {
    lines
        .iter()
        .map(|l| Breadcrumb {
            timestamp: UNIX_EPOCH + Duration::from_secs_f64(l.time.max(0.0)),
            ty: "default".into(),
            category: Some(l.target.to_string()),
            level: match &*l.level {
                "ERROR" => ReportLevel::Error,
                "WARN" => ReportLevel::Warning,
                "INFO" => ReportLevel::Info,
                _ => ReportLevel::Debug,
            },
            message: Some(l.message.clone()),
            ..Default::default()
        })
        .collect()
}

/// The kept lines, as breadcrumbs.
pub fn breadcrumbs() -> Vec<Breadcrumb> {
    to_breadcrumbs(&snapshot())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails_are_scrubbed() {
        let s = |t: &str| scrub(t.to_string());
        assert_eq!(s("shared as bob.smith@example.org (public 1.2.3.4)"), "shared as <email> (public 1.2.3.4)");
        assert_eq!(s("ask x@y.fr. Or a+b@mail.example.com"), "ask <email>. Or <email>");
        let not_emails = "release kessl@0.4.2, a@b, @home, é@x.org";
        assert_eq!(s(not_emails), not_emails);
        assert_eq!(s("no address"), "no address");
    }
}
