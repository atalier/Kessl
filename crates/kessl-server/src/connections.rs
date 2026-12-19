//! Journal of the connections between computers (`connection_attempts`): the rendezvous and
//! the relay say what they see, a task of its own writes it to the database. Saying never
//! waits: if the database falls behind, entries are dropped (and that is logged).

use crate::db;
use kessl_proto::rendezvous::Outcome;
use sqlx::PgPool;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Entries waiting for the database, at most.
const QUEUE: usize = 1024;
/// Error messages are cut to this many characters.
const MAX_TEXT: usize = 500;

/// One side of a connection, as the rendezvous sees it.
#[derive(Debug, Clone)]
pub struct Side {
    /// None: a guest without an account (share links through the server, before they were
    /// refused: older journal entries only).
    pub computer_id: Option<i64>,
    pub name: String,
    pub version: Option<String>,
    pub public: SocketAddr,
    pub candidates: Vec<SocketAddr>,
}

// short-lived, a few per connection: their size does not matter
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum Entry {
    /// A guest asked for a computer: `session` and `host` when it was sent there, else `refused`.
    Opened { user_id: i64, guest: Side, session: Option<u64>, host: Option<Side>, refused: Option<String> },
    RelayRequested { session: u64, port: Option<u16>, error: Option<String> },
    Outcome { session: u64, outcome: Outcome, ms: u64, remote: Option<SocketAddr>, error: Option<String> },
    RelayClosed { session: u64, host_bound: bool, guest_bound: bool, bytes: u64, seconds: f64 },
}

/// Where the rendezvous and the relay report connections.
#[derive(Clone)]
pub struct Journal {
    tx: mpsc::Sender<Entry>,
    /// Some entries were dropped since the last warning.
    dropped: Arc<AtomicBool>,
}

fn text(s: String) -> String {
    match s.char_indices().nth(MAX_TEXT) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s,
    }
}

impl Journal {
    /// Starts the task writing to `db`.
    pub fn start(db: PgPool) -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        let dropped = Arc::new(AtomicBool::new(false));
        tokio::spawn(write(db, rx, dropped.clone()));
        Self { tx, dropped }
    }

    fn push(&self, entry: Entry) {
        if self.tx.try_send(entry).is_err() {
            self.dropped.store(true, Ordering::Relaxed);
        }
    }

    pub fn opened(&self, user_id: i64, session: u64, guest: Side, host: Side) {
        self.push(Entry::Opened { user_id, guest, session: Some(session), host: Some(host), refused: None });
    }

    /// The guest's request was refused (the computer is not shared).
    pub fn refused(&self, user_id: i64, guest: Side, reason: &str) {
        self.push(Entry::Opened { user_id, guest, session: None, host: None, refused: Some(reason.to_string()) });
    }

    /// The guest asked for the relay: a port, or why not.
    pub fn relay_requested(&self, session: u64, port: Result<u16, &str>) {
        let (port, error) = match port {
            Ok(port) => (Some(port), None),
            Err(e) => (None, Some(e.to_string())),
        };
        self.push(Entry::RelayRequested { session, port, error });
    }

    pub fn outcome(&self, session: u64, outcome: Outcome, ms: u64, remote: Option<SocketAddr>, error: Option<String>) {
        self.push(Entry::Outcome { session, outcome, ms, remote, error: error.map(text) });
    }

    pub fn relay_closed(&self, session: u64, host_bound: bool, guest_bound: bool, bytes: u64, open: Duration) {
        self.push(Entry::RelayClosed { session, host_bound, guest_bound, bytes, seconds: open.as_secs_f64() });
    }
}

/// A session's row, until its last entry.
struct Row {
    id: i64,
    relayed: bool,
    since: Instant,
}

async fn write(db: PgPool, mut rx: mpsc::Receiver<Entry>, dropped: Arc<AtomicBool>) {
    let mut rows: HashMap<u64, Row> = HashMap::new();
    while let Some(entry) = rx.recv().await {
        if let Err(e) = apply(&db, &mut rows, entry).await {
            tracing::warn!("connection journal: {e:#}");
        }
        if dropped.swap(false, Ordering::Relaxed) {
            tracing::warn!("connection journal: the database is too slow, entries were dropped");
        }
        // rows whose last entry never came (server-side sessions are short; relayed ones last)
        if rows.len() > 4096 {
            rows.retain(|_, r| r.since.elapsed() < Duration::from_secs(7 * 86400));
        }
    }
}

async fn apply(db: &PgPool, rows: &mut HashMap<u64, Row>, entry: Entry) -> anyhow::Result<()> {
    match entry {
        Entry::Opened { user_id, guest, session, host, refused } => {
            let id = db::insert_attempt(db, user_id, &guest, session, host.as_ref(), refused.as_deref()).await?;
            if let Some(session) = session {
                rows.insert(session, Row { id, relayed: false, since: Instant::now() });
            }
        }
        Entry::RelayRequested { session, port, error } => {
            if let Some(row) = rows.get_mut(&session) {
                row.relayed = true;
                db::attempt_relay_requested(db, row.id, port, error.as_deref()).await?;
            }
        }
        Entry::Outcome { session, outcome, ms, remote, error } => {
            let Some(row) = rows.get(&session) else { return Ok(()) };
            db::attempt_outcome(db, row.id, outcome.as_str(), ms, remote, error.as_deref()).await?;
            if !row.relayed {
                rows.remove(&session); // nothing more to come
            }
        }
        Entry::RelayClosed { session, host_bound, guest_bound, bytes, seconds } => {
            if let Some(row) = rows.remove(&session) {
                db::attempt_relay_closed(db, row.id, host_bound, guest_bound, bytes, seconds).await?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    /// Against a database (it is migrated, and the test's rows removed):
    /// `DATABASE_URL=postgres://… cargo test -p kessl-server -- --ignored`
    #[tokio::test]
    #[ignore = "needs DATABASE_URL"]
    async fn journal_fills_attempts() {
        let db = db::connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL")).await.unwrap();
        db::migrate(&db).await.unwrap();
        let email = format!("journal-{}@test.invalid", crate::auth::random_token()[..8].to_lowercase());
        let user = db::create_user(&db, &email, "Journal test", None, false).await.unwrap();
        let mut computers = Vec::new();
        for name in ["GUEST", "HOST"] {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO computers (user_id, machine_id, name, token_hash) VALUES ($1, $2, $2, $3) RETURNING id",
            )
            .bind(user)
            .bind(name)
            .bind(crate::auth::random_token().into_bytes())
            .fetch_one(&db)
            .await
            .unwrap();
            computers.push(id);
        }
        let side = |id: i64, name: &str, public: &str, local: &str| Side {
            computer_id: Some(id),
            name: name.into(),
            version: Some("0.9.0".into()),
            public: public.parse().unwrap(),
            candidates: vec![public.parse().unwrap(), local.parse().unwrap()],
        };
        let guest = side(computers[0], "GUEST", "203.0.113.7:51000", "192.168.1.20:51000");
        let host = side(computers[1], "HOST", "198.51.100.9:40312", "10.0.0.5:9420");
        let journal = Journal::start(db.clone());
        // direct over the internet
        journal.opened(user, 1001, guest.clone(), host.clone());
        journal.outcome(1001, Outcome::Direct, 180, Some(host.public), None);
        // the relay, which the host never bound to
        journal.opened(user, 1002, guest.clone(), host.clone());
        journal.relay_requested(1002, Ok(19422));
        journal.outcome(1002, Outcome::Failed, 12_400, None, Some("the relay does not answer".into()));
        journal.relay_closed(1002, false, true, 0, Duration::from_secs(30));
        // refused, and an attempt the guest never reported
        journal.refused(user, guest.clone(), "This computer is not shared right now.");
        journal.opened(user, 1003, guest, host);

        let mut mine = Vec::new();
        for _ in 0..50 {
            mine = db::recent_attempts(&db, 100).await.unwrap().into_iter().filter(|a| a.user_email == email).collect();
            if mine.len() == 4 && mine.iter().any(|a| a.relay_bytes.is_some()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let by_session = |s: i64| mine.iter().find(|a| a.session == Some(s)).unwrap();
        let direct = by_session(1001);
        assert_eq!(direct.outcome.as_deref(), Some("direct"));
        assert_eq!((direct.connect_ms, direct.remote.as_deref()), (Some(180), Some("198.51.100.9:40312")));
        assert_eq!(direct.host_candidates, ["198.51.100.9:40312", "10.0.0.5:9420"]);
        let relayed = by_session(1002);
        assert_eq!(relayed.outcome.as_deref(), Some("failed"));
        assert_eq!(relayed.relay_port, Some(19422));
        assert_eq!((relayed.relay_host_bound, relayed.relay_guest_bound), (Some(false), Some(true)));
        assert_eq!(relayed.error.as_deref(), Some("the relay does not answer"));
        assert_eq!(by_session(1003).outcome, None);
        let refused = mine.iter().find(|a| a.session.is_none()).unwrap();
        assert_eq!((refused.outcome.as_deref(), refused.host_name.as_deref()), (Some("refused"), None));

        let stats = db::attempt_stats(&db, 1).await.unwrap();
        assert!(stats.iter().any(|s| s.outcome == "direct" && s.path.as_deref() == Some("internet") && s.median_ms.is_some()));
        assert!(stats.iter().any(|s| s.outcome == "unknown"));

        db::delete_user(&db, user).await.unwrap();
    }
}
