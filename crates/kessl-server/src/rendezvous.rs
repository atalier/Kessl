//! Rendezvous (QUIC, `kessl_proto::rendezvous`): sharing hosts stay connected; guests ask for one
//! of their computers and get its addresses and a one-time token, the host gets theirs; on
//! request, a relay port. Only accounts connect: guests without one (share links and one-time
//! codes through the server, in older versions) are refused. Each guest request is journaled
//! (`connections`): its result, as the guest reports it, makes the connection statistics.
//!
//! A computer's owner is routed at once. Another account on the computer's allow list waits
//! (a [`Pending`] session) until the person at the host's screen answers, and is only sent to
//! hosts that ask (older ones would let it in unasked).

use crate::connections::{Journal, Side};
use crate::relay::Relay;
use crate::{AppState, api, auth, db};
use anyhow::{Context, Result, bail};
use quinn::crypto::rustls::QuicServerConfig;
use kessl_proto::rendezvous::{self as rdv, AppMsg, Outcome, ServerMsg};
use kessl_proto::server::UserInfo;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

/// Addresses of an app given to its peer: its public one, then a few local ones.
const MAX_CANDIDATES: usize = 6;
/// How long a guest of another account waits for the host's answer (the host gives up asking
/// sooner: this is for a host that never answers).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(45);

/// To an app's connection, from elsewhere in the server.
enum Push {
    Msg(ServerMsg),
    /// To a guest: its route to `computer_id`, once its host accepted it.
    Routed { computer_id: i64, route: ServerMsg },
}

struct Host {
    conn_id: u64,
    user_id: i64,
    name: String,
    version: Option<String>,
    public: SocketAddr,
    fingerprint: String,
    candidates: Vec<SocketAddr>,
    /// Asks the person at its screen before letting in another account.
    confirm: bool,
    tx: mpsc::UnboundedSender<Push>,
    conn: quinn::Connection,
}

/// A guest of another account waiting for the host's answer.
struct Pending {
    computer_id: i64,
    host_conn: u64,
    host_tx: mpsc::UnboundedSender<Push>,
    host: Side,
    guest_conn: u64,
    guest_user: i64,
    guest_tx: mpsc::UnboundedSender<Push>,
    guest: Side,
    route: ServerMsg,
}

/// Sharing hosts, by computer id.
pub struct Hub {
    hosts: Mutex<HashMap<i64, Host>>,
    /// Sessions waiting for their host's answer.
    pending: Mutex<HashMap<u64, Pending>>,
    next_id: AtomicU64,
    relay: Option<Arc<Relay>>,
    journal: Journal,
    pub fingerprint: String,
}

impl Hub {
    pub fn is_online(&self, computer_id: i64) -> bool {
        self.hosts.lock().unwrap().contains_key(&computer_id)
    }

    pub fn relay_enabled(&self) -> bool {
        self.relay.is_some()
    }

    /// Disconnects a computer (signed out) or every computer of a user (disabled, deleted).
    pub fn kick(&self, computer_id: Option<i64>, user_id: Option<i64>) {
        self.hosts.lock().unwrap().retain(|id, host| {
            let kick = Some(*id) == computer_id || Some(host.user_id) == user_id;
            if kick {
                host.conn.close(1u32.into(), b"signed out");
            }
            !kick
        });
    }

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Ends the pending sessions `which` selects: the guest is told `why`, the host stops asking.
    fn end_pending(&self, which: impl Fn(u64, &Pending) -> bool, why: impl Fn(&Pending) -> String) {
        let ended: Vec<(u64, Pending)> = {
            let mut pending = self.pending.lock().unwrap();
            let sessions: Vec<u64> = pending.iter().filter(|(s, p)| which(**s, p)).map(|(s, _)| *s).collect();
            sessions.into_iter().filter_map(|s| pending.remove(&s).map(|p| (s, p))).collect()
        };
        for (session, p) in ended {
            let message = why(&p);
            tracing::info!("session {session} to {}: {message}", p.host.name);
            let _ = p.host_tx.send(Push::Msg(ServerMsg::Cancelled { session }));
            let _ = p.guest_tx.send(Push::Msg(ServerMsg::Error { message: message.clone() }));
            self.journal.refused(p.guest_user, p.guest, &message);
        }
    }

    /// The host's answer for a pending session (only from the connection it was asked on).
    fn answer(&self, session: u64, host_conn: u64, accept: bool) {
        let p = {
            let mut pending = self.pending.lock().unwrap();
            if !pending.get(&session).is_some_and(|p| p.host_conn == host_conn) {
                return; // given up, timed out, or not this host's
            }
            pending.remove(&session).expect("checked")
        };
        if accept {
            tracing::info!("{} accepted session {session}", p.host.name);
            self.journal.opened(p.guest_user, session, p.guest, p.host);
            let _ = p.guest_tx.send(Push::Routed { computer_id: p.computer_id, route: p.route });
        } else {
            // declined, or nobody answered in time (the host does not say which)
            let message = format!("The person at {} did not accept the connection.", p.host.name);
            tracing::info!("{} did not accept session {session}", p.host.name);
            let _ = p.guest_tx.send(Push::Msg(ServerMsg::Error { message: message.clone() }));
            self.journal.refused(p.guest_user, p.guest, &message);
        }
    }
}

/// The rendezvous key pair, created at the first start and kept in the database.
async fn identity(db: &sqlx::PgPool) -> Result<(Vec<u8>, Vec<u8>)> {
    let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as("SELECT cert, key FROM server_identity WHERE id = 1").fetch_optional(db).await?;
    if let Some(pair) = row {
        return Ok(pair);
    }
    let ck = rcgen::generate_simple_self_signed(vec![rdv::SERVER_NAME.to_string()])?;
    sqlx::query("INSERT INTO server_identity (id, cert, key) VALUES (1, $1, $2) ON CONFLICT DO NOTHING")
        .bind(ck.cert.der().to_vec())
        .bind(ck.signing_key.serialize_der())
        .execute(db)
        .await?;
    tracing::info!("generated the rendezvous certificate");
    Ok(sqlx::query_as("SELECT cert, key FROM server_identity WHERE id = 1").fetch_one(db).await?)
}

/// Binds the rendezvous; [`serve`] runs it.
pub async fn bind(
    db: &sqlx::PgPool,
    bind: SocketAddr,
    relay: Option<Arc<Relay>>,
    journal: Journal,
) -> Result<(Arc<Hub>, quinn::Endpoint)> {
    let (cert, key) = identity(db).await?;
    let fingerprint = hex::encode(sha2::Sha256::digest(&cert));
    #[allow(deprecated)] // ring provider: no post-quantum KX, fine for a pinned self-signed certificate
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.into()),
        )?;
    crypto.alpn_protocols = vec![rdv::ALPN.to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto)?));
    let mut transport = quinn::TransportConfig::default();
    // apps send keep-alives (they also keep their NAT mapping open)
    transport.max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(60))?));
    transport.max_concurrent_bidi_streams(2u32.into());
    transport.max_concurrent_uni_streams(0u32.into());
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(config, bind).with_context(|| format!("cannot bind UDP {bind}"))?;
    let hub = Arc::new(Hub { hosts: Mutex::default(), pending: Mutex::default(), next_id: AtomicU64::new(1), relay, journal, fingerprint });
    Ok((hub, endpoint))
}

use sha2::Digest;

pub async fn serve(st: AppState, endpoint: quinn::Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        let st = st.clone();
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let conn = match incoming.await {
                Ok(conn) => conn,
                Err(e) => return tracing::debug!("rendezvous handshake with {remote} failed: {e}"),
            };
            if let Err(e) = handle(st, conn).await {
                tracing::debug!("rendezvous connection {remote}: {e:#}");
            }
        });
    }
}

/// IPv4 addresses as IPv4 (a dual-stack socket reports them IPv6-mapped).
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn candidates(public: SocketAddr, local: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut all = vec![public];
    for addr in local.into_iter().map(canonical) {
        if !all.contains(&addr) && !addr.ip().is_unspecified() && addr.port() != 0 {
            all.push(addr);
        }
    }
    all.truncate(MAX_CANDIDATES);
    all
}

/// An app's version, as it says (kept if it looks like one).
pub(crate) fn app_version(app: Option<String>) -> Option<String> {
    app.filter(|v| !v.is_empty() && v.len() <= 32 && v.chars().all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c)))
}

async fn read_msg(recv: &mut quinn::RecvStream) -> Result<Option<AppMsg>> {
    let mut len = [0u8; 4];
    match recv.read_exact(&mut len).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > rdv::MAX_MESSAGE {
        bail!("message too long ({len} bytes)");
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body).await?;
    Ok(Some(serde_json::from_slice(&body)?))
}

async fn handle(st: AppState, conn: quinn::Connection) -> Result<()> {
    let public = canonical(conn.remote_address());
    let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(10), conn.accept_bi()).await??;
    let hello = tokio::time::timeout(Duration::from_secs(10), read_msg(&mut recv)).await??;
    let (token, version) = match hello {
        Some(AppMsg::Hello { token, app, .. }) => (token, app),
        Some(AppMsg::Guest { .. }) => return refuse_guest(conn, send, public).await,
        _ => bail!("expected hello"),
    };
    let version = app_version(version);
    let Some(app) = api::authenticate(&st, &token).await? else {
        let msg = ServerMsg::Error { message: "This app is signed out of the server: sign in again.".into() };
        send.write_all(&rdv::encode(&msg)).await?;
        send.finish()?;
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        return Ok(());
    };
    db::touch_computer(&st.db, app.computer.id).await?;
    let user = UserInfo { email: app.user.email.clone(), name: app.user.name.clone() };
    send.write_all(&rdv::encode(&ServerMsg::Welcome { computer_id: app.computer.id, user, public })).await?;

    // reads in a task of their own: a read cancelled half-way would lose the framing
    let (msgs_tx, mut msgs) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok(Some(msg)) = read_msg(&mut recv).await {
            if msgs_tx.send(msg).await.is_err() {
                break;
            }
        }
    });
    let hub = st.rdv.clone();
    let conn_id = hub.next_id();
    let (tx, mut pushed) = mpsc::unbounded_channel::<Push>();
    let mut hosting = false;
    // sessions this app opened, to the host computer
    let mut sessions: HashMap<u64, i64> = HashMap::new();
    let peer = Peer { app: &app, version, conn: &conn, conn_id, public };
    let result = async {
        loop {
            let reply = tokio::select! {
                msg = msgs.recv() => match msg {
                    Some(msg) => handle_msg(&st, &hub, &peer, &tx, &mut hosting, &mut sessions, msg).await,
                    None => break,
                },
                Some(push) = pushed.recv() => match push {
                    Push::Msg(msg) => Some(msg),
                    Push::Routed { computer_id, route } => {
                        if let ServerMsg::Route { session, .. } = &route {
                            sessions.insert(*session, computer_id);
                        }
                        Some(route)
                    }
                },
            };
            if let Some(reply) = reply {
                send.write_all(&rdv::encode(&reply)).await?;
            }
        }
        anyhow::Ok(())
    }
    .await;
    // as a guest: gave up waiting for an answer
    hub.end_pending(|_, p| p.guest_conn == conn_id, |_| "The guest left before an answer.".into());
    if hosting {
        let removed = {
            let mut hosts = hub.hosts.lock().unwrap();
            let ours = hosts.get(&app.computer.id).is_some_and(|h| h.conn_id == conn_id);
            ours && hosts.remove(&app.computer.id).is_some()
        };
        if removed {
            tracing::info!("{} ({}) stopped sharing", app.computer.name, app.user.email);
        }
        hub.end_pending(|_, p| p.host_conn == conn_id, |p| format!("{} is not shared anymore.", p.host.name));
    }
    result
}

/// The app at the other end of a rendezvous connection.
struct Peer<'a> {
    app: &'a api::AppAuth,
    version: Option<String>,
    conn: &'a quinn::Connection,
    conn_id: u64,
    public: SocketAddr,
}

impl Peer<'_> {
    fn side(&self, candidates: Vec<SocketAddr>) -> Side {
        Side {
            computer_id: Some(self.app.computer.id),
            name: self.app.computer.name.clone(),
            version: self.version.clone(),
            public: self.public,
            candidates,
        }
    }
}

/// The answer to a message, if it has one.
async fn handle_msg(
    st: &AppState,
    hub: &Arc<Hub>,
    peer: &Peer<'_>,
    tx: &mpsc::UnboundedSender<Push>,
    hosting: &mut bool,
    sessions: &mut HashMap<u64, i64>,
    msg: AppMsg,
) -> Option<ServerMsg> {
    let Peer { app, conn, conn_id, public, .. } = *peer;
    let error = |message: &str| Some(ServerMsg::Error { message: message.into() });
    match msg {
        AppMsg::Hello { .. } | AppMsg::Guest { .. } => error("already signed in"),
        // from older hosts: one-time codes are not routed any more
        AppMsg::Codes { .. } => None,
        // `share`, from older hosts: guests without an account are not routed any more
        AppMsg::Host { fingerprint, local, share: _, confirm } => {
            let host = Host {
                conn_id,
                user_id: app.user.id,
                name: app.computer.name.clone(),
                version: peer.version.clone(),
                public,
                fingerprint,
                candidates: candidates(public, local),
                confirm,
                tx: tx.clone(),
                conn: conn.clone(),
            };
            tracing::info!("{} ({}) shares from {public}", app.computer.name, app.user.email);
            if let Some(old) = hub.hosts.lock().unwrap().insert(app.computer.id, host) {
                old.conn.close(2u32.into(), b"replaced by a newer connection");
            }
            *hosting = true;
            Some(ServerMsg::Welcome {
                computer_id: app.computer.id,
                user: UserInfo { email: app.user.email.clone(), name: app.user.name.clone() },
                public,
            })
        }
        AppMsg::Answer { session, accept } => {
            if *hosting {
                hub.answer(session, conn_id, accept);
            }
            None
        }
        AppMsg::Open { computer_id, local } => {
            let guest = peer.side(candidates(public, local));
            let not_shared = "This computer is not shared right now.";
            let access = match db::access(&st.db, computer_id, app.user.id).await {
                Ok(access) => access,
                Err(e) => {
                    tracing::error!("allow list of computer {computer_id}: {e:#}");
                    return error("The server failed: try again.");
                }
            };
            // the same answer as for a computer that is not shared: whether it exists is not told
            let Some(access) = access else {
                hub.journal.refused(app.user.id, guest, not_shared);
                return error(not_shared);
            };
            let hosts = hub.hosts.lock().unwrap();
            let Some(host) = hosts.get(&computer_id) else {
                hub.journal.refused(app.user.id, guest, not_shared);
                return error(not_shared);
            };
            let ask = access == db::Access::Allowed;
            if ask && !host.confirm {
                let message = format!(
                    "{} runs an older Kessl that cannot ask the person at its screen: only its owner can connect \
                     until it is updated.",
                    host.name
                );
                hub.journal.refused(app.user.id, guest, &message);
                return error(&message);
            }
            let session = hub.next_id();
            let token = auth::random_token();
            let incoming = ServerMsg::Incoming {
                session,
                token: token.clone(),
                guest: app.computer.name.clone(),
                candidates: guest.candidates.clone(),
                account: ask.then(|| UserInfo { email: app.user.email.clone(), name: app.user.name.clone() }),
            };
            let host_side = Side {
                computer_id: Some(computer_id),
                name: host.name.clone(),
                version: host.version.clone(),
                public: host.public,
                candidates: host.candidates.clone(),
            };
            let route = ServerMsg::Route {
                session,
                token,
                fingerprint: host.fingerprint.clone(),
                host_name: host.name.clone(),
                candidates: host.candidates.clone(),
            };
            if ask {
                let mut pending = hub.pending.lock().unwrap();
                // one question at a time from an account to a computer
                if pending.values().any(|p| p.computer_id == computer_id && p.guest_user == app.user.id) {
                    return error("Already waiting for an answer from this computer.");
                }
                if host.tx.send(Push::Msg(incoming)).is_err() {
                    hub.journal.refused(app.user.id, guest, not_shared);
                    return error(not_shared);
                }
                tracing::info!("{} ({}) asks to open {} (session {session})", app.computer.name, app.user.email, host.name);
                pending.insert(
                    session,
                    Pending {
                        computer_id,
                        host_conn: host.conn_id,
                        host_tx: host.tx.clone(),
                        host: host_side,
                        guest_conn: conn_id,
                        guest_user: app.user.id,
                        guest_tx: tx.clone(),
                        guest: guest.clone(),
                        route,
                    },
                );
                let hub = hub.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(ANSWER_TIMEOUT).await;
                    hub.end_pending(|s, _| s == session, |p| format!("Nobody at {} answered: the connection was refused.", p.host.name));
                });
                return None;
            }
            if host.tx.send(Push::Msg(incoming)).is_err() {
                hub.journal.refused(app.user.id, guest, not_shared);
                return error(not_shared);
            }
            sessions.insert(session, computer_id);
            tracing::info!("{} opens {} (session {session})", app.computer.name, host.name);
            hub.journal.opened(app.user.id, session, guest, host_side);
            Some(route)
        }
        AppMsg::Relay { session } => {
            let Some(computer_id) = sessions.get(&session) else { return error("unknown session") };
            let refuse = |message: &str| {
                hub.journal.relay_requested(session, Err(message));
                error(message)
            };
            let Some(relay) = &hub.relay else { return refuse("This server does not relay.") };
            let hosts = hub.hosts.lock().unwrap();
            let Some(host) = hosts.get(computer_id) else { return refuse("This computer is not shared anymore.") };
            let alloc = match relay.allocate(session) {
                Ok(Some(alloc)) => alloc,
                Ok(None) => return refuse("Every relay port is in use: try again later."),
                Err(e) => {
                    tracing::error!("relay: {e}");
                    return refuse("The relay failed.");
                }
            };
            let _ = host.tx.send(Push::Msg(ServerMsg::Relay { session, port: alloc.port, bind: alloc.host_token }));
            tracing::info!("session {session} relayed on port {}", alloc.port);
            hub.journal.relay_requested(session, Ok(alloc.port));
            Some(ServerMsg::Relay { session, port: alloc.port, bind: alloc.guest_token })
        }
        AppMsg::Outcome { session, outcome, ms, remote, error } => {
            // once, for a session of this guest
            if sessions.remove(&session).is_some() {
                match &error {
                    Some(e) => tracing::info!("session {session}: {} after {ms} ms: {e}", outcome.as_str()),
                    None => tracing::info!("session {session}: {} in {ms} ms", outcome.as_str()),
                }
                let error = error.filter(|_| outcome == Outcome::Failed);
                hub.journal.outcome(session, outcome, ms, remote, error);
            }
            None
        }
    }
}

/// Why a guest without an account is refused.
const ACCOUNTS_ONLY: &str = "This Kessl server only connects accounts: share links and one-time codes through it \
                             are no longer accepted. Sign in to this server with your account, or ask the \
                             computer's owner for a link on their own network.";

/// A guest without an account (a share link or a one-time code through this server, from an
/// older version): told why it is refused, then closed. Nothing is routed to a host.
async fn refuse_guest(conn: quinn::Connection, mut send: quinn::SendStream, public: SocketAddr) -> Result<()> {
    tracing::info!("refused a guest without an account at {public}");
    send.write_all(&rdv::encode(&ServerMsg::Error { message: ACCOUNTS_ONLY.into() })).await?;
    send.finish()?;
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    Ok(())
}
