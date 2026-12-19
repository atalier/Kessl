//! Rendezvous (QUIC, `kessl_proto::rendezvous`): sharing hosts stay connected; guests ask for one
//! of their computers and get its addresses and a one-time token, the host gets theirs; on
//! request, a relay port. Guests without an account come with a host's share id (a share link
//! through this server) and are routed to that host the same way. Each guest request is journaled (`connections`): its result, as the
//! guest reports it, makes the connection statistics.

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

struct Host {
    conn_id: u64,
    user_id: i64,
    name: String,
    version: Option<String>,
    public: SocketAddr,
    fingerprint: String,
    /// Guests with this share id (from a share link) are routed here too.
    share: Option<String>,
    /// One-time codes' share ids: a guest with one is routed here, once.
    codes: Vec<String>,
    candidates: Vec<SocketAddr>,
    tx: mpsc::UnboundedSender<ServerMsg>,
    conn: quinn::Connection,
}

/// Sharing hosts, by computer id.
pub struct Hub {
    hosts: Mutex<HashMap<i64, Host>>,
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
    let hub = Arc::new(Hub { hosts: Mutex::default(), next_id: AtomicU64::new(1), relay, journal, fingerprint });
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
        Some(AppMsg::Guest { share, local, app, .. }) => {
            return handle_link_guest(st, conn, send, recv, public, share, local, app_version(app)).await;
        }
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
    let (tx, mut pushed) = mpsc::unbounded_channel::<ServerMsg>();
    let mut hosting = false;
    // sessions this app opened, to the host computer
    let mut sessions: HashMap<u64, i64> = HashMap::new();
    let peer = Peer { app: &app, version, conn: &conn, conn_id, public };
    loop {
        let reply = tokio::select! {
            msg = msgs.recv() => match msg {
                Some(msg) => handle_msg(&hub, &peer, &tx, &mut hosting, &mut sessions, msg),
                None => break,
            },
            Some(msg) = pushed.recv() => Some(msg),
        };
        if let Some(reply) = reply {
            send.write_all(&rdv::encode(&reply)).await?;
        }
    }
    if hosting {
        let mut hosts = hub.hosts.lock().unwrap();
        if hosts.get(&app.computer.id).is_some_and(|h| h.conn_id == conn_id) {
            hosts.remove(&app.computer.id);
            tracing::info!("{} ({}) stopped sharing", app.computer.name, app.user.email);
        }
    }
    Ok(())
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
fn handle_msg(
    hub: &Arc<Hub>,
    peer: &Peer,
    tx: &mpsc::UnboundedSender<ServerMsg>,
    hosting: &mut bool,
    sessions: &mut HashMap<u64, i64>,
    msg: AppMsg,
) -> Option<ServerMsg> {
    let Peer { app, conn, conn_id, public, .. } = *peer;
    let error = |message: &str| Some(ServerMsg::Error { message: message.into() });
    match msg {
        AppMsg::Hello { .. } | AppMsg::Guest { .. } => error("already signed in"),
        AppMsg::Codes { shares } => {
            let mut hosts = hub.hosts.lock().unwrap();
            match hosts.get_mut(&app.computer.id).filter(|h| h.conn_id == conn_id) {
                Some(host) => {
                    host.codes = shares.into_iter().filter(|s| valid_share(s)).take(MAX_CODES).collect();
                    None
                }
                None => error("share this computer first"),
            }
        }
        AppMsg::Host { fingerprint, local, share } => {
            let share = share.filter(|s| valid_share(s));
            let host = Host {
                conn_id,
                user_id: app.user.id,
                name: app.computer.name.clone(),
                version: peer.version.clone(),
                public,
                fingerprint,
                share,
                codes: Vec::new(),
                candidates: candidates(public, local),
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
        AppMsg::Open { computer_id, local } => {
            let guest = peer.side(candidates(public, local));
            let not_shared = "This computer is not shared right now.";
            let hosts = hub.hosts.lock().unwrap();
            let Some(host) = hosts.get(&computer_id).filter(|h| h.user_id == app.user.id) else {
                hub.journal.refused(app.user.id, guest, not_shared);
                return error(not_shared);
            };
            let session = hub.next_id();
            let token = auth::random_token();
            let incoming = ServerMsg::Incoming {
                session,
                token: token.clone(),
                guest: app.computer.name.clone(),
                candidates: guest.candidates.clone(),
            };
            if host.tx.send(incoming).is_err() {
                hub.journal.refused(app.user.id, guest, not_shared);
                return error(not_shared);
            }
            sessions.insert(session, computer_id);
            tracing::info!("{} opens {} (session {session})", app.computer.name, host.name);
            let host_side = Side {
                computer_id: Some(computer_id),
                name: host.name.clone(),
                version: host.version.clone(),
                public: host.public,
                candidates: host.candidates.clone(),
            };
            hub.journal.opened(app.user.id, session, guest, host_side);
            Some(ServerMsg::Route {
                session,
                token,
                fingerprint: host.fingerprint.clone(),
                host_name: host.name.clone(),
                candidates: host.candidates.clone(),
            })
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
            let _ = host.tx.send(ServerMsg::Relay { session, port: alloc.port, bind: alloc.host_token });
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

/// One-time codes a host may have at once.
const MAX_CODES: usize = 8;

/// Share ids are hex hashes: anything else is not one.
fn valid_share(share: &str) -> bool {
    (16..=64).contains(&share.len()) && share.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A guest with a share link through this server (no account): routed to the host sharing
/// under that id, then relayed if it asks. The host checks the link's token end to end; this
/// server never sees it. Only hosts that share a link are reachable this way, so this is no
/// open relay: a session needs a link a host gave out.
#[allow(clippy::too_many_arguments)]
async fn handle_link_guest(
    st: AppState,
    conn: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    public: SocketAddr,
    share: String,
    local: Vec<SocketAddr>,
    version: Option<String>,
) -> Result<()> {
    let hub = st.rdv.clone();
    let guest_candidates = candidates(public, local);
    let not_shared = "This computer is not shared through the server right now: ask for a new link.";
    let found = valid_share(&share)
        .then(|| {
            let mut hosts = hub.hosts.lock().unwrap();
            hosts
                .iter_mut()
                .find(|(_, h)| h.share.as_deref() == Some(share.as_str()) || h.codes.contains(&share))
                .map(|(id, h)| {
                    // a one-time code routes one guest
                    h.codes.retain(|c| *c != share);
                    (*id, h.user_id, h.tx.clone(), h.name.clone(), h.version.clone(), h.public, h.fingerprint.clone(), h.candidates.clone())
                })
        })
        .flatten();
    let Some((computer_id, user_id, host_tx, host_name, host_version, host_public, fingerprint, host_candidates)) = found else {
        send.write_all(&rdv::encode(&ServerMsg::Error { message: not_shared.into() })).await?;
        send.finish()?;
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        return Ok(());
    };
    let session = hub.next_id();
    let guest_name = format!("guest at {}", public.ip());
    let incoming = ServerMsg::Incoming {
        session,
        token: String::new(), // the guest has the link's
        guest: guest_name.clone(),
        candidates: guest_candidates.clone(),
    };
    if host_tx.send(incoming).is_err() {
        send.write_all(&rdv::encode(&ServerMsg::Error { message: not_shared.into() })).await?;
        return Ok(());
    }
    tracing::info!("a guest with a link at {public} opens {host_name} (session {session})");
    let guest = Side { computer_id: None, name: guest_name, version, public, candidates: guest_candidates };
    let host = Side {
        computer_id: Some(computer_id),
        name: host_name.clone(),
        version: host_version,
        public: host_public,
        candidates: host_candidates.clone(),
    };
    hub.journal.opened(user_id, session, guest, host);
    let route_fingerprint = fingerprint.clone();
    let route = ServerMsg::Route { session, token: String::new(), fingerprint, host_name, candidates: host_candidates };
    send.write_all(&rdv::encode(&route)).await?;

    // then: a relay request, the outcome, or nothing
    let mut reported = false;
    loop {
        let msg = match tokio::time::timeout(Duration::from_secs(120), read_msg(&mut recv)).await {
            Ok(Ok(Some(msg))) => msg,
            _ => break,
        };
        let reply = match msg {
            AppMsg::Relay { session: s } if s == session => {
                let refuse = |message: &str| {
                    hub.journal.relay_requested(session, Err(message));
                    Some(ServerMsg::Error { message: message.into() })
                };
                match &hub.relay {
                    None => refuse("This server does not relay."),
                    Some(relay) => {
                        let hosts = hub.hosts.lock().unwrap();
                        // the host is still the one routed to (its share, or the code it gave)
                        match hosts.get(&computer_id).filter(|h| h.fingerprint == route_fingerprint) {
                            None => refuse("This computer is not shared anymore."),
                            Some(host) => match relay.allocate(session) {
                                Ok(Some(alloc)) => {
                                    let _ = host.tx.send(ServerMsg::Relay { session, port: alloc.port, bind: alloc.host_token });
                                    tracing::info!("session {session} relayed on port {}", alloc.port);
                                    hub.journal.relay_requested(session, Ok(alloc.port));
                                    Some(ServerMsg::Relay { session, port: alloc.port, bind: alloc.guest_token })
                                }
                                Ok(None) => refuse("Every relay port is in use: try again later."),
                                Err(e) => {
                                    tracing::error!("relay: {e}");
                                    refuse("The relay failed.")
                                }
                            },
                        }
                    }
                }
            }
            AppMsg::Outcome { session: s, outcome, ms, remote, error } if s == session && !reported => {
                reported = true;
                tracing::info!("session {session}: {} in {ms} ms", outcome.as_str());
                let error = error.filter(|_| outcome == Outcome::Failed);
                hub.journal.outcome(session, outcome, ms, remote, error);
                None
            }
            _ => Some(ServerMsg::Error { message: "unexpected message".into() }),
        };
        if let Some(reply) = reply {
            send.write_all(&rdv::encode(&reply)).await?;
        }
    }
    Ok(())
}
