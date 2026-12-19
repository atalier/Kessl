//! Connections through a kessl server (`kessl_proto::rendezvous`): the host's registration
//! loop, and the guest's connection to one of its account's computers (hole punching, then the
//! relay if no direct path works).

use crate::endpoint::{ClientConnection, RawSender, client_endpoint, pinned_client_config, ring_constant_time_eq};
use anyhow::{Context, Result, anyhow, bail};
use quinn::{Endpoint, IdleTimeout, TransportConfig};
use kessl_proto::rendezvous::{self as rdv, AppMsg, Outcome, ServerMsg};
use kessl_proto::server::{ServerInfo, UserInfo};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Time for direct connection attempts before asking for the relay.
const DIRECT_TIMEOUT: Duration = Duration::from_millis(2500);
/// A one-time token from the server is valid this long.
const TOKEN_LIFETIME: Duration = Duration::from_secs(60);

/// The server refused the app (signed out, account disabled): retrying will not help.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

fn rendezvous_transport() -> TransportConfig {
    let mut t = TransportConfig::default();
    // keeps the NAT mapping of the socket open, and the server knows we are there
    t.keep_alive_interval(Some(Duration::from_secs(15)));
    t.max_idle_timeout(Some(IdleTimeout::try_from(Duration::from_secs(60)).unwrap()));
    t
}

/// The server's rendezvous address (IPv4 first: NAT traversal is an IPv4 matter).
pub async fn resolve(server: &ServerInfo) -> Result<SocketAddr> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((server.rendezvous_host.as_str(), server.rendezvous_port))
        .await
        .with_context(|| format!("cannot resolve {}", server.rendezvous_host))?
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or(addrs.first())
        .copied()
        .ok_or_else(|| anyhow!("{} has no address", server.rendezvous_host))
}

/// Addresses peers on the local network can use: the primary LAN address with `port`.
pub fn local_candidates(port: u16) -> Vec<SocketAddr> {
    primary_lan_ip().map(|ip| SocketAddr::new(ip, port)).into_iter().collect()
}

/// Local address used to reach the outside world (no packet is sent).
pub fn primary_lan_ip() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?; // TEST-NET-1, never routed
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

/// A rendezvous connection, after the server's welcome.
pub struct Rendezvous {
    conn: quinn::Connection,
    send: quinn::SendStream,
    msgs: mpsc::Receiver<ServerMsg>,
    pub server: SocketAddr,
    pub computer_id: i64,
    pub user: UserInfo,
    /// This app's address as the server sees it.
    pub public: SocketAddr,
}

async fn read_msg(recv: &mut quinn::RecvStream) -> Result<ServerMsg> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > rdv::MAX_MESSAGE {
        bail!("message too long");
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body).await?;
    rdv::decode(&body)
}

/// Connects to the rendezvous and says `first`: the connection, its stream and its messages.
async fn open(
    endpoint: &Endpoint,
    server: SocketAddr,
    fingerprint: &str,
    first: &AppMsg,
) -> Result<(quinn::Connection, quinn::SendStream, mpsc::Receiver<ServerMsg>)> {
    let config = pinned_client_config(fingerprint, rdv::ALPN, rendezvous_transport())?;
    let conn = tokio::time::timeout(Duration::from_secs(10), endpoint.connect_with(config, server, rdv::SERVER_NAME)?)
        .await
        .map_err(|_| anyhow!("the server does not answer on UDP {server}"))?
        .with_context(|| format!("cannot reach the server on UDP {server}"))?;
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&rdv::encode(first)).await?;
    let (tx, msgs) = mpsc::channel(16);
    tokio::spawn(async move {
        while let Ok(msg) = read_msg(&mut recv).await {
            if tx.send(msg).await.is_err() {
                break;
            }
        }
    });
    Ok((conn, send, msgs))
}

impl Rendezvous {
    pub async fn connect(endpoint: &Endpoint, server: SocketAddr, fingerprint: &str, app_token: &str) -> Result<Self> {
        let hello = AppMsg::Hello {
            token: app_token.to_string(),
            version: kessl_proto::PROTOCOL_VERSION,
            app: Some(env!("CARGO_PKG_VERSION").to_string()),
        };
        let (conn, send, mut msgs) = open(endpoint, server, fingerprint, &hello).await?;
        match tokio::time::timeout(Duration::from_secs(10), msgs.recv()).await {
            Ok(Some(ServerMsg::Welcome { computer_id, user, public })) => {
                Ok(Self { conn, send, msgs, server, computer_id, user, public })
            }
            Ok(Some(ServerMsg::Error { message })) => Err(Refused(message).into()),
            Ok(_) => bail!("unexpected answer from the server"),
            Err(_) => bail!("the server does not answer"),
        }
    }

    /// As a guest with a share link through the server (no account): asks for the host sharing
    /// under `share`; its route comes next.
    async fn connect_guest(endpoint: &Endpoint, server: SocketAddr, fingerprint: &str, share: &str, local: Vec<SocketAddr>) -> Result<Self> {
        let guest = AppMsg::Guest {
            share: share.to_string(),
            local,
            version: kessl_proto::PROTOCOL_VERSION,
            app: Some(env!("CARGO_PKG_VERSION").to_string()),
        };
        let (conn, send, msgs) = open(endpoint, server, fingerprint, &guest).await?;
        let nobody = UserInfo { email: String::new(), name: String::new() };
        let public = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);
        Ok(Self { conn, send, msgs, server, computer_id: 0, user: nobody, public })
    }

    pub async fn send(&mut self, msg: &AppMsg) -> Result<()> {
        Ok(self.send.write_all(&rdv::encode(msg)).await?)
    }

    /// Next message; None when the connection is gone.
    pub async fn recv(&mut self) -> Option<ServerMsg> {
        self.msgs.recv().await
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"done");
    }

    /// Tells the server how the connection of `session` ended up, then closes. Closing at once
    /// could lose the message: the server closes the connection once it has read the stream to
    /// its end, which this waits for (a second at most).
    pub async fn report_and_close(mut self, session: u64, outcome: Outcome, started: Instant, remote: Option<SocketAddr>, error: Option<String>) {
        let ms = started.elapsed().as_millis() as u64;
        let msg = AppMsg::Outcome { session, outcome, ms, remote, error };
        let sent = async {
            self.send(&msg).await?;
            self.send.finish()?;
            self.conn.closed().await;
            anyhow::Ok(())
        };
        if let Ok(Err(e)) = tokio::time::timeout(Duration::from_secs(1), sent).await {
            tracing::debug!("cannot report the connection outcome: {e:#}");
        }
        self.close();
    }
}

/// Tokens the server handed out for guests on their way (each valid once, for a minute).
#[derive(Default)]
pub struct OneTimeTokens(Mutex<Vec<(String, Instant)>>);

impl OneTimeTokens {
    pub fn insert(&self, token: String) {
        if token.is_empty() {
            return; // never a valid token
        }
        let mut tokens = self.0.lock().unwrap();
        tokens.retain(|(_, at)| at.elapsed() < TOKEN_LIFETIME);
        tokens.push((token, Instant::now()));
    }

    /// True (once) if `token` is valid.
    pub fn take(&self, token: &str) -> bool {
        let mut tokens = self.0.lock().unwrap();
        tokens.retain(|(_, at)| at.elapsed() < TOKEN_LIFETIME);
        match tokens.iter().position(|(t, _)| ring_constant_time_eq(t.as_bytes(), token.as_bytes())) {
            Some(i) => {
                tokens.remove(i);
                true
            }
            None => false,
        }
    }
}

/// Punch packets to a peer's addresses for a few seconds: opens our NAT to its packets.
async fn punch(raw: RawSender, to: Vec<SocketAddr>) {
    let packet = rdv::punch();
    for i in 0..15 {
        for addr in &to {
            raw.send(&packet, *addr);
        }
        tokio::time::sleep(Duration::from_millis(if i < 10 { 100 } else { 500 })).await;
    }
}

/// Stops a task when dropped.
pub struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Binds to a relay port, fast at first, then every 2 s for as long as the session lasts: if
/// our address as the relay sees it changes (NAT rebinding), the relay learns the new one
/// before QUIC gives up. Stops on its own after a minute if `claimed` is still false.
fn spawn_binder(raw: RawSender, relay: SocketAddr, token: String, claimed: Arc<AtomicBool>) -> AbortOnDrop {
    let task = tokio::spawn(async move {
        let packet = rdv::bind(&token);
        let started = Instant::now();
        for i in 0u32.. {
            if i >= 8 && !claimed.load(Ordering::Relaxed) && started.elapsed() > Duration::from_secs(60) {
                break;
            }
            raw.send(&packet, relay);
            tokio::time::sleep(Duration::from_millis(if i < 8 { 250 } else { 2000 })).await;
        }
    });
    AbortOnDrop(task.abort_handle())
}

struct Binding {
    relay: SocketAddr,
    binder: AbortOnDrop,
    claimed: Arc<AtomicBool>,
    since: Instant,
}

/// The host's relay bindings, until a guest arrives through them ([`RelayBinds::claim`]).
#[derive(Default)]
pub struct RelayBinds(Mutex<Vec<Binding>>);

fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

impl RelayBinds {
    fn add(&self, relay: SocketAddr, binder: AbortOnDrop, claimed: Arc<AtomicBool>) {
        let mut binds = self.0.lock().unwrap();
        binds.retain(|b| b.since.elapsed() < Duration::from_secs(60)); // never claimed
        binds.push(Binding { relay: canonical(relay), binder, claimed, since: Instant::now() });
    }

    /// A guest connected from `remote`: if that is a relay port, keeps binding to it while the
    /// returned guard lives (drop it when the guest leaves).
    pub fn claim(&self, remote: SocketAddr) -> Option<AbortOnDrop> {
        let mut binds = self.0.lock().unwrap();
        let i = binds.iter().position(|b| b.relay == canonical(remote))?;
        let binding = binds.remove(i);
        binding.claimed.store(true, Ordering::Relaxed);
        Some(binding.binder)
    }
}

/// What a host's registration reports.
#[derive(Debug, Clone)]
pub enum HostLink {
    /// Shared through the server as this user.
    Online { email: String, public: SocketAddr },
    /// Not reachable through the server (retrying, unless signed out).
    Offline { reason: String, retrying: bool },
    /// A guest is on its way.
    Incoming { guest: String },
}

/// A host's registration with a server.
pub struct HostRegistration {
    pub server: ServerInfo,
    pub app_token: String,
    /// Of the host certificate, given to guests.
    pub fingerprint: String,
    /// Accept guests with a share link through the server, under this id ([`share_id`]).
    pub share: Option<String>,
    /// One-time codes: told to the server (when it routes them) as they change.
    pub codes: Arc<CodeBook>,
    /// Guests of the account are announced with one-time tokens, added here.
    pub tokens: Arc<OneTimeTokens>,
    /// Relayed sessions' bindings, claimed when their guest connects.
    pub relays: Arc<RelayBinds>,
    pub events: Arc<dyn Fn(HostLink) + Send + Sync>,
}

/// Keeps the host registered with the server (reconnecting) until the task is dropped.
pub async fn host_loop(endpoint: Endpoint, raw: RawSender, reg: HostRegistration) {
    let events = reg.events.clone();
    let mut backoff = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        let err = host_session(&endpoint, &raw, &reg).await;
        if let Some(refused) = err.downcast_ref::<Refused>() {
            tracing::warn!("the server refused this computer: {refused}");
            events(HostLink::Offline { reason: refused.to_string(), retrying: false });
            return;
        }
        if started.elapsed() > Duration::from_secs(60) {
            backoff = Duration::from_secs(1);
        }
        tracing::warn!("server connection: {err:#} (retrying in {} s)", backoff.as_secs());
        events(HostLink::Offline { reason: format!("{err:#}"), retrying: true });
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn host_session(endpoint: &Endpoint, raw: &RawSender, reg: &HostRegistration) -> anyhow::Error {
    let HostRegistration { server, app_token, fingerprint, share, codes, tokens, relays, events } = reg;
    let result: Result<()> = async {
        let addr = resolve(server).await?;
        let mut rdv = Rendezvous::connect(endpoint, addr, &server.fingerprint, app_token).await?;
        let local = local_candidates(endpoint.local_addr()?.port());
        rdv.send(&AppMsg::Host { fingerprint: fingerprint.clone(), local, share: share.clone() }).await?;
        tracing::info!("shared through {} as {} (public address {})", server.rendezvous_host, rdv.user.email, rdv.public);
        events(HostLink::Online { email: rdv.user.email.clone(), public: rdv.public });
        let mut code_changes = codes.changed.subscribe();
        code_changes.mark_changed();
        let mut sent_codes: Option<Vec<String>> = None;
        // codes expire on their own: the list is checked now and then
        let mut expiry = tokio::time::interval(Duration::from_secs(30));
        loop {
            let msg = tokio::select! {
                msg = rdv.recv() => match msg {
                    Some(msg) => msg,
                    None => break,
                },
                _ = code_changes.changed() => {
                    sync_codes(&mut rdv, server, codes, &mut sent_codes).await?;
                    continue;
                }
                _ = expiry.tick() => {
                    sync_codes(&mut rdv, server, codes, &mut sent_codes).await?;
                    continue;
                }
            };
            match msg {
                ServerMsg::Incoming { session, token, guest, candidates } => {
                    tracing::info!("{guest} is coming (session {session}, from {candidates:?})");
                    tokens.insert(token); // none for a guest with the share link: it has the link's
                    events(HostLink::Incoming { guest });
                    tokio::spawn(punch(raw.clone(), candidates));
                }
                ServerMsg::Relay { session, port, bind } => {
                    tracing::info!("session {session} relayed by the server (port {port})");
                    let relay = SocketAddr::new(addr.ip(), port);
                    let claimed = Arc::new(AtomicBool::new(false));
                    relays.add(relay, spawn_binder(raw.clone(), relay, bind, claimed.clone()), claimed);
                }
                ServerMsg::Error { message } => tracing::warn!("server: {message}"),
                ServerMsg::Welcome { .. } | ServerMsg::Route { .. } => {}
            }
        }
        bail!("connection to the server lost")
    }
    .await;
    result.err().unwrap_or_else(|| anyhow!("connection to the server lost"))
}

/// The id under which a host shares its link through a server: a hash of the link's token, so
/// the server can route guests without learning the token, and a new token makes a new id.
pub fn share_id(token: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(b"kessl share id\0");
    ctx.update(token.as_bytes());
    hex::encode(&ctx.finish().as_ref()[..16])
}

/// The share link through `server` for a host whose direct link is `direct`.
pub fn server_link(server: &ServerInfo, direct: &kessl_proto::link::ShareLink) -> kessl_proto::link::ShareLink {
    kessl_proto::link::ShareLink {
        host: server.rendezvous_host.clone(),
        port: server.rendezvous_port,
        token: direct.token.clone(),
        fingerprint: direct.fingerprint.clone(),
        via: Some(kessl_proto::link::Via { server_fingerprint: server.fingerprint.clone(), share: share_id(&direct.token) }),
    }
}

/// Connects with a share link through a server (no account): route from the server, hole
/// punching and direct attempts, then the relay; authenticated with the link's token.
pub async fn connect_link(link: &kessl_proto::link::ShareLink, force_relay: bool) -> Result<ClientConnection> {
    let via = link.via.as_ref().context("not a link through a server")?;
    let server = ServerInfo {
        rendezvous_host: link.host.clone(),
        rendezvous_port: link.port,
        fingerprint: via.server_fingerprint.clone(),
        relay: true, // the server says if it does not
        codes: false,
    };
    let auth = GuestAuth::Link { token: link.token.clone(), fingerprint: link.fingerprint.clone() };
    connect_routed(&server, &via.share, auth, force_relay).await
}

/// Connects with a one-time code a host gave (through `server`, no account needed).
pub async fn connect_code(server: &ServerInfo, code: &str, force_relay: bool) -> Result<ClientConnection> {
    let code = normalize_code(code).context("this is not a Kessl code (10 letters and digits)")?;
    connect_routed(server, &code_share(&code), GuestAuth::Code(code), force_relay)
        .await
        .map_err(|e| {
            if format!("{e:#}").contains("not shared through the server") {
                anyhow!("this code is not valid (any more): ask for a new one")
            } else {
                e
            }
        })
}

/// How a guest routed by share id authenticates.
enum GuestAuth {
    /// A share link: its token, to the host whose certificate it pins.
    Link { token: String, fingerprint: String },
    /// A one-time code: a token bound to the host certificate the server names (the code is
    /// never sent).
    Code(String),
}

async fn connect_routed(server: &ServerInfo, share: &str, auth: GuestAuth, force_relay: bool) -> Result<ClientConnection> {
    let addr = resolve(server).await?;
    let (endpoint, raw) = client_endpoint()?;
    let local = local_candidates(endpoint.local_addr()?.port());
    let mut rdv = Rendezvous::connect_guest(&endpoint, addr, &server.fingerprint, share, local).await?;
    let (session, _, fingerprint, host_name, candidates) = await_route(&mut rdv).await?;
    let token = match &auth {
        GuestAuth::Link { token, fingerprint: pinned } => {
            if !ring_constant_time_eq(fingerprint.as_bytes(), pinned.as_bytes()) {
                // the host certificate is pinned from the link either way; say it plainly
                bail!("the server sent this link to another computer than the one that shared it");
            }
            token.clone()
        }
        GuestAuth::Code(code) => code_token(code, &fingerprint),
    };
    tracing::info!("{host_name} (session {session}, through {}) at {candidates:?}", server.rendezvous_host);
    let started = Instant::now();
    let attempt = reach_host(&endpoint, &raw, &mut rdv, server, addr, session, &token, &fingerprint, &host_name, candidates, force_relay).await;
    // a guest without an account reports how it went too: it is the server's journal, not
    // the app's reports (the server sees the connection either way)
    finish(rdv, endpoint, session, &host_name, started, attempt, true).await
}

/// One-time codes stay valid this long (and work once).
pub const CODE_LIFETIME: Duration = Duration::from_secs(600);
/// Crockford's base 32: no I, L, O, U (read as 1, 1, 0, V).
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LEN: usize = 10;

/// A new one-time code: 50 random bits, shown as `XXXX-XXXX-XX`.
pub fn new_code() -> String {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; CODE_LEN];
    ring::rand::SystemRandom::new().fill(&mut bytes).expect("system random");
    let code: String = bytes.iter().map(|b| CODE_ALPHABET[(b & 31) as usize] as char).collect();
    format_code(&code)
}

/// `XXXXXXXXXX` as `XXXX-XXXX-XX`.
pub fn format_code(code: &str) -> String {
    format!("{}-{}-{}", &code[..4], &code[4..8], &code[8..])
}

/// A code as typed (any case, dashes and spaces, O for 0...): its 10 characters, or None.
pub fn normalize_code(input: &str) -> Option<String> {
    let code: String = input
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\u{a0}'))
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            'U' => 'V',
            c => c,
        })
        .collect();
    (code.len() == CODE_LEN && code.bytes().all(|b| CODE_ALPHABET.contains(&b))).then_some(code)
}

/// The share id a code is routed by (the server never learns the code).
pub fn code_share(code: &str) -> String {
    share_id(&format!("one-time code {code}"))
}

/// What a guest sends the host for `code`: bound to the host certificate it sees, so a server
/// in the middle (another certificate) could not use it with the real host.
pub fn code_token(code: &str, host_fingerprint: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(b"kessl code token\0");
    ctx.update(code.as_bytes());
    ctx.update(b"\0");
    ctx.update(host_fingerprint.to_ascii_lowercase().as_bytes());
    hex::encode(ctx.finish().as_ref())
}

/// A host's one-time codes: made on demand, each valid once for [`CODE_LIFETIME`].
pub struct CodeBook {
    codes: Mutex<Vec<(String, Instant)>>,
    changed: tokio::sync::watch::Sender<()>,
}

impl std::fmt::Debug for CodeBook {
    // no codes in logs
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CodeBook({} codes)", self.codes.lock().unwrap().len())
    }
}

impl Default for CodeBook {
    fn default() -> Self {
        Self { codes: Mutex::default(), changed: tokio::sync::watch::channel(()).0 }
    }
}

impl CodeBook {
    /// A new code (shown as `XXXX-XXXX-XX`), valid once for [`CODE_LIFETIME`].
    pub fn create(&self) -> String {
        let shown = new_code();
        let code = normalize_code(&shown).expect("a code we made");
        let mut codes = self.codes.lock().unwrap();
        codes.retain(|(_, at)| at.elapsed() < CODE_LIFETIME);
        codes.push((code, Instant::now()));
        drop(codes);
        self.changed.send_replace(());
        shown
    }

    /// Ends every code not used yet.
    pub fn revoke_all(&self) {
        self.codes.lock().unwrap().clear();
        self.changed.send_replace(());
    }

    /// The share ids of the valid codes.
    fn shares(&self) -> Vec<String> {
        let mut codes = self.codes.lock().unwrap();
        codes.retain(|(_, at)| at.elapsed() < CODE_LIFETIME);
        codes.iter().map(|(c, _)| code_share(c)).collect()
    }

    /// True (once) if `token` is a guest's proof of a valid code, for the host certificate
    /// `fingerprint`.
    pub fn take(&self, token: &str, fingerprint: &str) -> bool {
        let mut codes = self.codes.lock().unwrap();
        codes.retain(|(_, at)| at.elapsed() < CODE_LIFETIME);
        let Some(i) = codes.iter().position(|(c, _)| ring_constant_time_eq(code_token(c, fingerprint).as_bytes(), token.as_bytes()))
        else {
            return false;
        };
        codes.remove(i);
        drop(codes);
        self.changed.send_replace(());
        true
    }
}

async fn await_route(rdv: &mut Rendezvous) -> Result<(u64, String, String, String, Vec<SocketAddr>)> {
    loop {
        match rdv.recv().await {
            Some(ServerMsg::Route { session, token, fingerprint, host_name, candidates }) => {
                return Ok((session, token, fingerprint, host_name, candidates));
            }
            Some(ServerMsg::Error { message }) => bail!("{message}"),
            Some(_) => continue,
            None => bail!("connection to the server lost"),
        }
    }
}

/// Reports the attempt to the server and makes the client connection.
async fn finish(
    rdv: Rendezvous,
    endpoint: Endpoint,
    session: u64,
    host_name: &str,
    started: Instant,
    attempt: Result<(kyproto::Connection, SocketAddr, Option<AbortOnDrop>)>,
    report: bool,
) -> Result<ClientConnection> {
    match attempt {
        Ok((conn, remote, binder)) => {
            let outcome = if binder.is_some() { Outcome::Relayed } else { Outcome::Direct };
            tracing::info!("connected to {host_name} ({}) in {} ms", outcome.as_str(), started.elapsed().as_millis());
            if report {
                // in the background: the session starts now
                tokio::spawn(rdv.report_and_close(session, outcome, started, Some(remote), None));
            } else {
                rdv.close();
            }
            let relayed = binder.is_some();
            Ok(ClientConnection { conn, remote, relayed, session: Some(session), _relay_binder: binder, _endpoint: endpoint })
        }
        Err(e) => {
            if report {
                rdv.report_and_close(session, Outcome::Failed, started, None, Some(format!("{e:#}"))).await;
            } else {
                rdv.close();
            }
            Err(e)
        }
    }
}

/// Tells the server the host's valid one-time codes, if they changed (and it routes codes).
async fn sync_codes(rdv: &mut Rendezvous, server: &ServerInfo, codes: &CodeBook, sent: &mut Option<Vec<String>>) -> Result<()> {
    let shares = codes.shares();
    if sent.as_ref() == Some(&shares) {
        return Ok(());
    }
    if !server.codes {
        if !shares.is_empty() {
            tracing::warn!("this Kessl server does not route one-time codes (it needs an update)");
        }
        *sent = Some(shares);
        return Ok(());
    }
    rdv.send(&AppMsg::Codes { shares: shares.clone() }).await?;
    *sent = Some(shares);
    Ok(())
}

/// Connects to a computer of the account: route from the server, hole punching and direct
/// attempts, then the relay. `force_relay` skips the direct attempts (tests). `report`: tell
/// the server how it went (the user agreed to send reports).
pub async fn connect_computer(
    server: &ServerInfo,
    app_token: &str,
    computer_id: i64,
    force_relay: bool,
    report: bool,
) -> Result<ClientConnection> {
    let addr = resolve(server).await?;
    let (endpoint, raw) = client_endpoint()?;
    let mut rdv = Rendezvous::connect(&endpoint, addr, &server.fingerprint, app_token).await?;
    let local = local_candidates(endpoint.local_addr()?.port());
    rdv.send(&AppMsg::Open { computer_id, local }).await?;
    let (session, token, fingerprint, host_name, candidates) = await_route(&mut rdv).await?;
    tracing::info!("{host_name} (session {session}) at {candidates:?}");
    let started = Instant::now();
    let attempt = reach_host(&endpoint, &raw, &mut rdv, server, addr, session, &token, &fingerprint, &host_name, candidates, force_relay).await;
    finish(rdv, endpoint, session, &host_name, started, attempt, report).await
}

/// Direct attempts (with hole punching), then the relay; then the host's authentication.
#[allow(clippy::too_many_arguments)]
async fn reach_host(
    endpoint: &Endpoint,
    raw: &RawSender,
    rdv: &mut Rendezvous,
    server: &ServerInfo,
    addr: SocketAddr,
    session: u64,
    token: &str,
    fingerprint: &str,
    host_name: &str,
    candidates: Vec<SocketAddr>,
    force_relay: bool,
) -> Result<(kyproto::Connection, SocketAddr, Option<AbortOnDrop>)> {
    let config = pinned_client_config(fingerprint, crate::endpoint::ALPN, crate::endpoint::transport_config())?;

    let mut direct = None;
    if !force_relay {
        let puncher = tokio::spawn(punch(raw.clone(), candidates.clone()));
        // the host punches toward us at the same time: give its first packets a head start
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut attempts = tokio::task::JoinSet::new();
        for addr in candidates {
            if let Ok(connecting) = endpoint.connect_with(config.clone(), addr, kessl_proto::TLS_SERVER_NAME) {
                attempts.spawn(async move { connecting.await.map(|conn| (conn, addr)) });
            }
        }
        direct = tokio::time::timeout(DIRECT_TIMEOUT, async {
            while let Some(attempt) = attempts.join_next().await {
                match attempt {
                    Ok(Ok(found)) => return Some(found),
                    Ok(Err(e)) => tracing::debug!("direct attempt failed: {e}"),
                    Err(_) => {}
                }
            }
            None
        })
        .await
        .ok()
        .flatten();
        attempts.abort_all();
        puncher.abort();
    }

    let (quinn_conn, remote, binder) = match direct {
        Some((conn, addr)) => {
            tracing::info!("direct connection to {addr}");
            (conn, addr, None)
        }
        None => {
            if !server.relay {
                bail!("no direct path to {host_name}, and the server does not relay");
            }
            tracing::info!("no direct path to {host_name}: asking the server to relay");
            rdv.send(&AppMsg::Relay { session }).await?;
            let (port, bind) = loop {
                match rdv.recv().await {
                    Some(ServerMsg::Relay { port, bind, .. }) => break (port, bind),
                    Some(ServerMsg::Error { message }) => bail!("{message}"),
                    Some(_) => continue,
                    None => bail!("connection to the server lost"),
                }
            };
            let relay = SocketAddr::new(addr.ip(), port);
            // binds for the whole session (the guard lives in the ClientConnection)
            let binder = spawn_binder(raw.clone(), relay, bind, Arc::new(AtomicBool::new(true)));
            tokio::time::sleep(Duration::from_millis(150)).await;
            let conn = tokio::time::timeout(
                Duration::from_secs(10),
                endpoint.connect_with(config, relay, kessl_proto::TLS_SERVER_NAME)?,
            )
            .await;
            let conn = conn
                .map_err(|_| anyhow!("the relay does not answer (UDP port {port} closed on the server?)"))?
                .context("connection through the relay failed")?;
            tracing::info!("connected through the relay {relay}");
            (conn, relay, Some(binder))
        }
    };

    let auth = kyproto::ClientAuth::new(token).map_err(|e| anyhow!("{e}"))?;
    let conn = kyproto::Connection::connect_with_auth(quinn_conn.into(), &auth)
        .await
        .context("the host refused the connection")?;
    Ok((conn, remote, binder))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let shown = new_code();
        assert_eq!(shown.len(), 12);
        let code = normalize_code(&shown).unwrap();
        assert_eq!(normalize_code(&shown.to_lowercase().replace('-', " ")).as_deref(), Some(code.as_str()));
        assert_eq!(normalize_code("o1il-uvwx-yz").as_deref(), Some("0111VVWXYZ"));
        assert_eq!(normalize_code("abc"), None);
        let book = CodeBook::default();
        let shown = book.create();
        let code = normalize_code(&shown).unwrap();
        let fp = "ab".repeat(32);
        assert_eq!(book.shares(), vec![code_share(&code)]);
        assert!(!book.take(&code_token(&code, &"cd".repeat(32)), &fp), "bound to the certificate");
        assert!(!book.take(&code, &fp), "the code itself is not the token");
        assert!(book.take(&code_token(&code, &fp), &fp));
        assert!(!book.take(&code_token(&code, &fp), &fp), "once");
        assert!(book.shares().is_empty());
    }

    #[test]
    fn share_ids() {
        let id = share_id("secret");
        assert_eq!(id.len(), 32);
        assert_eq!(id, share_id("secret"));
        assert_ne!(id, share_id("secret2"));
        assert!(!id.contains("secret"));
    }

    #[test]
    fn one_time_tokens() {
        let empty = OneTimeTokens::default();
        empty.insert(String::new());
        assert!(!empty.take(""), "an empty token is never valid");
        let t = OneTimeTokens::default();
        t.insert("abc".into());
        assert!(!t.take("abd"));
        assert!(t.take("abc"));
        assert!(!t.take("abc"), "a token works once");
    }
}
