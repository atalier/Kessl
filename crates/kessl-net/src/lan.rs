//! One-time codes, and finding the host that made one on the local network (no server).
//!
//! The person at a host's screen makes a code ([`CodeBook::create`], `XXXX-XXXX-XX`, 50 random
//! bits) and reads it out; the guest types it. From the code and the host certificate's
//! fingerprint, both derive a key that is slow to compute (PBKDF2, [`ITERATIONS`]), and from it:
//! * a **tag**, which the host puts in its answers on the network ([`serve`]): the guest knows its
//!   host as the one whose tag matches the code ([`find`]), so another device on the network
//!   cannot pose as it;
//! * a **token**, which the guest sends that host when it connects (pinning its certificate): it
//!   lets one guest in, once.
//!
//! Neither reveals the code: guessing it from a tag heard on the network takes up to 2^50 slow
//! derivations, and a code lasts [`CODE_LIFETIME`]. A host listens only while it has a code
//! waiting, or while its user makes it visible ([`CodeBook::set_visible`], off by default), and
//! answers only addresses of its own networks.
//!
//! A visible host is listed by [`discover`]: its name, address and certificate fingerprint. That
//! lets nobody in: a guest still needs a code (or the account, or the link).

use crate::endpoint::ring_constant_time_eq;
use anyhow::{Context, Result, bail};
use kessl_proto::lan::{Here, PORT, PROBE};
use kessl_proto::link::ShareLink;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;

/// One-time codes stay valid this long (and work once).
pub const CODE_LIFETIME: Duration = Duration::from_secs(600);
/// Crockford's base 32: no I, L, O, U (read as 1, 1, 0, V).
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LEN: usize = 10;
/// PBKDF2 rounds of the key a code and a certificate give (tens of milliseconds).
pub const ITERATIONS: u32 = 100_000;
/// Codes waiting at once, at most (a new one ends the oldest).
const MAX_CODES: usize = 8;
/// How long a guest looks for its host.
const FIND_TIME: Duration = Duration::from_millis(2000);
/// Probes a guest sends, this far apart (a datagram may be lost).
const PROBES: u32 = 3;
const PROBE_INTERVAL: Duration = Duration::from_millis(500);
/// How long a guest lists the computers around.
const DISCOVER_TIME: Duration = Duration::from_millis(1500);
/// Computers listed at most.
const MAX_FOUND: usize = 64;
/// Hosts a guest checks the tags of, at most (each costs a slow derivation).
const MAX_HOSTS: usize = 16;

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

/// What knowing a code proves, to the host of one certificate.
#[derive(Clone)]
struct Proof {
    /// Sent by the guest when it connects (hex).
    token: String,
    /// Sent by the host when it answers a probe (hex).
    tag: String,
}

/// Slow on purpose (see the module's documentation). `code`: normalized.
fn proof(code: &str, fingerprint: &str) -> Proof {
    let mut salt = b"kessl code\0".to_vec();
    salt.extend_from_slice(fingerprint.to_ascii_lowercase().as_bytes());
    let mut key = [0u8; 32];
    let rounds = NonZeroU32::new(ITERATIONS).expect("not zero");
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, rounds, &salt, code.as_bytes(), &mut key);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
    let sign = |what: &[u8]| hex::encode(ring::hmac::sign(&key, what).as_ref());
    Proof { token: sign(b"kessl code token"), tag: sign(b"kessl code tag") }
}

struct Code {
    /// Normalized.
    code: String,
    made: Instant,
    /// For the certificate of this fingerprint (derived when first needed).
    proof: Option<(String, Proof)>,
}

/// A host's one-time codes: made on demand, each valid once for [`CODE_LIFETIME`].
pub struct CodeBook {
    codes: Mutex<Vec<Code>>,
    /// Answer guests even with no code waiting.
    visible: AtomicBool,
    changed: watch::Sender<()>,
}

impl Default for CodeBook {
    fn default() -> Self {
        Self { codes: Mutex::default(), visible: AtomicBool::new(false), changed: watch::channel(()).0 }
    }
}

impl std::fmt::Debug for CodeBook {
    // no codes in logs
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CodeBook({} codes)", self.codes.lock().unwrap().len())
    }
}

impl CodeBook {
    /// A new code (shown as `XXXX-XXXX-XX`), valid once for [`CODE_LIFETIME`].
    pub fn create(&self) -> String {
        let shown = new_code();
        let code = normalize_code(&shown).expect("a code we made");
        {
            let mut codes = self.valid();
            if codes.len() >= MAX_CODES {
                codes.remove(0);
            }
            codes.push(Code { code, made: Instant::now(), proof: None });
        }
        self.changed.send_replace(());
        shown
    }

    /// Shows this host to everyone on its networks ([`discover`]), code or not.
    pub fn set_visible(&self, visible: bool) {
        if self.visible.swap(visible, Ordering::Relaxed) != visible {
            self.changed.send_replace(());
        }
    }

    pub fn is_visible(&self) -> bool {
        self.visible.load(Ordering::Relaxed)
    }

    /// Whether the host answers guests now.
    fn answers(&self) -> bool {
        self.is_visible() || !self.is_empty()
    }

    /// Ends every code not used yet.
    pub fn revoke_all(&self) {
        self.codes.lock().unwrap().clear();
        self.changed.send_replace(());
    }

    /// Codes not used yet, and still valid.
    pub fn len(&self) -> usize {
        self.valid().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// When the first of the valid codes expires.
    pub fn next_expiry(&self) -> Option<Instant> {
        self.valid().iter().map(|c| c.made + CODE_LIFETIME).min()
    }

    /// Told of every code made, used or revoked (not of codes expiring: see [`Self::next_expiry`]).
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// True (once) if `token` is a guest's proof of a valid code, for the host certificate
    /// `fingerprint`.
    pub fn take(&self, token: &str, fingerprint: &str) -> bool {
        {
            let mut codes = self.proven(fingerprint);
            let matches = |c: &Code| c.proof.as_ref().is_some_and(|(_, p)| ring_constant_time_eq(p.token.as_bytes(), token.as_bytes()));
            let Some(i) = codes.iter().position(matches) else { return false };
            codes.remove(i);
        }
        self.changed.send_replace(());
        true
    }

    fn valid(&self) -> MutexGuard<'_, Vec<Code>> {
        let mut codes = self.codes.lock().unwrap();
        codes.retain(|c| c.made.elapsed() < CODE_LIFETIME);
        codes
    }

    /// Whether a valid code has no proof for `fingerprint` yet.
    fn unproven(&self, fingerprint: &str) -> bool {
        self.valid().iter().any(|c| !c.proof.as_ref().is_some_and(|(fp, _)| fp == fingerprint))
    }

    /// The valid codes, each with its proof for `fingerprint` (derived here if missing: slow).
    fn proven(&self, fingerprint: &str) -> MutexGuard<'_, Vec<Code>> {
        let mut codes = self.valid();
        for c in codes.iter_mut() {
            if !c.proof.as_ref().is_some_and(|(fp, _)| fp == fingerprint) {
                c.proof = Some((fingerprint.to_string(), proof(&c.code, fingerprint)));
            }
        }
        codes
    }

    fn tags(&self, fingerprint: &str) -> Vec<String> {
        self.proven(fingerprint).iter().filter_map(|c| c.proof.as_ref().map(|(_, p)| p.tag.clone())).collect()
    }
}

// --- host side ---

/// What a host says of itself to guests looking for their code.
#[derive(Debug, Clone)]
pub struct Announce {
    pub name: String,
    /// The UDP port guests connect to.
    pub port: u16,
    pub fingerprint: String,
}

/// Answers guests looking for a code of `codes`, while there is one or the host is visible: on UDP [`PORT`] of `ip`
/// (the host's own address; unspecified for every network). Runs until dropped.
pub async fn serve(codes: Arc<CodeBook>, announce: Announce, ip: Ipv4Addr) {
    let mut changed = codes.subscribe();
    loop {
        while !codes.answers() {
            if changed.changed().await.is_err() {
                return;
            }
        }
        let socket = match bind(SocketAddr::from((ip, PORT))) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("cannot answer guests on the local network (UDP {PORT}): {e}");
                // another program may hold the port: try again later, or at the next code
                let _ = tokio::time::timeout(Duration::from_secs(30), changed.changed()).await;
                continue;
            }
        };
        let why = if codes.is_visible() { "visible" } else { "one-time code" };
        tracing::info!("{why}: answering on the local network (UDP {PORT})");
        answer(&socket, &codes, &announce, &mut changed).await;
        tracing::info!("not visible, no one-time code left: no longer answering on the local network");
    }
}

fn bind(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind(addr)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

/// Answers probes on `socket` until the host is not visible and no code is left.
async fn answer(socket: &UdpSocket, codes: &Arc<CodeBook>, announce: &Announce, changed: &mut watch::Receiver<()>) {
    let fingerprint = announce.fingerprint.to_ascii_lowercase();
    let mut buf = [0u8; 64];
    loop {
        if codes.unproven(&fingerprint) {
            // before the guest asks: the derivation is slow
            let (codes, fingerprint) = (codes.clone(), fingerprint.clone());
            let _ = tokio::task::spawn_blocking(move || drop(codes.proven(&fingerprint))).await;
        }
        if !codes.answers() {
            return;
        }
        let expiry = codes.next_expiry();
        tokio::select! {
            received = socket.recv_from(&mut buf) => match received {
                Ok((n, from)) if &buf[..n] == PROBE => {
                    if !on_this_network(from.ip()) {
                        tracing::debug!("probe from {from} ignored: not on this computer's networks");
                        continue;
                    }
                    let tags = codes.tags(&fingerprint);
                    if tags.is_empty() && !codes.is_visible() {
                        return;
                    }
                    let here = Here { name: announce.name.clone(), port: announce.port, fingerprint: fingerprint.clone(), tags };
                    match socket.send_to(&here.to_datagram(), from).await {
                        Ok(_) => tracing::debug!("answered a guest looking for computers ({from})"),
                        Err(e) => tracing::debug!("cannot answer {from}: {e}"),
                    }
                }
                Ok(_) => {}
                // Windows reports an earlier answer's ICMP "unreachable" here: not fatal
                Err(e) => {
                    tracing::debug!("local network answers: {e}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            },
            changed = changed.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = async { tokio::time::sleep_until(expiry.expect("checked").into()).await }, if expiry.is_some() => {}
        }
    }
}

/// Whether `ip` is on one of this computer's IPv4 networks (or this computer).
fn on_this_network(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => ip,
            None => return false,
        },
    };
    let networks: Vec<(Ipv4Addr, Ipv4Addr)> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.addr {
            if_addrs::IfAddr::V4(a) => Some((a.ip, a.netmask)),
            _ => None,
        })
        .collect();
    in_networks(ip, &networks)
}

fn in_networks(ip: Ipv4Addr, networks: &[(Ipv4Addr, Ipv4Addr)]) -> bool {
    let within = |net: Ipv4Addr, mask: Ipv4Addr| u32::from(ip) & u32::from(mask) == u32::from(net) & u32::from(mask);
    ip.is_loopback() || networks.iter().any(|&(net, mask)| within(net, mask))
}

// --- guest side ---

/// Finds the host that made `code` on the local network: a link to it, which works once.
pub async fn find(code: &str) -> Result<ShareLink> {
    find_at(code, &probe_targets(PORT), FIND_TIME).await
}

/// Where a guest asks: each IPv4 network's broadcast address, every network's, and this
/// computer (a host on the same computer).
fn probe_targets(port: u16) -> Vec<SocketAddr> {
    let mut ips = vec![Ipv4Addr::BROADCAST, Ipv4Addr::LOCALHOST];
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if let if_addrs::IfAddr::V4(a) = i.addr
            && !a.ip.is_loopback()
        {
            ips.push(a.broadcast.unwrap_or_else(|| Ipv4Addr::from(u32::from(a.ip) | !u32::from(a.netmask))));
        }
    }
    ips.sort();
    ips.dedup();
    ips.into_iter().map(|ip| SocketAddr::from((ip, port))).collect()
}

async fn find_at(code: &str, targets: &[SocketAddr], wait: Duration) -> Result<ShareLink> {
    let code = normalize_code(code).context("this is not a Kessl code (10 letters and digits)")?;
    let mut checked: Vec<(String, Proof)> = Vec::new();
    let mut search = Search::new(targets, wait)?;
    while let Some((here, ip)) = search.next().await {
        let proof = match checked.iter().find(|(fp, _)| *fp == here.fingerprint) {
            Some((_, p)) => p.clone(),
            // visible, with no code waiting: not worth a derivation
            None if here.tags.is_empty() || checked.len() >= MAX_HOSTS => continue,
            None => {
                let (c, fp) = (code.clone(), here.fingerprint.clone());
                let p = tokio::task::spawn_blocking(move || proof(&c, &fp)).await?;
                checked.push((here.fingerprint.clone(), p.clone()));
                p
            }
        };
        if here.tags.iter().any(|t| ring_constant_time_eq(t.to_ascii_lowercase().as_bytes(), proof.tag.as_bytes())) {
            tracing::info!("{} ({ip}) has the code", here.name);
            return Ok(ShareLink { host: ip.to_string(), port: here.port, token: proof.token, fingerprint: here.fingerprint });
        }
    }
    bail!(
        "no computer on this network has this code: check it, or ask for a new one (a code works once, within 10 \
         minutes, on the same network)"
    )
}

/// A computer that shows itself on the local network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub name: String,
    pub ip: IpAddr,
    pub port: u16,
    pub fingerprint: String,
    /// A one-time code waits there.
    pub code: bool,
    /// It is this computer.
    pub here: bool,
}

/// The computers on the local network that answer: those their user made visible, and those with
/// a one-time code waiting. By name; takes about a second and a half.
pub async fn discover() -> Result<Vec<Found>> {
    discover_at(&probe_targets(PORT), DISCOVER_TIME).await
}

async fn discover_at(targets: &[SocketAddr], wait: Duration) -> Result<Vec<Found>> {
    let own: Vec<IpAddr> = if_addrs::get_if_addrs().unwrap_or_default().into_iter().map(|i| i.ip()).collect();
    let mut found: Vec<Found> = Vec::new();
    let mut search = Search::new(targets, wait)?;
    while let Some((here, ip)) = search.next().await {
        let local = ip.is_loopback() || own.contains(&ip);
        if let Some(f) = found.iter_mut().find(|f| f.fingerprint == here.fingerprint) {
            f.here |= local;
        } else if found.len() < MAX_FOUND {
            found.push(Found {
                // shown as it is: no line breaks, not endless
                name: here.name.chars().filter(|c| !c.is_control()).take(64).collect(),
                ip,
                port: here.port,
                code: !here.tags.is_empty(),
                fingerprint: here.fingerprint,
                here: local,
            });
        }
    }
    found.sort_by_key(|f| f.name.to_lowercase());
    Ok(found)
}

/// Asks for hosts, a few times, and gives their answers until its time is over.
struct Search<'a> {
    socket: UdpSocket,
    targets: &'a [SocketAddr],
    deadline: tokio::time::Instant,
    next_probe: tokio::time::Instant,
    probes: u32,
    buf: Vec<u8>,
}

impl<'a> Search<'a> {
    fn new(targets: &'a [SocketAddr], wait: Duration) -> Result<Self> {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).context("cannot look for computers")?;
        socket.set_broadcast(true)?;
        socket.set_nonblocking(true)?;
        let now = tokio::time::Instant::now();
        Ok(Self { socket: UdpSocket::from_std(socket)?, targets, deadline: now + wait, next_probe: now, probes: 0, buf: vec![0; 8192] })
    }

    /// The next answer (its fingerprint in lowercase) and where it comes from. The same host
    /// answers several times.
    async fn next(&mut self) -> Option<(Here, IpAddr)> {
        loop {
            if tokio::time::Instant::now() >= self.deadline {
                return None; // even if answers keep coming
            }
            if self.probes < PROBES && tokio::time::Instant::now() >= self.next_probe {
                for target in self.targets {
                    if let Err(e) = self.socket.send_to(PROBE, *target).await {
                        tracing::debug!("cannot ask {target}: {e}");
                    }
                }
                self.probes += 1;
                self.next_probe += PROBE_INTERVAL;
            }
            let until = if self.probes < PROBES { self.next_probe.min(self.deadline) } else { self.deadline };
            let (n, from) = match tokio::time::timeout_at(until, self.socket.recv_from(&mut self.buf)).await {
                Err(_) => continue,
                // Windows reports an ICMP "unreachable" (no host on this address) here
                Ok(Err(e)) => {
                    tracing::debug!("looking for computers: {e}");
                    continue;
                }
                Ok(Ok(received)) => received,
            };
            let Some(mut here) = Here::parse(&self.buf[..n]) else { continue };
            here.fingerprint.make_ascii_lowercase();
            return Some((here, from.ip().to_canonical()));
        }
    }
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
    }

    #[test]
    fn proofs() {
        let (fp, other) = ("ab".repeat(32), "cd".repeat(32));
        let p = proof("0123456789", &fp);
        assert_eq!((p.token.len(), p.tag.len()), (64, 64));
        assert_ne!(p.token, p.tag);
        assert_eq!(proof("0123456789", &fp.to_uppercase()).tag, p.tag, "fingerprints in any case");
        assert_ne!(proof("0123456789", &other).tag, p.tag, "bound to the certificate");
        assert_ne!(proof("0123456788", &fp).tag, p.tag);
    }

    #[test]
    fn code_book() {
        let fp = "ab".repeat(32);
        let book = CodeBook::default();
        let mut changed = book.subscribe();
        changed.mark_unchanged();
        let code = normalize_code(&book.create()).unwrap();
        assert!(changed.has_changed().unwrap());
        assert_eq!(book.len(), 1);
        assert!(book.next_expiry().is_some_and(|t| t > Instant::now() + CODE_LIFETIME - Duration::from_secs(5)));
        let p = proof(&code, &fp);
        assert_eq!(book.tags(&fp), std::slice::from_ref(&p.tag));
        assert!(!book.take(&proof(&code, &"cd".repeat(32)).token, &fp), "bound to the certificate");
        assert!(!book.take(&code, &fp), "the code itself is not the token");
        assert!(!book.take(&p.tag, &fp), "nor the tag");
        changed.mark_unchanged();
        assert!(book.take(&p.token, &fp));
        assert!(changed.has_changed().unwrap());
        assert!(!book.take(&p.token, &fp), "once");
        assert!(book.is_empty() && book.next_expiry().is_none());

        book.create();
        book.revoke_all();
        assert!(book.is_empty());
        for _ in 0..MAX_CODES + 2 {
            book.create();
        }
        assert_eq!(book.len(), MAX_CODES);
    }

    #[test]
    fn networks() {
        let lan = [(Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(255, 255, 255, 0))];
        assert!(in_networks(Ipv4Addr::new(192, 168, 1, 77), &lan));
        assert!(in_networks(Ipv4Addr::LOCALHOST, &lan));
        assert!(!in_networks(Ipv4Addr::new(192, 168, 2, 77), &lan));
        assert!(!in_networks(Ipv4Addr::new(203, 0, 113, 5), &lan));
        assert!(!on_this_network("2001:db8::1".parse().unwrap()));
        assert!(on_this_network("::ffff:127.0.0.1".parse().unwrap()));
        assert!(probe_targets(PORT).contains(&SocketAddr::from((Ipv4Addr::LOCALHOST, PORT))));
    }

    /// A host answering on loopback, and a guest finding it.
    #[tokio::test]
    async fn find_a_host() {
        let codes = Arc::new(CodeBook::default());
        let fp = "ab".repeat(32);
        let announce = Announce { name: "DESK".into(), port: 9500, fingerprint: fp.clone() };
        let socket = bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let target = [socket.local_addr().unwrap()];
        let wait = Duration::from_millis(1500);

        // no code: nothing answers
        let answering = tokio::spawn({
            let codes = codes.clone();
            async move {
                let mut changed = codes.subscribe();
                answer(&socket, &codes, &announce, &mut changed).await;
            }
        });
        assert!(answering.await.is_ok(), "returns at once without a code");

        let socket = bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let target2 = [socket.local_addr().unwrap()];
        let code = codes.create();
        let answering = tokio::spawn({
            let codes = codes.clone();
            let announce = Announce { name: "DESK".into(), port: 9500, fingerprint: fp.clone() };
            async move {
                let mut changed = codes.subscribe();
                answer(&socket, &codes, &announce, &mut changed).await;
            }
        });
        let err = find_at("0000-0000-00", &target2, wait).await.unwrap_err();
        assert!(err.to_string().contains("no computer on this network has this code"), "{err}");
        assert!(find_at("not a code", &target2, wait).await.is_err());
        assert!(find_at(&code, &target, Duration::from_millis(300)).await.is_err(), "nobody there");

        let link = find_at(&code.to_lowercase(), &target2, wait).await.unwrap();
        assert_eq!((link.host.as_str(), link.port, link.fingerprint.as_str()), ("127.0.0.1", 9500, fp.as_str()));
        assert!(codes.take(&link.token, &fp), "the link's token is the code's");
        // the code used: the host stops answering
        tokio::time::timeout(Duration::from_secs(2), answering).await.expect("stops").unwrap();
    }

    /// A visible host is listed without a code, and no longer once hidden.
    #[tokio::test]
    async fn visible_hosts_are_listed() {
        let codes = Arc::new(CodeBook::default());
        let fp = "ab".repeat(32);
        let announce = Announce { name: "DESK".into(), port: 9500, fingerprint: fp.clone() };
        let socket = bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let target = [socket.local_addr().unwrap()];
        codes.set_visible(true);
        let answering = tokio::spawn({
            let codes = codes.clone();
            async move {
                let mut changed = codes.subscribe();
                answer(&socket, &codes, &announce, &mut changed).await;
            }
        });
        let wait = Duration::from_millis(700);
        let found = discover_at(&target, wait).await.unwrap();
        assert_eq!(found.len(), 1, "once, though it answers several probes");
        assert_eq!((found[0].name.as_str(), found[0].port, found[0].code, found[0].here), ("DESK", 9500, false, true));
        assert!(find_at("0000-0000-00", &target, wait).await.is_err(), "being listed lets nobody in");

        let code = codes.create();
        assert!(discover_at(&target, wait).await.unwrap()[0].code);
        let link = find_at(&code, &target, Duration::from_secs(2)).await.unwrap();
        assert!(codes.take(&link.token, &fp));
        assert!(!discover_at(&target, wait).await.unwrap()[0].code, "still visible once the code is used");

        codes.set_visible(false);
        tokio::time::timeout(Duration::from_secs(2), answering).await.expect("stops").unwrap();
    }
}
