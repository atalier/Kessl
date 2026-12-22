//! Relay: when two computers find no direct path, each session gets a UDP port of the range
//! and forwards packets between the two addresses that bound to it with their tokens. The
//! packets are QUIC between host and guest, end-to-end encrypted: the relay cannot read them.
//!
//! Accounts may be limited ([`Limits`]): relayed connections at the same time, counted against
//! the guest's account and the host's owner, and a bitrate per connection, enforced by dropping
//! what goes over it (the host's adaptive bitrate settles below; newer hosts are told the cap).

use crate::connections::Journal;
use crate::db::Limits;
use kessl_proto::rendezvous::parse_bind;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// A relay port without traffic (or not bound by both sides) for this long is released.
const IDLE: Duration = Duration::from_secs(30);
/// A relayed connection whose host or guest sent nothing for this long has ended, for the limits
/// (QUIC keep-alives flow every 500 ms each way in a session; a side that is gone falls silent
/// while the other may keep sending until it notices); its port closes later, after [`IDLE`].
const QUIET_MS: u64 = 3_000;
/// A port that is not relaying both ways yet counts for this long (the two sides are binding).
const SETUP_MS: u64 = 10_000;
/// The bitrate cap's burst: this much traffic at the cap, or 64 KB if more.
const BURST: Duration = Duration::from_millis(300);

pub struct Relay {
    bind_ip: IpAddr,
    free: Mutex<Vec<u16>>,
    /// Open relay ports, for the limits.
    active: Mutex<HashMap<u16, Active>>,
    epoch: Instant,
    journal: Journal,
}

/// An open relay port: whom it counts against, when it opened, when the host and the guest last
/// sent through it (ms since the relay's epoch; 0: never).
struct Active {
    accounts: Vec<i64>,
    opened: u64,
    last: Arc<[AtomicU64; 2]>,
}

impl Active {
    fn in_use(&self, now: u64) -> bool {
        let [host, guest] = &*self.last;
        in_use(self.opened, [host.load(Ordering::Relaxed), guest.load(Ordering::Relaxed)], now)
    }
}

/// Whether a relayed connection counts: until one side falls silent, or while it is set up.
fn in_use(opened: u64, last: [u64; 2], now: u64) -> bool {
    if last.iter().any(|&t| t != 0 && now.saturating_sub(t) >= QUIET_MS) {
        return false; // one side stopped: ended
    }
    if last.iter().all(|&t| t != 0) {
        return true; // relaying both ways
    }
    now.saturating_sub(opened) < SETUP_MS
}

pub struct Allocation {
    pub port: u16,
    pub host_token: String,
    pub guest_token: String,
    /// Bitrate cap of the connection, kbit/s.
    pub max_kbps: Option<u32>,
}

/// Why no relay port was given.
#[derive(Debug)]
pub enum Refused {
    /// Every port is in use.
    Full,
    /// This account has `max` relayed connections at the same time already.
    Limit { account: i64, max: i32 },
}

fn token() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS random generator");
    hex::encode(bytes)
}

fn socket(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    // relayed video comes in bursts
    let _ = socket.set_recv_buffer_size(4 << 20);
    let _ = socket.set_send_buffer_size(4 << 20);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

/// The first account of `accounts` over its limit of relayed connections, with that limit.
fn over_limit(active: &HashMap<u16, Active>, accounts: &[(i64, Limits)], now: u64) -> Option<(i64, i32)> {
    accounts.iter().find_map(|&(account, limits)| {
        let max = limits.relayed?;
        let used = active.values().filter(|a| a.accounts.contains(&account) && a.in_use(now)).count();
        (used >= max.max(0) as usize).then_some((account, max))
    })
}

impl Relay {
    pub fn new(bind_ip: IpAddr, ports: (u16, u16), journal: Journal) -> Arc<Self> {
        Arc::new(Self {
            bind_ip,
            free: Mutex::new((ports.0..=ports.1).rev().collect()),
            active: Mutex::default(),
            epoch: Instant::now(),
            journal,
        })
    }

    fn now_ms(&self) -> u64 {
        // never 0, which means "never relayed"
        (self.epoch.elapsed().as_millis() as u64).max(1)
    }

    /// Opens a relay port for a session between the accounts of `accounts` (the guest's, then
    /// the host's owner when it is another), within their limits.
    pub fn allocate(self: &Arc<Self>, session: u64, accounts: &[(i64, Limits)]) -> Result<Allocation, Refused> {
        let now = self.now_ms();
        // counted and added under one lock: two requests cannot both take the last place
        let mut active = self.active.lock().unwrap();
        if let Some((account, max)) = over_limit(&active, accounts, now) {
            return Err(Refused::Limit { account, max });
        }
        let max_kbps = accounts.iter().filter_map(|(_, l)| l.relay_kbps).min().map(|k| k.max(1) as u32);
        loop {
            let Some(port) = self.free.lock().unwrap().pop() else { return Err(Refused::Full) };
            let socket = match socket(SocketAddr::new(self.bind_ip, port)) {
                Ok(s) => s,
                Err(e) => {
                    // taken by someone else: skip it (not returned to the pool)
                    tracing::warn!("relay port {port} unusable: {e}");
                    continue;
                }
            };
            let alloc = Allocation { port, host_token: token(), guest_token: token(), max_kbps };
            let last = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
            let mut charged: Vec<i64> = accounts.iter().map(|(a, _)| *a).collect();
            charged.dedup();
            active.insert(port, Active { accounts: charged, opened: now, last: last.clone() });
            let link = Link { port, session, host_token: alloc.host_token.clone(), guest_token: alloc.guest_token.clone() };
            tokio::spawn(forward(self.clone(), socket, link, max_kbps, last));
            return Ok(alloc);
        }
    }
}

struct Link {
    port: u16,
    session: u64,
    host_token: String,
    guest_token: String,
}

/// A token bucket: traffic up to `rate`, in bursts up to `burst`.
struct Bucket {
    /// Bytes per second.
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(kbps: u32, now: Instant) -> Self {
        let rate = f64::from(kbps) * 125.0;
        let burst = (rate * BURST.as_secs_f64()).max(64_000.0);
        Self { rate, burst, tokens: burst, last: now }
    }

    /// Whether `bytes` fit now (taken if so).
    fn take(&mut self, bytes: usize, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.last = now;
        if self.tokens >= bytes as f64 {
            self.tokens -= bytes as f64;
            true
        } else {
            false
        }
    }
}

async fn forward(relay: Arc<Relay>, socket: UdpSocket, link: Link, max_kbps: Option<u32>, last: Arc<[AtomicU64; 2]>) {
    let Link { port, session, host_token, guest_token } = link;
    let mut buf = vec![0u8; 65536];
    let (mut host, mut guest): (Option<SocketAddr>, Option<SocketAddr>) = (None, None);
    let (started, mut bytes) = (Instant::now(), 0u64);
    // over the cap: dropped (one bucket each way: the guest's acknowledgements still go through)
    let mut caps = max_kbps.map(|k| [Bucket::new(k, started), Bucket::new(k, started)]);
    let (mut dropped, mut dropped_bytes) = (0u64, 0u64);
    // only relayed traffic keeps the port open (QUIC keep-alives flow every 500 ms in a session),
    // not bind packets: the apps refresh their binding for as long as they think they need it
    let mut deadline = tokio::time::Instant::now() + IDLE;
    loop {
        let (n, from) = match tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
            Ok(Ok(received)) => received,
            // Windows reports ICMP "port unreachable" of a previous send here
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Ok(Err(e)) => {
                tracing::warn!("relay port {port}: {e}");
                break;
            }
            Err(_) => break, // idle
        };
        let packet = &buf[..n];
        if let Some(token) = parse_bind(packet) {
            if crate::auth::constant_time_eq(token, host_token.as_bytes()) {
                host = Some(from);
            } else if crate::auth::constant_time_eq(token, guest_token.as_bytes()) {
                guest = Some(from);
            }
            continue;
        }
        // from the host: 0, from the guest: 1
        let (to, side) = if Some(from) == host {
            (guest, 0)
        } else if Some(from) == guest {
            (host, 1)
        } else {
            (None, 0) // unknown sender: dropped
        };
        let Some(to) = to else { continue };
        // this side is alive, whether or not the packet fits under the cap
        deadline = tokio::time::Instant::now() + IDLE;
        last[side].store(relay.now_ms(), Ordering::Relaxed);
        if let Some(caps) = &mut caps
            && !caps[side].take(n, Instant::now())
        {
            dropped += 1;
            dropped_bytes += n as u64;
            continue;
        }
        if socket.send_to(packet, to).await.is_ok() {
            bytes += n as u64;
        }
    }
    let open = started.elapsed();
    let unbound = match (host.is_some(), guest.is_some()) {
        (true, true) => "",
        (false, true) => ", the host never bound",
        (true, false) => ", the guest never bound",
        (false, false) => ", neither side bound",
    };
    let capped = match max_kbps {
        Some(kbps) if dropped > 0 => format!(
            ", {dropped} packets ({:.1} MB) over the {} kbit/s cap dropped",
            dropped_bytes as f64 / 1e6,
            kbps
        ),
        _ => String::new(),
    };
    tracing::info!(
        "relay port {port} (session {session}) closed (open {:.0} s), {:.1} MB relayed{unbound}{capped}",
        open.as_secs_f64(),
        bytes as f64 / 1e6
    );
    relay.journal.relay_closed(session, host.is_some(), guest.is_some(), bytes, open);
    relay.active.lock().unwrap().remove(&port);
    relay.free.lock().unwrap().push(port);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket() {
        let t0 = Instant::now();
        // 8 Mbit/s: 1 MB/s, a 300 KB burst
        let mut b = Bucket::new(8_000, t0);
        assert!(b.take(300_000, t0), "a full burst fits at once");
        assert!(!b.take(1_200, t0), "then nothing");
        let t1 = t0 + Duration::from_millis(100);
        assert!(b.take(100_000, t1), "100 ms later: 100 KB");
        assert!(!b.take(1_200, t1));
        // idle for long: back to the burst, not more
        let t2 = t1 + Duration::from_secs(10);
        assert!(b.take(300_000, t2));
        assert!(!b.take(1_200, t2));
        // a steady stream over the cap gets about the cap through
        let mut b = Bucket::new(8_000, t0);
        let mut passed = 0usize;
        for i in 0..10_000u64 {
            // 1200-byte packets every 0.5 ms: 2.4 MB/s offered for 5 s
            if b.take(1_200, t0 + Duration::from_micros(500 * i)) {
                passed += 1_200;
            }
        }
        let rate = passed as f64 / 5.0;
        assert!((1.0e6..1.1e6).contains(&rate), "{rate} B/s through");
        // a low cap still lets a large packet through (64 KB burst at least)
        let mut b = Bucket::new(500, t0);
        assert!(b.take(60_000, t0));
    }

    #[test]
    fn counting() {
        assert!(in_use(1_000, [0, 0], 1_000 + SETUP_MS - 1), "binding");
        assert!(!in_use(1_000, [0, 0], 1_000 + SETUP_MS), "never relayed");
        assert!(in_use(1_000, [1_500, 0], 2_000), "one side started");
        assert!(!in_use(1_000, [1_500, 0], 1_000 + SETUP_MS), "the other never came");
        assert!(in_use(1_000, [60_000, 60_100], 60_000 + QUIET_MS - 1), "relaying both ways");
        assert!(!in_use(1_000, [60_000, 60_100], 60_000 + QUIET_MS), "both stopped");
        // the guest is gone, the host still sends until it notices
        assert!(!in_use(1_000, [90_000, 80_000], 90_001), "one side silent");

        let one = Limits { relayed: Some(1), ..Limits::default() };
        let two = Limits { relayed: Some(2), ..Limits::default() };
        let none = Limits::default();
        let mut active = HashMap::new();
        let now = 100_000;
        let entry = |accounts: Vec<i64>, last: u64| Active {
            accounts,
            opened: 1,
            last: Arc::new([AtomicU64::new(last), AtomicU64::new(last)]),
        };
        // guest 1 to its own computer, relaying now
        active.insert(9422, entry(vec![1], now - 100));
        assert_eq!(over_limit(&active, &[(1, one)], now), Some((1, 1)));
        assert_eq!(over_limit(&active, &[(1, two)], now), None);
        assert_eq!(over_limit(&active, &[(1, none)], now), None, "unlimited");
        // another account to account 1's computer: account 1's limit counts too
        assert_eq!(over_limit(&active, &[(2, one), (1, one)], now), Some((1, 1)));
        assert_eq!(over_limit(&active, &[(2, one), (1, none)], now), None);
        // a connection that ended no longer counts
        active.insert(9422, entry(vec![1], now - QUIET_MS));
        assert_eq!(over_limit(&active, &[(1, one)], now), None);
        // charged to both accounts of a session
        active.insert(9423, entry(vec![2, 3], now - 10));
        assert_eq!(over_limit(&active, &[(3, one)], now), Some((3, 1)));
        assert_eq!(over_limit(&active, &[(2, one)], now), Some((2, 1)));
        // zero: never relayed
        let zero = Limits { relayed: Some(0), ..Limits::default() };
        assert_eq!(over_limit(&HashMap::new(), &[(4, zero)], now), Some((4, 0)));
    }
}
