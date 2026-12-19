//! Relay: when two computers find no direct path, each session gets a UDP port of the range
//! and forwards packets between the two addresses that bound to it with their tokens. The
//! packets are QUIC between host and guest, end-to-end encrypted: the relay cannot read them.

use crate::connections::Journal;
use kessl_proto::rendezvous::parse_bind;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// A relay port without traffic (or not bound by both sides) for this long is released.
const IDLE: Duration = Duration::from_secs(30);

pub struct Relay {
    bind_ip: IpAddr,
    free: Mutex<Vec<u16>>,
    journal: Journal,
}

pub struct Allocation {
    pub port: u16,
    pub host_token: String,
    pub guest_token: String,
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

impl Relay {
    pub fn new(bind_ip: IpAddr, ports: (u16, u16), journal: Journal) -> Arc<Self> {
        Arc::new(Self { bind_ip, free: Mutex::new((ports.0..=ports.1).rev().collect()), journal })
    }

    /// Opens a relay port; None when every port is in use.
    pub fn allocate(self: &Arc<Self>, session: u64) -> std::io::Result<Option<Allocation>> {
        loop {
            let Some(port) = self.free.lock().unwrap().pop() else { return Ok(None) };
            let socket = match socket(SocketAddr::new(self.bind_ip, port)) {
                Ok(s) => s,
                Err(e) => {
                    // taken by someone else: skip it (not returned to the pool)
                    tracing::warn!("relay port {port} unusable: {e}");
                    continue;
                }
            };
            let alloc = Allocation { port, host_token: token(), guest_token: token() };
            tokio::spawn(forward(self.clone(), socket, port, session, alloc.host_token.clone(), alloc.guest_token.clone()));
            return Ok(Some(alloc));
        }
    }
}

async fn forward(relay: Arc<Relay>, socket: UdpSocket, port: u16, session: u64, host_token: String, guest_token: String) {
    let mut buf = vec![0u8; 65536];
    let (mut host, mut guest): (Option<SocketAddr>, Option<SocketAddr>) = (None, None);
    let (started, mut bytes) = (Instant::now(), 0u64);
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
        let to = if Some(from) == host {
            guest
        } else if Some(from) == guest {
            host
        } else {
            None // unknown sender: dropped
        };
        if let Some(to) = to
            && socket.send_to(packet, to).await.is_ok()
        {
            bytes += n as u64;
            deadline = tokio::time::Instant::now() + IDLE;
        }
    }
    let open = started.elapsed();
    let unbound = match (host.is_some(), guest.is_some()) {
        (true, true) => "",
        (false, true) => ", the host never bound",
        (true, false) => ", the guest never bound",
        (false, false) => ", neither side bound",
    };
    tracing::info!(
        "relay port {port} (session {session}) closed (open {:.0} s), {:.1} MB relayed{unbound}",
        open.as_secs_f64(),
        bytes as f64 / 1e6
    );
    relay.journal.relay_closed(session, host.is_some(), guest.is_some(), bytes, open);
    relay.free.lock().unwrap().push(port);
}
