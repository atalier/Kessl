//! QUIC endpoints for host and client, wrapped into Kyber connections.

use anyhow::{Context, Result, anyhow, bail};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, EndpointConfig, IdleTimeout, TokioRuntime, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use kessl_proto::link::ShareLink;

/// Same ALPN as Kyber's kynet quinn driver.
pub const ALPN: &[u8] = b"kymux";

/// Kernel UDP buffers: keyframes are sent as bursts of datagrams.
const SOCKET_BUFFER_BYTES: usize = 8 << 20;

/// Outgoing datagrams quinn holds at most (see [`transport_config`]): what is missing from its
/// free space waits for the congestion window.
pub const DATAGRAM_SEND_BUFFER: usize = 2 << 20;

pub(crate) fn transport_config() -> TransportConfig {
    let mut t = TransportConfig::default();
    t.max_idle_timeout(Some(IdleTimeout::try_from(Duration::from_secs(10)).unwrap()));
    t.keep_alive_interval(Some(Duration::from_millis(500)));
    // Incoming datagrams waiting for the FEC receiver task.
    t.datagram_receive_buffer_size(Some(8 << 20));
    // Outgoing datagrams waiting for congestion window. Kept small on purpose: when the link
    // cannot keep up, stale video must be dropped (quinn drops the oldest datagrams) rather
    // than queued, which would add latency.
    t.datagram_send_buffer_size(DATAGRAM_SEND_BUFFER);
    // BBR, not quinn's default (Cubic). Cubic takes every lost packet for congestion: on Wi-Fi
    // its window collapses (0.3% random loss at 38 ms RTT: from 650 KB to ~30 KB, below the
    // video's rate), video piles up in the datagram buffer and arrives late or incomplete,
    // although the FEC would have repaired those losses. BBR sizes its window from the measured
    // bottleneck bandwidth and RTT and does not shrink it on random loss: 60 fps with no lost
    // frame at 3% loss in the same test. Neither helps when the link is slower than the video:
    // that takes a lower bitrate.
    t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    t
}

fn udp_socket(bind: SocketAddr) -> Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP))?;
    if bind.is_ipv6() {
        // dual-stack: accept IPv4 too
        let _ = socket.set_only_v6(false);
    }
    if let Err(e) = socket.set_recv_buffer_size(SOCKET_BUFFER_BYTES) {
        tracing::warn!("cannot set UDP receive buffer: {e}");
    }
    if let Err(e) = socket.set_send_buffer_size(SOCKET_BUFFER_BYTES) {
        tracing::warn!("cannot set UDP send buffer: {e}");
    }
    socket.bind(&bind.into()).with_context(|| format!("cannot bind UDP {bind}"))?;
    Ok(socket.into())
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Sends raw UDP packets from a QUIC endpoint's own socket (a second handle to it): hole
/// punching and relay binding must leave from the port QUIC uses. Quinn keeps receiving.
#[derive(Clone)]
pub struct RawSender {
    socket: Arc<std::net::UdpSocket>,
    v6: bool,
}

impl RawSender {
    fn new(socket: &std::net::UdpSocket) -> Result<Self> {
        let clone = socket.try_clone()?;
        // called from async tasks: must never block (a full buffer drops the packet)
        clone.set_nonblocking(true)?;
        Ok(Self { v6: socket.local_addr()?.is_ipv6(), socket: Arc::new(clone) })
    }

    /// Best effort (UDP), never blocks.
    pub fn send(&self, packet: &[u8], to: SocketAddr) {
        let to = match to {
            // a dual-stack socket reaches IPv4 through mapped addresses
            SocketAddr::V4(v4) if self.v6 => SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)),
            other => other,
        };
        if let Err(e) = self.socket.send_to(packet, to) {
            tracing::debug!("raw send to {to}: {e}");
        }
    }
}

/// Host side QUIC endpoint, and a raw sender on its socket.
pub fn server_endpoint(
    bind: SocketAddr,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<(Endpoint, RawSender)> {
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto)?));
    server_config.transport_config(Arc::new(transport_config()));

    let socket = udp_socket(bind)?;
    let raw = RawSender::new(&socket)?;
    let endpoint = Endpoint::new(EndpointConfig::default(), Some(server_config), socket, Arc::new(TokioRuntime))?;
    Ok((endpoint, raw))
}

/// Client side endpoint (dual-stack, any port), and a raw sender on its socket.
pub fn client_endpoint() -> Result<(Endpoint, RawSender)> {
    let socket = udp_socket(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
        .or_else(|_| udp_socket(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))))?;
    let raw = RawSender::new(&socket)?;
    let endpoint = Endpoint::new(EndpointConfig::default(), None, socket, Arc::new(TokioRuntime))?;
    Ok((endpoint, raw))
}

/// QUIC client configuration accepting only the certificate with this SHA-256 (hex).
pub fn pinned_client_config(fingerprint: &str, alpn: &[u8], transport: TransportConfig) -> Result<quinn::ClientConfig> {
    let fingerprint = hex::decode(fingerprint).context("bad fingerprint")?;
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { fingerprint }))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![alpn.to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(crypto)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Accepts a QUIC connection and authenticates the guest with the kyproto token handshake:
/// `authorize` checks the token (the share link's, or a one-time token from the server).
/// Also returns the QUIC connection under it, whose counters say what the link carries.
pub async fn accept_guest(
    incoming: quinn::Incoming,
    authorize: impl FnOnce(&str) -> bool,
) -> Result<(kyproto::Connection, SocketAddr, quinn::Connection)> {
    let quinn_conn = incoming.await?;
    let remote = quinn_conn.remote_address();
    if tracing::enabled!(tracing::Level::DEBUG) {
        tokio::spawn(log_send_stats(quinn_conn.clone()));
    }
    let quic = quinn_conn.clone();
    let unauth = kyproto::Connection::accept_with_auth(quinn_conn.into()).await?;
    if !authorize(unauth.get_auth().token()) {
        unauth.reject_authentication();
        bail!("guest {remote} rejected: bad access token");
    }
    let conn = unauth.accept_authentication().await?;
    Ok((conn, remote, quic))
}

/// Host side, `RUST_LOG=debug`: what the congestion controller lets through, every second
/// (the client's own stats cannot show it).
async fn log_send_stats(conn: quinn::Connection) {
    let remote = conn.remote_address();
    let mut prev = conn.stats();
    while conn.close_reason().is_none() {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let s = conn.stats();
        tracing::debug!(
            "QUIC to {remote}: window {} KB · RTT {:.1} ms · {} packets ({} datagrams) · lost {} · congestion events {}",
            s.path.cwnd / 1024,
            s.path.rtt.as_secs_f64() * 1000.0,
            s.path.sent_packets - prev.path.sent_packets,
            s.frame_tx.datagram - prev.frame_tx.datagram,
            s.path.lost_packets - prev.path.lost_packets,
            s.path.congestion_events - prev.path.congestion_events,
        );
        prev = s;
    }
}

pub fn ring_constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Client side: the QUIC endpoint must outlive the connection.
pub struct ClientConnection {
    pub conn: kyproto::Connection,
    pub remote: SocketAddr,
    /// Through the server's relay (no direct path).
    pub relayed: bool,
    /// The rendezvous session, through a server.
    pub session: Option<u64>,
    /// Keeps the relay binding fresh while the connection lives.
    pub(crate) _relay_binder: Option<crate::rendezvous::AbortOnDrop>,
    pub(crate) _endpoint: Endpoint,
}

/// Connects to the host described by `link`: QUIC with certificate pinning, then kyproto auth.
/// A link through a server goes through its rendezvous (hole punching, relay).
pub async fn connect(link: &ShareLink) -> Result<ClientConnection> {
    if link.via.is_some() {
        let force_relay = std::env::var_os("KESSL_FORCE_RELAY").is_some();
        return crate::rendezvous::connect_link(link, force_relay).await;
    }
    let addr = tokio::net::lookup_host((link.host.as_str(), link.port))
        .await
        .with_context(|| format!("cannot resolve {}", link.host))?
        .next()
        .ok_or_else(|| anyhow!("{} has no address", link.host))?;

    let config = pinned_client_config(&link.fingerprint, ALPN, transport_config())?;

    let bind = SocketAddr::new(
        if addr.is_ipv6() { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) },
        0,
    );
    let endpoint = Endpoint::new(EndpointConfig::default(), None, udp_socket(bind)?, Arc::new(TokioRuntime))?;
    let quinn_conn = endpoint
        .connect_with(config, addr, kessl_proto::TLS_SERVER_NAME)?
        .await
        .with_context(|| format!("QUIC connection to {addr} failed"))?;

    let auth = kyproto::ClientAuth::new(&link.token).map_err(|e| anyhow!("{e}"))?;
    let conn = kyproto::Connection::connect_with_auth(quinn_conn.into(), &auth)
        .await
        .context("authentication failed (wrong or revoked link?)")?;
    Ok(ClientConnection { conn, remote: addr, relayed: false, session: None, _relay_binder: None, _endpoint: endpoint })
}

/// Accepts exactly the host certificate whose SHA-256 is in the share link.
#[derive(Debug)]
struct PinnedCertVerifier {
    fingerprint: Vec<u8>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let actual = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        if ring_constant_time_eq(actual.as_ref(), &self.fingerprint) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "certificate does not match the pinned fingerprint".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider().signature_verification_algorithms.supported_schemes()
    }
}
