//! kessl transport layer, built on the Kyber SDK.
//!
//! * QUIC endpoints are created here (socket buffers and transport tuned for realtime media) and
//!   the resulting connections are handed to Kyber: `quinn::Connection` → `kynet::Connection` →
//!   `kyproto::Connection` (endpoint multiplexing, FEC media protocols, clock sync, auth).
//! * [`identity`] manages the host certificate (pinned by clients) and access token.
//! * [`control`] is a typed message channel over a kyproto data endpoint.
//! * [`rendezvous`] connects computers of an account through a kessl server (NAT traversal,
//!   relay).
//! * [`lan`] makes one-time codes, and finds the host that made one on the local network.

pub mod control;
pub mod endpoint;
pub mod files;
pub mod identity;
pub mod lan;
pub mod rendezvous;

pub use kymux_types;
pub use kynet;
pub use kyproto;
pub use quinn;

/// Monotonic microseconds clock shared with Kyber (QueryPerformanceCounter on Windows).
pub fn now_us() -> u64 {
    kyproto::clock::now_micros().unwrap_or(0).max(0) as u64
}

/// Install the process-wide rustls crypto provider (ring). Idempotent.
#[allow(deprecated)] // ring provider: no post-quantum KX, fine for pinned self-signed certs
pub fn init() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
