//! kessl wire protocol.
//!
//! Transport is the Kyber SDK (`kyproto` over QUIC). This crate only defines what kessl
//! puts on top of it:
//! * the control messages exchanged on the reliable control endpoint ([`msg`]),
//! * the share link format ([`link`]),
//! * codec identifiers and the small per-frame header carried in video payloads ([`media`]),
//! * the kessl server's API ([`server`]) and rendezvous protocol ([`rendezvous`]),
//! * finding a host on the local network by its one-time code ([`lan`]).

pub mod lan;
pub mod link;
pub mod media;
pub mod msg;
pub mod rendezvous;
pub mod server;

/// Bumped on any incompatible change of [`msg`] or [`media`].
pub const PROTOCOL_VERSION: u32 = 4;

/// Default UDP port of a kessl host.
pub const DEFAULT_PORT: u16 = 9420;

/// kessl's public server (accounts, rendezvous, relay): where the apps sign in unless told
/// otherwise. Anyone can run their own (`deploy/`).
pub const DEFAULT_SERVER: &str = "relay.kessl.app";

/// The control endpoint is the first endpoint registered by the host on every connection.
/// kyproto allocates host-side endpoint ids as 0, 2, 4, ... so it is always 0.
pub const CONTROL_ENDPOINT_ID: u16 = 0;

/// TLS server name used by hosts (certificates are pinned by hash, the name is informative).
pub const TLS_SERVER_NAME: &str = "kessl.host";
