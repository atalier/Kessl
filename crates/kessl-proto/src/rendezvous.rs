//! Rendezvous with the kessl server (QUIC on its UDP port 9421, ALPN [`ALPN`]), for
//! connections between computers of an account across NATs.
//!
//! A sharing host keeps a connection open: [`AppMsg::Hello`] then [`AppMsg::Host`]; the server
//! sees its public address. A guest connects, says [`AppMsg::Open`]; the server picks a one-time
//! token and sends the host [`ServerMsg::Incoming`] (guest addresses) and the guest
//! [`ServerMsg::Route`] (host addresses, certificate fingerprint). Both send [`punch`] packets
//! to each other's addresses from their QUIC socket (opening their NATs), and the guest
//! connects directly. If no direct path works, the guest asks [`AppMsg::Relay`]: both get a
//! relay port and a token, send [`bind`] packets to it, and the guest connects to the relay,
//! which forwards the (still end-to-end encrypted) QUIC packets. The guest then reports how it
//! went ([`AppMsg::Outcome`]: the server's connection statistics) and closes.
//!
//! Only accounts connect through the server: a guest without one ([`AppMsg::Guest`], from
//! versions that had share links and one-time codes through the server) is refused.
//!
//! A computer's owner connects at once. Another account on its allow list (kept by the server)
//! only reaches it once the person at the host's screen accepts: the host gets
//! [`ServerMsg::Incoming`] with the guest's `account`, answers [`AppMsg::Answer`], and only then
//! does the guest get its route. The server sends such guests only to hosts that said they ask
//! ([`AppMsg::Host`] `confirm`): older hosts would let them in unasked.
//!
//! Messages: a u32 big-endian length, then JSON, on one bidirectional stream opened by the app.

use crate::server::UserInfo;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const ALPN: &[u8] = b"kessl-rdv/1";
pub const DEFAULT_PORT: u16 = 9421;
/// TLS server name of the rendezvous (its certificate is pinned by hash).
pub const SERVER_NAME: &str = "kessl.server";
pub const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppMsg {
    /// First message: the app's token (from signing in). `app`: the app's version (statistics).
    Hello {
        token: String,
        version: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<String>,
    },
    /// First message of a guest without an account, from older versions (a share link or a
    /// one-time code through the server): always refused, with a message saying why.
    Guest {
        share: String,
        local: Vec<SocketAddr>,
        version: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<String>,
    },
    /// Share this computer: guests of the account may be sent to it. `share`: sent by older
    /// versions (guests with a share link through the server), ignored.
    Host {
        fingerprint: String,
        local: Vec<SocketAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        share: Option<String>,
        /// The host asks the person at its screen before letting in another account
        /// ([`ServerMsg::Incoming`] with an `account`). False from older hosts: only the owner
        /// is sent to them.
        #[serde(default)]
        confirm: bool,
    },
    /// From a host: the answer of the person at its screen to an [`ServerMsg::Incoming`] with
    /// an `account` (false as well when nobody answered).
    Answer { session: u64, accept: bool },
    /// From a host: how many guests are connected to it, each time that changes. Only sent to
    /// servers that know it (`ServerInfo::presence`).
    Guests { count: u32 },
    /// From older hosts: the ids of their one-time codes, to route guests holding them.
    /// Ignored (servers say `ServerInfo::codes` false, but an older host may go by what it
    /// saved): kept so that it still parses.
    Codes { shares: Vec<String> },
    /// Connect to a computer of the account.
    Open { computer_id: i64, local: Vec<SocketAddr> },
    /// No direct path for this session: relay it.
    Relay { session: u64 },
    /// How the guest's connection for this session ended up, `ms` after the route arrived (sent
    /// once, before closing; no answer). `remote`: where it connected (a host candidate, or the
    /// relay); `error`: why it failed.
    Outcome {
        session: u64,
        outcome: Outcome,
        ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote: Option<SocketAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/// The end of a guest's connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Straight to the host (hole punching, or the local network).
    Direct,
    /// Through the server's relay.
    Relayed,
    Failed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relayed => "relayed",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    /// Answer to Hello. `public`: the app's address as the server sees it.
    Welcome { computer_id: i64, user: UserInfo, public: SocketAddr },
    /// The last request failed (the connection stays usable unless it was Hello).
    Error { message: String },
    /// To a host: a guest is coming; accept `token` once. `guest`: the guest's computer name.
    /// `account`: the guest's account when it is not the host's own: the host accepts `token`
    /// only if the person at its screen agrees, and answers [`AppMsg::Answer`] either way (the
    /// guest gets its route only then).
    Incoming {
        session: u64,
        token: String,
        guest: String,
        candidates: Vec<SocketAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<UserInfo>,
    },
    /// To a host: the guest of a session waiting for an [`AppMsg::Answer`] gave up (or nobody
    /// answered in time): stop asking. Only sent to hosts that ask (`confirm`).
    Cancelled { session: u64 },
    /// To a guest: where its host is.
    Route { session: u64, token: String, fingerprint: String, host_name: String, candidates: Vec<SocketAddr> },
    /// To both: the relay port of a session (on the rendezvous address) and the token to bind with.
    /// `max_kbps`: the relay drops traffic over this bitrate, each way (the accounts' limit).
    Relay {
        session: u64,
        port: u16,
        bind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_kbps: Option<u32>,
    },
}

/// Raw UDP packets sent outside QUIC, from the QUIC socket. They start with a zero byte: the
/// QUIC "fixed bit" is clear, so QUIC stacks drop them.
const MAGIC: [u8; 4] = [0, b'R', b'X', b'P'];
const PUNCH: u8 = 1;
const BIND: u8 = 2;

/// Opens the sender's NAT toward the destination (the receiver drops it).
pub fn punch() -> [u8; 5] {
    [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], PUNCH]
}

/// Tells a relay port who the sender is (`token`: hex, from [`ServerMsg::Relay`]).
pub fn bind(token: &str) -> Vec<u8> {
    let mut packet = MAGIC.to_vec();
    packet.push(BIND);
    packet.extend_from_slice(token.as_bytes());
    packet
}

/// The token of a [`bind`] packet.
pub fn parse_bind(packet: &[u8]) -> Option<&[u8]> {
    packet.strip_prefix(&MAGIC)?.strip_prefix(&[BIND])
}

/// Length-prefixed JSON.
pub fn encode<T: Serialize>(msg: &T) -> Vec<u8> {
    let body = serde_json::to_vec(msg).expect("serializable");
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// A message body (after its length).
pub fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> anyhow::Result<T> {
    Ok(serde_json::from_slice(body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        let msg = AppMsg::Open { computer_id: 7, local: vec!["192.168.1.2:50000".parse().unwrap()] };
        let bytes = encode(&msg);
        assert_eq!(u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize, bytes.len() - 4);
        assert_eq!(serde_json::from_slice::<AppMsg>(&bytes[4..]).unwrap(), msg);
        assert!(std::str::from_utf8(&bytes[4..]).unwrap().contains(r#""type":"open""#));
    }

    #[test]
    fn compatible_messages() {
        // a Hello without the app version (older apps) still parses
        let old: AppMsg = serde_json::from_str(r#"{"type":"hello","token":"t","version":3}"#).unwrap();
        assert_eq!(old, AppMsg::Hello { token: "t".into(), version: 3, app: None });
        let msg = AppMsg::Outcome { session: 4, outcome: Outcome::Relayed, ms: 2700, remote: None, error: None };
        let json = std::str::from_utf8(&encode(&msg)[4..]).unwrap().to_string();
        assert_eq!(json, r#"{"type":"outcome","session":4,"outcome":"relayed","ms":2700}"#);
        assert_eq!(serde_json::from_str::<AppMsg>(&json).unwrap(), msg);
    }

    #[test]
    fn guest_and_share() {
        // hosts of older apps do not send a share id
        let old: AppMsg = serde_json::from_str(r#"{"type":"host","fingerprint":"f","local":[]}"#).unwrap();
        assert_eq!(old, AppMsg::Host { fingerprint: "f".into(), local: vec![], share: None, confirm: false });
        let msg = AppMsg::Guest { share: "abc".into(), local: vec![], version: 3, app: None };
        assert_eq!(serde_json::from_slice::<AppMsg>(&encode(&msg)[4..]).unwrap(), msg);
    }

    #[test]
    fn incoming_of_another_account() {
        // the owner's guests: no account, as older hosts read it
        let own = ServerMsg::Incoming { session: 1, token: "t".into(), guest: "g".into(), candidates: vec![], account: None };
        let json = std::str::from_utf8(&encode(&own)[4..]).unwrap().to_string();
        assert!(!json.contains("account"));
        let other = ServerMsg::Incoming {
            session: 2,
            token: "t".into(),
            guest: "g".into(),
            candidates: vec![],
            account: Some(UserInfo { email: "b@example.org".into(), name: "B".into() }),
        };
        assert_eq!(serde_json::from_slice::<ServerMsg>(&encode(&other)[4..]).unwrap(), other);
        let answer = AppMsg::Answer { session: 2, accept: true };
        assert_eq!(serde_json::from_slice::<AppMsg>(&encode(&answer)[4..]).unwrap(), answer);
    }

    #[test]
    fn relay_cap() {
        // older servers send no cap; older apps ignore it
        let old: ServerMsg = serde_json::from_str(r#"{"type":"relay","session":3,"port":9422,"bind":"b"}"#).unwrap();
        assert_eq!(old, ServerMsg::Relay { session: 3, port: 9422, bind: "b".into(), max_kbps: None });
        let capped = ServerMsg::Relay { session: 3, port: 9422, bind: "b".into(), max_kbps: Some(10_000) };
        let json = std::str::from_utf8(&encode(&capped)[4..]).unwrap().to_string();
        assert_eq!(json, r#"{"type":"relay","session":3,"port":9422,"bind":"b","max_kbps":10000}"#);
        assert_eq!(serde_json::from_str::<ServerMsg>(&json).unwrap(), capped);
    }

    #[test]
    fn codes_of_older_hosts_still_parse() {
        let old: AppMsg = serde_json::from_str(r#"{"type":"codes","shares":[]}"#).unwrap();
        assert_eq!(old, AppMsg::Codes { shares: vec![] });
    }

    #[test]
    fn raw_packets() {
        assert_eq!(parse_bind(&bind("abcd")), Some(&b"abcd"[..]));
        assert_eq!(parse_bind(&punch()), None);
        assert_eq!(parse_bind(b"\x40quic"), None);
        assert_eq!(punch()[0] & 0x40, 0, "QUIC fixed bit must be clear");
    }
}
