//! Finding a computer on the local network by its one-time code, with no server.
//!
//! While a host has a one-time code waiting, it answers on UDP [`PORT`]: a guest broadcasts
//! [`PROBE`], and each such host replies [`REPLY`] then a [`Here`] in JSON, straight to the
//! guest. The reply carries one tag per waiting code (see `kessl_net::lan`): the guest knows its
//! host as the one whose tag matches the code typed, then connects to it like a share link.
//! Hosts with no code waiting do not listen, so nobody on the network sees them, unless their
//! user makes them visible (off by default): they then answer without tags, and guests list them.

use serde::{Deserialize, Serialize};

/// UDP port hosts answer on while they have a one-time code.
pub const PORT: u16 = 9419;

/// A guest looking for its host (the whole datagram).
pub const PROBE: &[u8] = b"KESSL-FIND 1\n";

/// The start of a host's answer, before the [`Here`] in JSON.
pub const REPLY: &[u8] = b"KESSL-HERE 1\n";

/// A host answering a [`PROBE`]. Its address is the one the answer comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Here {
    /// The computer's name.
    pub name: String,
    /// The UDP port guests connect to.
    pub port: u16,
    /// Lowercase hex SHA-256 of the host certificate, pinned by the guest.
    pub fingerprint: String,
    /// One per code waiting (none: only visible): hex, proves the host knows the code (`kessl_net::lan`).
    pub tags: Vec<String>,
}

impl Here {
    pub fn to_datagram(&self) -> Vec<u8> {
        let mut out = REPLY.to_vec();
        out.extend_from_slice(&serde_json::to_vec(self).expect("serializable"));
        out
    }

    /// A host's answer, or None for anything else.
    pub fn parse(datagram: &[u8]) -> Option<Self> {
        let here: Self = serde_json::from_slice(datagram.strip_prefix(REPLY)?).ok()?;
        let valid = here.port != 0
            && here.fingerprint.len() == 64
            && here.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            && here.tags.len() <= 64;
        valid.then_some(here)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn here_round_trip() {
        let here = Here { name: "DESK".into(), port: 9420, fingerprint: "ab".repeat(32), tags: vec!["cd".repeat(32)] };
        assert_eq!(Here::parse(&here.to_datagram()), Some(here.clone()));
        assert_eq!(Here::parse(PROBE), None);
        assert_eq!(Here::parse(b"KESSL-HERE 1\n{"), None);
        assert_eq!(Here::parse(&Here { fingerprint: "zz".repeat(32), ..here.clone() }.to_datagram()), None);
        assert_eq!(Here::parse(&Here { port: 0, ..here }.to_datagram()), None);
    }
}
