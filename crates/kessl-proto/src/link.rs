//! Share links: `kessl://<host>:<port>/?k=<token>&fp=<sha256 of host cert, hex>`
//!
//! A link carries everything a client needs to reach a host securely:
//! * the address,
//! * the access token (authenticates the guest, checked by the host),
//! * the certificate fingerprint (authenticates the host, pinned by the client).
//!
//! A link **through a kessl server** (`&r=<rendezvous cert sha256>&s=<share id>`) has the
//! server's rendezvous address instead of the host's: the guest needs no account and nobody
//! opens a port. The server finds the host by its share id, both punch through their NATs or
//! the server relays; the token and the host certificate are checked end to end as for a
//! direct link (the server never sees the token: the share id is a hash of it).

use anyhow::{Context, Result, bail};
use std::fmt;

pub const SCHEME: &str = "kessl";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLink {
    /// Host name or IP literal (IPv6 without brackets).
    pub host: String,
    pub port: u16,
    pub token: String,
    /// Lowercase hex SHA-256 of the host certificate (DER).
    pub fingerprint: String,
    /// Reach the host through a kessl server (`host`/`port` are its rendezvous address).
    pub via: Option<Via>,
}

/// A kessl server's rendezvous, for a link through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Via {
    /// Lowercase hex SHA-256 of the rendezvous certificate (pinned).
    pub server_fingerprint: String,
    /// The host's share id at the server.
    pub share: String,
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && hex::decode(s).is_ok()
}

impl ShareLink {
    pub fn parse(s: &str) -> Result<Self> {
        let url = url::Url::parse(s.trim()).context("invalid link")?;
        if url.scheme() != SCHEME {
            bail!("link scheme must be {SCHEME}://");
        }
        let host = match url.host() {
            Some(url::Host::Domain(d)) => d.to_string(),
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            None => bail!("link has no host"),
        };
        let port = url.port().unwrap_or(crate::DEFAULT_PORT);
        let mut token = None;
        let mut fingerprint = None;
        let mut server_fingerprint = None;
        let mut share = None;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "k" => token = Some(v.into_owned()),
                "fp" => fingerprint = Some(v.to_ascii_lowercase()),
                "r" => server_fingerprint = Some(v.to_ascii_lowercase()),
                "s" => share = Some(v.into_owned()),
                _ => {}
            }
        }
        let token = token.filter(|t| !t.is_empty()).context("link has no access token (k=)")?;
        let fingerprint = fingerprint.context("link has no certificate fingerprint (fp=)")?;
        if !is_sha256_hex(&fingerprint) {
            bail!("invalid certificate fingerprint in link");
        }
        let via = match (server_fingerprint, share) {
            (None, None) => None,
            (Some(server_fingerprint), Some(share)) => {
                if !is_sha256_hex(&server_fingerprint) {
                    bail!("invalid server fingerprint in link");
                }
                if share.is_empty() || share.len() > 64 || !share.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    bail!("invalid share id in link");
                }
                let port = url.port().unwrap_or(crate::rendezvous::DEFAULT_PORT);
                return Ok(Self { host, port, token, fingerprint, via: Some(Via { server_fingerprint, share }) });
            }
            _ => bail!("incomplete server link (needs r= and s=)"),
        };
        Ok(Self { host, port, token, fingerprint, via })
    }
}

impl fmt::Display for ShareLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        write!(
            f,
            "{SCHEME}://{host}:{}/?k={}&fp={}",
            self.port, self.token, self.fingerprint
        )?;
        if let Some(via) = &self.via {
            write!(f, "&r={}&s={}", via.server_fingerprint, via.share)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let l = ShareLink {
            host: "192.168.1.20".into(),
            port: 9420,
            token: "abcdef".into(),
            fingerprint: "ab".repeat(32),
            via: None,
        };
        assert_eq!(ShareLink::parse(&l.to_string()).unwrap(), l);

        let l6 = ShareLink { host: "fe80::1".into(), ..l.clone() };
        assert_eq!(ShareLink::parse(&l6.to_string()).unwrap(), l6);

        let via = ShareLink {
            host: "kessl.example.org".into(),
            port: 9421,
            via: Some(Via { server_fingerprint: "cd".repeat(32), share: "0123abcd".into() }),
            ..l
        };
        assert_eq!(ShareLink::parse(&via.to_string()).unwrap(), via);
    }

    #[test]
    fn server_link_defaults_to_rendezvous_port() {
        let fp = "ab".repeat(32);
        let r = "cd".repeat(32);
        let l = ShareLink::parse(&format!("kessl://example.org/?k=t&fp={fp}&r={r}&s=abc")).unwrap();
        assert_eq!(l.port, crate::rendezvous::DEFAULT_PORT);
        assert!(ShareLink::parse(&format!("kessl://example.org/?k=t&fp={fp}&r={r}")).is_err());
        assert!(ShareLink::parse(&format!("kessl://example.org/?k=t&fp={fp}&r={r}&s=a/b")).is_err());
        assert!(ShareLink::parse(&format!("kessl://example.org/?k=&fp={fp}")).is_err());
    }

    #[test]
    fn rejects_bad_fingerprint() {
        assert!(ShareLink::parse("kessl://h:1/?k=a&fp=zz").is_err());
        assert!(ShareLink::parse("http://h:1/?k=a&fp=").is_err());
    }
}
