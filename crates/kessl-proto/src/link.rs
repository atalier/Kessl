//! Share links: `kessl://<host>:<port>/?k=<token>&fp=<sha256 of host cert, hex>`
//!
//! A link carries everything a client needs to reach a host directly:
//! * the address,
//! * the access token (authenticates the guest, checked by the host),
//! * the certificate fingerprint (authenticates the host, pinned by the client).
//!
//! Anyone holding a link controls the host, so hosts accept links only when their user turns
//! them on (off by default). Links never go through a kessl server: through a server, only
//! accounts connect. Links through a server (`&r=…&s=…`, made by older versions) are refused.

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
}

/// Why a link through a server (older versions) is not accepted.
pub const SERVER_LINK_REFUSED: &str = "links through a Kessl server are no longer accepted: the computer's owner \
                                       connects with their account, or shares a link on their own network";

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
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "k" => token = Some(v.into_owned()),
                "fp" => fingerprint = Some(v.to_ascii_lowercase()),
                "r" | "s" => bail!("{SERVER_LINK_REFUSED}"),
                _ => {}
            }
        }
        let token = token.filter(|t| !t.is_empty()).context("link has no access token (k=)")?;
        let fingerprint = fingerprint.context("link has no certificate fingerprint (fp=)")?;
        if !is_sha256_hex(&fingerprint) {
            bail!("invalid certificate fingerprint in link");
        }
        Ok(Self { host, port, token, fingerprint })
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
        )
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
        };
        assert_eq!(ShareLink::parse(&l.to_string()).unwrap(), l);

        let l6 = ShareLink { host: "fe80::1".into(), ..l.clone() };
        assert_eq!(ShareLink::parse(&l6.to_string()).unwrap(), l6);
    }

    #[test]
    fn refuses_links_through_a_server() {
        let fp = "ab".repeat(32);
        let r = "cd".repeat(32);
        let err = ShareLink::parse(&format!("kessl://example.org/?k=t&fp={fp}&r={r}&s=abc")).unwrap_err();
        assert!(err.to_string().contains("no longer accepted"));
        assert!(ShareLink::parse(&format!("kessl://example.org/?k=t&fp={fp}&s=abc")).is_err());
        assert!(ShareLink::parse(&format!("kessl://example.org/?k=&fp={fp}")).is_err());
    }

    #[test]
    fn rejects_bad_fingerprint() {
        assert!(ShareLink::parse("kessl://h:1/?k=a&fp=zz").is_err());
        assert!(ShareLink::parse("http://h:1/?k=a&fp=").is_err());
    }
}
