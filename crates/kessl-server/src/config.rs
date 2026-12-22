//! Configuration, from environment variables (see `deploy/README.md`).

use crate::db::Limits;
use anyhow::{Context, Result};
use std::net::SocketAddr;

pub struct Config {
    /// `postgres://user:password@host/db` (never logged: it holds a password).
    pub database_url: String,
    /// Web administration and API (TCP).
    pub http_bind: SocketAddr,
    /// URL users reach the server at (behind a reverse proxy: the proxy's). `https://` turns
    /// on secure cookies.
    pub public_url: String,
    /// First administrator, created when there is no user yet.
    pub admin_email: Option<String>,
    pub admin_password: Option<String>,
    /// Single sign-on, when `KESSL_OIDC_ISSUER` is set.
    pub oidc: Option<OidcConfig>,
    /// Rendezvous (QUIC, UDP).
    pub rendezvous_bind: SocketAddr,
    /// Where apps reach the rendezvous and the relay: host name or IP, port.
    pub rendezvous_host: String,
    pub rendezvous_port: u16,
    /// Relay UDP ports (inclusive); None: no relaying.
    pub relay_ports: Option<(u16, u16)>,
    /// Files offered for download (`KESSL_DOWNLOADS_DIR`); None: the default folder.
    pub downloads_dir: Option<std::path::PathBuf>,
    /// The mail server, when `KESSL_SMTP_URL` is set.
    pub smtp: Option<SmtpConfig>,
    /// Self-registration, when `KESSL_REGISTRATION` is on.
    pub registration: Option<Registration>,
    /// Who runs the server, for the privacy page (`KESSL_OPERATOR_NAME`, `KESSL_OPERATOR_CONTACT`).
    pub operator_name: Option<String>,
    pub operator_contact: Option<String>,
    /// Keep the records French law requires of a service open to the public
    /// (`KESSL_LEGAL_RECORDS`, on by default with registration): who connected from which address
    /// and when, one year; the address of a deleted account, five years.
    pub legal_records: bool,
}

/// How people register by themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Registration {
    /// The limits of the accounts it creates.
    pub limits: Limits,
    /// An administrator approves each account (`KESSL_REGISTRATION=approval`).
    pub approval: bool,
}

/// Where the server sends mail from.
pub struct SmtpConfig {
    /// `smtps://user:password@host[:port]`, `smtp://user:password@host:587?tls=required`
    /// (never logged: it holds a password).
    pub url: String,
    /// The sender: `Kessl <noreply@example.org>`.
    pub from: String,
}

impl SmtpConfig {
    fn from_env() -> Result<Option<Self>> {
        let Some(url) = var("KESSL_SMTP_URL") else { return Ok(None) };
        let from = var("KESSL_SMTP_FROM").context("KESSL_SMTP_URL is set but not KESSL_SMTP_FROM (the sender)")?;
        Ok(Some(Self { url, from }))
    }
}

/// A limit from the environment: a number, or `unlimited`; `default` when not set.
fn limit(name: &str, default: Option<i32>) -> Result<Option<i32>> {
    let Some(value) = var(name) else { return Ok(default) };
    parse_limit(&value).with_context(|| format!("{name} must be a number or unlimited, not {value}"))
}

fn parse_limit(value: &str) -> Result<Option<i32>> {
    match value.to_lowercase().as_str() {
        "unlimited" | "none" => Ok(None),
        n => Ok(Some(n.parse::<u16>()?.into())),
    }
}

/// A bitrate in Mbit/s from the environment, in kbit/s.
fn mbps_limit(name: &str, default: Option<i32>) -> Result<Option<i32>> {
    let Some(value) = var(name) else { return Ok(default) };
    parse_mbps(&value).with_context(|| format!("{name} must be a bitrate in Mbit/s or unlimited, not {value}"))
}

fn parse_mbps(value: &str) -> Result<Option<i32>> {
    if matches!(value.to_lowercase().as_str(), "unlimited" | "none") {
        return Ok(None);
    }
    let mbps: f64 = value.parse()?;
    if !(0.5..=100_000.0).contains(&mbps) {
        anyhow::bail!("out of range (0.5 to 100000)");
    }
    Ok(Some((mbps * 1000.0).round() as i32))
}

/// `KESSL_REGISTRATION`: None (off), Some(false) (open), Some(true) (approved by an administrator).
fn registration_mode(value: Option<&str>) -> Result<Option<bool>> {
    match value.map(str::to_lowercase).as_deref() {
        None | Some("0" | "false" | "no" | "off") => Ok(None),
        Some("1" | "true" | "yes" | "on" | "open") => Ok(Some(false)),
        Some("approval") => Ok(Some(true)),
        Some(other) => anyhow::bail!("KESSL_REGISTRATION must be false, true or approval, not {other}"),
    }
}

/// Self-registration, when it is on.
fn registration() -> Result<Option<Registration>> {
    let Some(approval) = registration_mode(var("KESSL_REGISTRATION").as_deref())? else { return Ok(None) };
    let limits = Limits {
        computers: limit("KESSL_REGISTRATION_COMPUTERS", Some(1))?,
        relayed: limit("KESSL_REGISTRATION_RELAYED", Some(1))?,
        relay_kbps: mbps_limit("KESSL_REGISTRATION_RELAY_MBPS", Some(10_000))?,
    };
    Ok(Some(Registration { limits, approval }))
}

fn port_range(s: &str) -> Result<Option<(u16, u16)>> {
    if matches!(s, "off" | "false" | "none" | "0") {
        return Ok(None);
    }
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    let (a, b): (u16, u16) = (a.trim().parse()?, b.trim().parse()?);
    if a == 0 || a > b {
        anyhow::bail!("bad port range {s}");
    }
    Ok(Some((a, b)))
}

/// An OpenID Connect provider (Microsoft Entra ID, Google, Keycloak, Authentik, Okta…).
pub struct OidcConfig {
    /// Issuer URL; discovery reads `<issuer>/.well-known/openid-configuration`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    /// Shown on the sign-in button: "Sign in with <label>".
    pub label: String,
    /// Create an account on the first sign-in of someone without one (otherwise an
    /// administrator adds users first, and their first single sign-on links the account).
    pub auto_create: bool,
    /// With `auto_create`: only these email domains (empty: any).
    pub allowed_domains: Vec<String>,
    /// Accept emails the provider does not mark verified (`email_verified`), for providers
    /// that only hand out verified addresses but omit the claim. Never with a provider where
    /// users choose their email freely: they could take over the account with that email.
    pub trust_email: bool,
}

fn flag(name: &str) -> Result<bool> {
    match var(name).map(|v| v.to_lowercase()).as_deref() {
        None | Some("0" | "false" | "no" | "off") => Ok(false),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some(other) => anyhow::bail!("{name} must be true or false, not {other}"),
    }
}

impl OidcConfig {
    fn from_env() -> Result<Option<Self>> {
        let Some(issuer) = var("KESSL_OIDC_ISSUER") else { return Ok(None) };
        Ok(Some(Self {
            issuer: issuer.trim_end_matches('/').to_string(),
            client_id: var("KESSL_OIDC_CLIENT_ID").context("KESSL_OIDC_ISSUER is set but not KESSL_OIDC_CLIENT_ID")?,
            client_secret: var("KESSL_OIDC_CLIENT_SECRET"),
            label: var("KESSL_OIDC_NAME").unwrap_or_else(|| "single sign-on".into()),
            auto_create: flag("KESSL_OIDC_AUTO_CREATE")?,
            allowed_domains: var("KESSL_OIDC_ALLOWED_DOMAINS")
                .map(|d| d.split(',').map(|d| d.trim().trim_start_matches('@').to_lowercase()).filter(|d| !d.is_empty()).collect())
                .unwrap_or_default(),
            trust_email: flag("KESSL_OIDC_TRUST_EMAIL")?,
        }))
    }

    pub fn domain_allowed(&self, email: &str) -> bool {
        let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
        self.allowed_domains.is_empty() || self.allowed_domains.iter().any(|d| d == domain)
    }
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let http_bind = var("KESSL_HTTP_BIND").unwrap_or_else(|| "0.0.0.0:8080".into());
        let public_url = var("KESSL_PUBLIC_URL")
            .unwrap_or_else(|| "http://localhost:8080".into())
            .trim_end_matches('/')
            .to_string();
        let public_host = url::Url::parse(&public_url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_string()))
            .context("KESSL_PUBLIC_URL must be an http(s) URL")?;
        let rendezvous_bind = var("KESSL_RENDEZVOUS_BIND").unwrap_or_else(|| "0.0.0.0:9421".into());
        let rendezvous_bind: SocketAddr =
            rendezvous_bind.parse().with_context(|| format!("bad KESSL_RENDEZVOUS_BIND {rendezvous_bind}"))?;
        let relay_ports = var("KESSL_RELAY_PORTS").unwrap_or_else(|| "9422-9471".into());
        let smtp = SmtpConfig::from_env()?;
        let registration = registration()?;
        if registration.is_some() && smtp.is_none() {
            anyhow::bail!("KESSL_REGISTRATION needs a mail server to confirm addresses: set KESSL_SMTP_URL and KESSL_SMTP_FROM");
        }
        let (operator_name, operator_contact) = (var("KESSL_OPERATOR_NAME"), var("KESSL_OPERATOR_CONTACT"));
        if registration.is_some() && (operator_name.is_none() || operator_contact.is_none()) {
            anyhow::bail!(
                "KESSL_REGISTRATION needs KESSL_OPERATOR_NAME and KESSL_OPERATOR_CONTACT: the privacy page tells \
                 people who keeps their data and how to reach them"
            );
        }
        let legal_records = match var("KESSL_LEGAL_RECORDS") {
            Some(_) => flag("KESSL_LEGAL_RECORDS")?,
            None => registration.is_some(),
        };
        Ok(Self {
            rendezvous_bind,
            rendezvous_host: var("KESSL_RENDEZVOUS_HOST").unwrap_or(public_host),
            rendezvous_port: match var("KESSL_RENDEZVOUS_PORT") {
                Some(p) => p.parse().context("bad KESSL_RENDEZVOUS_PORT")?,
                None => rendezvous_bind.port(),
            },
            relay_ports: port_range(&relay_ports).with_context(|| format!("bad KESSL_RELAY_PORTS {relay_ports}"))?,
            database_url: var("DATABASE_URL").context("DATABASE_URL is not set")?,
            http_bind: http_bind.parse().with_context(|| format!("bad KESSL_HTTP_BIND {http_bind}"))?,
            public_url,
            admin_email: var("KESSL_ADMIN_EMAIL").map(|e| e.to_lowercase()),
            admin_password: var("KESSL_ADMIN_PASSWORD"),
            oidc: OidcConfig::from_env()?,
            downloads_dir: var("KESSL_DOWNLOADS_DIR").map(Into::into),
            smtp,
            registration,
            operator_name,
            operator_contact,
            legal_records,
        })
    }

    pub fn secure_cookies(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        assert_eq!(parse_limit("1").unwrap(), Some(1));
        assert_eq!(parse_limit("0").unwrap(), Some(0));
        assert_eq!(parse_limit("Unlimited").unwrap(), None);
        assert!(parse_limit("-1").is_err());
        assert!(parse_limit("many").is_err());
        assert_eq!(parse_mbps("10").unwrap(), Some(10_000));
        assert_eq!(parse_mbps("2.5").unwrap(), Some(2_500));
        assert_eq!(parse_mbps("unlimited").unwrap(), None);
        assert!(parse_mbps("0").is_err());
        assert!(parse_mbps("fast").is_err());
    }

    #[test]
    fn registration_modes() {
        assert_eq!(registration_mode(None).unwrap(), None);
        assert_eq!(registration_mode(Some("off")).unwrap(), None);
        assert_eq!(registration_mode(Some("true")).unwrap(), Some(false));
        assert_eq!(registration_mode(Some("Open")).unwrap(), Some(false));
        assert_eq!(registration_mode(Some("approval")).unwrap(), Some(true));
        assert!(registration_mode(Some("maybe")).is_err());
    }
}
