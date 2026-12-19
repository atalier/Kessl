//! Host identity: self-signed TLS certificate (pinned by guests through the share link) and
//! access token (proves the guest received the link). Persisted so links survive restarts.

use anyhow::{Context, Result};
use ring::rand::SecureRandom;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::path::{Path, PathBuf};

pub struct HostIdentity {
    pub cert: CertificateDer<'static>,
    key: Vec<u8>,
    /// Lowercase hex SHA-256 of the certificate.
    pub fingerprint: String,
    pub token: String,
}

impl HostIdentity {
    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()))
    }

    /// Loads the identity from `dir`, creating missing parts. `rotate_token` revokes every
    /// previously shared link.
    pub fn load_or_create(dir: &Path, rotate_token: bool) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let cert_path = dir.join("host-cert.der");
        let key_path = dir.join("host-key.der");
        let token_path = dir.join("host-token.txt");

        let (cert, key) = match (std::fs::read(&cert_path), std::fs::read(&key_path)) {
            (Ok(c), Ok(k)) => (c, k),
            _ => {
                let ck = rcgen::generate_simple_self_signed(vec![kessl_proto::TLS_SERVER_NAME.to_string()])?;
                let cert = ck.cert.der().to_vec();
                let key = ck.signing_key.serialize_der();
                std::fs::write(&cert_path, &cert)?;
                std::fs::write(&key_path, &key)?;
                tracing::info!("generated host certificate in {}", dir.display());
                (cert, key)
            }
        };

        let token = match std::fs::read_to_string(&token_path) {
            Ok(t) if !rotate_token && t.trim().len() >= 32 => t.trim().to_string(),
            _ => {
                let mut buf = [0u8; 24];
                ring::rand::SystemRandom::new()
                    .fill(&mut buf)
                    .map_err(|_| anyhow::anyhow!("system RNG failure"))?;
                let t = hex::encode(buf);
                std::fs::write(&token_path, &t)?;
                tracing::info!("generated new access token (previous links are revoked)");
                t
            }
        };

        let fingerprint = hex::encode(ring::digest::digest(&ring::digest::SHA256, &cert));
        Ok(Self { cert: CertificateDer::from(cert), key, fingerprint, token })
    }
}

/// `%APPDATA%\kessl` (or `./.kessl` when APPDATA is unset); `KESSL_CONFIG_DIR` overrides it.
pub fn default_config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("KESSL_CONFIG_DIR") {
        return PathBuf::from(dir);
    }
    std::env::var_os("APPDATA")
        .map(|p| PathBuf::from(p).join("kessl"))
        .unwrap_or_else(|| PathBuf::from(".kessl"))
}
