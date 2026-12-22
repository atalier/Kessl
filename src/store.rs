//! Client settings, recent hosts and the server account, in `client.json` next to the host
//! identity (`%APPDATA%\kessl`). Share links and the account token are secrets: they are
//! stored encrypted for the Windows user (DPAPI).

use anyhow::{Context, Result};
use kessl_proto::link::ShareLink;
use kessl_proto::server::{LoginDone, ServerInfo};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub bitrate_mbps: u32,
    pub fps: u32,
    pub hevc: bool,
    pub input: bool,
    pub all_displays: bool,
    pub fullscreen: bool,
    /// Below `bitrate_mbps`, follow what the network carries.
    pub adaptive: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { bitrate_mbps: 20, fps: 60, hevc: false, input: true, all_displays: false, fullscreen: false, adaptive: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recent {
    /// The host's computer name.
    pub name: String,
    /// `host:port` (not secret).
    pub address: String,
    /// The share link: DPAPI-encrypted, hex.
    link: String,
    /// Unix time of the last connection.
    pub last_used: u64,
}

impl Recent {
    pub fn link(&self) -> Option<ShareLink> {
        let plain = unprotect(&from_hex(&self.link)?)?;
        ShareLink::parse(std::str::from_utf8(&plain).ok()?).ok()
    }

    /// A link this user can read but that is refused now (through a server: older versions).
    fn refused(&self) -> bool {
        let Some(plain) = from_hex(&self.link).and_then(|b| unprotect(&b)) else { return false };
        std::str::from_utf8(&plain).is_ok_and(|text| ShareLink::parse(text).is_err())
    }
}

/// The kessl server this app is signed in to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    /// Server URL (`https://…`).
    pub server: String,
    pub email: String,
    pub user_name: String,
    /// This computer, on the server.
    pub computer_id: i64,
    /// The app's token: DPAPI-encrypted, hex.
    token: String,
    /// How to reach the rendezvous (refreshed when used).
    pub info: ServerInfo,
}

impl Account {
    pub fn new(server: &str, done: &LoginDone, info: ServerInfo) -> Option<Self> {
        Some(Self {
            server: server.to_string(),
            email: done.user.email.clone(),
            user_name: done.user.name.clone(),
            computer_id: done.computer_id,
            token: to_hex(&protect(done.token.as_bytes())?),
            info,
        })
    }

    pub fn token(&self) -> Option<String> {
        String::from_utf8(unprotect(&from_hex(&self.token)?)?).ok()
    }

    /// This account with its token encrypted for the computer instead of the user, for the
    /// kessl service (LocalSystem cannot decrypt a user's secrets). Any process of the
    /// computer could decrypt it: it is kept in a folder only administrators can read.
    pub fn for_machine(&self) -> Option<Self> {
        use windows::Win32::Security::Cryptography::CRYPTPROTECT_LOCAL_MACHINE;
        let token = self.token()?;
        Some(Self { token: to_hex(&protect_with(token.as_bytes(), CRYPTPROTECT_LOCAL_MACHINE)?), ..self.clone() })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Store {
    pub settings: Settings,
    pub recent: Vec<Recent>,
    pub account: Option<Account>,
    /// Identifies this computer to servers (not secret).
    machine_id: String,
    /// The user agreed to send crash and connection reports ([`crate::report`]): off until they
    /// turn it on (consent, GDPR).
    pub reports: bool,
    /// The user answered the launcher's question about reports (asked once, at the first
    /// start), or chose with the checkbox or `kessl reports`.
    pub reports_asked: bool,
    /// Closing the launcher quits kessl (and stops sharing) instead of keeping it in the
    /// notification area.
    pub quit_on_close: bool,
    /// The user was told, once, that a closed launcher stays in the notification area.
    pub tray_explained: bool,
    /// Host (for the account's computers) as soon as the launcher starts. Missing (older
    /// versions, where starting at sign-in meant hosting): as "start at sign-in" is.
    pub host_at_start: Option<bool>,
    /// Show this computer to the others on its networks (Local network) while the launcher runs.
    pub visible_on_network: bool,
    /// The releases the launcher and `kessl-cli update` offer.
    pub update_channel: crate::update::Channel,
}

const MAX_RECENT: usize = 20;

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Tells recent hosts apart.
fn address(link: &ShareLink) -> String {
    if link.host.contains(':') { format!("[{}]:{}", link.host, link.port) } else { format!("{}:{}", link.host, link.port) }
}

impl Store {
    pub fn path() -> PathBuf {
        kessl_net::identity::default_config_dir().join("client.json")
    }

    pub fn load() -> Self {
        let mut store: Self = std::fs::read(Self::path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        // links through a server (older versions) are refused: no use listing them
        store.recent.retain(|r| !r.refused());
        store
    }

    /// The settings in another folder than this user's (the service's install reads them).
    pub fn load_from(dir: &std::path::Path) -> Self {
        std::fs::read(dir.join("client.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, &path).with_context(|| format!("cannot write {}", path.display()))
    }

    /// Puts a host first in the recent list (replacing an older link to the same address).
    pub fn remember(&mut self, name: &str, link: &ShareLink) {
        let address = address(link);
        self.recent.retain(|r| r.address != address);
        let Some(protected) = protect(link.to_string().as_bytes()) else {
            tracing::warn!("cannot encrypt the link: not saved");
            return;
        };
        self.recent.insert(0, Recent { name: name.to_string(), address, link: to_hex(&protected), last_used: now() });
        self.recent.truncate(MAX_RECENT);
    }

    pub fn forget(&mut self, address: &str) {
        self.recent.retain(|r| r.address != address);
    }

    /// [`Self::machine_id`] if there is one already (created when signing in).
    pub fn existing_machine_id(&self) -> Option<String> {
        Some(self.machine_id.clone()).filter(|id| !id.is_empty())
    }

    pub fn machine_id(&mut self) -> String {
        if self.machine_id.is_empty() {
            use std::hash::BuildHasher;
            // RandomState is seeded from the OS random generator
            let random = || std::collections::hash_map::RandomState::new().hash_one(0u8);
            self.machine_id = format!("{:016x}{:016x}", random(), random());
        }
        self.machine_id.clone()
    }
}

/// Records a successful connection (errors are logged: history is not worth failing for).
pub fn remember(name: &str, link: &ShareLink) {
    let mut store = Store::load();
    store.remember(name, link);
    if let Err(e) = store.save() {
        tracing::warn!("cannot save recent hosts: {e:#}");
    }
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn blob_to_vec(blob: &windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB) -> Vec<u8> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    unsafe {
        let v = std::slice::from_raw_parts(blob.pbData, blob.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(blob.pbData as *mut _)));
        v
    }
}

/// Encrypts for the current Windows user.
fn protect(data: &[u8]) -> Option<Vec<u8>> {
    protect_with(data, 0)
}

/// `flags`: [`CRYPTPROTECT_LOCAL_MACHINE`](windows::Win32::Security::Cryptography::CRYPTPROTECT_LOCAL_MACHINE)
/// for the whole computer. [`unprotect`] reads both.
fn protect_with(data: &[u8], flags: u32) -> Option<Vec<u8>> {
    use windows::Win32::Security::Cryptography::*;
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &input,
            windows::core::w!("Kessl link"),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN | flags,
            &mut out,
        )
        .ok()?;
    }
    Some(blob_to_vec(&out))
}

fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
    use windows::Win32::Security::Cryptography::*;
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).ok()?;
    }
    Some(blob_to_vec(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(host: &str) -> ShareLink {
        ShareLink { host: host.into(), port: 9420, token: "secret-token".into(), fingerprint: "ab".repeat(32) }
    }

    #[test]
    fn recent_links_are_encrypted() {
        let mut store = Store::default();
        store.remember("PC", &link("10.0.0.1"));
        store.remember("PC2", &link("10.0.0.2"));
        store.remember("PC", &link("10.0.0.1"));
        assert_eq!(store.recent.len(), 2);
        assert_eq!(store.recent[0].name, "PC");
        assert_eq!(store.recent[0].address, "10.0.0.1:9420");
        let json = serde_json::to_string(&store).unwrap();
        assert!(!json.contains("secret-token"));
        let back: Store = serde_json::from_str(&json).unwrap();
        assert_eq!(back.recent[0].link(), Some(link("10.0.0.1")));
        store.forget("10.0.0.1:9420");
        assert_eq!(store.recent.len(), 1);
        assert!(!store.recent[0].refused());
    }

    #[test]
    fn links_through_a_server_are_refused() {
        let old = format!("kessl://relay.example.org:9421/?k=t&fp={}&r={}&s=abcd", "ab".repeat(32), "cd".repeat(32));
        let recent = Recent { name: "PC".into(), address: "x".into(), link: to_hex(&protect(old.as_bytes()).unwrap()), last_used: 0 };
        assert!(recent.refused());
        assert_eq!(recent.link(), None);
        // unreadable (another Windows user's): kept, it is not known to be refused
        let foreign = Recent { link: "00".into(), ..recent };
        assert!(!foreign.refused());
    }

    #[test]
    fn account_token_is_encrypted() {
        let done = LoginDone {
            token: "app-secret".into(),
            computer_id: 3,
            user: kessl_proto::server::UserInfo { email: "a@b.c".into(), name: "A".into() },
        };
        let info = ServerInfo { rendezvous_host: "h".into(), rendezvous_port: 9421, fingerprint: "00".repeat(32), relay: true, codes: false, presence: false };
        let mut store = Store { account: Account::new("https://h", &done, info), ..Default::default() };
        let id = store.machine_id();
        assert_eq!(id.len(), 32);
        assert_eq!(store.machine_id(), id);
        let json = serde_json::to_string(&store).unwrap();
        assert!(!json.contains("app-secret"));
        let back: Store = serde_json::from_str(&json).unwrap();
        let account = back.account.unwrap();
        assert_eq!(account.token().as_deref(), Some("app-secret"));
        let machine = account.for_machine().unwrap();
        assert_ne!(machine.token, account.token);
        assert_eq!(machine.token().as_deref(), Some("app-secret"));
    }

    #[test]
    fn missing_fields_use_defaults() {
        let store: Store = serde_json::from_str(r#"{"settings":{"fps":120}}"#).unwrap();
        assert_eq!(store.settings.fps, 120);
        assert_eq!(store.settings.bitrate_mbps, 20);
        assert!(store.recent.is_empty());
        assert!(!store.reports, "reports are off until the user turns them on");
        assert!(!store.reports_asked, "settings of an older version: the user was never asked");
        assert_eq!(address(&link("::1")), "[::1]:9420");
        assert_eq!(from_hex("0aff"), Some(vec![0x0a, 0xff]));
        assert_eq!(from_hex("0"), None);
    }
}
