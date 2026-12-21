//! Updates, from the releases of github.com/atalier/kessl, on a [`Channel`].
//!
//! Each release publishes `latest.json` ([`Manifest`]): its version, and for each platform the
//! installer's URL and SHA-256.
//!
//! * **Stable**: the latest release. `releases/latest/download/latest.json` always serves its
//!   manifest (a plain HTTPS download: no API rate limit). Pre-releases are never offered.
//! * **Canary**: the latest release, or the newest pre-release if it is newer (pre-releases
//!   come from tags on `develop`, see .github/workflows/release.yml). The GitHub API lists the
//!   releases (60 requests an hour per address without a token: checks are rare), then the
//!   pre-release's own `latest.json` is downloaded.
//!
//! Only a newer version is offered (semantic versioning: `0.3.0-canary.2` comes after
//! `0.3.0-canary.1` and before `0.3.0`), so going back to Stable keeps a pre-release until a
//! release passes it.
//!
//! * The launcher checks at start and twice a day, and when asked (**Check for updates**), on
//!   the user's channel. Installed by the MSI, it offers **Update**: it downloads the MSI, checks
//!   it, and runs it (Windows asks for administrator rights). The Restart Manager then closes the
//!   running launcher and starts it again (it registers for that: [`register_restart`]).
//!   Otherwise (the zip), it offers the release's page.
//! * The kessl service checks the same way, on its own channel (the installing user's, or
//!   `kessl-cli service channel`), and installs updates by itself, silently ([`service_loop`]):
//!   a computer reached unattended stays up to date.
//!
//! An installer is used only if its SHA-256 is the manifest's and, when this program is
//! signed (Authenticode), if it is valid and signed by the same publisher.
//! `KESSL_UPDATE_URL` replaces the stable manifest's URL and `KESSL_UPDATE_RELEASES_URL` the
//! release list's (tests); `KESSL_UPDATE_URL=off` turns updates off.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MANIFEST_URL: &str = "https://github.com/atalier/kessl/releases/latest/download/latest.json";
/// The newest releases, pre-releases included (GitHub API).
const RELEASES_URL: &str = "https://api.github.com/repos/atalier/kessl/releases?per_page=20";
/// Where a user of the zip downloads a new release.
pub const DOWNLOAD_PAGE: &str = "https://github.com/atalier/kessl/releases/latest";
/// How often running apps look for an update.
pub const CHECK_EVERY: Duration = Duration::from_secs(12 * 3600);
/// The largest installer accepted.
const MAX_SIZE: u64 = 512 * 1024 * 1024;

/// Which releases to update to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    /// The releases.
    #[default]
    Stable,
    /// The pre-releases too: changes sooner, less tested.
    Canary,
}

impl Channel {
    /// As the command line takes it.
    pub fn id(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Canary => "canary",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Channel::Stable => "Stable",
            Channel::Canary => "Canary",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    pub version: String,
    pub windows: Option<Asset>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Asset {
    pub url: String,
    /// Lowercase hex.
    pub sha256: String,
}

/// A newer version than this one.
#[derive(Debug, Clone, PartialEq)]
pub struct Available {
    pub version: String,
    pub installer: Option<Asset>,
    /// The release's page (for the zip: where to download it).
    pub page: String,
    pub prerelease: bool,
}

impl Available {
    /// `0.3.0`, or `0.3.0 (pre-release)`.
    pub fn label(&self) -> String {
        if self.prerelease { format!("{} (pre-release)", self.version) } else { self.version.clone() }
    }
}

/// A release, as the GitHub API lists it.
#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    html_url: String,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
}

fn manifest_url() -> Option<String> {
    match std::env::var("KESSL_UPDATE_URL") {
        Ok(url) if url == "off" => None,
        Ok(url) if !url.is_empty() => Some(url),
        _ => Some(MANIFEST_URL.to_string()),
    }
}

fn releases_url() -> String {
    std::env::var("KESSL_UPDATE_RELEASES_URL").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| RELEASES_URL.to_string())
}

/// `1.2.3`, `v1.2.3-canary.4`; a missing minor or patch is 0 (`1.2`).
fn parse_version(v: &str) -> Option<semver::Version> {
    let v = v.trim().trim_start_matches('v');
    if let Ok(version) = semver::Version::parse(v) {
        return Some(version);
    }
    let (core, rest) = v.split_at(v.find(['-', '+']).unwrap_or(v.len()));
    let mut parts: Vec<&str> = core.split('.').collect();
    if parts.len() > 3 {
        return None;
    }
    parts.resize(3, "0");
    semver::Version::parse(&format!("{}{rest}", parts.join("."))).ok()
}

/// Whether `candidate` is newer than `current` (a pre-release comes before its release; build
/// metadata does not count).
pub fn newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(a), Some(b)) => a.cmp_precedence(&b).is_gt(),
        _ => false,
    }
}

fn agent() -> ureq::Agent {
    kessl_net::init(); // TLS: the process's rustls provider (ring)
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_body(Some(Duration::from_secs(600)))
        .user_agent(concat!("kessl/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn manifest(agent: &ureq::Agent, url: &str) -> Result<Manifest> {
    agent
        .get(url)
        .call()
        .with_context(|| format!("cannot reach {url}"))?
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_json()
        .context("the update manifest is not valid")
}

/// The latest release.
fn latest_release(agent: &ureq::Agent, url: &str) -> Result<Available> {
    let m = manifest(agent, url)?;
    Ok(Available { version: m.version, installer: m.windows, page: DOWNLOAD_PAGE.to_string(), prerelease: false })
}

/// The newest of `releases` that is a published pre-release with a manifest.
fn newest_prerelease(releases: &[Release]) -> Option<(&Release, &ReleaseAsset)> {
    releases
        .iter()
        .filter(|r| r.prerelease && !r.draft)
        .filter_map(|r| Some((parse_version(&r.tag_name)?, r, r.assets.iter().find(|a| a.name == "latest.json")?)))
        .max_by(|a, b| a.0.cmp_precedence(&b.0))
        .map(|(_, r, a)| (r, a))
}

/// The newest pre-release, if there is one.
fn latest_prerelease(agent: &ureq::Agent, url: &str) -> Result<Option<Available>> {
    let releases: Vec<Release> = match agent
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .call()
    {
        Ok(mut response) => {
            response.body_mut().with_config().limit(4 * 1024 * 1024).read_json().context("the list of releases is not valid")?
        }
        Err(ureq::Error::StatusCode(403 | 429)) => {
            bail!("GitHub limits how often this network asks for its releases: try again in an hour")
        }
        Err(e) => return Err(e).with_context(|| format!("cannot reach {url}")),
    };
    let Some((release, asset)) = newest_prerelease(&releases) else { return Ok(None) };
    let m = manifest(agent, &asset.browser_download_url)?;
    Ok(Some(Available { version: m.version, installer: m.windows, page: release.html_url.clone(), prerelease: true }))
}

/// The newest version on `channel`, if newer than this program. `Ok(None)`: up to date (or
/// updates off).
pub fn check(channel: Channel) -> Result<Option<Available>> {
    let Some(url) = manifest_url() else { return Ok(None) };
    check_at(channel, env!("CARGO_PKG_VERSION"), &url, &releases_url())
}

/// [`check`] for `current`, with the stable manifest at `manifest_url` and the releases at
/// `releases_url`.
fn check_at(channel: Channel, current: &str, manifest_url: &str, releases_url: &str) -> Result<Option<Available>> {
    let agent = agent();
    let mut found = vec![latest_release(&agent, manifest_url).map(Some)];
    if channel == Channel::Canary {
        found.push(latest_prerelease(&agent, releases_url));
    }
    let mut best: Option<Available> = None;
    let mut error = None;
    for result in found {
        match result {
            Ok(Some(a)) if best.as_ref().is_none_or(|b| newer(&a.version, &b.version)) => best = Some(a),
            Ok(_) => {}
            Err(e) => error = Some(e),
        }
    }
    match (best.filter(|b| newer(&b.version, current)), error) {
        (Some(available), error) => {
            if let Some(e) = error {
                tracing::info!("update check, in part: {e:#}");
            }
            Ok(Some(available))
        }
        (None, Some(e)) => Err(e),
        (None, None) => Ok(None),
    }
}

/// Installed by the MSI: this program is the one the MSI put in its folder.
pub fn installed_by_msi() -> bool {
    let Some(dir) = msi_install_dir() else { return false };
    std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)).is_some_and(|here| same_dir(&here, &dir))
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().trim_end_matches(['\\', '/']).to_lowercase();
    norm(a) == norm(b)
}

/// `HKLM\Software\kessl\InstallDir`, written by the MSI.
fn msi_install_dir() -> Option<PathBuf> {
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    use windows::core::w;
    let mut buf = [0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"Software\kessl"),
            w!("InstallDir"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
        .ok()
        .ok()?;
    }
    let len = (size as usize / 2).saturating_sub(1);
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

/// Downloads the installer of `available` and checks it: the path of the checked file.
pub fn download(available: &Available) -> Result<PathBuf> {
    let asset = available.installer.as_ref().context("this release has no Windows installer")?;
    let dir = std::env::temp_dir().join("kessl-update");
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let path = dir.join(format!("kessl-{}-windows-x64.msi", available.version.trim_start_matches('v')));
    let partial = path.with_extension("msi.part");
    let response = agent().get(&asset.url).call().with_context(|| format!("cannot download {}", asset.url))?;
    let mut body = response.into_body().into_reader().take(MAX_SIZE + 1);
    let mut file = std::fs::File::create(&partial).with_context(|| format!("cannot write {}", partial.display()))?;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = body.read(&mut buf).context("the download was cut")?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_SIZE {
            bail!("the installer is too large");
        }
        digest.update(&buf[..n]);
        std::io::Write::write_all(&mut file, &buf[..n]).context("cannot write the installer")?;
    }
    drop(file);
    let sha = hex::encode(digest.finish());
    if !sha.eq_ignore_ascii_case(asset.sha256.trim()) {
        let _ = std::fs::remove_file(&partial);
        bail!("the downloaded installer is not the published one (SHA-256 {sha})");
    }
    verify_publisher(&partial)?;
    let _ = std::fs::remove_file(&path);
    std::fs::rename(&partial, &path).context("cannot keep the installer")?;
    tracing::info!("downloaded and checked Kessl {} ({total} bytes)", available.version);
    Ok(path)
}

/// A signed program accepts only an installer validly signed by the same publisher; an unsigned
/// one (a local build) relies on the SHA-256 alone.
fn verify_publisher(installer: &Path) -> Result<()> {
    let exe = std::env::current_exe()?;
    let Some(ours) = sign::publisher(&exe) else {
        tracing::info!("this program is not signed: the installer is checked by its SHA-256 only");
        return Ok(());
    };
    sign::verify(installer).context("the installer's signature is not valid")?;
    match sign::publisher(installer) {
        Some(theirs) if theirs == ours => Ok(()),
        Some(theirs) => bail!("the installer is signed by {theirs}, not {ours}"),
        None => bail!("the installer is not signed"),
    }
}

/// Runs the MSI with a progress window; Windows asks for administrator rights. Returns once
/// it started: it closes this launcher and starts it again when done.
pub fn install_interactive(msi: &Path) -> Result<()> {
    use windows::Win32::UI::Shell::{SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::{HSTRING, PCWSTR, w};
    let params = HSTRING::from(format!("/i \"{}\" /passive /norestart", msi.display()));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: w!("msiexec.exe"),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut info) }.context("the update did not start (administrator rights refused?)")?;
    tracing::info!("installing the update");
    Ok(())
}

/// Runs the MSI without any window (the service, as LocalSystem), detached: the MSI stops the
/// service, so this process ends before it.
pub fn install_silent(msi: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    let log = msi.with_extension("log");
    std::process::Command::new("msiexec.exe")
        .arg("/i")
        .arg(msi)
        .args(["/qn", "/norestart", "/l*", &log.to_string_lossy()])
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .context("cannot start msiexec")?;
    tracing::info!("installing the update (its log: {})", log.display());
    Ok(())
}

/// Tells the Restart Manager how to start this launcher again after an update closed it
/// (`hosting`: in the notification area, hosting).
pub fn register_restart(hosting: bool) {
    use windows::Win32::System::Recovery::{REGISTER_APPLICATION_RESTART_FLAGS, RegisterApplicationRestart};
    use windows::core::HSTRING;
    let args = HSTRING::from(if hosting { "background --host" } else { "" });
    // started again only after an update or a restart of Windows, never after a crash or hang
    let flags = REGISTER_APPLICATION_RESTART_FLAGS(1 | 2); // RESTART_NO_CRASH | RESTART_NO_HANG
    if let Err(e) = unsafe { RegisterApplicationRestart(&args, flags) } {
        tracing::debug!("cannot register for restarts: {e}");
    }
}

/// The service's updates: checks a few minutes after it starts, then twice a day, on its
/// channel, and installs a newer release by itself.
pub fn service_loop() {
    std::thread::sleep(Duration::from_secs(300));
    loop {
        if !installed_by_msi() {
            tracing::info!("not installed by the MSI: the service does not update itself");
            return;
        }
        let channel = crate::service::update_channel();
        match check(channel).and_then(|a| a.map(|a| download(&a).map(|msi| (a, msi))).transpose()) {
            Ok(Some((available, msi))) => {
                tracing::info!("updating to Kessl {} ({} channel)", available.version, channel.name());
                match install_silent(&msi) {
                    Ok(()) => return,
                    Err(e) => tracing::warn!("cannot update: {e:#}"),
                }
            }
            Ok(None) => tracing::debug!("up to date"),
            Err(e) => tracing::warn!("cannot check for updates: {e:#}"),
        }
        std::thread::sleep(CHECK_EVERY);
    }
}

/// Authenticode, through WinTrust.
mod sign {
    use anyhow::{Result, bail};
    use std::path::Path;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Security::Cryptography::{
        CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_RDN_TYPE, CERT_X500_NAME_STR, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_ENCODING_TYPE, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
        CMSG_SIGNER_INFO_PARAM, CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext,
        CertGetNameStringW, CryptMsgClose, CryptMsgGetParam, CryptQueryObject, HCERTSTORE, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    };
    use windows::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
        WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
    };
    use windows::core::{HSTRING, PCWSTR};

    /// Whether `path` carries a valid signature that chains to a trusted root.
    pub fn verify(path: &Path) -> Result<()> {
        let file = HSTRING::from(path.as_os_str());
        let mut info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(file.as_ptr()),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe { WinVerifyTrust(HWND(-1isize as *mut _), &mut action, &mut data as *mut _ as *mut _) };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe { WinVerifyTrust(HWND(-1isize as *mut _), &mut action, &mut data as *mut _ as *mut _) };
        if status != 0 {
            bail!("WinVerifyTrust: 0x{:08x}", status as u32);
        }
        Ok(())
    }

    /// The signer of `path`: its certificate's full subject (`CN=…, O=…, L=…, C=…`), if it is
    /// signed. The whole subject, not the certificate: Azure Artifact Signing renews it daily.
    pub fn publisher(path: &Path) -> Option<String> {
        let file = HSTRING::from(path.as_os_str());
        let mut store = HCERTSTORE::default();
        let mut msg = std::ptr::null_mut();
        let encoding = CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);
        unsafe {
            CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                file.as_ptr() as *const _,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                None,
                None,
                None,
                Some(&mut store),
                Some(&mut msg),
                None,
            )
            .ok()?;
        }
        let name = (|| {
            let mut size = 0u32;
            unsafe { CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut size) }.ok()?;
            let mut buf = vec![0u8; size as usize];
            unsafe { CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, Some(buf.as_mut_ptr().cast()), &mut size) }.ok()?;
            let signer = unsafe { &*(buf.as_ptr() as *const CMSG_SIGNER_INFO) };
            let wanted = CERT_INFO { Issuer: signer.Issuer, SerialNumber: signer.SerialNumber, ..Default::default() };
            let cert = unsafe {
                CertFindCertificateInStore(store, encoding, 0, CERT_FIND_SUBJECT_CERT, Some(&wanted as *const _ as *const _), None)
            };
            if cert.is_null() {
                return None;
            }
            let mut text = [0u16; 512];
            let format = CERT_X500_NAME_STR;
            let len =
                unsafe { CertGetNameStringW(cert, CERT_NAME_RDN_TYPE, 0, Some(&format as *const _ as *const _), Some(&mut text)) };
            unsafe {
                let _ = CertFreeCertificateContext(Some(cert));
            }
            (len > 1).then(|| String::from_utf16_lossy(&text[..len as usize - 1]))
        })();
        unsafe {
            let _ = CryptMsgClose(Some(msg));
            let _ = CertCloseStore(Some(store), 0);
        }
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(newer("0.2.0", "0.1.9"));
        assert!(newer("v1.0.0", "0.9.12"));
        assert!(newer("0.1.10", "0.1.9"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.0.9", "0.1.0"));
        assert!(!newer("garbage", "0.1.0"));
        assert!(newer("0.2", "0.1.5"));
        // pre-releases: after the previous release, before their own
        assert!(newer("0.3.0-canary.1", "0.2.0"));
        assert!(newer("0.3.0-canary.2", "0.3.0-canary.1"));
        assert!(newer("0.3.0-canary.10", "0.3.0-canary.9"));
        assert!(newer("0.3.0", "0.3.0-canary.2"));
        assert!(!newer("0.3.0-canary.2", "0.3.0"));
        assert!(!newer("0.2.1-canary.1", "0.3.0-canary.1"));
        assert!(!newer("0.3.0+abc", "0.3.0"));
    }

    fn release(tag: &str, prerelease: bool, draft: bool, manifest: bool) -> Release {
        let assets = manifest.then(|| ReleaseAsset { name: "latest.json".into(), browser_download_url: format!("https://x/{tag}/latest.json") });
        Release { tag_name: tag.into(), draft, prerelease, html_url: format!("https://x/{tag}"), assets: assets.into_iter().collect() }
    }

    #[test]
    fn newest_prerelease_of_a_list() {
        let list = vec![
            release("v0.3.0-canary.10", true, true, true), // a draft
            release("v0.2.1", false, false, true),         // a release
            release("v0.3.0-canary.9", true, false, true),
            release("v0.3.0-canary.11", true, false, false), // no manifest (still uploading)
            release("v0.3.0-canary.2", true, false, true),
            release("nightly", true, false, true),
        ];
        let (r, a) = newest_prerelease(&list).unwrap();
        assert_eq!(r.tag_name, "v0.3.0-canary.9");
        assert_eq!(a.browser_download_url, "https://x/v0.3.0-canary.9/latest.json");
        assert!(newest_prerelease(&list[1..2]).is_none());
        // the API's own format
        let api: Vec<Release> = serde_json::from_str(
            r#"[{"tag_name":"v0.3.0-canary.1","draft":false,"prerelease":true,"html_url":"https://github.com/atalier/kessl/releases/tag/v0.3.0-canary.1","body":"…","assets":[{"name":"latest.json","browser_download_url":"https://github.com/atalier/kessl/releases/download/v0.3.0-canary.1/latest.json","size":1}]}]"#,
        )
        .unwrap();
        assert_eq!(newest_prerelease(&api).unwrap().0.tag_name, "v0.3.0-canary.1");
    }

    #[test]
    fn manifest() {
        let m: Manifest = serde_json::from_str(
            r#"{"version":"0.2.0","windows":{"url":"https://x/kessl.msi","sha256":"ab"},"linux":{"x":1}}"#,
        )
        .unwrap();
        assert_eq!(m.version, "0.2.0");
        assert_eq!(m.windows.unwrap().sha256, "ab");
    }

    /// Serves `files` (path → body; any other path: 404) over HTTP on loopback, until dropped
    /// with the test: its address.
    fn serve(files: Vec<(&'static str, String)>) -> String {
        use std::io::{BufRead, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut request = String::new();
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let _ = reader.read_line(&mut request);
                // the rest of the request's head
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let path = request.split(' ').nth(1).unwrap_or("").to_string();
                let (status, body) = match files.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => ("200 OK", body.clone()),
                    None => ("404 Not Found", String::new()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        addr
    }

    #[test]
    fn checks_on_each_channel() {
        let manifest = |v: &str| format!(r#"{{"version":"{v}","windows":{{"url":"https://x/{v}.msi","sha256":"ab"}}}}"#);
        let pre = |addr: &str| {
            format!(
                r#"[{{"tag_name":"v0.3.0-canary.2","prerelease":true,"draft":false,"html_url":"https://x/canary.2","assets":[{{"name":"latest.json","browser_download_url":"{addr}/canary.2.json"}}]}},
                   {{"tag_name":"v0.2.1","prerelease":false,"draft":false,"html_url":"https://x/0.2.1","assets":[]}}]"#
            )
        };
        // the address is known once serving: a first server gives it, a second serves the list
        let files = serve(vec![("/latest.json", manifest("0.2.1")), ("/canary.2.json", manifest("0.3.0-canary.2"))]);
        let releases = serve(vec![("/releases", pre(&files))]);
        let (stable, list) = (format!("{files}/latest.json"), format!("{releases}/releases"));

        // Stable: the release only
        let a = check_at(Channel::Stable, "0.2.0", &stable, &list).unwrap().unwrap();
        assert_eq!((a.version.as_str(), a.prerelease, a.page.as_str()), ("0.2.1", false, DOWNLOAD_PAGE));
        assert!(check_at(Channel::Stable, "0.2.1", &stable, &list).unwrap().is_none());
        assert!(check_at(Channel::Stable, "0.3.0-canary.1", &stable, &list).unwrap().is_none());
        // Canary: the newer of the two
        let a = check_at(Channel::Canary, "0.2.0", &stable, &list).unwrap().unwrap();
        assert_eq!((a.version.as_str(), a.prerelease, a.page.as_str()), ("0.3.0-canary.2", true, "https://x/canary.2"));
        assert_eq!(a.installer.as_ref().unwrap().url, "https://x/0.3.0-canary.2.msi");
        assert_eq!(a.label(), "0.3.0-canary.2 (pre-release)");
        assert!(check_at(Channel::Canary, "0.3.0-canary.2", &stable, &list).unwrap().is_none());
        // the list unreachable: the release still comes, and nothing found is an error
        let gone = format!("{releases}/gone");
        assert_eq!(check_at(Channel::Canary, "0.2.0", &stable, &gone).unwrap().unwrap().version, "0.2.1");
        assert!(check_at(Channel::Canary, "0.2.1", &stable, &gone).is_err());
    }

    /// `KESSL_TEST_INSTALLER_URL` and `KESSL_TEST_INSTALLER_SHA256`: a served installer.
    #[test]
    #[ignore]
    fn download_checks_the_hash() {
        let url = std::env::var("KESSL_TEST_INSTALLER_URL").unwrap();
        let sha256 = std::env::var("KESSL_TEST_INSTALLER_SHA256").unwrap();
        let good = Available {
            version: "9.9.9".into(),
            installer: Some(Asset { url: url.clone(), sha256 }),
            page: DOWNLOAD_PAGE.into(),
            prerelease: false,
        };
        let path = download(&good).unwrap();
        assert!(path.ends_with("kessl-9.9.9-windows-x64.msi") && path.exists());
        let bad = Available { installer: Some(Asset { url, sha256: "00".repeat(32) }), ..good };
        assert!(format!("{:#}", download(&bad).unwrap_err()).contains("not the published one"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unsigned_test_binary_has_no_publisher() {
        assert_eq!(sign::publisher(&std::env::current_exe().unwrap()), None);
        // a program with an embedded Microsoft signature (system files use catalogs instead)
        let dotnet = PathBuf::from(std::env::var("ProgramFiles").unwrap()).join("dotnet").join("dotnet.exe");
        if dotnet.exists() {
            let name = sign::publisher(&dotnet).expect("dotnet.exe is signed");
            assert!(name.contains("CN=.NET") && name.contains("O=Microsoft Corporation"), "{name}");
            sign::verify(&dotnet).unwrap();
        }
        assert!(sign::verify(&std::env::current_exe().unwrap()).is_err());
    }
}
