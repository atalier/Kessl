//! Updates, from the releases of github.com/atalier/kessl.
//!
//! Each release publishes `latest.json` ([`Manifest`]): its version, and for each platform the
//! installer's URL and SHA-256. `releases/latest/download/latest.json` always serves the newest
//! one (a plain HTTPS download: no API rate limit).
//!
//! * The launcher checks at start and twice a day. Installed by the MSI, it offers **Update**:
//!   it downloads the MSI, checks it, and runs it (Windows asks for administrator rights).
//!   The Restart Manager then closes the running launcher and starts it again (it registers
//!   for that: [`register_restart`]). Otherwise (the zip), it offers the download page.
//! * The kessl service checks the same way and installs updates by itself, silently
//!   ([`service_loop`]): a computer reached unattended stays up to date.
//!
//! An installer is used only if its SHA-256 is the manifest's and, when this program is
//! signed (Authenticode), if it is valid and signed by the same publisher.
//! `KESSL_UPDATE_URL` replaces the manifest's URL (tests); `off` turns updates off.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MANIFEST_URL: &str = "https://github.com/atalier/kessl/releases/latest/download/latest.json";
/// Where a user of the zip downloads the new version.
pub const DOWNLOAD_PAGE: &str = "https://github.com/atalier/kessl/releases/latest";
/// How often running apps look for an update.
pub const CHECK_EVERY: Duration = Duration::from_secs(12 * 3600);
/// The largest installer accepted.
const MAX_SIZE: u64 = 512 * 1024 * 1024;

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
}

fn manifest_url() -> Option<String> {
    match std::env::var("KESSL_UPDATE_URL") {
        Ok(url) if url == "off" => None,
        Ok(url) if !url.is_empty() => Some(url),
        _ => Some(MANIFEST_URL.to_string()),
    }
}

/// `1.2.3` → (1, 2, 3); anything after a `-` or `+` is ignored.
fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    Some((parts.next()??, parts.next().flatten().unwrap_or(0), parts.next().flatten().unwrap_or(0)))
}

/// Whether `candidate` is newer than `current`.
pub fn newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(a), Some(b)) => a > b,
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

/// The newest release, if newer than this program. `Ok(None)`: up to date (or updates off).
pub fn check() -> Result<Option<Available>> {
    let Some(url) = manifest_url() else { return Ok(None) };
    let manifest: Manifest = agent()
        .get(&url)
        .call()
        .with_context(|| format!("cannot reach {url}"))?
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_json()
        .context("the update manifest is not valid")?;
    if !newer(&manifest.version, env!("CARGO_PKG_VERSION")) {
        return Ok(None);
    }
    Ok(Some(Available { version: manifest.version, installer: manifest.windows }))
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
/// (`background`: in the notification area, sharing).
pub fn register_restart(background: bool) {
    use windows::Win32::System::Recovery::{REGISTER_APPLICATION_RESTART_FLAGS, RegisterApplicationRestart};
    use windows::core::HSTRING;
    let args = HSTRING::from(if background { "background" } else { "" });
    // started again only after an update or a restart of Windows, never after a crash or hang
    let flags = REGISTER_APPLICATION_RESTART_FLAGS(1 | 2); // RESTART_NO_CRASH | RESTART_NO_HANG
    if let Err(e) = unsafe { RegisterApplicationRestart(&args, flags) } {
        tracing::debug!("cannot register for restarts: {e}");
    }
}

/// The service's updates: checks a few minutes after it starts, then twice a day, and installs
/// a newer release by itself.
pub fn service_loop() {
    std::thread::sleep(Duration::from_secs(300));
    loop {
        if !installed_by_msi() {
            tracing::info!("not installed by the MSI: the service does not update itself");
            return;
        }
        match check().and_then(|a| a.map(|a| download(&a).map(|msi| (a, msi))).transpose()) {
            Ok(Some((available, msi))) => {
                tracing::info!("updating to Kessl {}", available.version);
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

    /// `KESSL_TEST_INSTALLER_URL` and `KESSL_TEST_INSTALLER_SHA256`: a served installer.
    #[test]
    #[ignore]
    fn download_checks_the_hash() {
        let url = std::env::var("KESSL_TEST_INSTALLER_URL").unwrap();
        let sha256 = std::env::var("KESSL_TEST_INSTALLER_SHA256").unwrap();
        let good = Available { version: "9.9.9".into(), installer: Some(Asset { url: url.clone(), sha256 }) };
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
