//! Windows integration, for the Windows user (no administrator rights):
//! * the `kessl://` link scheme, so a link clicked in a browser, a chat or an email opens
//!   kessl, which connects to it;
//! * starting when the user signs in (`kessl.exe background` from the Run key: the launcher,
//!   in the notification area, hosting if "Host when Kessl starts" is on, so the computer can
//!   be reached unattended).

use anyhow::{Result, bail};
use windows::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
};
use windows::core::{HSTRING, PCWSTR};

/// What a link starts with.
pub const PREFIX: &str = "kessl://";

const KEY: &str = r"Software\Classes\kessl";

/// Registers this program for `kessl://` links, if another (or nothing) is registered.
pub fn register() {
    // isolated test setups leave the real registration alone
    if std::env::var_os("KESSL_CONFIG_DIR").is_some() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let command = format!("\"{}\" \"%1\"", exe.display());
    let open = format!(r"{KEY}\shell\open\command");
    if read(&open, "").as_deref() == Some(command.as_str()) {
        return;
    }
    let icon = format!("\"{}\",0", exe.display());
    let written = write(KEY, "", "URL:Kessl link")
        && write(KEY, "URL Protocol", "")
        && write(&format!(r"{KEY}\DefaultIcon"), "", &icon)
        && write(&open, "", &command);
    if written {
        tracing::info!("kessl:// links open {}", exe.display());
    } else {
        tracing::warn!("cannot register kessl:// links");
    }
}

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "kessl";

/// Shares this computer when the user signs in.
pub fn autostart() -> bool {
    read(RUN, RUN_VALUE).is_some()
}

pub fn set_autostart(on: bool) -> Result<()> {
    if !on {
        let removed = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, &HSTRING::from(RUN), &HSTRING::from(RUN_VALUE)) };
        if removed.is_err() && autostart() {
            bail!("cannot stop sharing at sign-in ({removed:?})");
        }
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    // the launcher in the notification area, sharing (src/launcher.rs)
    if !write(RUN, RUN_VALUE, &format!("\"{}\" background", exe.display())) {
        bail!("cannot share at sign-in: the registry refused");
    }
    tracing::info!("this computer is shared when the user signs in");
    Ok(())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn write(key: &str, name: &str, value: &str) -> bool {
    let data = wide(value);
    let bytes = unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), data.len() * 2) };
    let name = (!name.is_empty()).then(|| HSTRING::from(name));
    let name_ptr = name.as_ref().map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr()));
    unsafe {
        RegSetKeyValueW(HKEY_CURRENT_USER, &HSTRING::from(key), name_ptr, REG_SZ.0, Some(bytes.as_ptr().cast()), bytes.len() as u32)
            .is_ok()
    }
}

fn read(key: &str, name: &str) -> Option<String> {
    let name = (!name.is_empty()).then(|| HSTRING::from(name));
    let name_ptr = name.as_ref().map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr()));
    let mut buf = [0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            &HSTRING::from(key),
            name_ptr,
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
        .ok()
        .ok()?;
    }
    let len = (size as usize / 2).saturating_sub(1);
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Registry::RegDeleteKeyW;

    #[test]
    fn registry_values() {
        let key = r"Software\kessl-test-protocol";
        assert!(write(key, "", "default value"));
        assert!(write(key, "named", "C:\\Program Files\\kessl\\kessl.exe \"%1\""));
        assert_eq!(read(key, "").as_deref(), Some("default value"));
        assert_eq!(read(key, "named").as_deref(), Some("C:\\Program Files\\kessl\\kessl.exe \"%1\""));
        assert_eq!(read(key, "missing"), None);
        unsafe {
            let _ = RegDeleteKeyValueW(HKEY_CURRENT_USER, &HSTRING::from(key), &HSTRING::from("named"));
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, &HSTRING::from(key));
        }
        assert_eq!(read(key, ""), None);
    }
}
