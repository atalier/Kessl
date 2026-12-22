//! The gamepad driver (ViGEmBus, <https://github.com/nefarius/ViGEmBus>): the MSI brings its
//! official setup, and this runs it. Windows installs one MSI at a time and that setup is one
//! too, so it never runs inside Kessl's own install or removal: only after.
//!
//! Other programs use the same driver: removing Kessl leaves it, unless the user says otherwise.

use crate::service::run_as_admin;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS};
use windows::Win32::System::Registry::*;
use windows::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

/// Where the MSI puts the setup, next to kessl.exe (packaging/windows/kessl.wxs).
const SETUP: &str = r"drivers\ViGEmBus-setup.exe";
/// Where to get it by hand.
pub const DOWNLOAD: &str = "https://github.com/nefarius/ViGEmBus/releases";
/// How long the removal waits for Kessl's own to end.
const REMOVAL_TIME: Duration = Duration::from_secs(600);

/// The folder of the copy that removes the driver, in the user's temporary files.
const COPY: &str = "kessl-driver-removal-";

const REBOOT_STARTED: u32 = 1641;
const REBOOT_REQUIRED: u32 = 3010;
const ANOTHER_INSTALL_RUNNING: u32 = 1618;

/// The driver's setup, when this Kessl came with it (not the zip).
pub fn setup() -> Option<PathBuf> {
    let setup = std::env::current_exe().ok()?.parent()?.join(SETUP);
    setup.is_file().then_some(setup)
}

/// Installs the driver (Windows asks for an administrator) and waits for it. Whether Windows
/// has to restart first.
pub fn install() -> Result<bool> {
    let setup = setup().context("this Kessl came without the driver's setup")?;
    tracing::info!("installing the gamepad driver");
    match run_as_admin(&setup, "/exenoui /qn /norestart")? {
        0 => Ok(false),
        REBOOT_REQUIRED | REBOOT_STARTED => Ok(true),
        ANOTHER_INSTALL_RUNNING => bail!("another installation is running: try again once it is over"),
        code => bail!("the driver's setup failed (code {code})"),
    }
}

/// `kessl driver install`, from the last page of Kessl's installer.
pub fn install_with_dialogs() -> Result<()> {
    if kessl_host::gamepads_available() {
        return Ok(());
    }
    match install() {
        Ok(false) => tracing::info!("gamepad driver installed"),
        Ok(true) => message("Restart Windows to finish installing the gamepad driver.", MB_ICONINFORMATION),
        Err(e) => {
            tracing::warn!("gamepad driver: {e:#}");
            let text = format!(
                "The gamepad driver was not installed: {e:#}.\n\nKessl works without it, except for your guests' gamepads. \
                 You can install it later, in Kessl's Local network tab."
            );
            message(&text, MB_ICONWARNING);
        }
    }
    Ok(())
}

/// `kessl driver offer-removal`, while Kessl is being removed: asks whether the driver goes too.
/// If so, a copy of this program does it once Kessl is gone.
pub fn offer_removal() -> Result<()> {
    if product_code().is_none() {
        return Ok(());
    }
    let answer = unsafe {
        MessageBoxW(
            None,
            w!(
                "Do you also want to remove the gamepad driver (ViGEmBus)?\n\n\
                 Warning: other programs may use it, such as Sunshine, DS4Windows or other game streaming and \
                 controller software. Their virtual controllers would stop working.\n\n\
                 If you are not sure, choose No: the driver stays, and you can remove it later in Windows' \
                 installed apps (\"ViGEm Bus Driver\")."
            ),
            w!("Removing Kessl"),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };
    if answer != IDYES {
        tracing::info!("the gamepad driver stays");
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let dir = std::env::temp_dir().join(format!("{COPY}{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let copy = dir.join("kessl.exe");
    std::fs::copy(&exe, &copy).context("cannot prepare the driver's removal")?;
    std::process::Command::new(&copy)
        .args(["driver", "remove", "--after"])
        .arg(&exe)
        .current_dir(&dir)
        .spawn()
        .context("cannot start the driver's removal")?;
    Ok(())
}

/// `kessl driver remove --after <kessl.exe>`: removes the driver once Kessl is gone. Does nothing
/// if Kessl stays (its removal was cancelled).
pub fn remove(after: &Path) -> Result<()> {
    let done = remove_after(after);
    delete_copy();
    done
}

/// Deletes the copy [`offer_removal`] made, which is this program: a moment after it ends.
fn delete_copy() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(dir) = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf)) else { return };
    if !dir.file_name().is_some_and(|name| name.to_string_lossy().starts_with(COPY)) {
        return;
    }
    let _ = std::process::Command::new("cmd.exe")
        .raw_arg(format!("/d /c \"ping -n 3 127.0.0.1 >nul & rd /s /q \"{}\"\"", dir.display()))
        .current_dir(std::env::temp_dir())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

fn remove_after(after: &Path) -> Result<()> {
    let deadline = Instant::now() + REMOVAL_TIME;
    while after.exists() || installing() {
        if Instant::now() >= deadline || (after.exists() && !installing()) {
            tracing::info!("Kessl was not removed: the gamepad driver stays");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let Some(code) = product_code() else { return Ok(()) };
    let msiexec = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into())).join(r"System32\msiexec.exe");
    let result = run_as_admin(&msiexec, &format!("/x {code} /qb /norestart"));
    match result {
        Ok(0) => tracing::info!("gamepad driver removed"),
        Ok(REBOOT_REQUIRED | REBOOT_STARTED) => message("Restart Windows to finish removing the gamepad driver.", MB_ICONINFORMATION),
        other => {
            let why = other.map_or_else(|e| format!("{e:#}"), |code| format!("code {code}"));
            tracing::warn!("gamepad driver not removed: {why}");
            message(
                &format!("The gamepad driver was not removed ({why}). You can do it in Windows' installed apps: \"ViGEm Bus Driver\"."),
                MB_ICONWARNING,
            );
        }
    }
    Ok(())
}

fn message(text: &str, icon: MESSAGEBOX_STYLE) {
    unsafe { MessageBoxW(None, &HSTRING::from(text), w!("Kessl"), MB_OK | icon | MB_TOPMOST | MB_SETFOREGROUND) };
}

/// Whether Windows Installer is installing or removing something.
fn installing() -> bool {
    match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, w!(r"Global\_MSIExecute")) } {
        Ok(mutex) => {
            let _ = unsafe { CloseHandle(mutex) };
            true
        }
        // there, but not for us
        Err(e) => e.code() == windows::Win32::Foundation::ERROR_ACCESS_DENIED.to_hresult(),
    }
}

/// The installed driver, for `msiexec /x`: each version and architecture has its own code.
fn product_code() -> Option<String> {
    const UNINSTALL: PCWSTR = w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
    [KEY_WOW64_64KEY, KEY_WOW64_32KEY].into_iter().find_map(|view| unsafe {
        let mut key = HKEY::default();
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, UNINSTALL, None, KEY_READ | view, &mut key).ok().ok()?;
        let mut found = None;
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            if RegEnumKeyExW(key, index, Some(PWSTR(name.as_mut_ptr())), &mut len, None, None, None, None) != ERROR_SUCCESS {
                break;
            }
            let product = String::from_utf16_lossy(&name[..len as usize]);
            let value = |value| text(key, &product, value).unwrap_or_default();
            if is_driver(&product, &value(w!("DisplayName")), &value(w!("Publisher"))) {
                found = Some(product);
                break;
            }
        }
        let _ = RegCloseKey(key);
        found
    })
}

/// Whether this entry of the installed apps is the driver's MSI. Its older versions were named
/// "Nefarius Virtual Gamepad Emulation Bus Driver".
fn is_driver(product: &str, name: &str, publisher: &str) -> bool {
    let guid = product.len() == 38
        && product.starts_with('{')
        && product.ends_with('}')
        && product[1..37].bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    guid && publisher.starts_with("Nefarius")
        && (name.starts_with("ViGEm Bus Driver") || name.starts_with("Nefarius Virtual Gamepad Emulation Bus"))
}

fn text(key: HKEY, subkey: &str, value: PCWSTR) -> Option<String> {
    let mut buf = [0u16; 512];
    let mut size = size_of_val(&buf) as u32;
    let read = unsafe {
        RegGetValueW(key, &HSTRING::from(subkey), value, RRF_RT_REG_SZ, None, Some(buf.as_mut_ptr().cast()), Some(&mut size))
    };
    (read == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&buf[..(size as usize / 2).saturating_sub(1)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_driver_is_removed() {
        let guid = "{966606F3-2745-49E9-BF15-5C3EAA4E9077}";
        let by = "Nefarius Software Solutions e.U.";
        assert!(is_driver(guid, "ViGEm Bus Driver", by));
        assert!(is_driver(guid, "Nefarius Virtual Gamepad Emulation Bus Driver", by));
        assert!(!is_driver(guid, "HidHide", by), "another driver of the same publisher");
        assert!(!is_driver(guid, "ViGEm Bus Driver", "Someone"));
        // it ends up on an administrator's command line
        assert!(!is_driver("ViGEm Bus Driver 1.22.0", "ViGEm Bus Driver", by));
        assert!(!is_driver("{966606F3-2745-49E9-BF15-5C3EAA4E9077 /q }", "ViGEm Bus Driver", by));
    }
}
