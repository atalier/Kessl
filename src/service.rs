//! The kessl service: shares this computer from Windows startup, as LocalSystem, so guests
//! also reach the sign-in screen, UAC prompts and Ctrl+Alt+Del, which a host running as the
//! user cannot (Windows keeps them out of a user's reach).
//!
//! A service runs in session 0, which has no screen. So the service (`kessl service run`,
//! started by the service manager) starts the host (`kessl service agent`) as LocalSystem in
//! the session at the computer's console, and starts it again in the new one when that changes
//! (a user signs out, Remote Desktop takes the console) or when it ends. The host follows the
//! desktop receiving input (the user's, or the secure one of the sign-in screen and UAC).
//! Ctrl+Alt+Del only a service may send: the host signals an event the service waits on.
//!
//! Files are never touched as LocalSystem: the host relays a guest's file transfer to a
//! process it starts as the user signed in at the screen (`kessl service files`), and has
//! none to offer at the sign-in screen. The user at the screen asks the host for its state, and
//! for one-time codes, on a local pipe (`\\.\pipe\kessl-service`).
//!
//! `kessl service install` (administrator) copies the program to `%ProgramFiles%\kessl`
//! (a LocalSystem service must not run a program its users can replace), and gives the service
//! the host identity and server account of the user installing it: the computer stays the same
//! one in the account (and its link the same, if they accept it). They are kept in
//! `%ProgramFiles%\kessl\service`, which only administrators and LocalSystem can read.

use crate::store::{Account, Store};
use anyhow::{Context, Result, anyhow, bail};
use kessl_net::identity::HostIdentity;
use kessl_net::rendezvous::HostLink;
use kessl_proto::link::ShareLink;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Services::*;
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject};
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

/// The service's name, for the service manager (`sc query kessl`).
pub const NAME: &str = "kessl";
const DISPLAY_NAME: &str = "Kessl";
const DESCRIPTION: &str = "Shares this computer with Kessl from Windows startup: guests can also use the sign-in \
                           screen, UAC prompts and Ctrl+Alt+Del.";
const FIREWALL_RULE: &str = "Kessl service";
/// The service's settings, in [`data_dir`].
const CONFIG: &str = "service.json";

/// Handles the service passes to the host it starts (inherited), by number.
const AGENT_STOP_ENV: &str = "KESSL_AGENT_STOP";
const SERVICE_PROCESS_ENV: &str = "KESSL_SERVICE_PROCESS";
/// kynput signals the event in this variable on Ctrl+Alt+Del (see kessl-host's input).
const SAS_ENV: &str = "KYBER_SAS_EVENT";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    /// The server account to share through: its token encrypted for the computer.
    pub account: Option<Account>,
    /// Ignore guests' keyboard, mouse and clipboard.
    pub view_only: bool,
    /// Lets people connect with the link: anyone who has it controls the computer, at the sign-in screen
    /// too. Missing (older versions, which always accepted it): off.
    pub share_link: bool,
    /// Shows this computer to the others on its networks, code or not. Missing: off.
    pub visible: bool,
    /// The install allowed services to send Ctrl+Alt+Del (a Windows policy): the uninstall
    /// puts it back.
    pub sas_policy_set: bool,
    /// The releases it updates this computer to: the installing user's, or `service channel`.
    /// Missing (older versions): stable.
    pub update_channel: crate::update::Channel,
}

impl ServiceConfig {
    fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(CONFIG)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn save(&self, dir: &Path) -> Result<()> {
        std::fs::write(dir.join(CONFIG), serde_json::to_vec_pretty(self)?).context("cannot save the service settings")
    }
}

/// `%ProgramFiles%\kessl`: where the service's program is.
pub fn install_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
        .join("kessl")
}

/// The channel the service updates this computer from ([`crate::update::service_loop`]).
pub fn update_channel() -> crate::update::Channel {
    ServiceConfig::load(&data_dir()).update_channel
}

/// [`update_channel`], failing when the settings cannot be read (not an administrator).
pub fn read_update_channel() -> Result<crate::update::Channel> {
    let path = data_dir().join(CONFIG);
    let bytes = std::fs::read(&path).with_context(|| format!("cannot read {} (administrators only)", path.display()))?;
    Ok(serde_json::from_slice::<ServiceConfig>(&bytes).context("the service settings are not valid")?.update_channel)
}

/// Sets the channel the service updates this computer from (administrator): taken at its next
/// check.
pub fn set_update_channel(channel: crate::update::Channel) -> Result<()> {
    need_admin()?;
    if state() == State::NotInstalled {
        bail!("the Kessl service is not installed");
    }
    let dir = data_dir();
    let mut config = ServiceConfig::load(&dir);
    config.update_channel = channel;
    config.save(&dir)?;
    tracing::info!("the service now updates from the {} channel", channel.name());
    Ok(())
}

/// The service's identity, settings and logs: next to its program, readable by administrators
/// and LocalSystem only.
pub fn data_dir() -> PathBuf {
    install_dir().join("service")
}

/// The log of the service (`agent`: of the host it starts), keeping the previous one.
pub fn log_file(agent: bool) -> PathBuf {
    let name = if agent { "agent" } else { "service" };
    let dir = data_dir();
    let path = dir.join(format!("{name}.log"));
    let _ = std::fs::rename(&path, dir.join(format!("{name}.old.log")));
    path
}

// ---------------------------------------------------------------------------------------------
// The service manager

/// A service manager handle, closed when dropped.
struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> Result<Sc> {
    Ok(Sc(unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }.context("cannot open the service manager")?))
}

fn open(manager: &Sc, access: u32) -> windows::core::Result<Sc> {
    unsafe { OpenServiceW(manager.0, &HSTRING::from(NAME), access) }.map(Sc)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum State {
    NotInstalled,
    Stopped,
    Starting,
    Running,
    Stopping,
}

/// The service's state (any user may ask).
pub fn state() -> State {
    let Ok(manager) = manager(SC_MANAGER_CONNECT) else { return State::NotInstalled };
    let Ok(service) = open(&manager, SERVICE_QUERY_STATUS) else { return State::NotInstalled };
    let mut status = SERVICE_STATUS::default();
    if unsafe { QueryServiceStatus(service.0, &mut status) }.is_err() {
        return State::NotInstalled;
    }
    match status.dwCurrentState {
        SERVICE_RUNNING => State::Running,
        SERVICE_START_PENDING => State::Starting,
        SERVICE_STOP_PENDING => State::Stopping,
        _ => State::Stopped,
    }
}

/// Stops the service and waits (up to 20 s) until it has.
fn stop(service: &Sc) -> Result<()> {
    let mut status = SERVICE_STATUS::default();
    if let Err(e) = unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) }
        && e.code() != windows::Win32::Foundation::ERROR_SERVICE_NOT_ACTIVE.to_hresult()
    {
        return Err(e).context("cannot stop the service");
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if unsafe { QueryServiceStatus(service.0, &mut status) }.is_ok() && status.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    bail!("the service does not stop")
}

fn is_admin() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin() }.as_bool()
}

fn need_admin() -> Result<()> {
    if !is_admin() {
        bail!("this needs administrator rights: run it from an administrator terminal (or from the launcher)");
    }
    Ok(())
}

/// Installs (or updates) the service and starts it. `from`: the host identity and settings of
/// the user installing it (their `%APPDATA%\kessl`).
pub fn install(from: &Path, view_only: bool, no_server: bool, share_link: bool) -> Result<()> {
    need_admin()?;
    // the account, before anything changes: a service nobody can reach is not worth installing
    let store = Store::load_from(from);
    let account = if no_server {
        None
    } else {
        match store.account {
            Some(acc) => match acc.for_machine() {
                Some(machine) => Some(machine),
                None => {
                    tracing::warn!("cannot read the account of {} (signed in as another Windows user?)", acc.server);
                    None
                }
            },
            None => None,
        }
    };
    if account.is_none() && !share_link {
        bail!(
            "nobody could connect to the service: sign in to a Kessl server first (kessl-cli login), or let people \
             connect with a link (--share-link)"
        );
    }
    let manager = manager(SC_MANAGER_ALL_ACCESS)?;
    // an older version may be running from the files about to be replaced
    if let Ok(service) = open(&manager, SERVICE_ALL_ACCESS) {
        stop(&service)?;
    }

    // the program, where only administrators can change it
    let exe = std::env::current_exe()?;
    let dir = install_dir();
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let installed_exe = dir.join("kessl.exe");
    if !same_file(&exe, &installed_exe) {
        std::fs::copy(&exe, &installed_exe)
            .with_context(|| format!("cannot copy the program to {} (is it running?)", installed_exe.display()))?;
        let cli = exe.with_file_name("kessl-cli.exe");
        if cli.exists()
            && let Err(e) = std::fs::copy(&cli, dir.join("kessl-cli.exe"))
        {
            tracing::warn!("cannot copy kessl-cli.exe: {e}");
        }
        tracing::info!("copied the program to {}", dir.display());
    }

    // its private folder: the identity and settings of the installing user
    let data = data_dir();
    std::fs::create_dir_all(&data).with_context(|| format!("cannot create {}", data.display()))?;
    restrict_to_admins(&data)?;
    HostIdentity::load_or_create(from, false).context("cannot read your host identity")?;
    for file in ["host-cert.der", "host-key.der", "host-token.txt"] {
        std::fs::copy(from.join(file), data.join(file)).with_context(|| format!("cannot copy {file} to the service"))?;
    }
    let previous = ServiceConfig::load(&data);
    match &account {
        Some(acc) => tracing::info!("the service shares through {} as {}", acc.server, acc.email),
        None => tracing::info!("not shared through a Kessl server: the service accepts its link only"),
    }
    if share_link {
        tracing::warn!("the service accepts the share link: anyone holding it can control this computer");
    }
    let mut config = ServiceConfig {
        view_only,
        share_link,
        sas_policy_set: previous.sas_policy_set,
        account,
        update_channel: store.update_channel,
        visible: previous.visible || store.visible_on_network,
    };
    if !config.sas_policy_set {
        config.sas_policy_set = allow_service_sas();
    }
    config.save(&data)?;

    // the service
    let command = HSTRING::from(format!("\"{}\" service run", installed_exe.display()));
    let service = match open(&manager, SERVICE_ALL_ACCESS) {
        Ok(service) => {
            unsafe {
                ChangeServiceConfigW(
                    service.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    &command,
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(), // LocalSystem
                    PCWSTR::null(),
                    &HSTRING::from(DISPLAY_NAME),
                )
            }
            .context("cannot update the service")?;
            service
        }
        Err(_) => Sc(unsafe {
            CreateServiceW(
                manager.0,
                &HSTRING::from(NAME),
                &HSTRING::from(DISPLAY_NAME),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                &command,
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(), // LocalSystem
                PCWSTR::null(),
            )
        }
        .context("cannot create the service")?),
    };
    let mut description = wide(DESCRIPTION);
    let description = SERVICE_DESCRIPTIONW { lpDescription: PWSTR(description.as_mut_ptr()) };
    let _ = unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, Some(&description as *const _ as _)) };
    // started again if it crashes: 5 s, 10 s, then every 30 s (the count resets after a day)
    let mut actions = [
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5_000 },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 10_000 },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 30_000 },
    ];
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 24 * 3600,
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
        ..Default::default()
    };
    let _ = unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, Some(&failure as *const _ as _)) };

    // LocalSystem gets no firewall prompt: allow it
    firewall_rule(Some(&installed_exe));

    unsafe { StartServiceW(service.0, None) }.context("the service does not start")?;
    tracing::info!("service installed and started");

    // the user's own sharing at sign-in would compete for the port and the account
    if crate::protocol::autostart() {
        match crate::protocol::set_autostart(false) {
            Ok(()) => tracing::info!("sharing at sign-in turned off: the service shares this computer"),
            Err(e) => tracing::warn!("{e:#}"),
        }
    }
    Ok(())
}

/// Starts the service if it is installed (the installer, once it replaced the program: it
/// stops the service first). Nothing to do otherwise.
pub fn start_if_installed() -> Result<()> {
    need_admin()?;
    let manager = manager(SC_MANAGER_CONNECT)?;
    match open(&manager, SERVICE_START) {
        Ok(service) => match unsafe { StartServiceW(service.0, None) } {
            Ok(()) => {
                tracing::info!("service started");
                Ok(())
            }
            Err(e) if e.code() == windows::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => Ok(()),
            Err(e) => Err(e).context("the service does not start"),
        },
        Err(e) if e.code() == windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Ok(()),
        Err(e) => Err(e).context("cannot open the service"),
    }
}

/// Stops and removes the service, and its private folder.
pub fn uninstall() -> Result<()> {
    need_admin()?;
    let manager = manager(SC_MANAGER_ALL_ACCESS)?;
    let service = match open(&manager, SERVICE_ALL_ACCESS) {
        Ok(service) => service,
        Err(e) if e.code() == windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => {
            bail!("the Kessl service is not installed")
        }
        Err(e) => return Err(e).context("cannot open the service"),
    };
    stop(&service)?;
    unsafe { DeleteService(service.0) }.context("cannot remove the service")?;
    drop(service);
    firewall_rule(None);
    let data = data_dir();
    if ServiceConfig::load(&data).sas_policy_set {
        restore_service_sas();
    }
    if let Err(e) = std::fs::remove_dir_all(&data)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!("cannot remove {}: {e}", data.display());
    }
    // the program stays in %ProgramFiles%\kessl: it may be the one running this
    tracing::info!("service removed");
    Ok(())
}

/// The link of the service's host, if it accepts it (administrators: the identity is theirs to
/// read).
pub fn status_link() -> Result<Option<ShareLink>> {
    let data = data_dir();
    if !data.join("host-cert.der").exists() {
        bail!("cannot read the service's identity (administrators only)");
    }
    if !ServiceConfig::load(&data).share_link {
        return Ok(None);
    }
    link(&data).map(Some)
}

/// The share link of the host identity in `dir`, on this computer's network.
pub fn link(dir: &Path) -> Result<ShareLink> {
    let identity = HostIdentity::load_or_create(dir, false)?;
    Ok(ShareLink {
        host: kessl_net::rendezvous::primary_lan_ip().map_or_else(|| "127.0.0.1".into(), |ip| ip.to_string()),
        port: kessl_proto::DEFAULT_PORT,
        token: identity.token,
        fingerprint: identity.fingerprint,
    })
}

/// Runs `kessl.exe <args>` as administrator (Windows asks the user) and waits for it.
pub fn run_elevated(args: &str) -> Result<()> {
    if run_as_admin(&std::env::current_exe()?, args)? != 0 {
        bail!("it failed: see {}", crate::log_file("service").display());
    }
    Ok(())
}

/// Runs a program as administrator (Windows asks the user), without a window, and waits for its
/// exit code.
pub fn run_as_admin(exe: &Path, args: &str) -> Result<u32> {
    use windows::Win32::UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let exe = HSTRING::from(exe.as_os_str());
    let args = HSTRING::from(args);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(args.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        if e.code() == windows::Win32::Foundation::ERROR_CANCELLED.to_hresult() {
            bail!("cancelled");
        }
        return Err(e).context("cannot run as administrator");
    }
    let process = Owned(info.hProcess);
    unsafe { WaitForSingleObject(process.0, u32::MAX) };
    let mut code = 1u32;
    unsafe { windows::Win32::System::Threading::GetExitCodeProcess(process.0, &mut code) }?;
    Ok(code)
}

/// A string for a `PWSTR`: UTF-16, ending with a 0.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Only LocalSystem and administrators may open `dir` (and what it will hold).
fn restrict_to_admins(dir: &Path) -> Result<()> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SetFileSecurityW};
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        // protected (nothing inherited from the parent): full control for SYSTEM and Administrators
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
        let set = SetFileSecurityW(&HSTRING::from(dir.as_os_str()), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        LocalFree(Some(HLOCAL(sd.0)));
        if !set.as_bool() {
            bail!("cannot protect {}: {}", dir.display(), windows::core::Error::from_thread());
        }
    }
    Ok(())
}

/// Allows (`Some`) the program through the firewall, inbound UDP, or removes the rule (`None`).
fn firewall_rule(exe: Option<&Path>) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let netsh = |args: &[String]| {
        std::process::Command::new("netsh")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|o| o.status.success())
    };
    let name = format!("name={FIREWALL_RULE}");
    let _ = netsh(&["advfirewall".into(), "firewall".into(), "delete".into(), "rule".into(), name.clone()]);
    if let Some(exe) = exe {
        let added = netsh(&[
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            name,
            "dir=in".into(),
            "action=allow".into(),
            "protocol=UDP".into(),
            format!("program={}", exe.display()),
            "enable=yes".into(),
        ]);
        if !added {
            tracing::warn!("cannot add the firewall rule: allow UDP {} to {} yourself", kessl_proto::DEFAULT_PORT, exe.display());
        }
    }
}

const POLICY_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const SAS_POLICY: &str = "SoftwareSASGeneration";

/// Windows ignores Ctrl+Alt+Del from software unless a policy allows it (1: services, 3:
/// services and accessibility programs). Allows services if nothing does; returns whether it
/// changed the policy.
fn allow_service_sas() -> bool {
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, REG_DWORD, RRF_RT_REG_DWORD, RegGetValueW, RegSetKeyValueW};
    let key = HSTRING::from(POLICY_KEY);
    let name = HSTRING::from(SAS_POLICY);
    let mut value = 0u32;
    let mut size = 4u32;
    let read = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, &key, &name, RRF_RT_REG_DWORD, None, Some(&mut value as *mut u32 as _), Some(&mut size))
    };
    if read.is_ok() && matches!(value, 1 | 3) {
        return false;
    }
    let services = if read.is_ok() && value == 2 { 3u32 } else { 1u32 }; // keep accessibility programs
    let written = unsafe {
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, &key, &name, REG_DWORD.0, Some(&services as *const u32 as _), 4)
    };
    if written.is_err() {
        tracing::warn!("cannot allow services to send Ctrl+Alt+Del ({written:?}): guests' Ctrl+Alt+Del is ignored");
        return false;
    }
    tracing::info!("allowed services to send Ctrl+Alt+Del ({SAS_POLICY} = {services})");
    true
}

fn restore_service_sas() {
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, REG_DWORD, RRF_RT_REG_DWORD, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW};
    let key = HSTRING::from(POLICY_KEY);
    let name = HSTRING::from(SAS_POLICY);
    let mut value = 0u32;
    let mut size = 4u32;
    let read = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, &key, &name, RRF_RT_REG_DWORD, None, Some(&mut value as *mut u32 as _), Some(&mut size))
    };
    if read.is_err() {
        return;
    }
    // 3 was 2 (accessibility programs) before the install
    let _ = if value == 3 {
        let two = 2u32;
        unsafe { RegSetKeyValueW(HKEY_LOCAL_MACHINE, &key, &name, REG_DWORD.0, Some(&two as *const u32 as _), 4) }
    } else {
        unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, &key, &name) }
    };
}

// ---------------------------------------------------------------------------------------------
// The service (session 0)

/// A handle closed when dropped.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
/// Set to stop the service.
static STOP: AtomicIsize = AtomicIsize::new(0);
/// Set when the sessions change: look for the console session again.
static WAKE: AtomicIsize = AtomicIsize::new(0);
static CHECKPOINT: AtomicU32 = AtomicU32::new(0);

fn handle(h: &AtomicIsize) -> HANDLE {
    HANDLE(h.load(Ordering::Relaxed) as *mut _)
}

/// A manual-reset event, inherited by the processes this one starts if `inherit`.
fn event(inherit: bool) -> Result<HANDLE> {
    let attributes = windows::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: inherit.into(),
    };
    Ok(unsafe { CreateEventW(Some(&attributes), true, false, PCWSTR::null()) }?)
}

/// `kessl service run`: the service manager's entry point.
pub fn run() -> Result<()> {
    // set before any thread may read the environment: the hosts started inherit these
    let sas = event(true)?;
    let agent_stop = event(true)?;
    let mut me = HANDLE::default();
    unsafe {
        use windows::Win32::Foundation::{DUPLICATE_HANDLE_OPTIONS, DuplicateHandle};
        use windows::Win32::System::Threading::GetCurrentProcess;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &mut me, SYNCHRONIZE, true, DUPLICATE_HANDLE_OPTIONS(0))?;
        std::env::set_var(SAS_ENV, (sas.0 as isize).to_string());
        std::env::set_var(AGENT_STOP_ENV, (agent_stop.0 as isize).to_string());
        std::env::set_var(SERVICE_PROCESS_ENV, (me.0 as isize).to_string());
    }
    STOP.store(event(false)?.0 as isize, Ordering::Relaxed);
    WAKE.store(event(false)?.0 as isize, Ordering::Relaxed);

    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(name.as_mut_ptr()), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // returns once the service has stopped
    if let Err(e) = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        if e.code() == windows::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT.to_hresult() {
            bail!("only the service manager starts this: kessl-cli service install");
        }
        return Err(e).context("cannot reach the service manager");
    }
    Ok(())
}

fn set_status(state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32) {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: if pending { CHECKPOINT.fetch_add(1, Ordering::Relaxed) + 1 } else { 0 },
        dwWaitHint: if pending { 10_000 } else { 0 },
    };
    let handle = SERVICE_STATUS_HANDLE(STATUS_HANDLE.load(Ordering::Relaxed) as *mut _);
    let _ = unsafe { SetServiceStatus(handle, &status) };
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let registered = unsafe { RegisterServiceCtrlHandlerExW(&HSTRING::from(NAME), Some(control_handler), None) };
    let status = match registered {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("cannot register with the service manager: {e}");
            return;
        }
    };
    STATUS_HANDLE.store(status.0 as isize, Ordering::Relaxed);
    set_status(SERVICE_START_PENDING, 0);
    match supervise() {
        Ok(()) => set_status(SERVICE_STOPPED, 0),
        Err(e) => {
            tracing::error!("service stopped: {e:#}");
            crate::report::failure("The Kessl service stopped with an error", &e);
            const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;
            set_status(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR);
        }
    }
}

unsafe extern "system" fn control_handler(control: u32, _event: u32, _data: *mut core::ffi::c_void, _ctx: *mut core::ffi::c_void) -> u32 {
    const NO_ERROR: u32 = 0;
    const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_status(SERVICE_STOP_PENDING, 0);
            let _ = unsafe { SetEvent(handle(&STOP)) };
            NO_ERROR
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            let _ = unsafe { SetEvent(handle(&WAKE)) };
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// An inherited handle the service put in an environment variable.
fn env_handle(var: &str) -> Option<HANDLE> {
    std::env::var(var).ok()?.parse::<isize>().ok().map(|h| HANDLE(h as *mut _))
}

/// The host started in a session.
struct Agent {
    process: Owned,
    session: u32,
    started: Instant,
}

/// Keeps a host running in the console session until the service stops.
fn supervise() -> Result<()> {
    let exe = std::env::current_exe()?;
    let sas = env_handle(SAS_ENV).context("no Ctrl+Alt+Del event")?;
    let agent_stop = env_handle(AGENT_STOP_ENV).context("no stop event")?;
    let service_process = env_handle(SERVICE_PROCESS_ENV).context("no handle of the service")?;
    let stop = handle(&STOP);
    let wake = handle(&WAKE);
    start_sas_sender(sas);
    set_status(SERVICE_RUNNING, 0);
    tracing::info!("service running");
    if let Err(e) = std::thread::Builder::new().name("kessl-update".into()).spawn(crate::update::service_loop) {
        tracing::warn!("no updates: {e}");
    }

    let mut agent: Option<Agent> = None;
    let mut retry_at = Instant::now();
    loop {
        // woken by a session change, or every second (sessions also change unannounced)
        let woke = unsafe { WaitForMultipleObjects(&[stop, wake], false, 1000) };
        if woke == WAIT_OBJECT_0 {
            break;
        }
        if woke != WAIT_TIMEOUT {
            let _ = unsafe { ResetEvent(wake) };
        }
        let console = unsafe { windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId() };
        // none while the console moves from one session to another
        let console = (console != u32::MAX && console != 0).then_some(console);

        if let Some(a) = &agent {
            if unsafe { WaitForSingleObject(a.process.0, 0) } == WAIT_OBJECT_0 {
                let mut code = 0u32;
                let _ = unsafe { windows::Win32::System::Threading::GetExitCodeProcess(a.process.0, &mut code) };
                tracing::warn!("the host in session {} ended (exit code {code})", a.session);
                if a.started.elapsed() < Duration::from_secs(10) {
                    retry_at = Instant::now() + Duration::from_secs(5);
                }
                agent = None;
            } else if console.is_some_and(|c| c != a.session) {
                tracing::info!("the console moved to session {}: moving the host there", console.unwrap_or(0));
                stop_agent(agent.take().unwrap(), agent_stop);
            }
        }
        if agent.is_none()
            && let Some(session) = console
            && Instant::now() >= retry_at
        {
            match spawn_agent(&exe, session, &[sas, agent_stop, service_process]) {
                Ok(process) => {
                    tracing::info!("host started in session {session}");
                    agent = Some(Agent { process, session, started: Instant::now() });
                }
                Err(e) => {
                    tracing::warn!("cannot start the host in session {session}: {e:#}");
                    retry_at = Instant::now() + Duration::from_secs(5);
                }
            }
        }
    }
    tracing::info!("service stopping");
    if let Some(a) = agent {
        stop_agent(a, agent_stop);
    }
    Ok(())
}

/// Asks the host to stop (guests are told), and ends it if it has not after 5 s.
fn stop_agent(agent: Agent, stop: HANDLE) {
    unsafe {
        let _ = SetEvent(stop);
        if WaitForSingleObject(agent.process.0, 5000) != WAIT_OBJECT_0 {
            tracing::warn!("the host does not stop: ending it");
            let _ = windows::Win32::System::Threading::TerminateProcess(agent.process.0, 1);
            WaitForSingleObject(agent.process.0, 5000);
        }
        let _ = ResetEvent(stop);
    }
}

/// Starts `kessl service agent` as LocalSystem in `session`, inheriting the service's events.
fn spawn_agent(exe: &Path, session: u32, handles: &[HANDLE]) -> Result<Owned> {
    use windows::Win32::Security::{DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TOKEN_ALL_ACCESS, TokenPrimary, TokenSessionId};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        // this service's own token (LocalSystem), moved to the session
        let mut own = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own).context("OpenProcessToken")?;
        let own = Owned(own);
        let mut token = HANDLE::default();
        DuplicateTokenEx(own.0, TOKEN_ALL_ACCESS, None, SecurityImpersonation, TokenPrimary, &mut token).context("DuplicateTokenEx")?;
        let token = Owned(token);
        SetTokenInformation(token.0, TokenSessionId, &session as *const u32 as _, 4).context("SetTokenInformation")?;
        // the environment of the service: it names the events
        spawn_as(token.0, exe, "service agent", handles, None)
    }
}

/// Starts `exe args` with `token` (which says the session), on the session's interactive
/// desktop, inheriting `handles` and no other; `env`: its environment block, or this process's.
fn spawn_as(token: HANDLE, exe: &Path, args: &str, handles: &[HANDLE], env: Option<&[u16]>) -> Result<Owned> {
    use windows::Win32::System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
        InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_CREATION_FLAGS,
        PROCESS_INFORMATION, STARTUPINFOEXW, STARTUPINFOW, UpdateProcThreadAttribute,
    };
    unsafe {
        // the handles it inherits, and only them (this process may hold other inheritable ones)
        let mut size = 0usize;
        let _ = InitializeProcThreadAttributeList(None, 1, None, &mut size);
        let mut buffer = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(buffer.as_mut_ptr().cast());
        InitializeProcThreadAttributeList(Some(list), 1, None, &mut size).context("InitializeProcThreadAttributeList")?;
        struct List(LPPROC_THREAD_ATTRIBUTE_LIST);
        impl Drop for List {
            fn drop(&mut self) {
                unsafe { DeleteProcThreadAttributeList(self.0) };
            }
        }
        let list = List(list);
        if !handles.is_empty() {
            UpdateProcThreadAttribute(
                list.0,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(handles.as_ptr().cast()),
                std::mem::size_of_val(handles),
                None,
                None,
            )
            .context("UpdateProcThreadAttribute")?;
        }

        let mut desktop = wide("winsta0\\default");
        let startup = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOEXW>() as u32,
                lpDesktop: PWSTR(desktop.as_mut_ptr()),
                ..Default::default()
            },
            lpAttributeList: list.0,
        };
        let mut command = wide(&format!("\"{}\" {args}", exe.display()));
        let dir = exe.parent().map(|d| HSTRING::from(d.as_os_str()));
        let mut flags = EXTENDED_STARTUPINFO_PRESENT;
        if env.is_some() {
            flags |= CREATE_UNICODE_ENVIRONMENT;
        }
        let mut process = PROCESS_INFORMATION::default();
        CreateProcessAsUserW(
            Some(token),
            &HSTRING::from(exe.as_os_str()),
            Some(PWSTR(command.as_mut_ptr())),
            None,
            None,
            !handles.is_empty(),
            flags | PROCESS_CREATION_FLAGS(0),
            env.map(|e| e.as_ptr().cast()),
            dir.as_ref().map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr())),
            &startup.StartupInfo,
            &mut process,
        )
        .context("CreateProcessAsUser")?;
        drop(Owned(process.hThread));
        Ok(Owned(process.hProcess))
    }
}

/// Sends Ctrl+Alt+Del when the host asks (the guest pressed it): Windows takes it only from a
/// service.
fn start_sas_sender(sas: HANDLE) {
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
    use windows::core::{BOOL, s};
    let sas = sas.0 as isize;
    let stop = STOP.load(Ordering::Relaxed);
    let spawned = std::thread::Builder::new().name("kessl-sas".into()).spawn(move || {
        type SendSas = unsafe extern "system" fn(BOOL);
        let send_sas: Option<SendSas> = unsafe {
            LoadLibraryExW(w!("sas.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
                .ok()
                .and_then(|m| GetProcAddress(m, s!("SendSAS")))
                .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, SendSas>(f))
        };
        let (sas, stop) = (HANDLE(sas as *mut _), HANDLE(stop as *mut _));
        // index 0: Ctrl+Alt+Del; 1: the service stops
        while unsafe { WaitForMultipleObjects(&[sas, stop], false, u32::MAX) } == WAIT_OBJECT_0 {
            let _ = unsafe { ResetEvent(sas) };
            match send_sas {
                Some(send) => {
                    unsafe { send(false.into()) };
                    tracing::info!("guest sent Ctrl+Alt+Del");
                }
                None => tracing::warn!("guest sent Ctrl+Alt+Del, but sas.dll is unavailable"),
            }
        }
    });
    if let Err(e) = spawned {
        tracing::warn!("Ctrl+Alt+Del unavailable: {e}");
    }
}

// ---------------------------------------------------------------------------------------------
// The host, in the console session

/// `kessl service agent`: the host, as LocalSystem in the console session, until the service
/// stops it (or ends).
pub fn agent() -> Result<()> {
    let stop = env_handle(AGENT_STOP_ENV).ok_or_else(|| anyhow!("only the Kessl service starts this"))?;
    let service = env_handle(SERVICE_PROCESS_ENV).ok_or_else(|| anyhow!("only the Kessl service starts this"))?;
    // kept, but not handed down: processes this one starts (the user's file transfer) get none
    for h in [stop, service].into_iter().chain(env_handle(SAS_ENV)) {
        use windows::Win32::Foundation::{HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation};
        let _ = unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) };
    }
    let data = data_dir();
    let config = ServiceConfig::load(&data);
    let server = config.account.as_ref().and_then(|acc| match crate::account::server_account(acc) {
        Ok((info, token)) => Some(kessl_host::ServerAccount { info, token }),
        Err(e) => {
            tracing::warn!("not sharing through {}: {e:#}", acc.server);
            None
        }
    });
    let identity = HostIdentity::load_or_create(&data, false)?;
    let status = Arc::new(Mutex::new(AgentStatus {
        fingerprint: identity.fingerprint.clone(),
        token_id: kessl_net::rendezvous::token_id(&identity.token),
        share_link: config.share_link,
        ..Default::default()
    }));

    // a thread of its own, not spawn_blocking: the runtime would wait for it at the end, and a
    // host ending on an error would never exit
    let (stop, service) = (stop.0 as isize, service.0 as isize);
    let (stopping, stopped) = tokio::sync::oneshot::channel::<()>();
    std::thread::Builder::new().name("kessl-service-stop".into()).spawn(move || {
        unsafe { WaitForMultipleObjects(&[HANDLE(stop as *mut _), HANDLE(service as *mut _)], false, u32::MAX) };
        let _ = stopping.send(());
    })?;
    let stopped = async move {
        let _ = stopped.await;
        tracing::info!("the service stops the host");
    };
    let events = {
        let status = status.clone();
        Arc::new(move |e: kessl_host::HostEvent| {
            let mut s = status.lock().unwrap();
            match e {
                // the link holds the access key: not for the log
                kessl_host::HostEvent::Ready(link) => {
                    tracing::info!("ready ({})", if link.is_some() { "the share link is accepted" } else { "no share link" })
                }
                kessl_host::HostEvent::GuestConnected(g) => {
                    tracing::info!("guest {g} connected");
                    s.guests.push(g);
                }
                kessl_host::HostEvent::GuestLeft(g) => {
                    tracing::info!("guest {g} left");
                    if let Some(i) = s.guests.iter().position(|x| *x == g) {
                        s.guests.remove(i);
                    }
                }
                kessl_host::HostEvent::Server(HostLink::Online { email, .. }) => {
                    tracing::info!("shared through the server as {email}");
                    s.server = Some((true, format!("Your computers ({email}) can connect through the server")));
                }
                kessl_host::HostEvent::Server(HostLink::Offline { reason, retrying }) => {
                    tracing::warn!("server unreachable: {reason}");
                    let retry = if retrying { " (retrying)" } else { "" };
                    s.server = Some((false, format!("Server unreachable: {reason}{retry}")));
                }
                kessl_host::HostEvent::Server(HostLink::NotShared { reason }) => {
                    tracing::warn!("not shared through the server: {reason}");
                    s.server = Some((false, format!("Not shared through the server: {reason}")));
                }
                kessl_host::HostEvent::Server(HostLink::Incoming { .. }) => {}
            }
        })
    };
    let codes = Arc::new(kessl_net::lan::CodeBook::default());
    codes.set_visible(config.visible);
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).thread_name("kessl-net").enable_all().build()?;
    runtime.spawn(serve_control(status, codes.clone()));
    let open_files: kessl_host::OpenFiles = Arc::new(|guest| Box::pin(async move { open_files(guest).await }));
    runtime.block_on(kessl_host::serve(
        kessl_host::HostConfig {
            bind: std::net::SocketAddr::from(([0u16; 8], kessl_proto::DEFAULT_PORT)),
            config_dir: data,
            rotate_token: false,
            allow_link: config.share_link,
            public_addr: None,
            host_name: crate::hostname(),
            test_pattern: false,
            allow_input: !config.view_only,
            files: kessl_host::FileAccess::Delegate(open_files),
            server,
            codes,
            confirm: Some(confirm(config.view_only)),
        },
        events,
        stopped,
    ))
}

/// The session this process runs in.
fn own_session() -> u32 {
    let mut session = 0;
    let _ = unsafe { windows::Win32::System::RemoteDesktop::ProcessIdToSessionId(std::process::id(), &mut session) };
    session
}

// ---------------------------------------------------------------------------------------------
// Asking the signed-in user before another account connects

/// Asks in a process of the user signed in at this session (`kessl ask`, as them): nobody signed
/// in (the sign-in screen), or a locked screen that nobody unlocks in time, refuses.
fn confirm(view_only: bool) -> kessl_host::Confirm {
    kessl_host::Confirm::new(move |req: kessl_host::GuestRequest| async move {
        let process = match spawn_question(&req, view_only) {
            Ok(process) => process,
            Err(e) => {
                tracing::info!("{} refused: {e:#}", req.account.email);
                return false;
            }
        };
        let code = crate::confirm::wait(|| process.exit_code()).await;
        if code.is_none() {
            tracing::info!("nobody answered about {}", req.account.email);
        }
        code.is_some_and(crate::confirm::accepted)
    })
}

/// A question's process, ended if still running when dropped. Its handle as a number: the
/// question's future moves between threads.
struct Question(isize);

impl Question {
    fn handle(&self) -> HANDLE {
        HANDLE(self.0 as *mut _)
    }

    fn exit_code(&self) -> Option<u32> {
        use windows::Win32::System::Threading::GetExitCodeProcess;
        if unsafe { WaitForSingleObject(self.handle(), 0) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(self.handle(), &mut code) }.ok()?;
        Some(code)
    }
}

impl Drop for Question {
    fn drop(&mut self) {
        if self.exit_code().is_none() {
            let _ = unsafe { windows::Win32::System::Threading::TerminateProcess(self.handle(), 1) };
        }
        drop(Owned(self.handle()));
    }
}

fn spawn_question(req: &kessl_host::GuestRequest, view_only: bool) -> Result<Question> {
    let mut token = HANDLE::default();
    unsafe { windows::Win32::System::RemoteDesktop::WTSQueryUserToken(own_session(), &mut token) }
        .map_err(|_| anyhow!("nobody is signed in to answer"))?;
    let token = Owned(token);
    let env = user_environment(token.0, &crate::confirm::environment(req, view_only))?;
    let process = spawn_as(token.0, &std::env::current_exe()?, "ask", &[], Some(&env))?;
    let question = Question(process.0.0 as isize);
    std::mem::forget(process); // the question closes it
    Ok(question)
}

// ---------------------------------------------------------------------------------------------
// File transfer, as the signed-in user

/// Variables of the file transfer process.
const FILES_PIPE_ENV: &str = "KESSL_FILES_PIPE";
const GUEST_ENV: &str = "KESSL_GUEST";

/// Starts file transfer with `guest` in a process of the user signed in at this session
/// (`kessl service files`): the stream to it, or `None` when nobody is signed in.
async fn open_files(guest: String) -> Option<Box<dyn kessl_net::files::Duplex>> {
    match start_files(&guest).await {
        Ok(pipe) => Some(Box::new(pipe)),
        Err(e) => {
            tracing::info!("no file transfer with {guest}: {e:#}");
            None
        }
    }
}

async fn start_files(guest: &str) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let server = spawn_files(guest)?;
    // connected already (the process holds the other end): this only confirms it
    server.connect().await?;
    Ok(server)
}

fn spawn_files(guest: &str) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let session = own_session();
    // the user's token, as they signed in (not elevated): there is none at the sign-in screen
    let mut token = HANDLE::default();
    unsafe { windows::Win32::System::RemoteDesktop::WTSQueryUserToken(session, &mut token) }
        .map_err(|_| anyhow!("nobody is signed in"))?;
    let token = Owned(token);
    let (server, client) = pipe_pair()?;
    let env = user_environment(
        token.0,
        &[(FILES_PIPE_ENV, (client.0.0 as isize).to_string()), (GUEST_ENV, guest.chars().filter(|c| *c != '\0').take(200).collect())],
    )?;
    let exe = std::env::current_exe()?;
    // the process ends when the pipe closes: no need to keep its handle
    spawn_as(token.0, &exe, "service files", &[client.0], Some(&env))?;
    Ok(server)
}

/// A pipe of a name nobody can guess, opened at both ends here: the server end, and the client
/// end for a process to inherit. Nobody else may open it (the default security of the
/// process's user).
fn pipe_pair() -> Result<(tokio::net::windows::named_pipe::NamedPipeServer, Owned)> {
    use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING};
    let name = format!(r"\\.\pipe\kessl-files-{}", random_hex());
    let server = tokio::net::windows::named_pipe::ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .max_instances(1)
        .create(&name)
        .context("cannot create the file transfer pipe")?;
    let inherit = windows::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let client = unsafe {
        CreateFileW(
            &HSTRING::from(&name),
            (GENERIC_READ | GENERIC_WRITE).0,
            FILE_SHARE_NONE,
            Some(&inherit),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
    }
    .context("cannot open the file transfer pipe")?;
    Ok((server, Owned(client)))
}

/// The environment of the user of `token` (their profile folders), with `extra` variables.
fn user_environment(token: HANDLE, extra: &[(&str, String)]) -> Result<Vec<u16>> {
    use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    let mut block: *mut core::ffi::c_void = std::ptr::null_mut();
    unsafe { CreateEnvironmentBlock(&mut block, Some(token), false) }.context("cannot read the user's environment")?;
    // NUL-terminated strings, then an empty one
    let mut vars: Vec<Vec<u16>> = Vec::new();
    unsafe {
        let mut p = block as *const u16;
        loop {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            if len == 0 {
                break;
            }
            vars.push(std::slice::from_raw_parts(p, len).to_vec());
            p = p.add(len + 1);
        }
        let _ = DestroyEnvironmentBlock(block);
    }
    vars.extend(extra.iter().map(|(name, value)| format!("{name}={value}").encode_utf16().collect()));
    let mut out: Vec<u16> = vars.into_iter().flat_map(|v| v.into_iter().chain(Some(0))).collect();
    out.push(0);
    Ok(out)
}

fn random_hex() -> String {
    use std::hash::BuildHasher;
    // RandomState is seeded from the OS random generator
    let random = || std::collections::hash_map::RandomState::new().hash_one(0u8);
    format!("{:016x}{:016x}", random(), random())
}

/// `kessl service files`: file transfer with one guest of the service's host, as the user
/// signed in (started by that host, on the pipe it gives).
pub fn files() -> Result<()> {
    use std::os::windows::io::RawHandle;
    let pipe = env_handle(FILES_PIPE_ENV).ok_or_else(|| anyhow!("only the Kessl service's host starts this"))?;
    unsafe {
        use windows::Win32::Foundation::{HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation};
        let _ = SetHandleInformation(pipe, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));
    }
    let guest = std::env::var(GUEST_ENV).unwrap_or_else(|_| "your guest".into());
    kessl_media::capture::set_dpi_awareness(); // the picker
    tracing::info!("file transfer with {guest}");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let pipe = pipe.0 as isize;
    runtime.block_on(async move {
        let pipe = unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(pipe as RawHandle) }?;
        let (send, recv) = kessl_net::files::over_stream(pipe);
        kessl_host::files::serve(send, recv, guest).await
    })
}

// ---------------------------------------------------------------------------------------------
// Asking the service's host (state)

/// Served by the service's host to the user at the computer's screen.
#[cfg(not(test))]
const CONTROL_PIPE: &str = r"\\.\pipe\kessl-service";
#[cfg(test)]
const CONTROL_PIPE: &str = r"\\.\pipe\kessl-service-test";

/// What the service's host tells the user at the screen.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentStatus {
    /// Of the host certificate, and an id of its token ([`kessl_net::rendezvous::token_id`]):
    /// whether the link of a user's own identity is the service's.
    pub fingerprint: String,
    pub token_id: String,
    /// The host accepts the share link.
    pub share_link: bool,
    /// Sharing through the server: (ok, text).
    pub server: Option<(bool, String)>,
    pub guests: Vec<String>,
    /// Shown to the others on its networks. Missing (older versions): not.
    #[serde(default)]
    pub visible: bool,
    /// The channel the service updates from. Missing (older versions): stable.
    #[serde(default)]
    pub update_channel: crate::update::Channel,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    Status,
    /// A one-time code, for a guest on the local network.
    Code,
    /// Ends the codes not used yet.
    Revoke,
    /// Shows this computer to the others on its networks, or hides it.
    Visible(bool),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    Status(AgentStatus),
    Refused(String),
    /// Shown as `XXXX-XXXX-XX`.
    Code(String),
    Done,
}

/// The control pipe: LocalSystem, administrators and its owner (the host) may do anything;
/// users signed in interactively may read and write, but not create instances (one would
/// impersonate the host).
fn control_pipe(first: bool) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        // 0x12019b: FILE_GENERIC_READ | FILE_GENERIC_WRITE without FILE_CREATE_PIPE_INSTANCE
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)"),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let created = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(CONTROL_PIPE, (&mut attributes as *mut SECURITY_ATTRIBUTES).cast());
        LocalFree(Some(HLOCAL(sd.0)));
        Ok(created?)
    }
}

/// Answers the user at the computer's screen (the launcher, `kessl-cli service status|code`).
async fn serve_control(status: Arc<Mutex<AgentStatus>>, codes: Arc<kessl_net::lan::CodeBook>) {
    let session = own_session();
    let mut next: Option<tokio::net::windows::named_pipe::NamedPipeServer> = None;
    // the first instance makes the pipe ours: retried while another process holds the name
    let mut first = true;
    let mut warned = false;
    loop {
        let pipe = match next.take() {
            Some(pipe) => pipe,
            None => match control_pipe(first) {
                Ok(pipe) => {
                    first = false;
                    pipe
                }
                Err(e) => {
                    if !std::mem::replace(&mut warned, true) {
                        tracing::warn!("cannot serve {CONTROL_PIPE} (retrying): {e:#}");
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            },
        };
        if pipe.connect().await.is_err() {
            continue;
        }
        // the next instance before answering, so that the pipe keeps existing (made again by
        // the loop if this fails)
        next = control_pipe(false).ok();
        let (status, codes) = (status.clone(), codes.clone());
        tokio::spawn(async move {
            if let Err(e) = answer(pipe, session, &status, &codes).await {
                tracing::debug!("{CONTROL_PIPE}: {e:#}");
            }
        });
    }
}

async fn answer(
    pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    session: u32,
    status: &Mutex<AgentStatus>,
    codes: &kessl_net::lan::CodeBook,
) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let mut client_session = u32::MAX;
    unsafe {
        windows::Win32::System::Pipes::GetNamedPipeClientSessionId(HANDLE(pipe.as_raw_handle()), &mut client_session)?;
    }
    let (read, mut write) = tokio::io::split(pipe);
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), tokio::io::BufReader::new(read.take(4096)).read_line(&mut line)).await??;
    let reply = if client_session != session {
        // who sits at the computer shares it: not users of other sessions
        Reply::Refused("only the user at this computer's screen may ask the Kessl service".into())
    } else {
        match serde_json::from_str::<Request>(line.trim())? {
            Request::Status => {
                let mut status = status.lock().unwrap().clone();
                // read now: `service channel` changes it while the host runs
                status.update_channel = update_channel();
                status.visible = codes.is_visible();
                Reply::Status(status)
            }
            Request::Code => {
                tracing::info!("one-time code made for the user at the screen");
                Reply::Code(codes.create())
            }
            Request::Revoke => {
                codes.revoke_all();
                Reply::Done
            }
            Request::Visible(visible) => {
                let dir = data_dir();
                let mut config = ServiceConfig::load(&dir);
                config.visible = visible;
                match config.save(&dir) {
                    Ok(()) => {
                        tracing::info!("{} on the local network, asked by the user at the screen", if visible { "visible" } else { "hidden" });
                        codes.set_visible(visible);
                        Reply::Done
                    }
                    Err(e) => Reply::Refused(format!("{e:#}")),
                }
            }
        }
    };
    let mut out = serde_json::to_vec(&reply)?;
    out.push(b'\n');
    write.write_all(&out).await?;
    write.flush().await?;
    Ok(())
}

/// Asks the service's host (blocking: from a thread that may wait).
pub fn ask(request: &Request) -> Result<Reply> {
    use std::io::{BufRead, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_DATA};
    // the host cannot act as this user (an impostor holding the name could otherwise)
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut tries = 0;
    let mut pipe = loop {
        match std::fs::OpenOptions::new()
            .access_mode((FILE_GENERIC_READ | FILE_WRITE_DATA).0)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(CONTROL_PIPE)
        {
            Ok(p) => break p,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("the service's host is not running"),
            Err(e) => return Err(e).context("cannot reach the service's host"),
        }
    };
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    pipe.write_all(&line)?;
    let mut answer = String::new();
    // an older service closes the pipe on a request it does not know
    let read = std::io::BufReader::new(pipe).read_line(&mut answer);
    if matches!(read, Ok(0)) || read.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) {
        bail!("the Kessl service did not answer: it may run an older version of Kessl, update it");
    }
    read?;
    serde_json::from_str(answer.trim()).context("unexpected answer from the service's host")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_pipe_answers_the_user_at_the_screen() {
        let status = Arc::new(Mutex::new(AgentStatus { fingerprint: "ab".repeat(32), ..Default::default() }));
        let codes = Arc::new(kessl_net::lan::CodeBook::default());
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        runtime.spawn(serve_control(status.clone(), codes.clone()));
        let ask = |request| {
            for _ in 0..100 {
                match super::ask(&request) {
                    Err(e) if format!("{e:#}").contains("not running") => std::thread::sleep(Duration::from_millis(50)),
                    other => return other.unwrap(),
                }
            }
            panic!("the control pipe does not answer");
        };
        let Reply::Status(s) = ask(Request::Status) else { panic!("not a status") };
        assert_eq!(s.fingerprint, "ab".repeat(32));
        assert!(!s.share_link);
        status.lock().unwrap().share_link = true;
        let Reply::Status(s) = ask(Request::Status) else { panic!("not a status") };
        assert!(s.share_link);
        let Reply::Code(code) = ask(Request::Code) else { panic!("not a code") };
        assert!(kessl_net::lan::normalize_code(&code).is_some());
        assert_eq!(codes.len(), 1);
        assert!(matches!(ask(Request::Revoke), Reply::Done));
        assert!(codes.is_empty());
    }

    #[test]
    fn pipe_pair_carries_file_transfer() {
        use kessl_net::files::{PacketSink, PacketSource, over_stream};
        use std::os::windows::io::RawHandle;
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        runtime.block_on(async {
            let (server, client) = pipe_pair().unwrap();
            server.connect().await.unwrap();
            // what the process does with the handle it inherits
            let raw = client.0.0 as isize;
            std::mem::forget(client);
            let client = unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(raw as RawHandle) }.unwrap();
            let (mut host_send, mut host_recv) = over_stream(server);
            let (mut user_send, mut user_recv) = over_stream(client);
            let packet = |b: &[u8]| kessl_net::kymux_types::DataPacket { payload: b.to_vec().into() };
            host_send.send_packet(packet(b"to the user")).await.unwrap();
            assert_eq!(&user_recv.recv_packet().await.unwrap().unwrap().payload[..], b"to the user");
            user_send.send_packet(packet(&[7u8; 40_000])).await.unwrap();
            assert_eq!(host_recv.recv_packet().await.unwrap().unwrap().payload.len(), 40_000);
            drop(user_send);
            drop(user_recv);
            assert!(host_recv.recv_packet().await.unwrap().is_none(), "the end of the process ends the stream");
        });
    }

    fn own_token() -> Owned {
        use windows::Win32::Security::{DuplicateTokenEx, SecurityImpersonation, TOKEN_ALL_ACCESS, TokenPrimary};
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut own = HANDLE::default();
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) }.unwrap();
        let own = Owned(own);
        let mut token = HANDLE::default();
        unsafe { DuplicateTokenEx(own.0, TOKEN_ALL_ACCESS, None, SecurityImpersonation, TokenPrimary, &mut token) }.unwrap();
        Owned(token)
    }

    #[test]
    fn user_environment_keeps_the_profile_and_adds() {
        let token = own_token();
        let block = user_environment(token.0, &[("KESSL_TEST", "a b=c".into())]).unwrap();
        assert_eq!(&block[block.len() - 2..], &[0, 0], "ends with an empty string");
        let vars: Vec<String> = block.split(|c| *c == 0).filter(|v| !v.is_empty()).map(String::from_utf16_lossy).collect();
        assert!(vars.iter().any(|v| v.to_ascii_uppercase().starts_with("USERPROFILE=")), "{vars:?}");
        assert_eq!(vars.last().map(String::as_str), Some("KESSL_TEST=a b=c"));
    }

    /// `kessl service files` as the service's host starts it: a guest's file reaches the
    /// user's Downloads\kessl (a scratch profile here).
    #[test]
    fn files_process_keeps_what_the_guest_sends() {
        use kessl_net::files::{FileCmd, FileEvent, over_stream, run};
        // the program, built next to the tests (cargo build)
        let exe = std::env::current_exe().unwrap().parent().and_then(Path::parent).map(|d| d.join("kessl.exe"));
        let Some(exe) = exe.filter(|e| e.exists()) else {
            eprintln!("skipped: build kessl.exe first");
            return;
        };
        let profile = std::env::temp_dir().join(format!("kessl-service-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&profile);
        std::fs::create_dir_all(&profile).unwrap();
        let source = profile.join("report.txt");
        std::fs::write(&source, b"from the guest").unwrap();

        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        runtime.block_on(async {
            let (server, client) = pipe_pair().unwrap();
            server.connect().await.unwrap();
            let mut env = String::new();
            for var in ["SystemRoot", "windir", "PATH"] {
                env += &format!("{var}={}\0", std::env::var(var).unwrap_or_default());
            }
            for var in ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"] {
                env += &format!("{var}={}\0", profile.display());
            }
            env += &format!("{FILES_PIPE_ENV}={}\0{GUEST_ENV}=tester\0\0", client.0.0 as isize);
            let env: Vec<u16> = env.encode_utf16().collect();
            let token = own_token();
            let process = spawn_as(token.0, &exe, "service files", &[client.0], Some(&env)).unwrap();
            drop(client);

            // the guest's side, on the server end
            let (send, recv) = over_stream(server);
            let (cmds_tx, cmds) = tokio::sync::mpsc::unbounded_channel();
            let (events_tx, mut events) = tokio::sync::mpsc::unbounded_channel();
            let guest = tokio::spawn(run(send, recv, profile.join("guest-inbox"), cmds, Arc::new(move |e| {
                let _ = events_tx.send(e);
            })));
            cmds_tx.send(FileCmd::Send(vec![source.clone()])).unwrap();
            let sent = tokio::time::timeout(Duration::from_secs(20), async {
                while let Some(e) = events.recv().await {
                    match e {
                        FileEvent::Sent { name } => return Ok(name),
                        FileEvent::Failed { reason, .. } => return Err(reason),
                        _ => {}
                    }
                }
                Err("no answer".into())
            })
            .await
            .expect("the files process answers");
            assert_eq!(sent.as_deref(), Ok("report.txt"));
            let kept = profile.join("Downloads").join("Kessl").join("report.txt");
            assert_eq!(std::fs::read(&kept).unwrap(), b"from the guest");

            // the guest leaves: the process ends
            drop(cmds_tx);
            let _ = tokio::time::timeout(Duration::from_secs(5), guest).await;
            assert_eq!(unsafe { WaitForSingleObject(process.0, 10_000) }, WAIT_OBJECT_0, "the process ends with the pipe");
        });
        let _ = std::fs::remove_dir_all(&profile);
    }

    #[test]
    fn spawned_processes_get_the_handles_given() {
        let token = own_token();
        let event = event(true).unwrap();
        let event = Owned(event);
        let cmd = std::path::PathBuf::from(std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into()));
        let env: Vec<u16> = "A=1\0\0".encode_utf16().collect();
        let process = match spawn_as(token.0, &cmd, "/c exit 3", &[event.0], Some(&env)) {
            Ok(p) => p,
            // CreateProcessAsUser wants a privilege some accounts lack: LocalSystem has it
            Err(e) if format!("{e:#}").contains("0x80070522") => {
                eprintln!("skipped: {e:#}");
                return;
            }
            Err(e) => panic!("{e:#}"),
        };
        assert_eq!(unsafe { WaitForSingleObject(process.0, 10_000) }, WAIT_OBJECT_0);
        let mut code = 0u32;
        unsafe { windows::Win32::System::Threading::GetExitCodeProcess(process.0, &mut code) }.unwrap();
        assert_eq!(code, 3);
    }
}
