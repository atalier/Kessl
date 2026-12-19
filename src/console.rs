//! The terminal of kessl.exe, a Windows program (`windows_subsystem = "windows"`): it has no
//! console of its own, so that no console window opens when it starts from Explorer.
//!
//! Started from a terminal, it attaches to the console of the process that started it (the
//! shell, kessl-cli.exe, `cargo run`), to write there and to stop on Ctrl+C. Standard output
//! and error it was given, redirected to a file or a pipe, stay as they are.

use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, GetHandleInformation, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Console::{
    ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
};

/// Set by kessl-cli.exe for the kessl.exe it runs and waits for.
pub const FROM_CLI: &str = "KESSL_CLI";

const OUTPUTS: [STD_HANDLE; 2] = [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];

/// Whether the process that started this one waits for its output: kessl-cli.exe, or output
/// redirected to a file or a pipe. Windows does not hand a console's handles to a Windows
/// program (kessl-cli.exe says so in [`FROM_CLI`] instead), and a shell starting one directly
/// gives its prompt back at once.
pub fn awaited() -> bool {
    std::env::var_os(FROM_CLI).is_some() || OUTPUTS.into_iter().any(|id| open_handle(id).is_some())
}

/// Attaches to the console of the parent process, if it has one, and returns whether standard
/// output, where the log goes, now leads somewhere (a console, a file, a pipe).
pub fn attach() -> bool {
    let given = OUTPUTS.map(open_handle);
    if unsafe { AttachConsole(ATTACH_PARENT_PROCESS) }.is_ok() {
        for (id, given) in OUTPUTS.into_iter().zip(given) {
            // the console's output, unless redirected
            if let Some(handle) = given.or_else(|| open_handle(id)).or_else(console_output) {
                let _ = unsafe { SetStdHandle(id, handle) };
            }
        }
    }
    open_handle(STD_OUTPUT_HANDLE).is_some()
}

/// A standard handle that is set and open in this process (a handle value inherited without
/// the handle itself is not).
fn open_handle(id: STD_HANDLE) -> Option<HANDLE> {
    let handle = unsafe { GetStdHandle(id) }.ok().filter(|h| !h.is_invalid())?;
    let mut flags = 0;
    unsafe { GetHandleInformation(handle, &mut flags) }.ok().map(|()| handle)
}

fn console_output() -> Option<HANDLE> {
    unsafe {
        CreateFileW(
            windows::core::w!("CONOUT$"),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()
}
