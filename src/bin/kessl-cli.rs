//! `kessl-cli`: kessl in a terminal or a script.
//!
//! kessl.exe is a Windows program, so that no console window opens when it starts from
//! Explorer; but terminals do not wait for such a program, and give their prompt back at once.
//! This console program runs the kessl.exe next to it with the same arguments, in its
//! console, waits for it and exits with its exit code: `kessl-cli host` behaves as a
//! console program would.

use std::process::{Command, exit};

fn main() {
    let exe = match std::env::current_exe() {
        Ok(path) => path.with_file_name("kessl.exe"),
        Err(e) => {
            eprintln!("kessl-cli: cannot find kessl.exe: {e}");
            exit(1);
        }
    };
    #[cfg(windows)]
    keep_on_ctrl_c();
    // Windows does not hand this console to kessl.exe: it attaches to it, told so by
    // KESSL_CLI (src/console.rs)
    match Command::new(&exe).args(std::env::args_os().skip(1)).env("KESSL_CLI", "1").status() {
        Ok(status) => exit(status.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("kessl-cli: cannot start {}: {e}", exe.display());
            exit(1);
        }
    }
}

/// Ctrl+C and Ctrl+Break reach every process of the console: kessl.exe stops, and this one
/// waits for it to end (closing the console still ends both).
///
/// A handler, and not `SetConsoleCtrlHandler(None, true)`: kessl.exe would inherit that one,
/// and ignore Ctrl+C too.
#[cfg(windows)]
fn keep_on_ctrl_c() {
    use windows::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
    use windows::core::BOOL;

    unsafe extern "system" fn handler(event: u32) -> BOOL {
        (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT).into()
    }
    let _ = unsafe { SetConsoleCtrlHandler(Some(handler), true) };
}
