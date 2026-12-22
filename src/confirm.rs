//! Asking the person at this computer's screen whether another account may connect (an account
//! that put this computer on its allow list, on the server). The question is a dialog in a
//! process of its own (`kessl ask`): the host kills it when nobody answers in time, or when the
//! guest gives up. Only an explicit "Yes" lets the guest in.

use anyhow::{Context, Result};
use kessl_host::{Confirm, GuestRequest};
use std::time::Duration;

/// How long the question stays up: then the guest is refused (the server waits a little longer).
pub const ASK_TIMEOUT: Duration = Duration::from_secs(30);
/// The exit code of `kessl ask` when the person accepted. Anything else (No, closed, killed,
/// crashed) refuses.
const ACCEPTED: u32 = 0x4B59;

/// The guest, for the dialog process.
const NAME_ENV: &str = "KESSL_ASK_NAME";
const EMAIL_ENV: &str = "KESSL_ASK_EMAIL";
const COMPUTER_ENV: &str = "KESSL_ASK_COMPUTER";
const VIEW_ONLY_ENV: &str = "KESSL_ASK_VIEW_ONLY";

/// No control characters, and not too long: the values come from another account.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// The dialog process's variables for `req`.
pub fn environment(req: &GuestRequest, view_only: bool) -> Vec<(&'static str, String)> {
    vec![
        (NAME_ENV, clean(&req.account.name, 100)),
        (EMAIL_ENV, clean(&req.account.email, 254)),
        (COMPUTER_ENV, clean(&req.computer, 100)),
        (VIEW_ONLY_ENV, if view_only { "1" } else { "0" }.into()),
    ]
}

/// Whether the dialog process's exit code means "accepted".
pub fn accepted(exit_code: u32) -> bool {
    exit_code == ACCEPTED
}

/// Asks with a dialog process of this user (the launcher's host, `kessl host`).
pub fn here(view_only: bool) -> Confirm {
    Confirm::new(move |req: GuestRequest| async move {
        match ask_here(&req, view_only).await {
            Ok(accept) => accept,
            Err(e) => {
                tracing::warn!("cannot ask about {}: {e:#}", req.account.email);
                false
            }
        }
    })
}

async fn ask_here(req: &GuestRequest, view_only: bool) -> Result<bool> {
    let exe = std::env::current_exe()?;
    let child = std::process::Command::new(exe)
        .arg("ask")
        .envs(environment(req, view_only))
        .spawn()
        .context("cannot start the question")?;
    let mut child = KillOnDrop(child);
    let code = wait(|| child.0.try_wait().ok().flatten().map(|s| s.code().unwrap_or(-1) as u32)).await;
    if code.is_none() {
        tracing::info!("nobody answered about {}", req.account.email);
    }
    Ok(code.is_some_and(accepted))
}

/// Ends the question if it is still up when dropped (no answer in time, the guest gave up).
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// The exit code of a question process, polled with `exited`; None after [`ASK_TIMEOUT`].
pub async fn wait(mut exited: impl FnMut() -> Option<u32>) -> Option<u32> {
    let deadline = tokio::time::Instant::now() + ASK_TIMEOUT;
    loop {
        if let Some(code) = exited() {
            return Some(code);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `kessl ask`: the question, as a dialog. Exits with [`ACCEPTED`] if the person says yes.
pub fn dialog() -> Result<()> {
    use windows::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, MessageBoxW,
    };
    use windows::core::HSTRING;
    let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(name), Some(email)) = (var(NAME_ENV), var(EMAIL_ENV)) else {
        anyhow::bail!("only the Kessl host starts this");
    };
    let computer = var(COMPUTER_ENV).unwrap_or_else(|| "another computer".into());
    let view_only = var(VIEW_ONLY_ENV).as_deref() == Some("1");
    let text = question(&name, &email, &computer, view_only);
    let answer = unsafe {
        MessageBoxW(
            None,
            &HSTRING::from(text),
            &HSTRING::from("Kessl: someone asks to connect"),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };
    if answer == IDYES {
        tracing::info!("{email} accepted");
        std::process::exit(ACCEPTED as i32);
    }
    tracing::info!("{email} refused");
    Ok(())
}

fn question(name: &str, email: &str, computer: &str, view_only: bool) -> String {
    let can = if view_only { "see this screen" } else { "see this screen and use this computer (keyboard, mouse, clipboard, files)" };
    format!(
        "{name} ({email}) asks to connect to this computer from {computer}.\n\n\
         If you accept, they can {can} until they disconnect.\n\n\
         Let them in? Without an answer within {} seconds, they are refused.",
        ASK_TIMEOUT.as_secs()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use kessl_proto::server::UserInfo;

    #[test]
    fn only_the_accepted_code_accepts() {
        assert!(accepted(ACCEPTED));
        for code in [0, 1, 2, 101, 6, 7, u32::MAX] {
            assert!(!accepted(code), "{code}");
        }
    }

    #[test]
    fn guest_values_are_cleaned() {
        let req = GuestRequest {
            session: 1,
            computer: "LAPTOP\r\nYes".into(),
            account: UserInfo { email: "b@example.org".into(), name: "B\u{0}ob".repeat(60) },
        };
        let env = environment(&req, true);
        let get = |n| env.iter().find(|(k, _)| *k == n).unwrap().1.clone();
        assert_eq!(get(COMPUTER_ENV), "LAPTOPYes");
        assert_eq!(get(NAME_ENV).chars().count(), 100);
        assert!(!get(NAME_ENV).contains('\0'));
        assert_eq!(get(VIEW_ONLY_ENV), "1");
        assert!(question("Bob", "b@example.org", "LAPTOP", true).contains("see this screen until"));
    }
}
