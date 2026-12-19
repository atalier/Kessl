//! The app's side of a kessl server: signing in (device authorization: the user approves in
//! the browser, where single sign-on works), the account's computers, session reports, signing
//! out.
//! Blocking HTTP: call from a thread that may wait.

use crate::store::Account;
use anyhow::{Context, Result, anyhow, bail};
use kessl_proto::server::{
    self as api, Computer, Computers, LoginDone, LoginPending, LoginPoll, LoginStart, ServerInfo, SessionReport,
};
use serde::de::DeserializeOwned;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The server no longer knows this app (signed out from the web, account disabled).
#[derive(Debug)]
pub struct SignedOut;

impl std::fmt::Display for SignedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this app is signed out of the server: sign in again")
    }
}

impl std::error::Error for SignedOut {}

/// The system resolver, IPv4 addresses first (like the rendezvous): ureq tries the addresses one
/// after the other, and on Windows a refused connection takes 2 s (`localhost` is ::1 first).
#[derive(Debug, Default)]
struct Ipv4First(ureq::unversioned::resolver::DefaultResolver);

impl ureq::unversioned::resolver::Resolver for Ipv4First {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let mut addrs = self.0.resolve(uri, config, timeout)?;
        addrs.sort_by_key(|a| a.is_ipv6()); // stable: keeps the system's order within a family
        Ok(addrs)
    }
}

/// One agent for the process: calls in a row reuse its connection.
fn agent() -> ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT
        .get_or_init(|| {
            kessl_net::init(); // TLS: the process's rustls provider (ring)
            let config = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(15)))
                .http_status_as_error(false)
                .user_agent(concat!("kessl/", env!("CARGO_PKG_VERSION")))
                .build();
            ureq::Agent::with_parts(config, ureq::unversioned::transport::DefaultConnector::default(), Ipv4First::default())
        })
        .clone()
}

/// What the user typed → the server URL: "kessl.example.org" is `https://kessl.example.org`.
pub fn normalize_url(input: &str) -> Result<String> {
    let s = input.trim().trim_end_matches('/');
    let s = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let url = url::Url::parse(&s).context("not a server address")?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        bail!("not a server address (https://…)");
    }
    Ok(s)
}

/// The JSON of a successful answer, or the API error code.
fn answer<T: DeserializeOwned>(res: Result<ureq::http::Response<ureq::Body>, ureq::Error>, server: &str) -> Result<Result<T, String>> {
    let mut res = res.map_err(|e| anyhow!("cannot reach {server}: {e}"))?;
    if res.status().is_success() {
        return Ok(Ok(res.body_mut().read_json().context("unexpected answer from the server")?));
    }
    let status = res.status();
    match res.body_mut().read_json::<api::ApiError>() {
        Ok(e) => Ok(Err(e.error)),
        Err(_) => bail!("{server} answered {status}: is it a Kessl server?"),
    }
}

pub fn info(server: &str) -> Result<ServerInfo> {
    answer(agent().get(format!("{server}{}/info", api::API)).call(), server)?
        .map_err(|e| anyhow!("server error: {e}"))
}

/// The approval page to open. The server gives it at its public URL, where single sign-on
/// comes back; but if that URL does not lead to this server (`KESSL_PUBLIC_URL` left at
/// another port than the one published, say), the page is opened at the address this app
/// reached the server at.
fn approval_url(server: &str, info: &ServerInfo, verification_url: &str) -> String {
    let origin = |u: &str| url::Url::parse(u).map(|u| u.origin());
    let Some((public, page)) = verification_url.split_once(api::DEVICE_PAGE) else {
        return verification_url.to_string();
    };
    if matches!((origin(server), origin(public)), (Ok(a), Ok(b)) if a == b) {
        return verification_url.to_string();
    }
    let probe = agent()
        .get(format!("{public}{}/info", api::API))
        .config()
        .timeout_global(Some(Duration::from_secs(3)))
        .build()
        .call();
    match answer::<ServerInfo>(probe, public) {
        // same server key: the same server under another name
        Ok(Ok(other)) if other.fingerprint == info.fingerprint => verification_url.to_string(),
        _ => {
            tracing::warn!(
                "the server's public URL {public} does not lead to it (set KESSL_PUBLIC_URL on the server): \
                 using {server}"
            );
            format!("{server}{}{page}", api::DEVICE_PAGE)
        }
    }
}

/// Opens an http(s) URL in the default browser.
pub fn open_browser(url: &str) -> Result<()> {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::HSTRING;
    let parsed = url::Url::parse(url)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("refusing to open {url}");
    }
    if std::env::var_os("KESSL_NO_BROWSER").is_some() {
        bail!("KESSL_NO_BROWSER is set");
    }
    let result = unsafe { ShellExecuteW(None, &HSTRING::from("open"), &HSTRING::from(url), None, None, SW_SHOWNORMAL) };
    // ShellExecute returns a value > 32 on success
    if result.0 as usize <= 32 {
        bail!("cannot open the browser");
    }
    Ok(())
}

/// Signs this computer in: `pending` gets the code to show (the browser is opened on the
/// approval page); returns once approved. `cancel` stops waiting.
pub fn login(
    server: &str,
    machine_id: &str,
    name: &str,
    pending: impl FnOnce(&LoginPending),
    cancel: &AtomicBool,
) -> Result<Account> {
    let agent = agent();
    let info = info(server)?;
    let start = LoginStart { machine_id: machine_id.to_string(), name: name.to_string(), can_host: true };
    let mut login: LoginPending = answer(agent.post(format!("{server}{}/login", api::API)).send_json(&start), server)?
        .map_err(|e| anyhow!("the server refused the sign-in: {e}"))?;
    login.verification_url = approval_url(server, &info, &login.verification_url);
    if let Err(e) = open_browser(&login.verification_url) {
        tracing::warn!("{e:#}: open {} yourself", login.verification_url);
    }
    pending(&login);
    let deadline = Instant::now() + Duration::from_secs(login.expires_in);
    let poll = LoginPoll { device_code: login.device_code.clone() };
    loop {
        // in small steps: cancelling should not wait for the whole interval
        for _ in 0..login.interval.max(1) * 10 {
            if cancel.load(Ordering::Relaxed) {
                bail!("sign-in cancelled");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if Instant::now() > deadline {
            bail!("the sign-in expired: try again");
        }
        let res = agent.post(format!("{server}{}/login/poll", api::API)).send_json(&poll);
        match answer::<LoginDone>(res, server)? {
            Ok(done) => {
                let account = Account::new(server, &done, info).context("cannot encrypt the app token")?;
                tracing::info!("signed in to {server} as {}", done.user.email);
                return Ok(account);
            }
            Err(e) if e == api::PENDING => continue,
            Err(e) if e == api::EXPIRED => bail!("the sign-in expired or was cancelled in the browser"),
            Err(e) => bail!("sign-in failed: {e}"),
        }
    }
}

fn token(account: &Account) -> Result<String> {
    account.token().context("cannot read the app token (saved by another Windows user?): sign in again")
}

/// The account's computers, then those other accounts let it connect to (with their `owner`).
pub fn computers(account: &Account) -> Result<Vec<Computer>> {
    let res = agent()
        .get(format!("{}{}/computers", account.server, api::API))
        .header("Authorization", format!("Bearer {}", token(account)?))
        .call();
    match answer::<Computers>(res, &account.server)? {
        Ok(list) => Ok(list.computers.into_iter().chain(list.shared).collect()),
        Err(e) if e == api::UNAUTHORIZED => Err(SignedOut.into()),
        Err(e) => bail!("server error: {e}"),
    }
}

/// Sends how a session went (the user agreed to send reports).
pub fn report_session(account: &Account, report: &SessionReport) -> Result<()> {
    let res = agent()
        .post(format!("{}{}/sessions", account.server, api::API))
        .header("Authorization", format!("Bearer {}", token(account)?))
        .config()
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .send_json(report);
    let mut res = res.map_err(|e| anyhow!("cannot reach {}: {e}", account.server))?;
    if res.status().is_success() {
        return Ok(());
    }
    let status = res.status();
    match res.body_mut().read_json::<api::ApiError>() {
        Ok(e) => bail!("the server refused it: {}", e.error),
        Err(_) => bail!("{} answered {status} (a server without session reports?)", account.server),
    }
}

/// Forgets this app's token on the server (best effort: signing out locally works anyway).
pub fn logout(account: &Account) {
    let Ok(token) = token(account) else { return };
    let res =
        agent().post(format!("{}{}/logout", account.server, api::API)).header("Authorization", format!("Bearer {token}")).send_empty();
    if let Err(e) = res {
        tracing::warn!("cannot sign out on {}: {e}", account.server);
    }
}

/// What the host and client need to go through the server, with fresh rendezvous info.
pub fn server_account(account: &Account) -> Result<(ServerInfo, String)> {
    let info = info(&account.server).unwrap_or_else(|e| {
        tracing::warn!("{e:#}: using the saved server information");
        account.info.clone()
    });
    Ok((info, token(account)?))
}

#[cfg(test)]
mod tests {
    #[test]
    fn urls() {
        assert_eq!(super::normalize_url("kessl.example.org/").unwrap(), "https://kessl.example.org");
        assert_eq!(super::normalize_url(" http://localhost:8080 ").unwrap(), "http://localhost:8080");
        assert!(super::normalize_url("ftp://x").is_err());
        assert!(super::normalize_url("").is_err());
    }
}
