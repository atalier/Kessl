//! Self-registration (`KESSL_REGISTRATION`): someone gives an email, a name and a password; the
//! server mails a link to the address, and the account is created when it is followed. The
//! answer never tells whether the address has an account already (that address gets a mail
//! saying so instead). Accounts created this way get the server's default limits. With
//! `KESSL_REGISTRATION=approval`, the confirmed request waits for an administrator instead.

use crate::auth::{self, MIN_PASSWORD};
use crate::config::Registration;
use crate::pages::{self, RegisterValues};
use crate::privacy::ClientAddr;
use crate::web::{WebError, WebResult, server_name, valid_email};
use crate::{AppState, db, moderation};
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use serde::Deserialize;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a registration link works.
const LINK_HOURS: i64 = 24;
/// How long a confirmed request waits for an administrator.
const APPROVAL_DAYS: i64 = 30;
/// Mails to one address, and in all, per [`WINDOW`].
const PER_ADDRESS: usize = 3;
const IN_ALL: usize = 200;
const WINDOW: Duration = Duration::from_secs(3600);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/register", get(register_page).post(register))
        .route("/register/{token}", get(confirm_page).post(confirm))
}

/// Registration mails sent lately: bounds what the form makes the server send.
#[derive(Default)]
pub struct MailThrottle {
    sent: Mutex<VecDeque<(Instant, String)>>,
}

#[derive(Debug, PartialEq, Eq)]
enum Throttled {
    /// This address got enough links lately.
    Address,
    /// The server sent enough registration mails lately.
    Busy,
}

impl MailThrottle {
    /// Counts a mail to `email` sent `now`, unless too many were sent lately.
    fn allow(&self, email: &str, now: Instant) -> Result<(), Throttled> {
        let mut sent = self.sent.lock().unwrap();
        while sent.front().is_some_and(|(t, _)| now.saturating_duration_since(*t) >= WINDOW) {
            sent.pop_front();
        }
        if sent.len() >= IN_ALL {
            return Err(Throttled::Busy);
        }
        if sent.iter().filter(|(_, e)| e == email).count() >= PER_ADDRESS {
            return Err(Throttled::Address);
        }
        sent.push_back((now, email.to_string()));
        Ok(())
    }
}

/// How people register, when they can.
fn open(st: &AppState) -> Result<Registration, WebError> {
    st.cfg.registration.ok_or(WebError::Denied(StatusCode::NOT_FOUND, "This server does not take registrations."))
}

async fn register_page(State(st): State<AppState>, headers: HeaderMap) -> WebResult {
    let registration = open(&st)?;
    if auth::load_session(&st, &headers).await?.is_some() {
        return Ok(Redirect::to("/").into_response());
    }
    Ok(pages::register(None, &RegisterValues::default(), registration.approval).into_response())
}

#[derive(Deserialize)]
struct RegisterForm {
    email: String,
    name: String,
    password: String,
    confirm: String,
}

async fn register(State(st): State<AppState>, Form(f): Form<RegisterForm>) -> WebResult {
    let registration = open(&st)?;
    let email = f.email.trim().to_lowercase();
    let name = f.name.trim();
    let values = RegisterValues { email: &email, name };
    let refuse = |status: StatusCode, message: &str| {
        Ok((status, pages::register(Some(message), &values, registration.approval)).into_response())
    };
    if !valid_email(&email) {
        return refuse(StatusCode::BAD_REQUEST, "This email address is not valid.");
    }
    if name.is_empty() || name.chars().count() > 100 {
        return refuse(StatusCode::BAD_REQUEST, "The name must have 1 to 100 characters.");
    }
    if f.password.chars().count() < MIN_PASSWORD {
        return refuse(StatusCode::BAD_REQUEST, "The password needs at least 8 characters.");
    }
    if f.password != f.confirm {
        return refuse(StatusCode::BAD_REQUEST, "The two passwords differ.");
    }
    let Some(mailer) = &st.mailer else { return Err(anyhow::anyhow!("registration is on without a mail server").into()) };
    match st.mail_throttle.allow(&email, Instant::now()) {
        Ok(()) => {}
        Err(Throttled::Address) => {
            let message = "Several links were sent to this address in the last hour: use the latest one, or try again later.";
            return refuse(StatusCode::TOO_MANY_REQUESTS, message);
        }
        Err(Throttled::Busy) => {
            tracing::warn!("registration mails: {IN_ALL} in the last hour, refusing more");
            let message = "Too many registrations right now: try again in an hour.";
            return refuse(StatusCode::SERVICE_UNAVAILABLE, message);
        }
    }
    let server = server_name(&st);
    let url = &st.cfg.public_url;
    // either way: the time taken tells nothing
    let hash = auth::hash_password_async(f.password.clone()).await?;
    let (subject, body) = if db::email_banned(&st.db, &email).await? {
        tracing::info!("registration for {email}, which is banned: told so by mail");
        (
            "Your Kessl account request".to_string(),
            format!(
                "Hello,\n\nSomeone, probably you, asked for a Kessl account on {server} with this address. This \
                 address cannot have an account on this server: it was banned.\n"
            ),
        )
    } else if db::user_by_email(&st.db, &email).await?.is_some() {
        tracing::info!("registration for {email}, which has an account: told so by mail");
        (
            "Your Kessl account".to_string(),
            format!(
                "Hello,\n\nSomeone, probably you, asked for a Kessl account on {server} with this address, but it has \
                 one already. Sign in at:\n\n{url}/login\n\nForgot your password? Ask the server's administrator to set \
                 a new one.\n\nIf you did not ask for an account, ignore this message.\n"
            ),
        )
    } else if registration.approval && db::registration_waiting(&st.db, &email).await? {
        tracing::info!("registration for {email}, which waits for approval: told so by mail");
        (
            "Your Kessl account request".to_string(),
            format!(
                "Hello,\n\nSomeone, probably you, asked for a Kessl account on {server} with this address. A request \
                 from it already waits for the administrator: you will get a mail once they answer.\n"
            ),
        )
    } else {
        let token = auth::random_token();
        let expires = chrono::Utc::now() + chrono::Duration::hours(LINK_HOURS);
        db::create_registration(&st.db, &auth::token_hash(&token), &email, name, &hash, expires).await?;
        tracing::info!("registration for {email}: link sent");
        let then = if registration.approval {
            "confirm your address. The server's administrator then approves the account: you will get a mail"
        } else {
            "create your account"
        };
        (
            "Confirm your Kessl account".to_string(),
            format!(
                "Hello {name},\n\nSomeone, probably you, asked for a Kessl account on {server} with this address. Open \
                 this link within {LINK_HOURS} hours to {then}:\n\n{url}/register/{token}\n\nIf you did not ask for it, \
                 ignore this message: no account is created without the link.\n"
            ),
        )
    };
    if let Err(e) = mailer.send(&email, &subject, body).await {
        tracing::error!("registration mail: {e:#}");
        return refuse(StatusCode::BAD_GATEWAY, "The server could not send the email. Try again later.");
    }
    Ok(pages::register_sent(&email).into_response())
}

async fn confirm_page(State(st): State<AppState>, Path(token): Path<String>) -> WebResult {
    let registration = open(&st)?;
    match db::registration(&st.db, &auth::token_hash(&token)).await? {
        Some(r) if r.confirmed_at.is_some() => Ok(pages::register_waiting(&r.email).into_response()),
        Some(r) => Ok(pages::register_confirm(&r, &token, registration.approval).into_response()),
        None => Ok((StatusCode::NOT_FOUND, pages::register_link_invalid()).into_response()),
    }
}

/// Whether a form was posted from this server's own pages (browsers say so). Another site could
/// otherwise sign a visitor in to an account it registered.
fn same_origin(headers: &HeaderMap) -> bool {
    match headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        Some(site) => site == "same-origin" || site == "none",
        None => true, // older browsers, scripts
    }
}

async fn confirm(
    State(st): State<AppState>,
    headers: HeaderMap,
    from: ClientAddr,
    Path(token): Path<String>,
) -> WebResult {
    let registration = open(&st)?;
    if !same_origin(&headers) {
        return Err(WebError::Denied(StatusCode::FORBIDDEN, "Open the link from the email, then confirm on that page."));
    }
    let token_hash = auth::token_hash(&token);
    if let Some(r) = db::registration(&st.db, &token_hash).await?
        && db::email_banned(&st.db, &r.email).await?
    {
        return Err(WebError::Denied(StatusCode::FORBIDDEN, "This address cannot have an account on this server."));
    }
    if registration.approval {
        let expires = chrono::Utc::now() + chrono::Duration::days(APPROVAL_DAYS);
        let address = st.cfg.legal_records.then_some(from.0.as_str());
        return match db::confirm_registration(&st.db, &token_hash, expires, address).await? {
            Some(r) => {
                tracing::info!("{} confirmed their address: waiting for approval", r.email);
                moderation::tell_admins(&st, &r).await;
                Ok(pages::register_waiting(&r.email).into_response())
            }
            None => Ok((StatusCode::NOT_FOUND, pages::register_link_invalid()).into_response()),
        };
    }
    let limits = registration.limits;
    match db::complete_registration(&st.db, db::Completing::Link(&token_hash), limits).await {
        Ok(Some((id, r))) => {
            tracing::info!("{} registered (limits {limits:?})", r.email);
            st.records.add(from.record(id, "registered"));
            let cookie = auth::start_session(&st, id).await?;
            Ok(([(header::SET_COOKIE, cookie)], Redirect::to("/?done=welcome")).into_response())
        }
        Ok(None) => Ok((StatusCode::NOT_FOUND, pages::register_link_invalid()).into_response()),
        Err(e) if db::is_duplicate(&e) => {
            let message = "This address has an account already: sign in with it.";
            Ok((StatusCode::CONFLICT, pages::error("Already registered", message)).into_response())
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle() {
        let t = MailThrottle::default();
        let t0 = Instant::now();
        for _ in 0..PER_ADDRESS {
            assert_eq!(t.allow("a@x.org", t0), Ok(()));
        }
        assert_eq!(t.allow("a@x.org", t0), Err(Throttled::Address));
        assert_eq!(t.allow("b@x.org", t0), Ok(()), "other addresses still get theirs");
        assert_eq!(t.allow("a@x.org", t0 + WINDOW), Ok(()), "an hour later");
        let t = MailThrottle::default();
        for i in 0..IN_ALL {
            assert_eq!(t.allow(&format!("{i}@x.org"), t0), Ok(()));
        }
        assert_eq!(t.allow("new@x.org", t0), Err(Throttled::Busy));
        assert_eq!(t.allow("new@x.org", t0 + WINDOW), Ok(()));
    }

    #[test]
    fn origins() {
        let mut h = HeaderMap::new();
        assert!(same_origin(&h));
        h.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(same_origin(&h));
        h.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!same_origin(&h));
        h.insert("sec-fetch-site", "same-site".parse().unwrap());
        assert!(!same_origin(&h));
    }
}
