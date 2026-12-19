//! Authentication: password hashing (argon2id), browser sessions (random token in an HttpOnly
//! cookie, its hash in the database), CSRF tokens, sign-in throttling.

use crate::web::WebError;
use crate::{AppState, db};
use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const SESSION_COOKIE: &str = "kessl_session";
const SESSION_DAYS: i64 = 7;
pub const MIN_PASSWORD: usize = 8;

/// 256 random bits, hex.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS random generator");
    hex::encode(bytes)
}

pub fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default().hash_password(password.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}

/// Checks `password` against `hash`. Without a hash (no such user, or single sign-on only) it
/// spends the same time and fails, so timing does not tell which accounts exist.
pub fn verify_password(password: &str, hash: Option<&str>) -> bool {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let dummy = DUMMY.get_or_init(|| hash_password("not a password").unwrap_or_default());
    let (hash, real) = match hash {
        Some(h) => (h, true),
        None => (dummy.as_str(), false),
    };
    let ok = PasswordHash::new(hash)
        .is_ok_and(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok());
    ok && real
}

/// Password hashing takes tens of milliseconds: off the async workers.
pub async fn hash_password_async(password: String) -> anyhow::Result<String> {
    tokio::task::spawn_blocking(move || hash_password(&password)).await?
}

pub async fn verify_password_async(password: String, hash: Option<String>) -> anyhow::Result<bool> {
    Ok(tokio::task::spawn_blocking(move || verify_password(&password, hash.as_deref())).await?)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k == name).then_some(v)
        })
}

/// A `Set-Cookie` value: HttpOnly, SameSite=Lax (sent on top-level navigations back from a
/// single sign-on provider, not on cross-site posts).
pub fn cookie_header(name: &str, value: &str, path: &str, max_age: i64, secure: bool) -> String {
    format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={max_age}{}", if secure { "; Secure" } else { "" })
}

fn session_cookie(token: &str, max_age: i64, secure: bool) -> String {
    cookie_header(SESSION_COOKIE, token, "/", max_age, secure)
}

pub fn clear_session_cookie(secure: bool) -> String {
    session_cookie("", 0, secure)
}

/// A local path to return to after signing in (never another site).
pub fn safe_next(next: &str) -> &str {
    if next.starts_with('/') && !next.starts_with("//") && !next.contains('\\') { next } else { "/" }
}

/// Opens a browser session; returns its `Set-Cookie` value.
pub async fn start_session(state: &AppState, user_id: i64) -> anyhow::Result<String> {
    let token = random_token();
    let expires = chrono::Utc::now() + chrono::Duration::days(SESSION_DAYS);
    db::create_session(&state.db, &token_hash(&token), user_id, &random_token(), expires).await?;
    db::touch_login(&state.db, user_id).await?;
    Ok(session_cookie(&token, SESSION_DAYS * 86400, state.cfg.secure_cookies()))
}

/// The signed-in user of a request.
pub struct Session {
    pub user: db::User,
    pub csrf: String,
    pub token_hash: Vec<u8>,
}

impl Session {
    /// Forms carry the session's CSRF token (on top of SameSite cookies).
    pub fn check_csrf(&self, csrf: &str) -> Result<(), WebError> {
        if constant_time_eq(csrf.as_bytes(), self.csrf.as_bytes()) {
            Ok(())
        } else {
            Err(WebError::Denied(StatusCode::FORBIDDEN, "This form expired: reload the page and try again."))
        }
    }
}

pub async fn load_session(state: &AppState, headers: &HeaderMap) -> anyhow::Result<Option<Session>> {
    let Some(token) = cookie(headers, SESSION_COOKIE).filter(|t| !t.is_empty()) else { return Ok(None) };
    let hash = token_hash(token);
    Ok(db::session_user(&state.db, &hash)
        .await?
        .filter(|row| !row.user.disabled)
        .map(|row| Session { user: row.user, csrf: row.csrf, token_hash: hash }))
}

impl FromRequestParts<AppState> for Session {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        match load_session(state, &parts.headers).await {
            Ok(Some(s)) => Ok(s),
            Ok(None) => {
                let next = match (&parts.method, parts.uri.path_and_query()) {
                    (&Method::GET, Some(p)) if p.as_str() != "/" => {
                        format!("?next={}", url::form_urlencoded::byte_serialize(p.as_str().as_bytes()).collect::<String>())
                    }
                    _ => String::new(),
                };
                Err(Redirect::to(&format!("/login{next}")).into_response())
            }
            Err(e) => Err(WebError::Internal(e).into_response()),
        }
    }
}

/// A signed-in administrator.
pub struct Admin(pub Session);

impl FromRequestParts<AppState> for Admin {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let session = Session::from_request_parts(parts, state).await?;
        if session.user.is_admin {
            Ok(Admin(session))
        } else {
            Err(WebError::Denied(StatusCode::FORBIDDEN, "This page is for administrators.").into_response())
        }
    }
}

/// Failed sign-ins per account: after 10 in 15 minutes, the account is locked for the rest of
/// the window (slows password guessing; the server is meant to face the internet).
#[derive(Default)]
pub struct LoginLimiter {
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

const MAX_FAILURES: u32 = 10;
const WINDOW: Duration = Duration::from_secs(15 * 60);

impl LoginLimiter {
    pub fn blocked(&self, key: &str) -> bool {
        let mut map = self.failures.lock().unwrap();
        map.retain(|_, (_, since)| since.elapsed() < WINDOW);
        map.get(key).is_some_and(|(n, _)| *n >= MAX_FAILURES)
    }

    pub fn failed(&self, key: &str) {
        let mut map = self.failures.lock().unwrap();
        if map.len() > 100_000 {
            map.clear(); // bounded memory under a spray of made-up accounts
        }
        map.entry(key.to_string()).or_insert((0, Instant::now())).0 += 1;
    }

    pub fn succeeded(&self, key: &str) {
        self.failures.lock().unwrap().remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let hash = hash_password("correct horse").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct horse", Some(&hash)));
        assert!(!verify_password("wrong horse", Some(&hash)));
        assert!(!verify_password("correct horse", None));
        assert!(!verify_password("x", Some("not a hash")));
    }

    #[test]
    fn cookies_and_redirects() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "a=1; kessl_session=abc; b=2".parse().unwrap());
        assert_eq!(cookie(&h, SESSION_COOKIE), Some("abc"));
        assert_eq!(cookie(&h, "c"), None);
        assert_eq!(safe_next("/admin/users"), "/admin/users");
        assert_eq!(safe_next("//evil.example"), "/");
        assert_eq!(safe_next("https://evil.example"), "/");
        assert_eq!(safe_next("/\\evil.example"), "/");
        assert!(session_cookie("t", 10, true).contains("; Secure"));
        assert!(!session_cookie("t", 10, false).contains("Secure"));
        assert_eq!(random_token().len(), 64);
    }

    #[test]
    fn limiter() {
        let l = LoginLimiter::default();
        for _ in 0..MAX_FAILURES {
            assert!(!l.blocked("a@b"));
            l.failed("a@b");
        }
        assert!(l.blocked("a@b"));
        assert!(!l.blocked("c@d"));
        l.succeeded("a@b");
        assert!(!l.blocked("a@b"));
    }
}
