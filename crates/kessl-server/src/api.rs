//! JSON API for the kessl app (`kessl_proto::server`): sign-in with the device authorization
//! flow, the account's computers, session reports.

use crate::auth::{random_token, token_hash};
use crate::{AppState, db};
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use kessl_proto::server::{
    self as api, Computer, Computers, LoginDone, LoginPending, LoginPoll, LoginStart, Me, ServerInfo, SessionReport,
    UserInfo,
};

/// Lifetime of a pending app sign-in.
const LOGIN_SECONDS: i64 = 600;
const POLL_SECONDS: u64 = 2;
/// Unauthenticated callers create pending sign-ins: bounded.
const MAX_PENDING_LOGINS: i64 = 10_000;
/// Session reports a computer may send in an hour (sessions last minutes: more is a loop).
const SESSION_REPORTS_PER_HOUR: i64 = 120;
/// User codes: no vowels (no words), no look-alikes.
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

pub enum ApiError {
    Status(StatusCode, &'static str),
    Internal(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        Self::Internal(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::Status(status, error) => (status, error),
            Self::Internal(e) => {
                tracing::error!("{e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        };
        (status, Json(api::ApiError { error: error.into() })).into_response()
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

/// An app signed in to an enabled account (`Authorization: Bearer <token>`).
pub struct AppAuth {
    pub computer: db::Computer,
    pub user: db::User,
}

/// Finds the computer and user of an app token.
pub async fn authenticate(st: &AppState, token: &str) -> anyhow::Result<Option<AppAuth>> {
    Ok(db::computer_by_token(&st.db, &token_hash(token)).await?.map(|(computer, user)| AppAuth { computer, user }))
}

impl FromRequestParts<AppState> for AppAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty());
        match token {
            Some(token) => authenticate(st, token).await?,
            None => None,
        }
        .ok_or(ApiError::Status(StatusCode::UNAUTHORIZED, api::UNAUTHORIZED))
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/info", get(info))
        .route("/api/v1/login", post(login_start))
        .route("/api/v1/login/poll", post(login_poll))
        .route("/api/v1/me", get(me))
        .route("/api/v1/computers", get(computers))
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/sessions", post(session_report))
}

async fn info(State(st): State<AppState>) -> Json<ServerInfo> {
    Json(ServerInfo {
        rendezvous_host: st.cfg.rendezvous_host.clone(),
        rendezvous_port: st.cfg.rendezvous_port,
        fingerprint: st.rdv.fingerprint.clone(),
        relay: st.rdv.relay_enabled(),
        // older apps read it: one-time codes do not go through servers any more
        codes: false,
        presence: true,
    })
}

fn user_info(u: &db::User) -> UserInfo {
    UserInfo { email: u.email.clone(), name: u.name.clone() }
}

pub fn new_user_code() -> String {
    let mut code = String::with_capacity(9);
    while code.len() < 9 {
        let mut byte = [0u8];
        getrandom::fill(&mut byte).expect("OS random generator");
        // rejection sampling: no modulo bias
        if (byte[0] as usize) < 256 - 256 % USER_CODE_ALPHABET.len() {
            if code.len() == 4 {
                code.push('-');
            }
            code.push(USER_CODE_ALPHABET[byte[0] as usize % USER_CODE_ALPHABET.len()] as char);
        }
    }
    code
}

/// As typed by someone: "bcdf ghjk" → "BCDF-GHJK".
pub fn normalize_user_code(input: &str) -> Option<String> {
    let letters: String = input.chars().filter(char::is_ascii_alphabetic).map(|c| c.to_ascii_uppercase()).collect();
    (letters.len() == 8 && letters.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)))
        .then(|| format!("{}-{}", &letters[..4], &letters[4..]))
}

async fn login_start(State(st): State<AppState>, Json(req): Json<LoginStart>) -> ApiResult<LoginPending> {
    let name = req.name.trim();
    let machine_ok = (1..=64).contains(&req.machine_id.len())
        && req.machine_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !machine_ok || name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::Status(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    if db::pending_logins(&st.db).await? >= MAX_PENDING_LOGINS {
        return Err(ApiError::Status(StatusCode::SERVICE_UNAVAILABLE, "too_many_pending_logins"));
    }
    let device_code = random_token();
    let expires = chrono::Utc::now() + chrono::Duration::seconds(LOGIN_SECONDS);
    let user_code = loop {
        let code = new_user_code();
        match db::create_device_login(&st.db, &token_hash(&device_code), &code, &req.machine_id, name, req.can_host, expires).await {
            Ok(()) => break code,
            Err(e) if db::is_duplicate(&e) => continue, // user code taken: draw again
            Err(e) => return Err(e.into()),
        }
    };
    Ok(Json(LoginPending {
        device_code,
        verification_url: format!("{}{}?code={user_code}", st.cfg.public_url, api::DEVICE_PAGE),
        user_code,
        expires_in: LOGIN_SECONDS as u64,
        interval: POLL_SECONDS,
    }))
}

async fn login_poll(State(st): State<AppState>, Json(req): Json<LoginPoll>) -> ApiResult<LoginDone> {
    let hash = token_hash(&req.device_code);
    let pending = |error| Err(ApiError::Status(StatusCode::BAD_REQUEST, error));
    match db::device_login_by_device_code(&st.db, &hash).await? {
        None => return pending(api::EXPIRED), // unknown, expired, denied or already completed
        Some(login) if login.approved_by.is_none() => return pending(api::PENDING),
        Some(_) => {}
    }
    let token = random_token();
    let Some((computer_id, user)) = db::complete_device_login(&st.db, &hash, &token_hash(&token)).await? else {
        return pending(api::EXPIRED);
    };
    tracing::info!("{} signed in the app on computer {computer_id}", user.email);
    Ok(Json(LoginDone { token, computer_id, user: user_info(&user) }))
}

async fn me(State(st): State<AppState>, auth: AppAuth) -> ApiResult<Me> {
    db::touch_computer(&st.db, auth.computer.id).await?;
    Ok(Json(Me { computer_id: auth.computer.id, computer_name: auth.computer.name, user: user_info(&auth.user) }))
}

async fn computers(State(st): State<AppState>, auth: AppAuth) -> ApiResult<Computers> {
    db::touch_computer(&st.db, auth.computer.id).await?;
    let computers = db::computers_of(&st.db, auth.user.id).await?;
    let shared = db::shared_with(&st.db, auth.user.id).await?;
    let computer = |c: db::Computer, owner: Option<UserInfo>, co_owner: bool| Computer {
        online: st.is_online(c.id),
        // someone it is merely shared with is not told when the owner uses it
        guests: if owner.is_none() || co_owner { st.rdv.guests(c.id) } else { 0 },
        last_seen: c.last_seen_at.map(|t| t.timestamp()),
        id: c.id,
        name: c.name,
        owner,
        co_owner,
    };
    Ok(Json(Computers {
        // TVs and phones cannot be connected to: not in the apps' lists
        computers: computers.into_iter().filter(|c| c.can_host).map(|c| computer(c, None, false)).collect(),
        shared: shared
            .into_iter()
            .map(|s| computer(s.computer, Some(UserInfo { email: s.owner_email, name: s.owner_name }), s.co_owner))
            .collect(),
    }))
}

/// How a session went, from the guest app (whose user agreed to send reports).
async fn session_report(State(st): State<AppState>, auth: AppAuth, Json(mut r): Json<SessionReport>) -> Result<StatusCode, ApiError> {
    let host = r.host_name.trim();
    let sane = r.seconds.is_finite()
        && (0.0..=7.0 * 86_400.0).contains(&r.seconds)
        && !host.is_empty()
        && host.chars().count() <= 100
        && r.streams.len() <= 16
        && r.timeline.len() <= 1_000
        && r.step > 0;
    let Some(app) = crate::rendezvous::app_version(Some(r.app.clone())).filter(|_| sane) else {
        return Err(ApiError::Status(StatusCode::BAD_REQUEST, "invalid_request"));
    };
    if db::session_reports_last_hour(&st.db, auth.computer.id).await? >= SESSION_REPORTS_PER_HOUR {
        return Err(ApiError::Status(StatusCode::TOO_MANY_REQUESTS, "too_many_reports"));
    }
    r.error = r.error.map(|e| e.chars().take(1_000).collect());
    let id = db::insert_session_report(&st.db, &auth.computer, &app, &r).await?;
    tracing::info!("session report {id}: {} → {}, {:.0} s", auth.computer.name, host, r.seconds);
    Ok(StatusCode::NO_CONTENT)
}

async fn logout(State(st): State<AppState>, auth: AppAuth) -> Result<StatusCode, ApiError> {
    db::delete_computer(&st.db, auth.computer.id, auth.user.id).await?;
    st.rdv.kick(Some(auth.computer.id), None);
    tracing::info!("{} signed the app out on computer {}", auth.user.email, auth.computer.id);
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes() {
        for _ in 0..50 {
            let code = new_user_code();
            assert_eq!(code.len(), 9);
            assert_eq!(normalize_user_code(&code).as_deref(), Some(code.as_str()));
        }
        assert_eq!(normalize_user_code(" bcdf ghjk ").as_deref(), Some("BCDF-GHJK"));
        assert_eq!(normalize_user_code("BCDF-GHJ"), None);
        assert_eq!(normalize_user_code("ABCD-EFGH"), None); // vowels never appear
    }
}
