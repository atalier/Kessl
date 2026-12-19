//! Web administration: routes and form handlers.

use crate::auth::{self, Admin, MIN_PASSWORD, Session};
use crate::oidc::{self, Identity, Oidc};
use crate::pages::{self, NewUserValues};
use crate::{AppState, api, db};
use axum::Router;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{AppendHeaders, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;

pub enum WebError {
    /// A bug or an outage: logged, shown as a generic error.
    Internal(anyhow::Error),
    /// Refused, with a message for the user.
    Denied(StatusCode, &'static str),
}

impl<E: Into<anyhow::Error>> From<E> for WebError {
    fn from(e: E) -> Self {
        Self::Internal(e.into())
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        match self {
            Self::Internal(e) => {
                tracing::error!("{e:#}");
                let page = pages::error("Something went wrong", "The error was logged on the server.");
                (StatusCode::INTERNAL_SERVER_ERROR, page).into_response()
            }
            Self::Denied(status, message) => {
                let title = status.canonical_reason().unwrap_or("Refused");
                (status, pages::error(title, message)).into_response()
            }
        }
    }
}

type WebResult = Result<Response, WebError>;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_page).post(login))
        .route("/login/sso", get(sso_start))
        .route(oidc::CALLBACK_PATH, get(sso_callback))
        .route("/logout", post(logout))
        .route(kessl_proto::server::DEVICE_PAGE, get(device_page).post(device_answer))
        .route("/computers/{id}", get(computer_page))
        .route("/computers/{id}/people", post(computer_allow))
        .route("/computers/{id}/people/{user_id}/remove", post(computer_disallow))
        .route("/computers/{id}/signout", post(computer_signout))
        .route("/account", get(account))
        .route("/account/password", post(change_password))
        .route("/account/signout-others", post(signout_others))
        .route("/admin/users", get(users).post(create_user))
        .route("/admin/users/{id}", get(user_page).post(update_user))
        .route("/admin/users/{id}/password", post(reset_password))
        .route("/admin/users/{id}/delete", post(delete_user))
        .route("/admin/users/{id}/unlink-sso", post(unlink_sso))
        .route("/admin/connections", get(connections))
        .route("/admin/sessions", get(sessions))
        .route("/admin/sessions/{id}", get(session_page))
        .route("/download/{key}/{name}", get(download))
        .route("/join", get(join))
        .route("/static/style.css", get(stylesheet))
        .route("/healthz", get(|| async { "ok" }))
        .merge(api::routes())
        .layer(middleware::map_response(security_headers))
        .with_state(state)
}

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    // a page may say its own policy
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    }
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

const CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; \
                   frame-ancestors 'none'; base-uri 'none'";

pub const STYLE: &str = include_str!("../assets/style.css");
/// Where web links to share links through this server (`/join#kessl://…`, older versions) lead:
/// they are no longer accepted, this says why and what to do. The link (in the fragment) is
/// never sent here, and no script reads it.
async fn join(State(st): State<AppState>) -> Response {
    pages::join(&st.downloads).into_response()
}

/// The stylesheet's URL, versioned by its content: browsers keep it for good, and fetch the
/// new one after an upgrade.
pub fn stylesheet_url() -> &'static str {
    static URL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        use sha2::Digest;
        format!("/static/style.css?v={}", &hex::encode(sha2::Sha256::digest(STYLE))[..12])
    });
    &URL
}

async fn stylesheet() -> Response {
    let cache = "public, max-age=31536000, immutable";
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8"), (header::CACHE_CONTROL, cache)], STYLE).into_response()
}

/// `?done=<code>` after a successful form: the message to show.
#[derive(Deserialize, Default)]
struct Done {
    done: Option<String>,
}

impl Done {
    fn message(&self) -> Option<&'static str> {
        Some(match self.done.as_deref()? {
            "created" => "User added.",
            "saved" => "Changes saved.",
            "password" => "Password saved.",
            "deleted" => "User deleted.",
            "signedout" => "Every other browser is signed out.",
            "unlinked" => "Single sign-on unlinked.",
            "computer" => "The computer is signed out.",
            "allowed" => "They can connect now (the person at the computer's screen accepts each session).",
            "removed" => "Removed: they can no longer connect.",
            _ => return None,
        })
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn dashboard(State(st): State<AppState>, session: Session, Query(done): Query<Done>) -> WebResult {
    let computers = db::computers_of(&st.db, session.user.id).await?;
    let shared = db::shared_with(&st.db, session.user.id).await?;
    let app = pages::AppDownloads { files: &st.downloads, server_url: &st.cfg.public_url };
    Ok(pages::dashboard(&session, &computers, &shared, |id| st.is_online(id), &app, done.message()).into_response())
}

/// One of the session user's computers that can be connected to.
async fn own_host(st: &AppState, session: &Session, id: i64) -> Result<db::Computer, WebError> {
    db::own_computer(&st.db, id, session.user.id)
        .await?
        .filter(|c| c.can_host)
        .ok_or(WebError::Denied(StatusCode::NOT_FOUND, "You have no such computer."))
}

async fn computer_page(State(st): State<AppState>, session: Session, Path(id): Path<i64>, Query(done): Query<Done>) -> WebResult {
    let computer = own_host(&st, &session, id).await?;
    let people = db::allowed_users(&st.db, id).await?;
    Ok(pages::computer(&session, &computer, st.is_online(id), &people, done.message(), None, "").into_response())
}

#[derive(Deserialize)]
struct AllowForm {
    csrf: String,
    email: String,
}

async fn computer_allow(State(st): State<AppState>, session: Session, Path(id): Path<i64>, Form(f): Form<AllowForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let computer = own_host(&st, &session, id).await?;
    let problem = match db::allow(&st.db, &computer, &f.email).await? {
        Ok(user) => {
            tracing::info!("{} lets {} connect to computer {id}", session.user.email, user.email);
            return Ok(Redirect::to(&format!("/computers/{id}?done=allowed")).into_response());
        }
        Err(db::AllowError::NoSuchUser) => "There is no account with this email on this server: they sign in here first.",
        Err(db::AllowError::Owner) => "That is your own account: your computers connect without asking.",
        Err(db::AllowError::NotHost) => "This computer cannot be connected to.",
    };
    let people = db::allowed_users(&st.db, id).await?;
    let page = pages::computer(&session, &computer, st.is_online(id), &people, None, Some(problem), &f.email);
    Ok((StatusCode::BAD_REQUEST, page).into_response())
}

async fn computer_disallow(
    State(st): State<AppState>,
    session: Session,
    Path((id, user_id)): Path<(i64, i64)>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    session.check_csrf(&f.csrf)?;
    own_host(&st, &session, id).await?;
    if db::disallow(&st.db, id, user_id).await? {
        tracing::info!("{} no longer lets user {user_id} connect to computer {id}", session.user.email);
    }
    Ok(Redirect::to(&format!("/computers/{id}?done=removed")).into_response())
}

/// A file of the home page. No sign-in: whoever has the link gets it (see `downloads`).
async fn download(State(st): State<AppState>, Path((key, name)): Path<(String, String)>) -> WebResult {
    let Some(d) = crate::downloads::find(&st.downloads, &key, &name) else {
        let message = "This download link is out of date or wrong. Sign in to Kessl to get the current one.";
        return Err(WebError::Denied(StatusCode::NOT_FOUND, message));
    };
    let disposition = format!("attachment; filename=\"{}\"", d.name);
    let headers = [
        (header::CONTENT_TYPE, d.content_type().to_string()),
        (header::CONTENT_DISPOSITION, disposition),
        // the link changes with the content
        (header::CACHE_CONTROL, "public, max-age=31536000, immutable".to_string()),
    ];
    Ok((headers, d.content.clone()).into_response())
}

async fn computer_signout(
    State(st): State<AppState>,
    session: Session,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    session.check_csrf(&f.csrf)?;
    if db::delete_computer(&st.db, id, session.user.id).await? {
        st.rdv.kick(Some(id), None);
        tracing::info!("{} signed out computer {id}", session.user.email);
    }
    Ok(Redirect::to("/?done=computer").into_response())
}

#[derive(Deserialize, Default)]
struct CodeQuery {
    #[serde(default)]
    code: String,
}

/// An app's sign-in: the browser (signed in) approves the code the app shows.
async fn device_page(State(st): State<AppState>, session: Session, Query(q): Query<CodeQuery>) -> WebResult {
    if q.code.trim().is_empty() {
        return Ok(pages::device_enter(&session, None).into_response());
    }
    let login = match api::normalize_user_code(&q.code) {
        Some(code) => db::device_login_by_code(&st.db, &code).await?,
        None => None,
    };
    match login {
        Some(login) if login.approved_by.is_none() => Ok(pages::device_confirm(&session, &login).into_response()),
        _ => {
            let message = "This code is unknown or expired: start the sign-in again in the app.";
            Ok((StatusCode::NOT_FOUND, pages::device_enter(&session, Some(message))).into_response())
        }
    }
}

#[derive(Deserialize)]
struct DeviceForm {
    csrf: String,
    code: String,
    action: String,
}

async fn device_answer(State(st): State<AppState>, session: Session, Form(f): Form<DeviceForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let expired = || {
        let message = "This code is unknown or expired: start the sign-in again in the app.";
        Ok((StatusCode::NOT_FOUND, pages::device_enter(&session, Some(message))).into_response())
    };
    let Some(code) = api::normalize_user_code(&f.code) else { return expired() };
    let Some(login) = db::device_login_by_code(&st.db, &code).await? else { return expired() };
    if f.action != "approve" {
        db::deny_device_login(&st.db, &code).await?;
        return Ok(pages::device_done(&session, "Sign-in cancelled", "The app was not signed in.").into_response());
    }
    if !db::approve_device_login(&st.db, &code, session.user.id).await? {
        return expired();
    }
    tracing::info!("{} approved the app sign-in of {}", session.user.email, login.name);
    let message = format!("Kessl on {} is signed in as {}. You can close this page.", login.name, session.user.email);
    Ok(pages::device_done(&session, "App signed in", &message).into_response())
}

#[derive(Deserialize, Default)]
struct NextQuery {
    #[serde(default)]
    next: String,
}

async fn login_page(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<NextQuery>) -> WebResult {
    if auth::load_session(&st, &headers).await?.is_some() {
        return Ok(Redirect::to(auth::safe_next(&q.next)).into_response());
    }
    Ok(pages::login(st.sso_label(), None, "", &q.next).into_response())
}

#[derive(Deserialize)]
struct LoginForm {
    email: String,
    password: String,
    #[serde(default)]
    next: String,
}

async fn login(State(st): State<AppState>, Form(f): Form<LoginForm>) -> WebResult {
    let email = f.email.trim().to_lowercase();
    let refuse =
        |status: StatusCode, message: &str| (status, pages::login(st.sso_label(), Some(message), &email, &f.next)).into_response();
    if st.limiter.blocked(&email) {
        return Ok(refuse(StatusCode::TOO_MANY_REQUESTS, "Too many failed attempts: try again in a few minutes."));
    }
    let user = db::user_by_email(&st.db, &email).await?;
    let hash = user.as_ref().and_then(|u| u.password_hash.clone());
    let ok = auth::verify_password_async(f.password.clone(), hash).await?;
    let Some(user) = user.filter(|_| ok) else {
        st.limiter.failed(&email);
        tracing::info!("failed sign-in for {email}");
        return Ok(refuse(StatusCode::UNAUTHORIZED, "Wrong email or password."));
    };
    if user.disabled {
        return Ok(refuse(StatusCode::FORBIDDEN, "This account is disabled."));
    }
    st.limiter.succeeded(&email);
    let cookie = auth::start_session(&st, user.id).await?;
    tracing::info!("{email} signed in");
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(auth::safe_next(&f.next))).into_response())
}

async fn sso_start(State(st): State<AppState>, Query(q): Query<NextQuery>) -> WebResult {
    let Some(oidc) = &st.oidc else {
        return Err(WebError::Denied(StatusCode::NOT_FOUND, "Single sign-on is not set up on this server."));
    };
    match oidc.start(auth::safe_next(&q.next)).await {
        Ok((url, flow)) => {
            let secure = st.cfg.secure_cookies();
            let cookie = auth::cookie_header(oidc::FLOW_COOKIE, &flow, "/login/sso", oidc::FLOW_SECONDS.into(), secure);
            Ok(([(header::SET_COOKIE, cookie)], Redirect::to(&url)).into_response())
        }
        Err(e) => {
            tracing::error!("single sign-on: {e:#}");
            let message = "The single sign-on provider cannot be reached. Try again later.";
            Ok((StatusCode::BAD_GATEWAY, pages::login(st.sso_label(), Some(message), "", &q.next)).into_response())
        }
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// The provider sends the browser back here with an authorization code.
async fn sso_callback(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<CallbackQuery>) -> WebResult {
    let Some(oidc) = &st.oidc else {
        return Err(WebError::Denied(StatusCode::NOT_FOUND, "Single sign-on is not set up on this server."));
    };
    let clear = auth::cookie_header(oidc::FLOW_COOKIE, "", "/login/sso", 0, st.cfg.secure_cookies());
    let refuse = |status: StatusCode, message: &str| {
        ([(header::SET_COOKIE, clear.clone())], (status, pages::login(st.sso_label(), Some(message), "", ""))).into_response()
    };
    if let Some(error) = &q.error {
        let detail = q.error_description.as_deref().unwrap_or(error);
        tracing::info!("single sign-on refused by the provider: {error}: {detail}");
        let detail: String = detail.chars().take(200).collect();
        return Ok(refuse(StatusCode::UNAUTHORIZED, &format!("Single sign-on failed: {detail}")));
    }
    let (Some(code), Some(state)) = (&q.code, &q.state) else {
        return Ok(refuse(StatusCode::BAD_REQUEST, "Single sign-on failed: the provider's answer is incomplete."));
    };
    let Some(flow) = auth::cookie(&headers, oidc::FLOW_COOKIE).filter(|c| !c.is_empty()) else {
        return Ok(refuse(StatusCode::BAD_REQUEST, "This sign-in expired or began in another browser: try again."));
    };
    let (identity, next) = match oidc.finish(flow, code, state).await {
        Ok(done) => done,
        Err(e) => {
            tracing::warn!("single sign-on failed: {e:#}");
            return Ok(refuse(StatusCode::UNAUTHORIZED, "Single sign-on failed: try again."));
        }
    };
    let user = match sso_account(&st, oidc, &identity).await? {
        Ok(user) => user,
        Err(message) => {
            tracing::info!("single sign-on refused for {} ({:?}): {message}", identity.subject, identity.email);
            return Ok(refuse(StatusCode::FORBIDDEN, &message));
        }
    };
    let session = auth::start_session(&st, user.id).await?;
    tracing::info!("{} signed in with single sign-on", user.email);
    let cookies = AppendHeaders([(header::SET_COOKIE, session), (header::SET_COOKIE, clear)]);
    Ok((cookies, Redirect::to(auth::safe_next(&next))).into_response())
}

/// The account of a single sign-on identity: the one linked to it; else the one with its
/// (verified) email, which gets linked; else a new one if the server creates them.
async fn sso_account(st: &AppState, oidc: &Oidc, id: &Identity) -> anyhow::Result<Result<db::User, String>> {
    let disabled = || Err("This account is disabled.".to_string());
    if let Some(user) = db::user_by_subject(&st.db, &id.subject).await? {
        return Ok(if user.disabled { disabled() } else { Ok(user) });
    }
    let Some(email) = &id.email else {
        return Ok(Err("Your single sign-on account has no verified email address to find your Kessl account \
                       with. Ask an administrator."
            .into()));
    };
    if let Some(user) = db::user_by_email(&st.db, email).await? {
        if user.disabled {
            return Ok(disabled());
        }
        if !db::link_subject(&st.db, user.id, &id.subject).await? {
            return Ok(Err(format!(
                "The Kessl account {email} is linked to another single sign-on identity: an administrator can \
                 unlink it."
            )));
        }
        tracing::info!("{email}: single sign-on linked to the account");
        return Ok(Ok(user));
    }
    if !oidc.cfg.auto_create || !oidc.cfg.domain_allowed(email) || !valid_email(email) {
        return Ok(Err(format!("There is no Kessl account for {email}. Ask an administrator to add you.")));
    }
    let name = id.name.clone().unwrap_or_else(|| email.split('@').next().unwrap_or_default().to_string());
    let name: String = name.trim().chars().take(100).collect();
    match db::create_sso_user(&st.db, email, &name, &id.subject).await {
        Ok(user_id) => {
            tracing::info!("{email}: account created at its first single sign-on");
            Ok(db::user_by_id(&st.db, user_id).await?.ok_or_else(|| "Try again.".to_string()))
        }
        Err(e) if db::is_duplicate(&e) => Ok(Err("Try again.".into())), // two sign-ins at once
        Err(e) => Err(e.into()),
    }
}

async fn logout(State(st): State<AppState>, session: Session, Form(f): Form<CsrfForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    db::delete_session(&st.db, &session.token_hash).await?;
    let cookie = auth::clear_session_cookie(st.cfg.secure_cookies());
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to("/login")).into_response())
}

async fn account(session: Session, Query(done): Query<Done>) -> WebResult {
    Ok(pages::account(&session, done.message(), None).into_response())
}

#[derive(Deserialize)]
struct PasswordForm {
    csrf: String,
    #[serde(default)]
    current: String,
    new: String,
    confirm: String,
}

async fn change_password(State(st): State<AppState>, session: Session, Form(f): Form<PasswordForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let error = |message: &str| Ok((StatusCode::BAD_REQUEST, pages::account(&session, None, Some(message))).into_response());
    if f.new.chars().count() < MIN_PASSWORD {
        return error("The new password needs at least 8 characters.");
    }
    if f.new != f.confirm {
        return error("The two new passwords differ.");
    }
    if let Some(hash) = &session.user.password_hash
        && !auth::verify_password_async(f.current.clone(), Some(hash.clone())).await?
    {
        return error("The current password is wrong.");
    }
    let hash = auth::hash_password_async(f.new.clone()).await?;
    db::set_password(&st.db, session.user.id, &hash).await?;
    db::delete_user_sessions(&st.db, session.user.id, Some(&session.token_hash)).await?;
    Ok(Redirect::to("/account?done=password").into_response())
}

async fn signout_others(State(st): State<AppState>, session: Session, Form(f): Form<CsrfForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    db::delete_user_sessions(&st.db, session.user.id, Some(&session.token_hash)).await?;
    Ok(Redirect::to("/account?done=signedout").into_response())
}

async fn users(State(st): State<AppState>, Admin(session): Admin, Query(done): Query<Done>) -> WebResult {
    let users = db::list_users(&st.db).await?;
    let sso = st.oidc.is_some();
    Ok(pages::users(&session, &users, done.message(), None, &NewUserValues::default(), sso).into_response())
}

#[derive(Deserialize)]
struct PeriodQuery {
    days: Option<i32>,
}

/// Connection statistics: results over a period, the latest attempts.
async fn connections(State(st): State<AppState>, Admin(session): Admin, Query(q): Query<PeriodQuery>) -> WebResult {
    let days = q.days.filter(|d| pages::PERIODS.iter().any(|(p, _)| p == d)).unwrap_or(7);
    let stats = db::attempt_stats(&st.db, days).await?;
    let recent = db::recent_attempts(&st.db, 100).await?;
    Ok(pages::connections(&session, days, &stats, &recent).into_response())
}

/// Session quality: statistics over a period, the latest sessions.
async fn sessions(State(st): State<AppState>, Admin(session): Admin, Query(q): Query<PeriodQuery>) -> WebResult {
    let days = q.days.filter(|d| pages::PERIODS.iter().any(|(p, _)| p == d)).unwrap_or(7);
    let stats = db::session_stats(&st.db, days).await?;
    let recent = db::recent_sessions(&st.db, 100).await?;
    Ok(pages::sessions(&session, days, &stats, &recent).into_response())
}

/// One session: its streams, its timeline, the connection attempt that opened it.
async fn session_page(State(st): State<AppState>, Admin(session): Admin, Path(id): Path<i64>) -> WebResult {
    let Some((row, report)) = db::session_report(&st.db, id).await? else {
        return Err(WebError::Denied(StatusCode::NOT_FOUND, "No such session report (deleted after 90 days?)."));
    };
    let attempt = db::attempt_of_session(&st.db, &row).await?;
    Ok(pages::session(&session, &row, &report, attempt.as_ref()).into_response())
}

#[derive(Deserialize)]
struct NewUserForm {
    csrf: String,
    email: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    password: String,
    admin: Option<String>,
}

fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else { return false };
    !local.is_empty() && !domain.is_empty() && email.len() <= 254 && !email.chars().any(char::is_whitespace)
}

async fn create_user(State(st): State<AppState>, Admin(session): Admin, Form(f): Form<NewUserForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let email = f.email.trim().to_lowercase();
    let name = match f.name.trim() {
        "" => email.split('@').next().unwrap_or_default().to_string(),
        n => n.to_string(),
    };
    let values = NewUserValues { email: &email, name: f.name.trim(), admin: f.admin.is_some() };
    let problem = if !valid_email(&email) {
        Some("This email address is not valid.")
    } else if name.chars().count() > 100 {
        Some("The name is too long (100 characters at most).")
    } else if f.password.is_empty() && st.oidc.is_none() {
        Some("A password is needed (single sign-on is not set up).")
    } else if !f.password.is_empty() && f.password.chars().count() < MIN_PASSWORD {
        Some("The password needs at least 8 characters.")
    } else {
        None
    };
    if problem.is_none() {
        // no password: single sign-on only (linked at the first sign-in, by email)
        let hash = match f.password.as_str() {
            "" => None,
            p => Some(auth::hash_password_async(p.to_string()).await?),
        };
        match db::create_user(&st.db, &email, &name, hash.as_deref(), f.admin.is_some()).await {
            Ok(_) => {
                tracing::info!("{} added user {email}", session.user.email);
                return Ok(Redirect::to("/admin/users?done=created").into_response());
            }
            Err(e) if db::is_duplicate(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let message = problem.unwrap_or("A user with this email already exists.");
    let users = db::list_users(&st.db).await?;
    let page = pages::users(&session, &users, None, Some(message), &values, st.oidc.is_some());
    Ok((StatusCode::BAD_REQUEST, page).into_response())
}

async fn load_user(st: &AppState, id: i64) -> Result<db::User, WebError> {
    db::user_by_id(&st.db, id).await?.ok_or(WebError::Denied(StatusCode::NOT_FOUND, "There is no such user."))
}

async fn user_page(
    State(st): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
    Query(done): Query<Done>,
) -> WebResult {
    let user = load_user(&st, id).await?;
    Ok(pages::user(&session, &user, done.message(), None).into_response())
}

#[derive(Deserialize)]
struct EditUserForm {
    csrf: String,
    name: String,
    admin: Option<String>,
    disabled: Option<String>,
}

async fn update_user(
    State(st): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
    Form(f): Form<EditUserForm>,
) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let user = load_user(&st, id).await?;
    let (admin, disabled) = (f.admin.is_some(), f.disabled.is_some());
    let name = f.name.trim();
    let problem = if user.id == session.user.id && (!admin || disabled) {
        Some("You cannot remove your own administrator rights or disable yourself.")
    } else if name.is_empty() || name.chars().count() > 100 {
        Some("The name must have 1 to 100 characters.")
    } else {
        None
    };
    if let Some(message) = problem {
        return Ok((StatusCode::BAD_REQUEST, pages::user(&session, &user, None, Some(message))).into_response());
    }
    db::update_user(&st.db, id, name, admin, disabled).await?;
    if disabled {
        db::delete_user_sessions(&st.db, id, None).await?;
        st.rdv.kick(None, Some(id));
    }
    tracing::info!("{} updated user {} (admin {admin}, disabled {disabled})", session.user.email, user.email);
    Ok(Redirect::to(&format!("/admin/users/{id}?done=saved")).into_response())
}

#[derive(Deserialize)]
struct ResetPasswordForm {
    csrf: String,
    password: String,
}

async fn reset_password(
    State(st): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
    Form(f): Form<ResetPasswordForm>,
) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let user = load_user(&st, id).await?;
    if f.password.chars().count() < MIN_PASSWORD {
        let message = "The password needs at least 8 characters.";
        return Ok((StatusCode::BAD_REQUEST, pages::user(&session, &user, None, Some(message))).into_response());
    }
    let hash = auth::hash_password_async(f.password.clone()).await?;
    db::set_password(&st.db, id, &hash).await?;
    let keep = (id == session.user.id).then_some(session.token_hash.as_slice());
    db::delete_user_sessions(&st.db, id, keep).await?;
    tracing::info!("{} set the password of {}", session.user.email, user.email);
    Ok(Redirect::to(&format!("/admin/users/{id}?done=password")).into_response())
}

#[derive(Deserialize)]
struct DeleteForm {
    csrf: String,
    confirm: Option<String>,
}

async fn delete_user(
    State(st): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
    Form(f): Form<DeleteForm>,
) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let user = load_user(&st, id).await?;
    let problem = if id == session.user.id {
        Some("You cannot delete yourself.")
    } else if f.confirm.is_none() {
        Some("Tick the box to confirm.")
    } else {
        None
    };
    if let Some(message) = problem {
        return Ok((StatusCode::BAD_REQUEST, pages::user(&session, &user, None, Some(message))).into_response());
    }
    db::delete_user(&st.db, id).await?;
    st.rdv.kick(None, Some(id));
    tracing::info!("{} deleted user {}", session.user.email, user.email);
    Ok(Redirect::to("/admin/users?done=deleted").into_response())
}

async fn unlink_sso(
    State(st): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let user = load_user(&st, id).await?;
    db::unlink_subject(&st.db, id).await?;
    tracing::info!("{} unlinked the single sign-on of {}", session.user.email, user.email);
    Ok(Redirect::to(&format!("/admin/users/{id}?done=unlinked")).into_response())
}

#[cfg(test)]
mod tests {
    #[test]
    fn emails() {
        assert!(super::valid_email("a@b.c"));
        assert!(!super::valid_email("a b@c"));
        assert!(!super::valid_email("@b"));
        assert!(!super::valid_email("ab"));
    }
}
