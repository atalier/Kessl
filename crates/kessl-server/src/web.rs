//! Web administration: routes and form handlers.

use crate::auth::{self, Admin, MIN_PASSWORD, Session};
use crate::oidc::{self, Identity, Oidc};
use crate::pages::{self, NewUserValues, UsersExtra};
use crate::privacy::ClientAddr;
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

pub(crate) type WebResult = Result<Response, WebError>;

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
        .route("/computers/{id}/organisations", post(computer_share))
        .route("/computers/{id}/organisations/{organisation}/remove", post(computer_unshare))
        .route("/computers/{id}/signout", post(computer_signout))
        .route("/organisations", get(organisations).post(create_organisation))
        .route("/organisations/{id}", get(organisation_page))
        .route("/organisations/{id}/members", post(add_member))
        .route("/organisations/{id}/members/{user_id}/role", post(set_role))
        .route("/organisations/{id}/members/{user_id}/remove", post(remove_member))
        .route("/organisations/{id}/rename", post(rename_organisation))
        .route("/organisations/{id}/delete", post(delete_organisation))
        .route("/account", get(account))
        .route("/account/password", post(change_password))
        .route("/account/name", post(change_name))
        .route("/account/signout-others", post(signout_others))
        .route("/admin/users", get(users).post(create_user))
        .route("/admin/users/{id}", get(user_page).post(update_user))
        .route("/admin/users/{id}/password", post(reset_password))
        .route("/admin/users/{id}/limits", post(set_limits))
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
        .merge(crate::register::routes())
        .merge(crate::moderation::routes())
        .merge(crate::privacy::routes())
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
            "limits" => "Limits saved.",
            "welcome" => "Your account is ready: install Kessl on a computer and sign in to this server to share it.",
            "password" => "Password saved.",
            "deleted" => "User deleted.",
            "signedout" => "Every other browser is signed out.",
            "unlinked" => "Single sign-on unlinked.",
            "name" => "Name saved.",
            "banned" => "Banned: signed out everywhere, and the address cannot register again.",
            "unbanned" => "Ban lifted: the account can sign in again.",
            "lifted" => "Ban lifted: the address can register again.",
            "approved" => "Account created: its owner was told by mail.",
            "refused" => "Request refused: its owner was told by mail.",
            "gone" => "This request is no longer waiting (answered by another administrator, or expired).",
            "computer" => "The computer is signed out.",
            "allowed" => "They can connect now (the person at the computer's screen accepts each session).",
            "removed" => "Removed: they can no longer connect.",
            "shared" => "Shared: its members can connect.",
            "unshared" => "No longer shared with the organisation.",
            "org-created" => "Organisation created: add its members below.",
            "member-added" => "Added.",
            "role" => "Role changed.",
            "member-removed" => "Removed from the organisation: their computers are no longer shared with it.",
            "renamed" => "Renamed.",
            "left" => "You left the organisation.",
            "org-deleted" => "Organisation deleted.",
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

/// The page of one of the session user's computers.
async fn render_computer(
    st: &AppState,
    session: &Session,
    computer: &db::Computer,
    ok: Option<&str>,
    error: Option<&str>,
    email: &str,
) -> Result<maud::Markup, WebError> {
    let people = db::allowed_users(&st.db, computer.id).await?;
    let organisations = db::computer_organisations(&st.db, computer.id).await?;
    let mut choices = db::organisations(&st.db, session.user.id, false).await?;
    choices.retain(|c| !organisations.iter().any(|o| o.id == c.id));
    let view = pages::ComputerPage {
        computer,
        online: st.is_online(computer.id),
        people: &people,
        organisations: &organisations,
        choices: &choices,
    };
    Ok(pages::computer(session, &view, ok, error, email))
}

async fn computer_page(State(st): State<AppState>, session: Session, Path(id): Path<i64>, Query(done): Query<Done>) -> WebResult {
    let computer = own_host(&st, &session, id).await?;
    Ok(render_computer(&st, &session, &computer, done.message(), None, "").await?.into_response())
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
    let page = render_computer(&st, &session, &computer, None, Some(problem), &f.email).await?;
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

#[derive(Deserialize)]
struct ShareForm {
    csrf: String,
    organisation: i64,
}

async fn computer_share(State(st): State<AppState>, session: Session, Path(id): Path<i64>, Form(f): Form<ShareForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let computer = own_host(&st, &session, id).await?;
    if !db::share_with_organisation(&st.db, &computer, f.organisation).await? {
        let page = render_computer(&st, &session, &computer, None, Some("You are not in that organisation."), "").await?;
        return Ok((StatusCode::BAD_REQUEST, page).into_response());
    }
    tracing::info!("{} shares computer {id} with organisation {}", session.user.email, f.organisation);
    Ok(Redirect::to(&format!("/computers/{id}?done=shared")).into_response())
}

async fn computer_unshare(
    State(st): State<AppState>,
    session: Session,
    Path((id, organisation)): Path<(i64, i64)>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    session.check_csrf(&f.csrf)?;
    own_host(&st, &session, id).await?;
    if db::unshare_organisation(&st.db, id, organisation).await? {
        tracing::info!("{} no longer shares computer {id} with organisation {organisation}", session.user.email);
    }
    Ok(Redirect::to(&format!("/computers/{id}?done=unshared")).into_response())
}

// --- organisations ---

/// Organisation `id` as the session user sees it: members, and administrators.
struct OrganisationView {
    organisation: db::Organisation,
    role: Option<db::Role>,
    manage: bool,
}

async fn organisation_view(st: &AppState, session: &Session, id: i64) -> Result<OrganisationView, WebError> {
    let not_found = WebError::Denied(StatusCode::NOT_FOUND, "There is no such organisation.");
    let organisation = db::organisation(&st.db, id).await?.ok_or(not_found)?;
    let role = db::role(&st.db, id, session.user.id).await?;
    if role.is_none() && !session.user.is_admin {
        return Err(WebError::Denied(StatusCode::NOT_FOUND, "There is no such organisation."));
    }
    let manage = role == Some(db::Role::Owner) || session.user.is_admin;
    Ok(OrganisationView { organisation, role, manage })
}

/// Organisation `id`, which the session user manages (an owner, or an administrator).
async fn managed_organisation(st: &AppState, session: &Session, id: i64) -> Result<OrganisationView, WebError> {
    let view = organisation_view(st, session, id).await?;
    if !view.manage {
        return Err(WebError::Denied(StatusCode::FORBIDDEN, "Only the organisation's owners can do this."));
    }
    Ok(view)
}

async fn render_organisation(
    st: &AppState,
    session: &Session,
    view: &OrganisationView,
    ok: Option<&str>,
    error: Option<&str>,
    email: &str,
) -> Result<maud::Markup, WebError> {
    let id = view.organisation.id;
    let members = db::members(&st.db, id).await?;
    let computers = db::organisation_computers(&st.db, id).await?;
    let page = pages::OrganisationPage {
        organisation: &view.organisation,
        role: view.role,
        manage: view.manage,
        members: &members,
        computers: &computers,
    };
    Ok(pages::organisation(session, &page, |c| st.is_online(c), ok, error, email))
}

/// A name of 1 to 100 characters, trimmed.
fn organisation_name(name: &str) -> Option<&str> {
    let name = name.trim();
    (!name.is_empty() && name.chars().count() <= 100).then_some(name)
}

const BAD_NAME: &str = "The name must have 1 to 100 characters.";

async fn organisations(State(st): State<AppState>, session: Session, Query(done): Query<Done>) -> WebResult {
    let list = db::organisations(&st.db, session.user.id, session.user.is_admin).await?;
    Ok(pages::organisations(&session, &list, done.message(), None, "").into_response())
}

#[derive(Deserialize)]
struct NameForm {
    csrf: String,
    name: String,
}

async fn create_organisation(State(st): State<AppState>, session: Session, Form(f): Form<NameForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let Some(name) = organisation_name(&f.name) else {
        let list = db::organisations(&st.db, session.user.id, session.user.is_admin).await?;
        let page = pages::organisations(&session, &list, None, Some(BAD_NAME), &f.name);
        return Ok((StatusCode::BAD_REQUEST, page).into_response());
    };
    let id = db::create_organisation(&st.db, name, session.user.id).await?;
    tracing::info!("{} created organisation {id} ({name})", session.user.email);
    Ok(Redirect::to(&format!("/organisations/{id}?done=org-created")).into_response())
}

async fn organisation_page(State(st): State<AppState>, session: Session, Path(id): Path<i64>, Query(done): Query<Done>) -> WebResult {
    let view = organisation_view(&st, &session, id).await?;
    Ok(render_organisation(&st, &session, &view, done.message(), None, "").await?.into_response())
}

fn member_problem(e: db::MemberError) -> &'static str {
    match e {
        db::MemberError::NoSuchUser => "There is no account with this email on this server: they sign in here first.",
        db::MemberError::AlreadyMember => "They are a member already: change their role in the list.",
        db::MemberError::NotMember => "They are not a member.",
        db::MemberError::LastOwner => "The organisation needs another owner first (or delete it).",
    }
}

#[derive(Deserialize)]
struct MemberForm {
    csrf: String,
    email: String,
    role: String,
}

async fn add_member(State(st): State<AppState>, session: Session, Path(id): Path<i64>, Form(f): Form<MemberForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let view = managed_organisation(&st, &session, id).await?;
    let role = db::Role::parse(&f.role).ok_or(WebError::Denied(StatusCode::BAD_REQUEST, "There is no such role."))?;
    match db::add_member(&st.db, id, &f.email, role).await? {
        Ok(user) => {
            tracing::info!("{} added {} to organisation {id} as {}", session.user.email, user.email, role.as_str());
            Ok(Redirect::to(&format!("/organisations/{id}?done=member-added")).into_response())
        }
        Err(e) => {
            let page = render_organisation(&st, &session, &view, None, Some(member_problem(e)), &f.email).await?;
            Ok((StatusCode::BAD_REQUEST, page).into_response())
        }
    }
}

#[derive(Deserialize)]
struct RoleForm {
    csrf: String,
    role: String,
}

async fn set_role(
    State(st): State<AppState>,
    session: Session,
    Path((id, user_id)): Path<(i64, i64)>,
    Form(f): Form<RoleForm>,
) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let view = managed_organisation(&st, &session, id).await?;
    let role = db::Role::parse(&f.role).ok_or(WebError::Denied(StatusCode::BAD_REQUEST, "There is no such role."))?;
    if let Err(e) = db::set_role(&st.db, id, user_id, role).await? {
        let page = render_organisation(&st, &session, &view, None, Some(member_problem(e)), "").await?;
        return Ok((StatusCode::BAD_REQUEST, page).into_response());
    }
    tracing::info!("{} made user {user_id} {} of organisation {id}", session.user.email, role.as_str());
    Ok(Redirect::to(&format!("/organisations/{id}?done=role")).into_response())
}

/// Removes a member (owners, administrators), or leaves (any member, for themselves).
async fn remove_member(
    State(st): State<AppState>,
    session: Session,
    Path((id, user_id)): Path<(i64, i64)>,
    Form(f): Form<CsrfForm>,
) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let leaving = user_id == session.user.id;
    let view = if leaving { organisation_view(&st, &session, id).await? } else { managed_organisation(&st, &session, id).await? };
    if let Err(e) = db::remove_member(&st.db, id, user_id).await? {
        let page = render_organisation(&st, &session, &view, None, Some(member_problem(e)), "").await?;
        return Ok((StatusCode::BAD_REQUEST, page).into_response());
    }
    if leaving {
        tracing::info!("{} left organisation {id}", session.user.email);
        let to = if session.user.is_admin { format!("/organisations/{id}?done=left") } else { "/organisations?done=left".into() };
        return Ok(Redirect::to(&to).into_response());
    }
    tracing::info!("{} removed user {user_id} from organisation {id}", session.user.email);
    Ok(Redirect::to(&format!("/organisations/{id}?done=member-removed")).into_response())
}

async fn rename_organisation(State(st): State<AppState>, session: Session, Path(id): Path<i64>, Form(f): Form<NameForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let view = managed_organisation(&st, &session, id).await?;
    let Some(name) = organisation_name(&f.name) else {
        let page = render_organisation(&st, &session, &view, None, Some(BAD_NAME), "").await?;
        return Ok((StatusCode::BAD_REQUEST, page).into_response());
    };
    db::rename_organisation(&st.db, id, name).await?;
    tracing::info!("{} renamed organisation {id} to {name}", session.user.email);
    Ok(Redirect::to(&format!("/organisations/{id}?done=renamed")).into_response())
}

async fn delete_organisation(State(st): State<AppState>, session: Session, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let view = managed_organisation(&st, &session, id).await?;
    if db::delete_organisation(&st.db, id).await? {
        tracing::info!("{} deleted organisation {id} ({})", session.user.email, view.organisation.name);
    }
    Ok(Redirect::to("/organisations?done=org-deleted").into_response())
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
    Ok(pages::login(st.sso_label(), st.cfg.registration.is_some(), None, "", &q.next).into_response())
}

#[derive(Deserialize)]
struct LoginForm {
    email: String,
    password: String,
    #[serde(default)]
    next: String,
}

async fn login(State(st): State<AppState>, from: ClientAddr, Form(f): Form<LoginForm>) -> WebResult {
    let email = f.email.trim().to_lowercase();
    let refuse =
        |status: StatusCode, message: &str| (status, pages::login(st.sso_label(), st.cfg.registration.is_some(), Some(message), &email, &f.next)).into_response();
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
    if let Some(reason) = &user.banned_reason {
        return Ok(refuse(StatusCode::FORBIDDEN, &format!("This account is banned: {reason}")));
    }
    if user.disabled {
        return Ok(refuse(StatusCode::FORBIDDEN, "This account is disabled."));
    }
    st.limiter.succeeded(&email);
    let cookie = auth::start_session(&st, user.id).await?;
    st.records.add(from.record(user.id, "web"));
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
            Ok((StatusCode::BAD_GATEWAY, pages::login(st.sso_label(), st.cfg.registration.is_some(), Some(message), "", &q.next)).into_response())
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
async fn sso_callback(
    State(st): State<AppState>,
    headers: HeaderMap,
    from: ClientAddr,
    Query(q): Query<CallbackQuery>,
) -> WebResult {
    let Some(oidc) = &st.oidc else {
        return Err(WebError::Denied(StatusCode::NOT_FOUND, "Single sign-on is not set up on this server."));
    };
    let clear = auth::cookie_header(oidc::FLOW_COOKIE, "", "/login/sso", 0, st.cfg.secure_cookies());
    let refuse = |status: StatusCode, message: &str| {
        ([(header::SET_COOKIE, clear.clone())], (status, pages::login(st.sso_label(), st.cfg.registration.is_some(), Some(message), "", ""))).into_response()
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
    st.records.add(from.record(user.id, "web"));
    tracing::info!("{} signed in with single sign-on", user.email);
    let cookies = AppendHeaders([(header::SET_COOKIE, session), (header::SET_COOKIE, clear)]);
    Ok((cookies, Redirect::to(auth::safe_next(&next))).into_response())
}

/// The account of a single sign-on identity: the one linked to it; else the one with its
/// (verified) email, which gets linked; else a new one if the server creates them.
async fn sso_account(st: &AppState, oidc: &Oidc, id: &Identity) -> anyhow::Result<Result<db::User, String>> {
    let disabled = |user: &db::User| match &user.banned_reason {
        Some(reason) => Err(format!("This account is banned: {reason}")),
        None => Err("This account is disabled.".to_string()),
    };
    if let Some(user) = db::user_by_subject(&st.db, &id.subject).await? {
        return Ok(if user.disabled { disabled(&user) } else { Ok(user) });
    }
    let Some(email) = &id.email else {
        return Ok(Err("Your single sign-on account has no verified email address to find your Kessl account \
                       with. Ask an administrator."
            .into()));
    };
    if let Some(user) = db::user_by_email(&st.db, email).await? {
        if user.disabled {
            return Ok(disabled(&user));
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
    if db::email_banned(&st.db, email).await? {
        return Ok(Err(format!("{email} cannot have an account on this server.")));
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

#[derive(Deserialize)]
struct NameChangeForm {
    csrf: String,
    name: String,
}

async fn change_name(State(st): State<AppState>, session: Session, Form(f): Form<NameChangeForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let name = f.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        let message = "The name must have 1 to 100 characters.";
        return Ok((StatusCode::BAD_REQUEST, pages::account(&session, None, Some(message))).into_response());
    }
    db::set_name(&st.db, session.user.id, name).await?;
    Ok(Redirect::to("/account?done=name").into_response())
}

async fn signout_others(State(st): State<AppState>, session: Session, Form(f): Form<CsrfForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    db::delete_user_sessions(&st.db, session.user.id, Some(&session.token_hash)).await?;
    Ok(Redirect::to("/account?done=signedout").into_response())
}

async fn users(State(st): State<AppState>, Admin(session): Admin, Query(done): Query<Done>) -> WebResult {
    render_users(&st, &session, done.message(), None, StatusCode::OK).await
}

/// The users page, with a message.
pub(crate) async fn render_users(
    st: &AppState,
    session: &Session,
    ok: Option<&str>,
    error: Option<&str>,
    status: StatusCode,
) -> WebResult {
    render_users_with(st, session, ok, error, status, &NewUserValues::default()).await
}

async fn render_users_with(
    st: &AppState,
    session: &Session,
    ok: Option<&str>,
    error: Option<&str>,
    status: StatusCode,
    form: &NewUserValues<'_>,
) -> WebResult {
    let users = db::list_users(&st.db).await?;
    let waiting = db::waiting_registrations(&st.db).await?;
    let extra = UsersExtra {
        waiting: &waiting,
        banned_addresses: db::banned_email_count(&st.db).await?,
        sso: st.oidc.is_some(),
    };
    Ok((status, pages::users(session, &users, ok, error, form, &extra)).into_response())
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

pub(crate) fn valid_email(email: &str) -> bool {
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
    } else if db::email_banned(&st.db, &email).await? {
        Some("This address is banned: lift its ban first (below the list).")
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
    render_users_with(&st, &session, None, Some(message), StatusCode::BAD_REQUEST, &values).await
}

/// The server's name in mails: the host of its public URL.
pub(crate) fn server_name(st: &AppState) -> String {
    url::Url::parse(&st.cfg.public_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| st.cfg.public_url.clone())
}

pub(crate) async fn load_user(st: &AppState, id: i64) -> Result<db::User, WebError> {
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
    // a ban is lifted on its own, below
    let (admin, disabled) = (f.admin.is_some(), f.disabled.is_some() || user.banned_reason.is_some());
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
struct LimitsForm {
    csrf: String,
    #[serde(default)]
    computers: String,
    #[serde(default)]
    relayed: String,
    #[serde(default)]
    relay_mbps: String,
}

/// A limit from a form: empty for unlimited, or a whole number from 0.
fn form_limit(value: &str) -> Result<Option<i32>, ()> {
    match value.trim() {
        "" => Ok(None),
        n => n.parse::<u16>().map(|n| Some(n.into())).map_err(|_| ()),
    }
}

/// A bitrate from a form, Mbit/s, in kbit/s: empty for unlimited.
fn form_kbps(value: &str) -> Result<Option<i32>, ()> {
    match value.trim() {
        "" => Ok(None),
        n => match n.replace(',', ".").parse::<f64>() {
            Ok(mbps) if (0.5..=100_000.0).contains(&mbps) => Ok(Some((mbps * 1000.0).round() as i32)),
            _ => Err(()),
        },
    }
}

async fn set_limits(State(st): State<AppState>, Admin(session): Admin, Path(id): Path<i64>, Form(f): Form<LimitsForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let user = load_user(&st, id).await?;
    let limits = match (form_limit(&f.computers), form_limit(&f.relayed), form_kbps(&f.relay_mbps)) {
        (Ok(computers), Ok(relayed), Ok(relay_kbps)) => db::Limits { computers, relayed, relay_kbps },
        _ => {
            let message = "Limits are whole numbers (0 or more), the bitrate 0.5 Mbit/s or more; empty for unlimited.";
            return Ok((StatusCode::BAD_REQUEST, pages::user(&session, &user, None, Some(message))).into_response());
        }
    };
    db::set_limits(&st.db, id, limits).await?;
    st.rdv.update_limits(id, limits);
    tracing::info!("{} set the limits of {} to {limits:?}", session.user.email, user.email);
    Ok(Redirect::to(&format!("/admin/users/{id}?done=limits")).into_response())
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
    db::close_account(&st.db, id, st.cfg.legal_records).await?;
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
