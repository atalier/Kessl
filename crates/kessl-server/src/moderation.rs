//! Administrators' moderation: bans, and registrations waiting for approval
//! (`KESSL_REGISTRATION=approval`).

use crate::auth::Admin;
use crate::web::{WebError, WebResult, load_user, render_users, server_name, valid_email};
use crate::{AppState, db, pages};
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
use axum::routing::post;
use serde::Deserialize;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/users/{id}/ban", post(ban))
        .route("/admin/users/{id}/unban", post(unban))
        .route("/admin/bans/lift", post(lift))
        .route("/admin/registrations/{id}/approve", post(approve))
        .route("/admin/registrations/{id}/refuse", post(refuse))
}

/// A ban's reason, as its owner is shown it.
const MAX_REASON: usize = 500;

#[derive(Deserialize)]
struct BanForm {
    csrf: String,
    reason: String,
}

async fn ban(State(st): State<AppState>, Admin(session): Admin, Path(id): Path<i64>, Form(f): Form<BanForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let user = load_user(&st, id).await?;
    let reason = f.reason.trim();
    let problem = if id == session.user.id {
        Some("You cannot ban yourself.")
    } else if reason.is_empty() || reason.chars().count() > MAX_REASON {
        Some("Give a reason, of 500 characters at most: the person is shown it.")
    } else {
        None
    };
    if let Some(message) = problem {
        return Ok((StatusCode::BAD_REQUEST, pages::user(&session, &user, None, Some(message))).into_response());
    }
    db::ban_user(&st.db, id, reason).await?;
    st.rdv.kick(None, Some(id));
    tracing::info!("{} banned {}: {reason}", session.user.email, user.email);
    Ok(Redirect::to(&format!("/admin/users/{id}?done=banned")).into_response())
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn unban(State(st): State<AppState>, Admin(session): Admin, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let user = load_user(&st, id).await?;
    db::unban_user(&st.db, id).await?;
    tracing::info!("{} lifted the ban of {}", session.user.email, user.email);
    Ok(Redirect::to(&format!("/admin/users/{id}?done=unbanned")).into_response())
}

#[derive(Deserialize)]
struct LiftForm {
    csrf: String,
    email: String,
}

/// Lifts the ban on the address of a deleted account (the server keeps only a hash of it).
async fn lift(State(st): State<AppState>, Admin(session): Admin, Form(f): Form<LiftForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let email = f.email.trim().to_lowercase();
    if !valid_email(&email) {
        return render_users(&st, &session, None, Some("This email address is not valid."), StatusCode::BAD_REQUEST).await;
    }
    if !db::lift_email_ban(&st.db, &email).await? {
        return render_users(&st, &session, None, Some("This address is not banned."), StatusCode::BAD_REQUEST).await;
    }
    tracing::info!("{} lifted the ban on {email}", session.user.email);
    Ok(Redirect::to("/admin/users?done=lifted").into_response())
}

async fn approve(State(st): State<AppState>, Admin(session): Admin, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let Some(registration) = st.cfg.registration else {
        return Err(WebError::Denied(StatusCode::CONFLICT, "Registration is off on this server: no account can be approved."));
    };
    let waiting = db::waiting_registrations(&st.db).await?;
    let Some(request) = waiting.iter().find(|r| r.id == id) else {
        return Ok(Redirect::to("/admin/users?done=gone").into_response());
    };
    if db::email_banned(&st.db, &request.email).await? {
        db::refuse_registration(&st.db, id).await?;
        let message = "This address is banned: the request was dropped.";
        return render_users(&st, &session, None, Some(message), StatusCode::CONFLICT).await;
    }
    let (user_id, r) = match db::complete_registration(&st.db, db::Completing::Approved(id), registration.limits).await {
        Ok(Some(created)) => created,
        Ok(None) => return Ok(Redirect::to("/admin/users?done=gone").into_response()),
        Err(e) if db::is_duplicate(&e) => {
            db::refuse_registration(&st.db, id).await?;
            let message = "This address has an account already: the request was dropped.";
            return render_users(&st, &session, None, Some(message), StatusCode::CONFLICT).await;
        }
        Err(e) => return Err(e.into()),
    };
    st.records.add(db::ConnectionRecord {
        user_id,
        event: "registered",
        address: r.confirmed_from.clone().unwrap_or_else(|| "unknown".into()),
        device: None,
        peer_user_id: None,
        peer_device: None,
        at: r.confirmed_at,
    });
    tracing::info!("{} approved the account of {} (limits {:?})", session.user.email, r.email, registration.limits);
    let body = format!(
        "Hello {name},\n\nYour Kessl account on {server} is ready. Sign in with {email} and the password you chose:\n\n\
         {url}/login\n",
        name = r.name,
        server = server_name(&st),
        email = r.email,
        url = st.cfg.public_url,
    );
    tell(&st, &r.email, "Your Kessl account is ready", body).await;
    Ok(Redirect::to("/admin/users?done=approved").into_response())
}

async fn refuse(State(st): State<AppState>, Admin(session): Admin, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let Some(r) = db::refuse_registration(&st.db, id).await? else {
        return Ok(Redirect::to("/admin/users?done=gone").into_response());
    };
    tracing::info!("{} refused the account of {}", session.user.email, r.email);
    let body = format!(
        "Hello {name},\n\nThe administrator of {server} declined your request for a Kessl account.\n",
        name = r.name,
        server = server_name(&st),
    );
    tell(&st, &r.email, "Your Kessl account request", body).await;
    Ok(Redirect::to("/admin/users?done=refused").into_response())
}

/// Mails someone about their request; a failure is logged (the decision stands).
async fn tell(st: &AppState, to: &str, subject: &str, body: String) {
    if let Some(mailer) = &st.mailer
        && let Err(e) = mailer.send(to, subject, body).await
    {
        tracing::warn!("cannot mail {to}: {e:#}");
    }
}

/// Tells the administrators that a request waits for them.
pub async fn tell_admins(st: &AppState, r: &db::Registration) {
    let admins = match db::admin_emails(&st.db).await {
        Ok(admins) => admins,
        Err(e) => {
            tracing::error!("administrators to tell of a registration: {e:#}");
            return;
        }
    };
    let body = format!(
        "Hello,\n\n{name} <{email}> asks for a Kessl account on {server}, and confirmed the address. Approve or \
         refuse it:\n\n{url}/admin/users\n\nUnanswered, the request is dropped in 30 days.\n",
        name = r.name,
        email = r.email,
        server = server_name(st),
        url = st.cfg.public_url,
    );
    for admin in admins {
        tell(st, &admin, "A Kessl account waits for your approval", body.clone()).await;
    }
}
