//! Postgres access (queries checked at run time: building needs no database).

use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub name: String,
    pub password_hash: Option<String>,
    pub oidc_subject: Option<String>,
    pub is_admin: bool,
    pub disabled: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub max_computers: Option<i32>,
    pub max_relayed: Option<i32>,
    pub max_relay_kbps: Option<i32>,
    /// Created through the registration page.
    pub self_registered: bool,
    /// Banned (and disabled): why, as its owner is told.
    pub banned_reason: Option<String>,
    pub banned_at: Option<DateTime<Utc>>,
}

impl User {
    pub fn limits(&self) -> Limits {
        Limits { computers: self.max_computers, relayed: self.max_relayed, relay_kbps: self.max_relay_kbps }
    }
}

/// What an account may use of the server; None: unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// Computers shared at the same time.
    pub computers: Option<i32>,
    /// Relayed connections at the same time, to or from the account's computers.
    pub relayed: Option<i32>,
    /// Bitrate of a relayed connection, kbit/s.
    pub relay_kbps: Option<i32>,
}

impl Limits {
    pub fn any(&self) -> bool {
        *self != Self::default()
    }
}

const USER: &str = "id, email, name, password_hash, oidc_subject, is_admin, disabled, created_at, last_login_at, \
                    max_computers, max_relayed, max_relay_kbps, self_registered, banned_reason, banned_at";

/// Connects, waiting up to a minute for the database to come up (containers start together).
pub async fn connect(url: &str) -> Result<PgPool> {
    let mut last = None;
    for attempt in 0..60 {
        match PgPoolOptions::new().max_connections(8).acquire_timeout(Duration::from_secs(5)).connect(url).await {
            Ok(pool) => return Ok(pool),
            Err(e) => {
                if attempt == 0 {
                    tracing::info!("waiting for the database: {e}");
                }
                last = Some(e);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    Err(anyhow!("cannot connect to the database: {}", last.map(|e| e.to_string()).unwrap_or_default()))
}

pub async fn migrate(pool: &PgPool) -> Result<()> {
    sqlx::migrate!("./migrations").run(pool).await?;
    Ok(())
}

/// Whether an insert failed on a unique constraint.
pub fn is_duplicate(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

pub async fn user_count(pool: &PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM users").fetch_one(pool).await?)
}

pub async fn user_by_email(pool: &PgPool, email: &str) -> Result<Option<User>> {
    Ok(sqlx::query_as(&format!("SELECT {USER} FROM users WHERE email = $1")).bind(email).fetch_optional(pool).await?)
}

pub async fn user_by_id(pool: &PgPool, id: i64) -> Result<Option<User>> {
    Ok(sqlx::query_as(&format!("SELECT {USER} FROM users WHERE id = $1")).bind(id).fetch_optional(pool).await?)
}

pub async fn list_users(pool: &PgPool) -> Result<Vec<User>> {
    Ok(sqlx::query_as(&format!("SELECT {USER} FROM users ORDER BY lower(name), email")).fetch_all(pool).await?)
}

pub async fn create_user(
    pool: &PgPool,
    email: &str,
    name: &str,
    password_hash: Option<&str>,
    is_admin: bool,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("INSERT INTO users (email, name, password_hash, is_admin) VALUES ($1, $2, $3, $4) RETURNING id")
        .bind(email)
        .bind(name)
        .bind(password_hash)
        .bind(is_admin)
        .fetch_one(pool)
        .await
}

pub async fn user_by_subject(pool: &PgPool, subject: &str) -> Result<Option<User>> {
    Ok(sqlx::query_as(&format!("SELECT {USER} FROM users WHERE oidc_subject = $1"))
        .bind(subject)
        .fetch_optional(pool)
        .await?)
}

/// Links a single sign-on identity to an account that has none; false if it has one already.
pub async fn link_subject(pool: &PgPool, id: i64, subject: &str) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("UPDATE users SET oidc_subject = $2 WHERE id = $1 AND oidc_subject IS NULL")
        .bind(id)
        .bind(subject)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn unlink_subject(pool: &PgPool, id: i64) -> Result<()> {
    sqlx::query("UPDATE users SET oidc_subject = NULL WHERE id = $1").bind(id).execute(pool).await?;
    Ok(())
}

/// An account that signs in with single sign-on only.
pub async fn create_sso_user(pool: &PgPool, email: &str, name: &str, subject: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("INSERT INTO users (email, name, oidc_subject) VALUES ($1, $2, $3) RETURNING id")
        .bind(email)
        .bind(name)
        .bind(subject)
        .fetch_one(pool)
        .await
}

/// A person changes their own name.
pub async fn set_name(pool: &PgPool, id: i64, name: &str) -> Result<()> {
    sqlx::query("UPDATE users SET name = $2 WHERE id = $1").bind(id).bind(name).execute(pool).await?;
    Ok(())
}

pub async fn update_user(pool: &PgPool, id: i64, name: &str, is_admin: bool, disabled: bool) -> Result<()> {
    sqlx::query("UPDATE users SET name = $2, is_admin = $3, disabled = $4 WHERE id = $1")
        .bind(id)
        .bind(name)
        .bind(is_admin)
        .bind(disabled)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn set_limits(pool: &PgPool, id: i64, limits: Limits) -> Result<()> {
    sqlx::query("UPDATE users SET max_computers = $2, max_relayed = $3, max_relay_kbps = $4 WHERE id = $1")
        .bind(id)
        .bind(limits.computers)
        .bind(limits.relayed)
        .bind(limits.relay_kbps)
        .execute(pool)
        .await?;
    Ok(())
}

// --- registrations (self-registered accounts, until their email is confirmed) ---

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Registration {
    pub id: i64,
    pub email: String,
    pub name: String,
    pub password_hash: String,
    /// The address was confirmed: the request waits for an administrator.
    pub confirmed_at: Option<DateTime<Utc>>,
    /// Where it was confirmed from (`KESSL_LEGAL_RECORDS`), for the record of the account's creation.
    pub confirmed_from: Option<String>,
}

const REGISTRATION: &str = "id, email, name, password_hash, confirmed_at, confirmed_from";

pub async fn create_registration(
    pool: &PgPool,
    token_hash: &[u8],
    email: &str,
    name: &str,
    password_hash: &str,
    expires_at: DateTime<Utc>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO registrations (token_hash, email, name, password_hash, expires_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(token_hash)
    .bind(email)
    .bind(name)
    .bind(password_hash)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// A registration whose link is still valid (confirmed or not).
pub async fn registration(pool: &PgPool, token_hash: &[u8]) -> Result<Option<Registration>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {REGISTRATION} FROM registrations WHERE token_hash = $1 AND expires_at > now()"
    ))
    .bind(token_hash)
    .fetch_optional(pool)
    .await?)
}

/// Marks a registration's address confirmed: it now waits for an administrator, until
/// `expires_at`. None: the link is unknown, expired or confirmed already.
pub async fn confirm_registration(
    pool: &PgPool,
    token_hash: &[u8],
    expires_at: DateTime<Utc>,
    from: Option<&str>,
) -> Result<Option<Registration>> {
    Ok(sqlx::query_as(&format!(
        "UPDATE registrations SET confirmed_at = now(), expires_at = $2, confirmed_from = $3 \
         WHERE token_hash = $1 AND expires_at > now() AND confirmed_at IS NULL RETURNING {REGISTRATION}"
    ))
    .bind(token_hash)
    .bind(expires_at)
    .bind(from)
    .fetch_optional(pool)
    .await?)
}

/// Requests waiting for an administrator, oldest first.
pub async fn waiting_registrations(pool: &PgPool) -> Result<Vec<Registration>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {REGISTRATION} FROM registrations WHERE confirmed_at IS NOT NULL AND expires_at > now() \
         ORDER BY confirmed_at"
    ))
    .fetch_all(pool)
    .await?)
}

/// Whether a request from this address waits for an administrator.
pub async fn registration_waiting(pool: &PgPool, email: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM registrations WHERE email = $1 AND confirmed_at IS NOT NULL AND expires_at > now())",
    )
    .bind(email)
    .fetch_one(pool)
    .await?)
}

/// Drops a request an administrator refused.
pub async fn refuse_registration(pool: &PgPool, id: i64) -> Result<Option<Registration>> {
    Ok(sqlx::query_as(&format!(
        "DELETE FROM registrations WHERE id = $1 AND confirmed_at IS NOT NULL RETURNING {REGISTRATION}"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

/// Which registration becomes an account.
#[derive(Debug, Clone, Copy)]
pub enum Completing<'a> {
    /// Its link was followed (registration without approval).
    Link(&'a [u8]),
    /// An administrator approved the request.
    Approved(i64),
}

/// Creates the account of a registration, with `limits`; its email's other registrations go
/// too. None: the link is unknown or expired, or the request is no longer waiting. Err
/// (duplicate): the email has an account already.
pub async fn complete_registration(
    pool: &PgPool,
    which: Completing<'_>,
    limits: Limits,
) -> Result<Option<(i64, Registration)>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let found: Option<Registration> = match which {
        Completing::Link(token_hash) => {
            sqlx::query_as(&format!(
                "DELETE FROM registrations WHERE token_hash = $1 AND expires_at > now() AND confirmed_at IS NULL \
                 RETURNING {REGISTRATION}"
            ))
            .bind(token_hash)
            .fetch_optional(&mut *tx)
            .await?
        }
        Completing::Approved(id) => {
            sqlx::query_as(&format!(
                "DELETE FROM registrations WHERE id = $1 AND expires_at > now() AND confirmed_at IS NOT NULL \
                 RETURNING {REGISTRATION}"
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
        }
    };
    let Some(r) = found else { return Ok(None) };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO users (email, name, password_hash, max_computers, max_relayed, max_relay_kbps, self_registered) \
         VALUES ($1, $2, $3, $4, $5, $6, true) RETURNING id",
    )
    .bind(&r.email)
    .bind(&r.name)
    .bind(&r.password_hash)
    .bind(limits.computers)
    .bind(limits.relayed)
    .bind(limits.relay_kbps)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM registrations WHERE email = $1").bind(&r.email).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Some((id, r)))
}

pub async fn set_password(pool: &PgPool, id: i64, hash: &str) -> Result<()> {
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1").bind(id).bind(hash).execute(pool).await?;
    Ok(())
}

#[cfg(test)]
pub async fn delete_user(pool: &PgPool, id: i64) -> Result<()> {
    close_account(pool, id, false).await
}

/// Deletes an account and everything it owns. With `archive` (`KESSL_LEGAL_RECORDS`), its
/// address and name stay in `closed_accounts`, for the time the law requires.
pub async fn close_account(pool: &PgPool, id: i64, archive: bool) -> Result<()> {
    let mut tx = pool.begin().await?;
    if archive {
        sqlx::query(
            "INSERT INTO closed_accounts (user_id, email, name, created_at) \
             SELECT id, email, name, created_at FROM users WHERE id = $1 ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("DELETE FROM users WHERE id = $1").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Administrators who can be reached (not disabled).
pub async fn admin_emails(pool: &PgPool) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT email FROM users WHERE is_admin AND NOT disabled ORDER BY id").fetch_all(pool).await?)
}

/// How many administrators can sign in.
pub async fn enabled_admin_count(pool: &PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM users WHERE is_admin AND NOT disabled").fetch_one(pool).await?)
}

// --- bans ---

/// What a banned address is kept as.
pub fn email_hash(email: &str) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(email.trim().to_lowercase().as_bytes()).to_vec()
}

/// Bans an account: disabled, signed out of every browser, its address refused from now on.
pub async fn ban_user(pool: &PgPool, id: i64, reason: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    let email: Option<String> = sqlx::query_scalar(
        "UPDATE users SET disabled = true, banned_reason = $2, banned_at = now() WHERE id = $1 RETURNING email",
    )
    .bind(id)
    .bind(reason)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(email) = email {
        sqlx::query("INSERT INTO banned_emails (email_hash) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(email_hash(&email))
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM web_sessions WHERE user_id = $1").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Lifts the ban of an account: enabled again, its address accepted.
pub async fn unban_user(pool: &PgPool, id: i64) -> Result<()> {
    let mut tx = pool.begin().await?;
    let email: Option<String> = sqlx::query_scalar(
        "UPDATE users SET disabled = false, banned_reason = NULL, banned_at = NULL WHERE id = $1 RETURNING email",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(email) = email {
        sqlx::query("DELETE FROM banned_emails WHERE email_hash = $1").bind(email_hash(&email)).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn email_banned(pool: &PgPool, email: &str) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM banned_emails WHERE email_hash = $1)")
        .bind(email_hash(email))
        .fetch_one(pool)
        .await?)
}

/// Lifts the ban on an address (its account's too, if it still has one); false if it was not
/// banned.
pub async fn lift_email_ban(pool: &PgPool, email: &str) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let lifted = sqlx::query("DELETE FROM banned_emails WHERE email_hash = $1")
        .bind(email_hash(email))
        .execute(&mut *tx)
        .await?
        .rows_affected()
        > 0;
    sqlx::query(
        "UPDATE users SET disabled = false, banned_reason = NULL, banned_at = NULL \
         WHERE email = $1 AND banned_reason IS NOT NULL",
    )
    .bind(email.trim().to_lowercase())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(lifted)
}

pub async fn banned_email_count(pool: &PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM banned_emails").fetch_one(pool).await?)
}

/// Why the owner of an app's computer is banned, if they are.
pub async fn ban_of_token(pool: &PgPool, token_hash: &[u8]) -> Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT u.banned_reason FROM computers c JOIN users u ON u.id = c.user_id \
         WHERE c.token_hash = $1 AND u.banned_reason IS NOT NULL",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?)
}

// --- legal records (KESSL_LEGAL_RECORDS) ---

/// Something someone did on the server, kept a year.
#[derive(Debug, Clone)]
pub struct ConnectionRecord {
    pub user_id: i64,
    /// registered, web, app, connection
    pub event: &'static str,
    /// Where from: IP address and port when known.
    pub address: String,
    /// The computer (app, connection).
    pub device: Option<String>,
    /// connection: the computer asked for, and its owner.
    pub peer_user_id: Option<i64>,
    pub peer_device: Option<String>,
    /// When, if not now.
    pub at: Option<DateTime<Utc>>,
}

pub async fn record_connection(pool: &PgPool, r: &ConnectionRecord) -> Result<()> {
    sqlx::query(
        "INSERT INTO connection_records (user_id, event, address, device, peer_user_id, peer_device, at) \
         VALUES ($1, $2, $3, $4, $5, $6, coalesce($7, now()))",
    )
    .bind(r.user_id)
    .bind(r.event)
    .bind(&r.address)
    .bind(&r.device)
    .bind(r.peer_user_id)
    .bind(&r.peer_device)
    .bind(r.at)
    .execute(pool)
    .await?;
    Ok(())
}

// --- unused accounts ---

/// Self-registered accounts unused this long are deleted…
pub const INACTIVE_DAYS: i32 = 730;
/// …once their owner was told, this long before.
pub const INACTIVE_NOTICE_DAYS: i32 = 30;

/// When an account was last used: signed in on the web, or one of its apps connected.
const LAST_ACTIVE: &str =
    "GREATEST(u.created_at, u.last_login_at, (SELECT max(c.last_seen_at) FROM computers c WHERE c.user_id = u.id))";

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Inactive {
    pub id: i64,
    pub email: String,
    pub name: String,
    pub last_active: DateTime<Utc>,
    pub banned: bool,
}

/// Self-registered accounts to warn of their deletion (but those of `online` users).
pub async fn inactive_to_warn(pool: &PgPool, online: &[i64]) -> Result<Vec<Inactive>> {
    Ok(sqlx::query_as(&format!(
        "SELECT u.id, u.email, u.name, {LAST_ACTIVE} AS last_active, u.banned_reason IS NOT NULL AS banned \
         FROM users u WHERE u.self_registered AND NOT (u.id = ANY($1)) \
         AND {LAST_ACTIVE} < now() - make_interval(days => $2) \
         AND (u.inactivity_warned_at IS NULL OR u.inactivity_warned_at < {LAST_ACTIVE})"
    ))
    .bind(online)
    .bind(INACTIVE_DAYS - INACTIVE_NOTICE_DAYS)
    .fetch_all(pool)
    .await?)
}

pub async fn mark_inactivity_warned(pool: &PgPool, id: i64) -> Result<()> {
    sqlx::query("UPDATE users SET inactivity_warned_at = now() WHERE id = $1").bind(id).execute(pool).await?;
    Ok(())
}

/// Self-registered accounts warned long enough ago and unused since (but those of `online`).
pub async fn inactive_to_delete(pool: &PgPool, online: &[i64]) -> Result<Vec<Inactive>> {
    Ok(sqlx::query_as(&format!(
        "SELECT u.id, u.email, u.name, {LAST_ACTIVE} AS last_active, u.banned_reason IS NOT NULL AS banned \
         FROM users u WHERE u.self_registered AND NOT (u.id = ANY($1)) \
         AND u.inactivity_warned_at < now() - make_interval(days => $2) \
         AND {LAST_ACTIVE} < u.inactivity_warned_at"
    ))
    .bind(online)
    .bind(INACTIVE_NOTICE_DAYS)
    .fetch_all(pool)
    .await?)
}

// --- what the server holds about someone (right of access) ---

/// Everything the server keeps about an account, for its owner.
pub async fn export_user(pool: &PgPool, id: i64) -> Result<serde_json::Value> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_object( \
           'account', (SELECT jsonb_build_object('email', email, 'name', name, 'created_at', created_at, \
               'last_sign_in', last_login_at, 'administrator', is_admin, 'has_password', password_hash IS NOT NULL, \
               'single_sign_on', oidc_subject IS NOT NULL, 'registered_by_themselves', self_registered, \
               'limits', jsonb_build_object('computers_shared', max_computers, 'relayed_connections', max_relayed, \
                   'relay_kbps', max_relay_kbps)) \
             FROM users WHERE id = $1), \
           'computers', (SELECT coalesce(jsonb_agg(jsonb_build_object('name', name, 'signed_in_at', created_at, \
               'last_seen_at', last_seen_at, 'can_be_connected_to', can_host) ORDER BY created_at), '[]') \
             FROM computers WHERE user_id = $1), \
           'organisations', (SELECT coalesce(jsonb_agg(jsonb_build_object('name', o.name, 'role', m.role, \
               'since', m.added_at) ORDER BY m.added_at), '[]') \
             FROM organisation_members m JOIN organisations o ON o.id = m.organisation_id WHERE m.user_id = $1), \
           'browsers_signed_in', (SELECT coalesce(jsonb_agg(jsonb_build_object('signed_in_at', created_at, \
               'expires_at', expires_at) ORDER BY created_at), '[]') FROM web_sessions WHERE user_id = $1), \
           'connections_made', (SELECT coalesce(jsonb_agg(to_jsonb(a) - 'id' - 'user_id' - 'guest_computer_id' \
               - 'host_computer_id' ORDER BY a.started_at), '[]') FROM connection_attempts a WHERE a.user_id = $1), \
           'connections_to_your_computers', (SELECT coalesce(jsonb_agg(jsonb_build_object('started_at', a.started_at, \
               'from', a.guest_name, 'to', a.host_name, 'your_public_address', a.host_public, \
               'your_addresses', a.host_candidates, 'outcome', a.outcome) ORDER BY a.started_at), '[]') \
             FROM connection_attempts a JOIN computers c ON c.id = a.host_computer_id \
             WHERE c.user_id = $1 AND a.user_id <> $1), \
           'sessions', (SELECT coalesce(jsonb_agg(to_jsonb(r) - 'id' - 'user_id' - 'guest_computer_id' \
               - 'host_computer_id' ORDER BY r.started_at), '[]') FROM session_reports r WHERE r.user_id = $1), \
           'connection_records', (SELECT coalesce(jsonb_agg(jsonb_build_object('at', at, 'event', event, \
               'address', address, 'computer', device, 'computer_asked_for', peer_device) ORDER BY at), '[]') \
             FROM connection_records WHERE user_id = $1))",
    )
    .bind(id)
    .fetch_one(pool)
    .await?)
}

pub async fn touch_login(pool: &PgPool, id: i64) -> Result<()> {
    sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1").bind(id).execute(pool).await?;
    Ok(())
}

pub async fn create_session(
    pool: &PgPool,
    token_hash: &[u8],
    user_id: i64,
    csrf: &str,
    expires_at: DateTime<Utc>,
) -> Result<()> {
    sqlx::query("INSERT INTO web_sessions (token_hash, user_id, csrf, expires_at) VALUES ($1, $2, $3, $4)")
        .bind(token_hash)
        .bind(user_id)
        .bind(csrf)
        .bind(expires_at)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
pub struct SessionRow {
    #[sqlx(flatten)]
    pub user: User,
    pub csrf: String,
}

/// The user of a live session.
pub async fn session_user(pool: &PgPool, token_hash: &[u8]) -> Result<Option<SessionRow>> {
    let columns = USER.split(", ").map(|c| format!("u.{c}")).collect::<Vec<_>>().join(", ");
    Ok(sqlx::query_as(&format!(
        "SELECT {columns}, s.csrf FROM web_sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = $1 AND s.expires_at > now()"
    ))
    .bind(token_hash)
    .fetch_optional(pool)
    .await?)
}

pub async fn delete_session(pool: &PgPool, token_hash: &[u8]) -> Result<()> {
    sqlx::query("DELETE FROM web_sessions WHERE token_hash = $1").bind(token_hash).execute(pool).await?;
    Ok(())
}

/// Signs a user out of every browser (but `keep`).
pub async fn delete_user_sessions(pool: &PgPool, user_id: i64, keep: Option<&[u8]>) -> Result<()> {
    sqlx::query("DELETE FROM web_sessions WHERE user_id = $1 AND ($2::bytea IS NULL OR token_hash <> $2)")
        .bind(user_id)
        .bind(keep)
        .execute(pool)
        .await?;
    Ok(())
}

/// Days the connection statistics are kept.
pub const ATTEMPTS_KEPT_DAYS: i32 = 90;
/// Days session reports are kept.
pub const SESSIONS_KEPT_DAYS: i32 = 90;

pub async fn purge_expired(pool: &PgPool) -> Result<u64> {
    let sessions = sqlx::query("DELETE FROM web_sessions WHERE expires_at <= now()").execute(pool).await?;
    let logins = sqlx::query("DELETE FROM device_logins WHERE expires_at <= now()").execute(pool).await?;
    let registrations = sqlx::query("DELETE FROM registrations WHERE expires_at <= now()").execute(pool).await?;
    let attempts = sqlx::query("DELETE FROM connection_attempts WHERE started_at < now() - make_interval(days => $1)")
        .bind(ATTEMPTS_KEPT_DAYS)
        .execute(pool)
        .await?;
    let reports = sqlx::query("DELETE FROM session_reports WHERE started_at < now() - make_interval(days => $1)")
        .bind(SESSIONS_KEPT_DAYS)
        .execute(pool)
        .await?;
    // the legal records: what the law requires, no longer
    let records = sqlx::query("DELETE FROM connection_records WHERE at < now() - interval '1 year'").execute(pool).await?;
    let names = sqlx::query(
        "UPDATE closed_accounts SET name = NULL WHERE name IS NOT NULL AND closed_at < now() - interval '1 year'",
    )
    .execute(pool)
    .await?;
    let closed =
        sqlx::query("DELETE FROM closed_accounts WHERE closed_at < now() - interval '5 years'").execute(pool).await?;
    Ok(sessions.rows_affected()
        + logins.rows_affected()
        + registrations.rows_affected()
        + attempts.rows_affected()
        + reports.rows_affected()
        + records.rows_affected()
        + names.rows_affected()
        + closed.rows_affected())
}

// --- computers (signed-in apps) ---

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Computer {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
    /// Not a TV or phone app (those are guests only).
    pub can_host: bool,
}

const COMPUTER: &str = "id, user_id, name, created_at, last_seen_at, can_host";

pub async fn computers_of(pool: &PgPool, user_id: i64) -> Result<Vec<Computer>> {
    Ok(sqlx::query_as(&format!("SELECT {COMPUTER} FROM computers WHERE user_id = $1 ORDER BY lower(name), id"))
        .bind(user_id)
        .fetch_all(pool)
        .await?)
}

/// The computer of an app token, with its (enabled) user.
pub async fn computer_by_token(pool: &PgPool, token_hash: &[u8]) -> Result<Option<(Computer, User)>> {
    let Some(computer): Option<Computer> =
        sqlx::query_as(&format!("SELECT {COMPUTER} FROM computers WHERE token_hash = $1"))
            .bind(token_hash)
            .fetch_optional(pool)
            .await?
    else {
        return Ok(None);
    };
    Ok(user_by_id(pool, computer.user_id).await?.filter(|u| !u.disabled).map(|u| (computer, u)))
}

pub async fn touch_computer(pool: &PgPool, id: i64) -> Result<()> {
    sqlx::query("UPDATE computers SET last_seen_at = now() WHERE id = $1").bind(id).execute(pool).await?;
    Ok(())
}

/// Signs an app out (its token stops working). Only `user_id`'s own computers.
pub async fn delete_computer(pool: &PgPool, id: i64, user_id: i64) -> Result<bool> {
    let done = sqlx::query("DELETE FROM computers WHERE id = $1 AND user_id = $2").bind(id).bind(user_id).execute(pool).await?;
    Ok(done.rows_affected() == 1)
}

/// `user_id`'s own computer `id`.
pub async fn own_computer(pool: &PgPool, id: i64, user_id: i64) -> Result<Option<Computer>> {
    Ok(sqlx::query_as(&format!("SELECT {COMPUTER} FROM computers WHERE id = $1 AND user_id = $2"))
        .bind(id)
        .bind(user_id)
        .fetch_optional(pool)
        .await?)
}

// --- allow lists: other accounts that may connect to a computer ---

/// What an account may do with a computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Its own: connects without asking.
    Owner,
    /// An owner of an organisation the computer is shared with: connects without asking too.
    CoOwner,
    /// On its allow list, or a member of an organisation it is shared with: the person at the
    /// computer's screen accepts each session.
    Allowed,
}

/// Whether `user_id` may connect to computer `computer_id`, and how. None: not at all (or no
/// such computer, or its owner is disabled).
pub async fn access(pool: &PgPool, computer_id: i64, user_id: i64) -> Result<Option<Access>> {
    let row: Option<(bool, bool, Option<bool>)> = sqlx::query_as(
        "SELECT c.user_id = $2, EXISTS (SELECT 1 FROM computer_access a WHERE a.computer_id = c.id AND a.user_id = $2), \
         (SELECT bool_or(m.role = 'owner') FROM computer_organisations co JOIN organisation_members m \
          ON m.organisation_id = co.organisation_id AND m.user_id = $2 WHERE co.computer_id = c.id) \
         FROM computers c JOIN users o ON o.id = c.user_id WHERE c.id = $1 AND NOT o.disabled",
    )
    .bind(computer_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        Some((true, _, _)) => Some(Access::Owner),
        Some((_, _, Some(true))) => Some(Access::CoOwner),
        Some((_, true, _) | (_, _, Some(false))) => Some(Access::Allowed),
        _ => None,
    })
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AllowedUser {
    pub user_id: i64,
    pub email: String,
    pub name: String,
    pub added_at: DateTime<Utc>,
}

/// The allow list of a computer.
pub async fn allowed_users(pool: &PgPool, computer_id: i64) -> Result<Vec<AllowedUser>> {
    Ok(sqlx::query_as(
        "SELECT u.id AS user_id, u.email, u.name, a.added_at FROM computer_access a JOIN users u ON u.id = a.user_id \
         WHERE a.computer_id = $1 ORDER BY lower(u.name), u.email",
    )
    .bind(computer_id)
    .fetch_all(pool)
    .await?)
}

/// Why an account could not be added to an allow list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowError {
    NoSuchUser,
    Owner,
    NotHost,
}

/// Puts the account of `email` on the allow list of `computer` (the caller checked it is the
/// session user's). Adding it twice is fine.
pub async fn allow(pool: &PgPool, computer: &Computer, email: &str) -> Result<Result<User, AllowError>> {
    if !computer.can_host {
        return Ok(Err(AllowError::NotHost));
    }
    let Some(user) = user_by_email(pool, &email.trim().to_lowercase()).await? else {
        return Ok(Err(AllowError::NoSuchUser));
    };
    if user.id == computer.user_id {
        return Ok(Err(AllowError::Owner));
    }
    sqlx::query("INSERT INTO computer_access (computer_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(computer.id)
        .bind(user.id)
        .execute(pool)
        .await?;
    Ok(Ok(user))
}

/// Takes `user_id` off the allow list of computer `computer_id`.
pub async fn disallow(pool: &PgPool, computer_id: i64, user_id: i64) -> Result<bool> {
    let done = sqlx::query("DELETE FROM computer_access WHERE computer_id = $1 AND user_id = $2")
        .bind(computer_id)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// A computer of another account that lets `user_id` connect.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SharedComputer {
    #[sqlx(flatten)]
    pub computer: Computer,
    pub owner_email: String,
    pub owner_name: String,
    /// Connects without asking (see [`Access::CoOwner`]).
    pub co_owner: bool,
}

/// The computers other (enabled) accounts let `user_id` connect to: through their allow list or
/// an organisation.
pub async fn shared_with(pool: &PgPool, user_id: i64) -> Result<Vec<SharedComputer>> {
    Ok(sqlx::query_as(
        "SELECT c.id, c.user_id, c.name, c.created_at, c.last_seen_at, c.can_host, o.email AS owner_email, \
         o.name AS owner_name, bool_or(s.co_owner) AS co_owner \
         FROM (SELECT computer_id, false AS co_owner FROM computer_access WHERE user_id = $1 \
               UNION ALL \
               SELECT co.computer_id, m.role = 'owner' FROM computer_organisations co \
               JOIN organisation_members m ON m.organisation_id = co.organisation_id WHERE m.user_id = $1) s \
         JOIN computers c ON c.id = s.computer_id JOIN users o ON o.id = c.user_id \
         WHERE c.user_id <> $1 AND c.can_host AND NOT o.disabled \
         GROUP BY c.id, o.id ORDER BY lower(o.name), lower(c.name), c.id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?)
}

// --- organisations ---

/// A member's role in an organisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Manages the organisation; connects to its computers without asking.
    Owner,
    /// Connects to its computers once the person at the screen accepts.
    Member,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Member => "member",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Self::Owner),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Organisation {
    pub id: i64,
    pub name: String,
}

/// An organisation in a list, with the user's role (None: an administrator's view of one they
/// are not in).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OrganisationSummary {
    pub id: i64,
    pub name: String,
    role: Option<String>,
    pub members: i64,
    pub computers: i64,
}

impl OrganisationSummary {
    pub fn role(&self) -> Option<Role> {
        self.role.as_deref().and_then(Role::parse)
    }
}

/// The organisations of `user_id`; with `all`, every organisation (administrators).
pub async fn organisations(pool: &PgPool, user_id: i64, all: bool) -> Result<Vec<OrganisationSummary>> {
    Ok(sqlx::query_as(
        "SELECT g.id, g.name, me.role, \
         (SELECT count(*) FROM organisation_members m WHERE m.organisation_id = g.id) AS members, \
         (SELECT count(*) FROM computer_organisations co WHERE co.organisation_id = g.id) AS computers \
         FROM organisations g LEFT JOIN organisation_members me ON me.organisation_id = g.id AND me.user_id = $1 \
         WHERE $2 OR me.user_id IS NOT NULL ORDER BY lower(g.name), g.id",
    )
    .bind(user_id)
    .bind(all)
    .fetch_all(pool)
    .await?)
}

pub async fn organisation(pool: &PgPool, id: i64) -> Result<Option<Organisation>> {
    Ok(sqlx::query_as("SELECT id, name FROM organisations WHERE id = $1").bind(id).fetch_optional(pool).await?)
}

/// The role of `user_id` in organisation `id`, if a member.
pub async fn role(pool: &PgPool, id: i64, user_id: i64) -> Result<Option<Role>> {
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM organisation_members WHERE organisation_id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .fetch_optional(pool)
            .await?;
    Ok(role.as_deref().and_then(Role::parse))
}

/// Creates an organisation with `user_id` as its owner.
pub async fn create_organisation(pool: &PgPool, name: &str, user_id: i64) -> Result<i64> {
    let mut tx = pool.begin().await?;
    let id: i64 = sqlx::query_scalar("INSERT INTO organisations (name) VALUES ($1) RETURNING id")
        .bind(name)
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO organisation_members (organisation_id, user_id, role) VALUES ($1, $2, 'owner')")
        .bind(id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(id)
}

pub async fn rename_organisation(pool: &PgPool, id: i64, name: &str) -> Result<()> {
    sqlx::query("UPDATE organisations SET name = $2 WHERE id = $1").bind(id).bind(name).execute(pool).await?;
    Ok(())
}

/// Deletes an organisation: its members and computers are no longer shared through it.
pub async fn delete_organisation(pool: &PgPool, id: i64) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM organisations WHERE id = $1").bind(id).execute(pool).await?.rows_affected() == 1)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Member {
    pub user_id: i64,
    pub email: String,
    pub name: String,
    role: String,
    pub added_at: DateTime<Utc>,
}

impl Member {
    pub fn role(&self) -> Role {
        Role::parse(&self.role).unwrap_or(Role::Member)
    }
}

/// The members of an organisation, owners first.
pub async fn members(pool: &PgPool, id: i64) -> Result<Vec<Member>> {
    Ok(sqlx::query_as(
        "SELECT u.id AS user_id, u.email, u.name, m.role, m.added_at FROM organisation_members m \
         JOIN users u ON u.id = m.user_id WHERE m.organisation_id = $1 \
         ORDER BY m.role = 'owner' DESC, lower(u.name), u.email",
    )
    .bind(id)
    .fetch_all(pool)
    .await?)
}

/// Why a membership change was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberError {
    NoSuchUser,
    AlreadyMember,
    NotMember,
    /// An organisation keeps at least one owner (delete it instead).
    LastOwner,
}

/// Adds the account of `email` to organisation `id`.
pub async fn add_member(pool: &PgPool, id: i64, email: &str, role: Role) -> Result<Result<User, MemberError>> {
    let Some(user) = user_by_email(pool, &email.trim().to_lowercase()).await? else {
        return Ok(Err(MemberError::NoSuchUser));
    };
    let added = sqlx::query(
        "INSERT INTO organisation_members (organisation_id, user_id, role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(user.id)
    .bind(role.as_str())
    .execute(pool)
    .await?;
    Ok(if added.rows_affected() == 1 { Ok(user) } else { Err(MemberError::AlreadyMember) })
}

/// Locks organisation `id` (membership changes one at a time, so that it never loses its last
/// owner) and tells whether `user_id` is its only owner.
async fn lock_last_owner(tx: &mut sqlx::PgConnection, id: i64, user_id: i64) -> Result<Option<(Role, bool)>> {
    sqlx::query("SELECT 1 FROM organisations WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *tx).await?;
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM organisation_members WHERE organisation_id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(role) = role.as_deref().and_then(Role::parse) else { return Ok(None) };
    let owners: i64 =
        sqlx::query_scalar("SELECT count(*) FROM organisation_members WHERE organisation_id = $1 AND role = 'owner'")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    Ok(Some((role, role == Role::Owner && owners == 1)))
}

pub async fn set_role(pool: &PgPool, id: i64, user_id: i64, role: Role) -> Result<Result<(), MemberError>> {
    let mut tx = pool.begin().await?;
    match lock_last_owner(&mut tx, id, user_id).await? {
        None => return Ok(Err(MemberError::NotMember)),
        Some((_, true)) if role != Role::Owner => return Ok(Err(MemberError::LastOwner)),
        Some(_) => {}
    }
    sqlx::query("UPDATE organisation_members SET role = $3 WHERE organisation_id = $1 AND user_id = $2")
        .bind(id)
        .bind(user_id)
        .bind(role.as_str())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Ok(()))
}

/// Takes `user_id` out of organisation `id` (or they leave it): their computers are no longer
/// shared with it.
pub async fn remove_member(pool: &PgPool, id: i64, user_id: i64) -> Result<Result<(), MemberError>> {
    let mut tx = pool.begin().await?;
    match lock_last_owner(&mut tx, id, user_id).await? {
        None => return Ok(Err(MemberError::NotMember)),
        Some((_, true)) => return Ok(Err(MemberError::LastOwner)),
        Some(_) => {}
    }
    sqlx::query(
        "DELETE FROM computer_organisations co USING computers c \
         WHERE co.organisation_id = $1 AND c.id = co.computer_id AND c.user_id = $2",
    )
    .bind(id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM organisation_members WHERE organisation_id = $1 AND user_id = $2")
        .bind(id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Ok(()))
}

/// The computers shared with organisation `id`, with their owners.
pub async fn organisation_computers(pool: &PgPool, id: i64) -> Result<Vec<SharedComputer>> {
    Ok(sqlx::query_as(
        "SELECT c.id, c.user_id, c.name, c.created_at, c.last_seen_at, c.can_host, o.email AS owner_email, \
         o.name AS owner_name, false AS co_owner \
         FROM computer_organisations co JOIN computers c ON c.id = co.computer_id JOIN users o ON o.id = c.user_id \
         WHERE co.organisation_id = $1 ORDER BY lower(o.name), lower(c.name), c.id",
    )
    .bind(id)
    .fetch_all(pool)
    .await?)
}

/// The organisations computer `computer_id` is shared with.
pub async fn computer_organisations(pool: &PgPool, computer_id: i64) -> Result<Vec<Organisation>> {
    Ok(sqlx::query_as(
        "SELECT g.id, g.name FROM computer_organisations co JOIN organisations g ON g.id = co.organisation_id \
         WHERE co.computer_id = $1 ORDER BY lower(g.name), g.id",
    )
    .bind(computer_id)
    .fetch_all(pool)
    .await?)
}

/// Shares `computer` (the caller checked it is the session user's) with organisation `id`; only
/// one its owner belongs to. False if not a member.
pub async fn share_with_organisation(pool: &PgPool, computer: &Computer, id: i64) -> Result<bool> {
    if !computer.can_host {
        return Ok(false);
    }
    // against a concurrent removal of its owner (see lock_last_owner)
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT 1 FROM organisations WHERE id = $1 FOR SHARE").bind(id).execute(&mut *tx).await?;
    let shared = sqlx::query(
        "INSERT INTO computer_organisations (computer_id, organisation_id) SELECT $1, $2 \
         WHERE EXISTS (SELECT 1 FROM organisation_members WHERE organisation_id = $2 AND user_id = $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(computer.id)
    .bind(id)
    .bind(computer.user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    if shared.rows_affected() == 1 {
        return Ok(true);
    }
    // shared already, or not a member
    Ok(role(pool, id, computer.user_id).await?.is_some())
}

pub async fn unshare_organisation(pool: &PgPool, computer_id: i64, id: i64) -> Result<bool> {
    let done = sqlx::query("DELETE FROM computer_organisations WHERE computer_id = $1 AND organisation_id = $2")
        .bind(computer_id)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

// --- device authorization (app sign-in) ---

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeviceLogin {
    pub user_code: String,
    pub name: String,
    pub approved_by: Option<i64>,
}

pub async fn pending_logins(pool: &PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM device_logins WHERE expires_at > now()").fetch_one(pool).await?)
}

pub async fn create_device_login(
    pool: &PgPool,
    device_code_hash: &[u8],
    user_code: &str,
    machine_id: &str,
    name: &str,
    can_host: bool,
    expires_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO device_logins (device_code_hash, user_code, machine_id, name, expires_at, can_host) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(device_code_hash)
    .bind(user_code)
    .bind(machine_id)
    .bind(name)
    .bind(expires_at)
    .bind(can_host)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn device_login_by_code(pool: &PgPool, user_code: &str) -> Result<Option<DeviceLogin>> {
    Ok(sqlx::query_as(
        "SELECT user_code, name, approved_by FROM device_logins WHERE user_code = $1 AND expires_at > now()",
    )
    .bind(user_code)
    .fetch_optional(pool)
    .await?)
}

pub async fn device_login_by_device_code(pool: &PgPool, device_code_hash: &[u8]) -> Result<Option<DeviceLogin>> {
    Ok(sqlx::query_as(
        "SELECT user_code, name, approved_by FROM device_logins \
         WHERE device_code_hash = $1 AND expires_at > now()",
    )
    .bind(device_code_hash)
    .fetch_optional(pool)
    .await?)
}

/// Approves a pending sign-in for `user_id`; false if it is gone or approved already.
pub async fn approve_device_login(pool: &PgPool, user_code: &str, user_id: i64) -> Result<bool> {
    let done = sqlx::query(
        "UPDATE device_logins SET approved_by = $2 WHERE user_code = $1 AND expires_at > now() AND approved_by IS NULL",
    )
    .bind(user_code)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn deny_device_login(pool: &PgPool, user_code: &str) -> Result<()> {
    sqlx::query("DELETE FROM device_logins WHERE user_code = $1 AND approved_by IS NULL").bind(user_code).execute(pool).await?;
    Ok(())
}

/// Completes an approved sign-in (once: the row is claimed atomically): creates or replaces
/// the computer with the new token. Returns its id and user.
pub async fn complete_device_login(pool: &PgPool, device_code_hash: &[u8], token_hash: &[u8]) -> Result<Option<(i64, User)>> {
    let mut tx = pool.begin().await?;
    let claimed: Option<(String, String, i64, bool)> = sqlx::query_as(
        "DELETE FROM device_logins WHERE device_code_hash = $1 AND approved_by IS NOT NULL AND expires_at > now() \
         RETURNING machine_id, name, approved_by, can_host",
    )
    .bind(device_code_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((machine_id, name, user_id, can_host)) = claimed else { return Ok(None) };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO computers (user_id, machine_id, name, token_hash, can_host) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (user_id, machine_id) DO UPDATE SET name = $3, token_hash = $4, can_host = $5, created_at = now() \
         RETURNING id",
    )
    .bind(user_id)
    .bind(&machine_id)
    .bind(&name)
    .bind(token_hash)
    .bind(can_host)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(user_by_id(pool, user_id).await?.filter(|u| !u.disabled).map(|u| (id, u)))
}

// --- connection attempts (statistics, see connections.rs) ---

fn addrs(list: &[std::net::SocketAddr]) -> Vec<String> {
    list.iter().map(ToString::to_string).collect()
}

/// A guest's request; `refused`: why the server did not send it to the host.
pub async fn insert_attempt(
    pool: &PgPool,
    user_id: i64,
    guest: &crate::connections::Side,
    session: Option<u64>,
    host: Option<&crate::connections::Side>,
    refused: Option<&str>,
) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "INSERT INTO connection_attempts (session, user_id, guest_computer_id, host_computer_id, guest_name, host_name, \
         guest_version, host_version, guest_public, host_public, guest_candidates, host_candidates, outcome, error) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING id",
    )
    .bind(session.map(|s| s as i64))
    .bind(user_id)
    .bind(guest.computer_id)
    .bind(host.and_then(|h| h.computer_id))
    .bind(&guest.name)
    .bind(host.map(|h| h.name.as_str()))
    .bind(guest.version.as_deref())
    .bind(host.and_then(|h| h.version.as_deref()))
    .bind(guest.public.to_string())
    .bind(host.map(|h| h.public.to_string()))
    .bind(addrs(&guest.candidates))
    .bind(host.map(|h| addrs(&h.candidates)).unwrap_or_default())
    .bind(refused.map(|_| "refused"))
    .bind(refused)
    .fetch_one(pool)
    .await?)
}

pub async fn attempt_relay_requested(pool: &PgPool, id: i64, port: Option<u16>, error: Option<&str>) -> Result<()> {
    sqlx::query("UPDATE connection_attempts SET relay_requested_at = now(), relay_port = $2, error = coalesce($3, error) WHERE id = $1")
        .bind(id)
        .bind(port.map(i32::from))
        .bind(error)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn attempt_outcome(
    pool: &PgPool,
    id: i64,
    outcome: &str,
    ms: u64,
    remote: Option<std::net::SocketAddr>,
    error: Option<&str>,
) -> Result<()> {
    sqlx::query("UPDATE connection_attempts SET outcome = $2, connect_ms = $3, remote = $4, error = coalesce($5, error) WHERE id = $1")
        .bind(id)
        .bind(outcome)
        .bind(ms.min(i64::MAX as u64) as i64)
        .bind(remote.map(|r| r.to_string()))
        .bind(error)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn attempt_relay_closed(pool: &PgPool, id: i64, host_bound: bool, guest_bound: bool, bytes: u64, seconds: f64) -> Result<()> {
    sqlx::query(
        "UPDATE connection_attempts SET relay_host_bound = $2, relay_guest_bound = $3, relay_bytes = $4, \
         relay_seconds = $5, relay_closed_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(host_bound)
    .bind(guest_bound)
    .bind(bytes.min(i64::MAX as u64) as i64)
    .bind(seconds)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Attempt {
    pub session: Option<i64>,
    pub started_at: DateTime<Utc>,
    pub user_email: String,
    pub guest_name: String,
    pub host_name: Option<String>,
    pub guest_version: Option<String>,
    pub host_version: Option<String>,
    pub guest_public: String,
    pub host_public: Option<String>,
    pub guest_candidates: Vec<String>,
    pub host_candidates: Vec<String>,
    pub outcome: Option<String>,
    pub connect_ms: Option<i64>,
    pub remote: Option<String>,
    pub error: Option<String>,
    pub relay_port: Option<i32>,
    pub relay_host_bound: Option<bool>,
    pub relay_guest_bound: Option<bool>,
    pub relay_bytes: Option<i64>,
    pub relay_seconds: Option<f64>,
}

/// The most recent attempts, newest first.
pub async fn recent_attempts(pool: &PgPool, limit: i64) -> Result<Vec<Attempt>> {
    Ok(sqlx::query_as(
        "SELECT a.session, a.started_at, u.email AS user_email, a.guest_name, a.host_name, a.guest_version, \
         a.host_version, a.guest_public, a.host_public, a.guest_candidates, a.host_candidates, a.outcome, a.connect_ms, \
         a.remote, a.error, a.relay_port, a.relay_host_bound, a.relay_guest_bound, a.relay_bytes, a.relay_seconds \
         FROM connection_attempts a JOIN users u ON u.id = a.user_id ORDER BY a.started_at DESC, a.id DESC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// Attempts of the last `days` by result: `path` is internet or local for direct connections.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AttemptStats {
    pub outcome: String,
    pub path: Option<String>,
    pub attempts: i64,
    pub median_ms: Option<f64>,
    pub p90_ms: Option<f64>,
    pub relay_bytes: Option<i64>,
}

pub async fn attempt_stats(pool: &PgPool, days: i32) -> Result<Vec<AttemptStats>> {
    Ok(sqlx::query_as(
        "SELECT coalesce(outcome, 'unknown') AS outcome, \
         CASE WHEN outcome = 'direct' AND remote = host_public THEN 'internet' \
              WHEN outcome = 'direct' THEN 'local' END AS path, \
         count(*) AS attempts, \
         percentile_cont(0.5) WITHIN GROUP (ORDER BY connect_ms) AS median_ms, \
         percentile_cont(0.9) WITHIN GROUP (ORDER BY connect_ms) AS p90_ms, \
         sum(relay_bytes)::BIGINT AS relay_bytes \
         FROM connection_attempts WHERE started_at > now() - make_interval(days => $1) \
         GROUP BY 1, 2 ORDER BY 3 DESC",
    )
    .bind(days)
    .fetch_all(pool)
    .await?)
}

// --- session reports (quality, sent by the guest app when a session ends) ---

/// Reports a computer sent in the last hour.
pub async fn session_reports_last_hour(pool: &PgPool, computer_id: i64) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM session_reports WHERE guest_computer_id = $1 AND received_at > now() - interval '1 hour'",
    )
    .bind(computer_id)
    .fetch_one(pool)
    .await?)
}

/// A guest app's report. The host is kept only if it is a computer of the same account.
pub async fn insert_session_report(
    pool: &PgPool,
    guest: &Computer,
    app_version: &str,
    r: &kessl_proto::server::SessionReport,
) -> Result<i64> {
    let first = r.streams.first();
    let started_at = DateTime::from_timestamp(r.started_at, 0).unwrap_or_else(Utc::now);
    Ok(sqlx::query_scalar(
        "INSERT INTO session_reports (started_at, seconds, user_id, guest_computer_id, host_computer_id, guest_name, \
         host_name, app_version, session, relayed, bitrate_kbps, codec, width, height, mbps_p50, fps_p50, latency_p50, \
         latency_p95, rtt_p50, rtt_p95, frames_lost, packets_lost, keyframe_requests, error, report) \
         VALUES ($1, $2, $3, $4, (SELECT id FROM computers WHERE id = $5 AND user_id = $3), $6, $7, $8, $9, $10, $11, \
         $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25) RETURNING id",
    )
    .bind(started_at)
    .bind(r.seconds)
    .bind(guest.user_id)
    .bind(guest.id)
    .bind(r.host_computer_id)
    .bind(&guest.name)
    .bind(r.host_name.trim())
    .bind(app_version)
    .bind(r.session.map(|s| s.min(i64::MAX as u64) as i64))
    .bind(r.relayed)
    .bind(r.bitrate_kbps.min(i32::MAX as u32) as i32)
    .bind(first.map(|s| format!("{:?}", s.codec)))
    .bind(first.map(|s| s.width.min(i32::MAX as u32) as i32))
    .bind(first.map(|s| s.height.min(i32::MAX as u32) as i32))
    .bind(first.map(|s| s.mbps.p50))
    .bind(first.map(|s| s.shown_fps.p50))
    .bind(first.map(|s| s.latency_ms.p50))
    .bind(first.map(|s| s.latency_ms.p95))
    .bind(r.rtt_ms.p50)
    .bind(r.rtt_ms.p95)
    .bind(r.streams.iter().map(|s| s.frames_lost).sum::<u64>().min(i64::MAX as u64) as i64)
    .bind(r.packets_lost.min(i64::MAX as u64) as i64)
    .bind(r.streams.iter().map(|s| s.keyframe_requests).sum::<u64>().min(i64::MAX as u64) as i64)
    .bind(r.error.as_deref())
    .bind(sqlx::types::Json(r))
    .fetch_one(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SessionReportRow {
    pub id: i64,
    pub started_at: DateTime<Utc>,
    pub seconds: f64,
    pub user_email: String,
    pub guest_computer_id: Option<i64>,
    pub guest_name: String,
    pub host_name: String,
    pub app_version: String,
    pub session: Option<i64>,
    pub relayed: bool,
    pub bitrate_kbps: i32,
    pub codec: Option<String>,
    pub width: Option<i32>,
    pub height: Option<i32>,
    pub mbps_p50: Option<f32>,
    pub fps_p50: Option<f32>,
    pub latency_p50: Option<f32>,
    pub latency_p95: Option<f32>,
    pub rtt_p50: f32,
    pub rtt_p95: f32,
    pub frames_lost: i64,
    pub packets_lost: i64,
    pub keyframe_requests: i64,
    pub error: Option<String>,
}

const REPORT_ROW: &str = "r.id, r.started_at, r.seconds, u.email AS user_email, r.guest_computer_id, r.guest_name, \
    r.host_name, r.app_version, r.session, r.relayed, r.bitrate_kbps, r.codec, r.width, r.height, r.mbps_p50, \
    r.fps_p50, r.latency_p50, r.latency_p95, r.rtt_p50, r.rtt_p95, r.frames_lost, r.packets_lost, \
    r.keyframe_requests, r.error";

/// The most recent sessions, newest first.
pub async fn recent_sessions(pool: &PgPool, limit: i64) -> Result<Vec<SessionReportRow>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {REPORT_ROW} FROM session_reports r JOIN users u ON u.id = r.user_id \
         ORDER BY r.started_at DESC, r.id DESC LIMIT $1"
    ))
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// A session and its whole report.
pub async fn session_report(pool: &PgPool, id: i64) -> Result<Option<(SessionReportRow, kessl_proto::server::SessionReport)>> {
    #[derive(sqlx::FromRow)]
    struct Full {
        #[sqlx(flatten)]
        row: SessionReportRow,
        report: sqlx::types::Json<kessl_proto::server::SessionReport>,
    }
    let full: Option<Full> = sqlx::query_as(&format!(
        "SELECT {REPORT_ROW}, r.report FROM session_reports r JOIN users u ON u.id = r.user_id WHERE r.id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(full.map(|f| (f.row, f.report.0)))
}

/// The connection attempt that opened a session (through the server).
pub async fn attempt_of_session(pool: &PgPool, s: &SessionReportRow) -> Result<Option<Attempt>> {
    let (Some(session), Some(guest)) = (s.session, s.guest_computer_id) else { return Ok(None) };
    Ok(sqlx::query_as(
        "SELECT a.session, a.started_at, u.email AS user_email, a.guest_name, a.host_name, a.guest_version, \
         a.host_version, a.guest_public, a.host_public, a.guest_candidates, a.host_candidates, a.outcome, a.connect_ms, \
         a.remote, a.error, a.relay_port, a.relay_host_bound, a.relay_guest_bound, a.relay_bytes, a.relay_seconds \
         FROM connection_attempts a JOIN users u ON u.id = a.user_id \
         WHERE a.session = $1 AND a.guest_computer_id = $2 \
         AND a.started_at BETWEEN $3 - interval '10 minutes' AND $3 + interval '1 minute' \
         ORDER BY a.started_at DESC LIMIT 1",
    )
    .bind(session)
    .bind(guest)
    .bind(s.started_at)
    .fetch_optional(pool)
    .await?)
}

/// Sessions of the last `days`, direct or relayed: medians over the sessions of their medians.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SessionStats {
    pub relayed: bool,
    pub sessions: i64,
    pub hours: f64,
    pub rtt_p50: Option<f64>,
    pub latency_p50: Option<f64>,
    pub latency_p95: Option<f64>,
    pub mbps_p50: Option<f64>,
    pub fps_p50: Option<f64>,
    /// Sessions that lost frames.
    pub lossy: i64,
    pub frames_lost_per_hour: Option<f64>,
    pub errors: i64,
}

pub async fn session_stats(pool: &PgPool, days: i32) -> Result<Vec<SessionStats>> {
    Ok(sqlx::query_as(
        "SELECT relayed, count(*) AS sessions, sum(seconds) / 3600 AS hours, \
         percentile_cont(0.5) WITHIN GROUP (ORDER BY rtt_p50) AS rtt_p50, \
         percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_p50) AS latency_p50, \
         percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_p95) AS latency_p95, \
         percentile_cont(0.5) WITHIN GROUP (ORDER BY mbps_p50) AS mbps_p50, \
         percentile_cont(0.5) WITHIN GROUP (ORDER BY fps_p50) AS fps_p50, \
         count(*) FILTER (WHERE frames_lost > 0) AS lossy, \
         sum(frames_lost) / nullif(sum(seconds) / 3600, 0) AS frames_lost_per_hour, \
         count(*) FILTER (WHERE error IS NOT NULL) AS errors \
         FROM session_reports WHERE started_at > now() - make_interval(days => $1) \
         GROUP BY relayed ORDER BY relayed",
    )
    .bind(days)
    .fetch_all(pool)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kessl_proto::media::VideoCodec;
    use kessl_proto::server::{QualityPoint, SessionReport, StreamQuality, Summary};

    #[tokio::test]
    #[ignore = "needs DATABASE_URL"]
    async fn registrations_and_limits() {
        let db = connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL")).await.unwrap();
        migrate(&db).await.unwrap();
        let tag = crate::auth::random_token()[..8].to_lowercase();
        let email = format!("register-{tag}@test.invalid");
        let token = |n: &str| crate::auth::token_hash(&format!("{n}-{tag}"));
        let soon = Utc::now() + chrono::Duration::hours(1);
        let limits = Limits { computers: Some(1), relayed: Some(1), relay_kbps: Some(10_000) };
        // two links to one address, and an expired one
        create_registration(&db, &token("a"), &email, "Reg", "hash-a", soon).await.unwrap();
        create_registration(&db, &token("b"), &email, "Reg", "hash-b", soon).await.unwrap();
        create_registration(&db, &token("old"), &email, "Reg", "hash-old", Utc::now() - chrono::Duration::seconds(1))
            .await
            .unwrap();
        assert!(registration(&db, &token("old")).await.unwrap().is_none(), "expired");
        assert_eq!(registration(&db, &token("a")).await.unwrap().unwrap().email, email);
        assert!(complete_registration(&db, Completing::Link(&token("old")), limits).await.unwrap().is_none());
        assert!(complete_registration(&db, Completing::Link(&token("unknown")), limits).await.unwrap().is_none());

        let (id, created) = complete_registration(&db, Completing::Link(&token("a")), limits).await.unwrap().unwrap();
        assert_eq!(created.email, email);
        let user = user_by_id(&db, id).await.unwrap().unwrap();
        assert_eq!(user.limits(), limits);
        assert!(user.self_registered && !user.is_admin);
        assert_eq!(user.password_hash.as_deref(), Some("hash-a"));
        assert!(complete_registration(&db, Completing::Link(&token("b")), limits).await.unwrap().is_none(), "the address's other links go");
        assert!(registration(&db, &token("b")).await.unwrap().is_none());

        // a link to an address that has an account meanwhile
        create_registration(&db, &token("c"), &email, "Reg", "hash-c", soon).await.unwrap();
        let err = complete_registration(&db, Completing::Link(&token("c")), limits).await.unwrap_err();
        assert!(is_duplicate(&err));
        assert!(registration(&db, &token("c")).await.unwrap().is_some(), "rolled back");

        set_limits(&db, id, Limits { relayed: Some(3), ..Limits::default() }).await.unwrap();
        let user = user_by_id(&db, id).await.unwrap().unwrap();
        assert_eq!(user.limits(), Limits { relayed: Some(3), ..Limits::default() });
        set_limits(&db, id, Limits::default()).await.unwrap();
        assert!(!user_by_id(&db, id).await.unwrap().unwrap().limits().any());
        // accounts made otherwise are unlimited
        let other = create_user(&db, &format!("other-{email}"), "Other", None, false).await.unwrap();
        let other_user = user_by_id(&db, other).await.unwrap().unwrap();
        assert!(!other_user.limits().any() && !other_user.self_registered);

        sqlx::query("DELETE FROM registrations WHERE email = $1").bind(&email).execute(&db).await.unwrap();
        delete_user(&db, id).await.unwrap();
        delete_user(&db, other).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "needs DATABASE_URL"]
    async fn moderation_and_privacy() {
        let db = connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL")).await.unwrap();
        migrate(&db).await.unwrap();
        let tag = crate::auth::random_token()[..8].to_lowercase();
        let email = format!("Mod-{tag}@test.invalid");
        let lower = email.to_lowercase();
        let token = |n: &str| crate::auth::token_hash(&format!("{n}-{tag}"));
        let limits = Limits { computers: Some(1), ..Limits::default() };

        // approval: confirmed, waiting, approved
        let soon = Utc::now() + chrono::Duration::hours(1);
        create_registration(&db, &token("a"), &lower, "Mod", "hash", soon).await.unwrap();
        assert!(!registration_waiting(&db, &lower).await.unwrap());
        assert!(complete_registration(&db, Completing::Approved(i64::MAX), limits).await.unwrap().is_none());
        let later = Utc::now() + chrono::Duration::days(30);
        let r = confirm_registration(&db, &token("a"), later, Some("198.51.100.1")).await.unwrap().unwrap();
        assert!(confirm_registration(&db, &token("a"), later, None).await.unwrap().is_none(), "once");
        assert!(registration_waiting(&db, &lower).await.unwrap());
        assert!(waiting_registrations(&db).await.unwrap().iter().any(|w| w.id == r.id));
        assert!(
            complete_registration(&db, Completing::Link(&token("a")), limits).await.unwrap().is_none(),
            "a confirmed request needs an administrator"
        );
        let (id, done) = complete_registration(&db, Completing::Approved(r.id), limits).await.unwrap().unwrap();
        assert_eq!(done.confirmed_from.as_deref(), Some("198.51.100.1"));
        assert!(user_by_id(&db, id).await.unwrap().unwrap().self_registered);
        // a refused one
        create_registration(&db, &token("b"), &format!("b-{lower}"), "B", "hash", soon).await.unwrap();
        let rb = confirm_registration(&db, &token("b"), later, None).await.unwrap().unwrap();
        assert_eq!(refuse_registration(&db, rb.id).await.unwrap().unwrap().email, format!("b-{lower}"));
        assert!(refuse_registration(&db, rb.id).await.unwrap().is_none());

        // bans: the account, its apps, its address (any case)
        let computer: i64 = sqlx::query_scalar(
            "INSERT INTO computers (user_id, machine_id, name, token_hash) VALUES ($1, 'm', 'PC', $2) RETURNING id",
        )
        .bind(id)
        .bind(token("app"))
        .fetch_one(&db)
        .await
        .unwrap();
        create_session(&db, &token("web"), id, "csrf", soon).await.unwrap();
        ban_user(&db, id, "spam").await.unwrap();
        let banned = user_by_id(&db, id).await.unwrap().unwrap();
        assert!(banned.disabled && banned.banned_reason.as_deref() == Some("spam") && banned.banned_at.is_some());
        assert!(email_banned(&db, &email).await.unwrap() && email_banned(&db, &lower).await.unwrap());
        assert_eq!(ban_of_token(&db, &token("app")).await.unwrap().as_deref(), Some("spam"));
        assert!(session_user(&db, &token("web")).await.unwrap().is_none(), "signed out");
        unban_user(&db, id).await.unwrap();
        let back = user_by_id(&db, id).await.unwrap().unwrap();
        assert!(!back.disabled && back.banned_reason.is_none());
        assert!(!email_banned(&db, &lower).await.unwrap());
        assert!(ban_of_token(&db, &token("app")).await.unwrap().is_none());

        // records, the export, closing with the archive
        let record = |event: &'static str, at: Option<DateTime<Utc>>| ConnectionRecord {
            user_id: id,
            event,
            address: "198.51.100.1:5000".into(),
            device: Some("PC".into()),
            peer_user_id: None,
            peer_device: None,
            at,
        };
        record_connection(&db, &record("app", None)).await.unwrap();
        record_connection(&db, &record("web", Some(Utc::now() - chrono::Duration::days(400)))).await.unwrap();
        let data = export_user(&db, id).await.unwrap();
        assert_eq!(data["account"]["email"], lower);
        assert_eq!(data["computers"][0]["name"], "PC");
        assert_eq!(data["connection_records"].as_array().unwrap().len(), 2);
        assert!(data["account"].get("password_hash").is_none());

        ban_user(&db, id, "again").await.unwrap();
        close_account(&db, id, true).await.unwrap();
        assert!(user_by_id(&db, id).await.unwrap().is_none());
        assert!(email_banned(&db, &lower).await.unwrap(), "the ban outlives the account");
        let (archived, name): (String, Option<String>) =
            sqlx::query_as("SELECT email, name FROM closed_accounts WHERE user_id = $1").bind(id).fetch_one(&db).await.unwrap();
        assert_eq!((archived.as_str(), name.as_deref()), (lower.as_str(), Some("Mod")));
        let kept = |db: &PgPool| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM connection_records WHERE user_id = $1")
                    .bind(id)
                    .fetch_one(&db)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(kept(&db).await, 2, "the records outlive the account");
        // a year on: the old record and the name go; five years on, the address
        sqlx::query("UPDATE closed_accounts SET closed_at = now() - interval '400 days' WHERE user_id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        purge_expired(&db).await.unwrap();
        assert_eq!(kept(&db).await, 1);
        let name: Option<String> =
            sqlx::query_scalar("SELECT name FROM closed_accounts WHERE user_id = $1").bind(id).fetch_one(&db).await.unwrap();
        assert!(name.is_none());
        sqlx::query("UPDATE closed_accounts SET closed_at = now() - interval '6 years' WHERE user_id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        purge_expired(&db).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM closed_accounts WHERE user_id = $1")
            .bind(id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(left, 0);
        assert!(lift_email_ban(&db, &email).await.unwrap() && !lift_email_ban(&db, &email).await.unwrap());
        let _ = computer;

        // unused accounts: warned at 700 days, deleted 30 days after, unless used meanwhile
        create_registration(&db, &token("old"), &format!("old-{lower}"), "Old", "hash", soon).await.unwrap();
        let (old, _) = complete_registration(&db, Completing::Link(&token("old")), limits).await.unwrap().unwrap();
        let warn = |online: Vec<i64>| {
            let db = db.clone();
            async move { inactive_to_warn(&db, &online).await.unwrap().iter().any(|u| u.id == old) }
        };
        let delete = |online: Vec<i64>| {
            let db = db.clone();
            async move { inactive_to_delete(&db, &online).await.unwrap().iter().any(|u| u.id == old) }
        };
        assert!(!warn(vec![]).await, "new");
        sqlx::query("UPDATE users SET created_at = now() - interval '710 days' WHERE id = $1").bind(old).execute(&db).await.unwrap();
        assert!(warn(vec![]).await && !warn(vec![old]).await, "unless online");
        mark_inactivity_warned(&db, old).await.unwrap();
        assert!(!warn(vec![]).await && !delete(vec![]).await, "warned, not yet due");
        sqlx::query("UPDATE users SET inactivity_warned_at = now() - interval '31 days' WHERE id = $1")
            .bind(old)
            .execute(&db)
            .await
            .unwrap();
        assert!(delete(vec![]).await && !delete(vec![old]).await);
        touch_login(&db, old).await.unwrap();
        assert!(!delete(vec![]).await && !warn(vec![]).await, "used since the warning");
        // admin-made accounts are left alone
        let admin_made = create_user(&db, &format!("admin-made-{lower}"), "A", None, false).await.unwrap();
        sqlx::query("UPDATE users SET created_at = now() - interval '900 days' WHERE id = $1")
            .bind(admin_made)
            .execute(&db)
            .await
            .unwrap();
        assert!(!inactive_to_warn(&db, &[]).await.unwrap().iter().any(|u| u.id == admin_made));

        delete_user(&db, old).await.unwrap();
        delete_user(&db, admin_made).await.unwrap();
        sqlx::query("DELETE FROM connection_records WHERE user_id = $1").bind(id).execute(&db).await.unwrap();
    }

    /// Against a database (migrated; the test's rows removed):
    /// `DATABASE_URL=postgres://… cargo test -p kessl-server -- --ignored`
    #[tokio::test]
    #[ignore = "needs DATABASE_URL"]
    async fn session_reports() {
        let db = connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL")).await.unwrap();
        migrate(&db).await.unwrap();
        let email = format!("reports-{}@test.invalid", crate::auth::random_token()[..8].to_lowercase());
        let user = create_user(&db, &email, "Reports test", None, false).await.unwrap();
        let other = create_user(&db, &format!("other-{email}"), "Other", None, false).await.unwrap();
        let mut ids = Vec::new();
        for (owner, name) in [(user, "GUEST"), (user, "HOST"), (other, "FOREIGN")] {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO computers (user_id, machine_id, name, token_hash) VALUES ($1, $2, $2, $3) RETURNING id",
            )
            .bind(owner)
            .bind(name)
            .bind(crate::auth::random_token().into_bytes())
            .fetch_one(&db)
            .await
            .unwrap();
            ids.push(id);
        }
        let guest = computers_of(&db, user).await.unwrap().into_iter().find(|c| c.id == ids[0]).unwrap();
        let summary = |p50: f32, p95: f32| Summary { mean: p50, p50, p95, max: p95 };
        let report = |host: i64, relayed: bool, lost: u64, error: Option<&str>| SessionReport {
            app: "0.9.0".into(),
            session: Some(41),
            host_computer_id: Some(host),
            host_name: "HOST".into(),
            started_at: Utc::now().timestamp() - 600,
            seconds: 540.0,
            relayed,
            bitrate_kbps: 20_000,
            max_fps: 60,
            error: error.map(Into::into),
            rtt_ms: summary(12.0, 30.0),
            packets_lost: 25,
            streams: vec![StreamQuality {
                display_id: 0,
                codec: VideoCodec::H264,
                width: 1920,
                height: 1080,
                fps: 60,
                seconds: 540.0,
                mbps: summary(18.5, 24.0),
                shown_fps: summary(58.0, 60.0),
                encode_ms: summary(4.0, 7.0),
                decode_ms: summary(2.0, 3.0),
                latency_ms: summary(12.0, 25.0),
                frames: 31_000,
                frames_lost: lost,
                keyframe_requests: lost,
            }],
            timeline: vec![QualityPoint { t: 0, mbps: 18.0, fps: 58.0, rtt_ms: 12.0, latency_ms: 12.0, frames_lost: 0, packets_lost: 2 }],
            step: 10,
        };
        let direct = insert_session_report(&db, &guest, "0.9.0", &report(ids[1], false, 0, None)).await.unwrap();
        // a host of another account is not kept
        let relayed = insert_session_report(&db, &guest, "0.9.0", &report(ids[2], true, 3, Some("connection lost"))).await.unwrap();
        assert_eq!(session_reports_last_hour(&db, guest.id).await.unwrap(), 2);

        let (row, back) = session_report(&db, direct).await.unwrap().unwrap();
        assert_eq!(back, report(ids[1], false, 0, None));
        assert_eq!((row.codec.as_deref(), row.width, row.mbps_p50), (Some("H264"), Some(1920), Some(18.5)));
        assert_eq!((row.rtt_p50, row.latency_p95, row.packets_lost), (12.0, Some(25.0), 25));
        let host: Option<i64> = sqlx::query_scalar("SELECT host_computer_id FROM session_reports WHERE id = $1")
            .bind(relayed)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(host, None);
        let mine: Vec<_> = recent_sessions(&db, 1000).await.unwrap().into_iter().filter(|r| r.user_email == email).collect();
        assert_eq!(mine.len(), 2);
        assert_eq!(mine.iter().find(|r| r.id == relayed).unwrap().error.as_deref(), Some("connection lost"));

        let stats = session_stats(&db, 1).await.unwrap();
        let relayed_stats = stats.iter().find(|s| s.relayed).unwrap();
        assert!(relayed_stats.sessions >= 1 && relayed_stats.lossy >= 1 && relayed_stats.errors >= 1);
        assert!(stats.iter().any(|s| !s.relayed && s.latency_p50.is_some()));

        delete_user(&db, user).await.unwrap();
        delete_user(&db, other).await.unwrap();
        assert!(session_report(&db, direct).await.unwrap().is_none(), "deleted with the account");
    }

    #[tokio::test]
    #[ignore = "needs DATABASE_URL"]
    async fn allow_lists() {
        let db = connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL")).await.unwrap();
        migrate(&db).await.unwrap();
        let tag = crate::auth::random_token()[..8].to_lowercase();
        let owner = create_user(&db, &format!("owner-{tag}@test.invalid"), "Owner", None, false).await.unwrap();
        let friend_email = format!("friend-{tag}@test.invalid");
        let friend = create_user(&db, &friend_email, "Friend", None, false).await.unwrap();
        let stranger = create_user(&db, &format!("stranger-{tag}@test.invalid"), "Stranger", None, false).await.unwrap();
        let computer = |user: i64, name: &'static str, can_host: bool| {
            let db = db.clone();
            async move {
                let id: i64 = sqlx::query_scalar(
                    "INSERT INTO computers (user_id, machine_id, name, token_hash, can_host) VALUES ($1, $2, $2, $3, $4) RETURNING id",
                )
                .bind(user)
                .bind(name)
                .bind(crate::auth::random_token().into_bytes())
                .bind(can_host)
                .fetch_one(&db)
                .await
                .unwrap();
                own_computer(&db, id, user).await.unwrap().unwrap()
            }
        };
        let desk = computer(owner, "DESK", true).await;
        let tv = computer(owner, "TV", false).await;
        assert!(own_computer(&db, desk.id, friend).await.unwrap().is_none(), "only the owner's");

        assert_eq!(access(&db, desk.id, owner).await.unwrap(), Some(Access::Owner));
        assert_eq!(access(&db, desk.id, friend).await.unwrap(), None);
        assert_eq!(access(&db, i64::MAX, owner).await.unwrap(), None);

        assert_eq!(allow(&db, &desk, "nobody@test.invalid").await.unwrap().err(), Some(AllowError::NoSuchUser));
        assert_eq!(allow(&db, &desk, &format!("Owner-{tag}@test.invalid")).await.unwrap().err(), Some(AllowError::Owner));
        assert_eq!(allow(&db, &tv, &friend_email).await.unwrap().err(), Some(AllowError::NotHost));
        let added = allow(&db, &desk, &format!(" {} ", friend_email.to_uppercase())).await.unwrap().unwrap();
        assert_eq!(added.id, friend);
        allow(&db, &desk, &friend_email).await.unwrap().unwrap(); // twice is fine
        assert_eq!(allowed_users(&db, desk.id).await.unwrap().iter().map(|u| u.user_id).collect::<Vec<_>>(), [friend]);

        assert_eq!(access(&db, desk.id, friend).await.unwrap(), Some(Access::Allowed));
        assert_eq!(access(&db, desk.id, stranger).await.unwrap(), None);
        let shared = shared_with(&db, friend).await.unwrap();
        assert_eq!(shared.iter().map(|s| (s.computer.id, s.owner_name.as_str())).collect::<Vec<_>>(), [(desk.id, "Owner")]);
        assert!(shared_with(&db, stranger).await.unwrap().is_empty());

        // a disabled owner's computers are out of reach
        update_user(&db, owner, "Owner", false, true).await.unwrap();
        assert_eq!(access(&db, desk.id, friend).await.unwrap(), None);
        assert!(shared_with(&db, friend).await.unwrap().is_empty());
        update_user(&db, owner, "Owner", false, false).await.unwrap();

        assert!(disallow(&db, desk.id, friend).await.unwrap());
        assert!(!disallow(&db, desk.id, friend).await.unwrap());
        assert_eq!(access(&db, desk.id, friend).await.unwrap(), None);

        // deleting the friend's account empties the lists it was on
        allow(&db, &desk, &friend_email).await.unwrap().unwrap();
        delete_user(&db, friend).await.unwrap();
        assert!(allowed_users(&db, desk.id).await.unwrap().is_empty());
        delete_user(&db, owner).await.unwrap();
        delete_user(&db, stranger).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "needs DATABASE_URL"]
    async fn organisations_share() {
        let db = connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL")).await.unwrap();
        migrate(&db).await.unwrap();
        let tag = crate::auth::random_token()[..8].to_lowercase();
        let email = |who: &str| format!("{who}-{tag}@test.invalid");
        let user = |who: &'static str| {
            let (db, email) = (db.clone(), email(who));
            async move { create_user(&db, &email, who, None, false).await.unwrap() }
        };
        let (founder, boss, staff, owner, outsider) =
            (user("founder").await, user("boss").await, user("staff").await, user("owner").await, user("outsider").await);
        let computer = |user: i64, name: &'static str| {
            let db = db.clone();
            async move {
                let id: i64 = sqlx::query_scalar(
                    "INSERT INTO computers (user_id, machine_id, name, token_hash, can_host) VALUES ($1, $2, $2, $3, true) RETURNING id",
                )
                .bind(user)
                .bind(name)
                .bind(crate::auth::random_token().into_bytes())
                .fetch_one(&db)
                .await
                .unwrap();
                own_computer(&db, id, user).await.unwrap().unwrap()
            }
        };
        let desk = computer(owner, "DESK").await;
        let other = computer(outsider, "OTHER").await;

        let org = create_organisation(&db, "Studio", founder).await.unwrap();
        assert_eq!(role(&db, org, founder).await.unwrap(), Some(Role::Owner));
        assert_eq!(add_member(&db, org, "nobody@test.invalid", Role::Member).await.unwrap().err(), Some(MemberError::NoSuchUser));
        add_member(&db, org, &format!(" {} ", email("boss").to_uppercase()), Role::Owner).await.unwrap().unwrap();
        add_member(&db, org, &email("staff"), Role::Member).await.unwrap().unwrap();
        add_member(&db, org, &email("owner"), Role::Member).await.unwrap().unwrap();
        assert_eq!(add_member(&db, org, &email("staff"), Role::Owner).await.unwrap().err(), Some(MemberError::AlreadyMember));
        assert_eq!(role(&db, org, staff).await.unwrap(), Some(Role::Member), "adding again changes nothing");
        assert_eq!(members(&db, org).await.unwrap().iter().filter(|m| m.role() == Role::Owner).count(), 2);

        // only members share, and only their own computers reach the page's checks
        assert!(!share_with_organisation(&db, &other, org).await.unwrap(), "not a member");
        assert!(share_with_organisation(&db, &desk, org).await.unwrap());
        assert!(share_with_organisation(&db, &desk, org).await.unwrap(), "twice is fine");
        assert_eq!(computer_organisations(&db, desk.id).await.unwrap().iter().map(|o| o.id).collect::<Vec<_>>(), [org]);

        assert_eq!(access(&db, desk.id, owner).await.unwrap(), Some(Access::Owner));
        assert_eq!(access(&db, desk.id, boss).await.unwrap(), Some(Access::CoOwner));
        assert_eq!(access(&db, desk.id, staff).await.unwrap(), Some(Access::Allowed));
        assert_eq!(access(&db, desk.id, outsider).await.unwrap(), None);
        assert_eq!(access(&db, other.id, boss).await.unwrap(), None);

        // on the allow list too: one entry, and an organisation owner still needs no question
        allow(&db, &desk, &email("boss")).await.unwrap().unwrap();
        allow(&db, &desk, &email("staff")).await.unwrap().unwrap();
        assert_eq!(access(&db, desk.id, boss).await.unwrap(), Some(Access::CoOwner));
        let shared = |who: i64| {
            let db = db.clone();
            async move { shared_with(&db, who).await.unwrap().iter().map(|s| (s.computer.id, s.co_owner)).collect::<Vec<_>>() }
        };
        assert_eq!(shared(boss).await, [(desk.id, true)]);
        assert_eq!(shared(staff).await, [(desk.id, false)]);
        assert!(shared(owner).await.is_empty(), "not their own");
        disallow(&db, desk.id, boss).await.unwrap();
        disallow(&db, desk.id, staff).await.unwrap();

        let list = organisations(&db, staff, false).await.unwrap();
        assert_eq!(list.iter().map(|o| (o.id, o.role(), o.members, o.computers)).collect::<Vec<_>>(), [(org, Some(Role::Member), 4, 1)]);
        assert!(organisations(&db, outsider, false).await.unwrap().is_empty());
        assert!(organisations(&db, outsider, true).await.unwrap().iter().any(|o| o.id == org && o.role().is_none()));

        // at least one owner stays
        set_role(&db, org, founder, Role::Member).await.unwrap().unwrap();
        assert_eq!(set_role(&db, org, boss, Role::Member).await.unwrap().err(), Some(MemberError::LastOwner));
        assert_eq!(remove_member(&db, org, boss).await.unwrap().err(), Some(MemberError::LastOwner));
        assert_eq!(set_role(&db, org, outsider, Role::Owner).await.unwrap().err(), Some(MemberError::NotMember));
        assert_eq!(access(&db, desk.id, founder).await.unwrap(), Some(Access::Allowed), "no longer an owner");

        // leaving unshares one's computers
        remove_member(&db, org, owner).await.unwrap().unwrap();
        assert!(computer_organisations(&db, desk.id).await.unwrap().is_empty());
        assert_eq!(access(&db, desk.id, boss).await.unwrap(), None);
        assert!(shared(staff).await.is_empty());

        // deleting the organisation ends the rest
        add_member(&db, org, &email("owner"), Role::Member).await.unwrap().unwrap();
        share_with_organisation(&db, &desk, org).await.unwrap();
        assert!(delete_organisation(&db, org).await.unwrap());
        assert_eq!(access(&db, desk.id, staff).await.unwrap(), None);
        assert!(role(&db, org, boss).await.unwrap().is_none());

        for u in [founder, boss, staff, owner, outsider] {
            delete_user(&db, u).await.unwrap();
        }
    }
}
