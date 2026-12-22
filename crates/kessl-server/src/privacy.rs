//! Personal data: the privacy page, people's copy of their data and the deletion of their
//! account, unused accounts, and the records French law requires of a service open to the
//! public (`KESSL_LEGAL_RECORDS`).

use crate::auth::{self, Session};
use crate::web::{WebResult, server_name};
use crate::{AppState, db, pages};
use axum::Router;
use axum::extract::{ConnectInfo, Form, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use serde::Deserialize;
use sqlx::PgPool;
use std::net::{IpAddr, SocketAddr};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/privacy", get(privacy))
        .route("/account/data", get(download_data))
        .route("/account/delete", post(delete_account))
}

/// Writes the legal records, when they are kept; a failure is logged, never in the way.
pub struct Records {
    db: PgPool,
    on: bool,
}

impl Records {
    pub fn new(db: PgPool, on: bool) -> Self {
        Self { db, on }
    }

    pub fn add(&self, record: db::ConnectionRecord) {
        if !self.on {
            return;
        }
        let db = self.db.clone();
        tokio::spawn(async move {
            if let Err(e) = db::record_connection(&db, &record).await {
                tracing::error!("legal record {record:?}: {e:#}");
            }
        });
    }
}

/// Addresses of the reverse proxy in front of the server: loopback and private networks.
/// Someone on the internet cannot pass for one.
fn proxy_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

fn forwarded_hop(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim();
    hop.parse::<IpAddr>()
        .or_else(|_| hop.parse::<SocketAddr>().map(|a| a.ip()))
        .or_else(|_| hop.trim_matches(['[', ']']).parse::<IpAddr>())
        .ok()
        .map(|ip| ip.to_canonical())
}

/// Where a web request comes from. Through a reverse proxy (the connection comes from a private
/// address), the nearest address in `X-Forwarded-For` that is not one of ours; the port is then
/// unknown.
fn client_address(peer: Option<SocketAddr>, forwarded_for: Option<&str>) -> String {
    let Some(peer) = peer else { return "unknown".into() };
    let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let Some(list) = forwarded_for.filter(|_| proxy_address(peer.ip())) else { return peer.to_string() };
    let hops: Vec<IpAddr> = list.split(',').filter_map(forwarded_hop).collect();
    hops.iter().rev().find(|ip| !proxy_address(**ip)).or(hops.first()).map_or_else(|| peer.to_string(), IpAddr::to_string)
}

/// Where a web request comes from, for the legal records.
pub struct ClientAddr(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ClientAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
        let hops: Vec<&str> = parts.headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).collect();
        let hops = (!hops.is_empty()).then(|| hops.join(","));
        Ok(Self(client_address(peer, hops.as_deref())))
    }
}

impl ClientAddr {
    /// The record of someone doing `event` on the web.
    pub fn record(self, user_id: i64, event: &'static str) -> db::ConnectionRecord {
        db::ConnectionRecord {
            user_id,
            event,
            address: self.0,
            device: None,
            peer_user_id: None,
            peer_device: None,
            at: None,
        }
    }
}

async fn privacy(State(st): State<AppState>) -> WebResult {
    let facts = pages::PrivacyFacts {
        operator: st.cfg.operator_name.as_deref(),
        contact: st.cfg.operator_contact.as_deref(),
        legal_records: st.cfg.legal_records,
        registration: st.cfg.registration,
        relay: st.rdv.relay_enabled(),
    };
    Ok(pages::privacy(&facts).into_response())
}

/// Everything the server keeps about the signed-in person, as a JSON file.
async fn download_data(State(st): State<AppState>, session: Session) -> WebResult {
    let data = db::export_user(&st.db, session.user.id).await?;
    let body = serde_json::to_string_pretty(&data)?;
    tracing::info!("{} downloaded their data", session.user.email);
    Ok((
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"kessl-account.json\""),
        ],
        body,
    )
        .into_response())
}

#[derive(Deserialize)]
struct DeleteForm {
    csrf: String,
    #[serde(default)]
    password: String,
    confirm: Option<String>,
}

async fn delete_account(State(st): State<AppState>, session: Session, Form(f): Form<DeleteForm>) -> WebResult {
    session.check_csrf(&f.csrf)?;
    let user = &session.user;
    let error = |message: &str| Ok((StatusCode::BAD_REQUEST, pages::account(&session, None, Some(message))).into_response());
    if f.confirm.is_none() {
        return error("Tick the box to confirm.");
    }
    if let Some(hash) = &user.password_hash
        && !auth::verify_password_async(f.password.clone(), Some(hash.clone())).await?
    {
        return error("The password is wrong.");
    }
    if user.is_admin && db::enabled_admin_count(&st.db).await? <= 1 {
        return error("You are the only administrator: make someone else administrator first.");
    }
    db::close_account(&st.db, user.id, st.cfg.legal_records).await?;
    st.rdv.kick(None, Some(user.id));
    tracing::info!("{} deleted their account", user.email);
    let cookie = auth::clear_session_cookie(st.cfg.secure_cookies());
    Ok(([(header::SET_COOKIE, cookie)], pages::account_deleted(st.cfg.legal_records)).into_response())
}

/// Self-registered accounts unused for two years: their owner is told, then they are deleted.
pub async fn unused_accounts(st: &AppState) -> anyhow::Result<()> {
    let online = st.rdv.online_users();
    for u in db::inactive_to_warn(&st.db, &online).await? {
        if !u.banned
            && let Some(mailer) = &st.mailer
        {
            let deleted = chrono::Utc::now() + chrono::Duration::days(db::INACTIVE_NOTICE_DAYS.into());
            let body = format!(
                "Hello {name},\n\nYour Kessl account {email} on {server} has not been used since {since}. Accounts \
                 unused for two years are deleted: this one will be on {deleted}, with its computers.\n\nTo keep it, \
                 sign in at {url}/login, or connect one of its computers to the server, before then.\n",
                name = u.name,
                email = u.email,
                server = server_name(st),
                since = u.last_active.format("%Y-%m-%d"),
                deleted = deleted.format("%Y-%m-%d"),
                url = st.cfg.public_url,
            );
            if let Err(e) = mailer.send(&u.email, "Your Kessl account will be deleted", body).await {
                tracing::warn!("cannot tell {} that their unused account will be deleted: {e:#}", u.email);
                continue; // told next time
            }
        }
        db::mark_inactivity_warned(&st.db, u.id).await?;
        tracing::info!("{}: unused since {}, to be deleted in {} days", u.email, u.last_active, db::INACTIVE_NOTICE_DAYS);
    }
    for u in db::inactive_to_delete(&st.db, &online).await? {
        db::close_account(&st.db, u.id, st.cfg.legal_records).await?;
        st.rdv.kick(None, Some(u.id));
        tracing::info!("{}: deleted, unused since {}", u.email, u.last_active);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_addresses() {
        let public: SocketAddr = "203.0.113.7:50000".parse().unwrap();
        let proxy: SocketAddr = "172.18.0.1:40000".parse().unwrap();
        assert_eq!(client_address(None, None), "unknown");
        // straight from the internet: the header is not believed
        assert_eq!(client_address(Some(public), Some("198.51.100.1")), "203.0.113.7:50000");
        assert_eq!(client_address(Some(proxy), None), "172.18.0.1:40000");
        // through our proxy: the nearest address that is not ours
        assert_eq!(client_address(Some(proxy), Some("198.51.100.1")), "198.51.100.1");
        assert_eq!(client_address(Some(proxy), Some("10.0.0.5, 198.51.100.1, 192.168.1.2")), "198.51.100.1");
        assert_eq!(client_address(Some(proxy), Some("[2001:db8::1]:443")), "2001:db8::1");
        // a private network behind the proxy too
        assert_eq!(client_address(Some(proxy), Some("192.168.1.20")), "192.168.1.20");
        assert_eq!(client_address(Some(proxy), Some("garbage")), "172.18.0.1:40000");
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:1".parse().unwrap();
        assert_eq!(client_address(Some(mapped), Some("198.51.100.9")), "198.51.100.9");
    }
}
