//! kessl server: user accounts and their web administration; rendezvous and relay for
//! kessl hosts and clients come next. Configured with environment variables (see
//! `deploy/README.md`), meant to run in a container next to Postgres.

mod api;
mod auth;
mod config;
mod connections;
mod db;
mod downloads;
mod mail;
mod moderation;
mod oidc;
mod pages;
mod privacy;
mod register;
mod relay;
mod rendezvous;
mod web;

use anyhow::Result;
use config::Config;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;

/// The version and the commit of this build: "0.4.2 (a1b2c3d)" (see build.rs).
pub const VERSION: &str = env!("KESSL_BUILD_VERSION");

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub cfg: Arc<Config>,
    pub limiter: Arc<auth::LoginLimiter>,
    pub oidc: Option<Arc<oidc::Oidc>>,
    pub rdv: Arc<rendezvous::Hub>,
    /// Files offered on the home page (the app), read at startup.
    pub downloads: Arc<[downloads::Download]>,
    /// When `KESSL_SMTP_URL` is set.
    pub mailer: Option<Arc<mail::Mailer>>,
    pub mail_throttle: Arc<register::MailThrottle>,
    pub records: Arc<privacy::Records>,
}

impl AppState {
    /// The single sign-on button label, if single sign-on is set up.
    pub fn sso_label(&self) -> Option<&str> {
        self.oidc.as_ref().map(|o| o.cfg.label.as_str())
    }

    /// The computer is shared right now (connected to the rendezvous).
    pub fn is_online(&self, computer_id: i64) -> bool {
        self.rdv.is_online(computer_id)
    }
}

/// With no user yet, creates the first administrator (from `KESSL_ADMIN_EMAIL` and
/// `KESSL_ADMIN_PASSWORD`; a generated password is printed once).
async fn bootstrap_admin(db: &PgPool, cfg: &Config) -> Result<()> {
    if db::user_count(db).await? > 0 {
        return Ok(());
    }
    let email = cfg.admin_email.clone().unwrap_or_else(|| "admin@localhost".into());
    let (password, generated) = match &cfg.admin_password {
        Some(p) => (p.clone(), false),
        None => (auth::random_token()[..20].to_string(), true),
    };
    let hash = auth::hash_password_async(password.clone()).await?;
    db::create_user(db, &email, "Administrator", Some(&hash), true).await?;
    if generated {
        tracing::warn!("created the first administrator: {email}, password {password} (change it after signing in)");
    } else {
        tracing::info!("created the first administrator: {email}");
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into()),
        )
        .init();
    tracing::info!("Kessl server {VERSION}");
    let mut cfg = Config::from_env()?;
    let oidc = match cfg.oidc.take() {
        Some(o) => {
            tracing::info!("single sign-on with {} (accounts created on first sign-in: {})", o.issuer, o.auto_create);
            Some(Arc::new(oidc::Oidc::new(o, &cfg.public_url)?))
        }
        None => None,
    };
    let mailer = cfg.smtp.as_ref().map(mail::Mailer::new).transpose()?.map(Arc::new);
    if let Some(r) = &cfg.registration {
        let approval = if r.approval { ", approved by an administrator" } else { "" };
        tracing::info!("registration open{approval}, new accounts limited to {:?}", r.limits);
    }
    if cfg.legal_records {
        tracing::info!("keeping the legal records (connections one year, deleted accounts' addresses five)");
    }
    let cfg = Arc::new(cfg);
    let db = db::connect(&cfg.database_url).await?;
    db::migrate(&db).await?;
    bootstrap_admin(&db, &cfg).await?;
    {
        let db = db.clone();
        tokio::spawn(async move {
            let mut hourly = tokio::time::interval(Duration::from_secs(3600));
            loop {
                hourly.tick().await;
                if let Err(e) = db::purge_expired(&db).await {
                    tracing::warn!("cannot purge expired sessions and old statistics: {e:#}");
                }
            }
        });
    }

    let journal = connections::Journal::start(db.clone());
    let relay = cfg.relay_ports.map(|ports| relay::Relay::new(cfg.rendezvous_bind.ip(), ports, journal.clone()));
    let (rdv, rdv_endpoint) = rendezvous::bind(&db, cfg.rendezvous_bind, relay, journal).await?;
    tracing::info!(
        "rendezvous on UDP {} (apps reach it at {}:{}), relay {}",
        cfg.rendezvous_bind,
        cfg.rendezvous_host,
        cfg.rendezvous_port,
        match cfg.relay_ports {
            Some((a, b)) => format!("on UDP {a}-{b}"),
            None => "off".into(),
        }
    );
    let downloads = {
        let (dir, explicit) = match &cfg.downloads_dir {
            Some(dir) => (dir.clone(), true),
            None => (downloads::DEFAULT_DIR.into(), false),
        };
        tokio::task::spawn_blocking(move || downloads::load(&dir, explicit)).await??
    };
    let records = Arc::new(privacy::Records::new(db.clone(), cfg.legal_records));
    let state = AppState {
        db,
        cfg: cfg.clone(),
        limiter: Arc::default(),
        oidc,
        rdv,
        downloads: downloads.into(),
        mailer,
        mail_throttle: Arc::default(),
        records,
    };
    {
        let st = state.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(Duration::from_secs(6 * 3600));
            loop {
                every.tick().await;
                if let Err(e) = privacy::unused_accounts(&st).await {
                    tracing::warn!("cannot handle unused accounts: {e:#}");
                }
            }
        });
    }
    tokio::spawn(rendezvous::serve(state.clone(), rdv_endpoint));
    let listener = tokio::net::TcpListener::bind(cfg.http_bind).await?;
    tracing::info!("web administration on {} (public URL {})", cfg.http_bind, cfg.public_url);
    // the peer's address, for the legal records
    let app = web::router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
    Ok(())
}
