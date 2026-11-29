//! `panel-web` — unprivileged web UI.
//!
//! Phase 1: first-run wizard (`/setup`), Argon2id login (`/login`), server-side
//! sessions in SQLite, CSRF-protected forms and a session-protected dashboard
//! that reads its data from `paneld` over the Unix socket.
//!
//! Phase 1b: site CRUD (`/sites`) on top of `Request::SiteApply` and
//! `Request::SiteRemove`.
//!
//! Phase 1c: account management — password change, own session list with
//! revocation (`/account`) and user/role administration for admins (`/users`).
//!
//! The process serves plain HTTP and therefore only binds loopback addresses:
//! TLS termination is the job of the reverse proxy in front of it.
//!
//! Handlers live in `routes`, shared state in `state`, response helpers in
//! `http`, routing hardening in `hook` and rendering in `view`.

mod auth;
mod db;
mod hook;
mod http;
mod routes;
mod siteform;
mod state;
#[cfg(test)]
mod tests;
mod view;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use panel_system::Config;

use crate::auth::LoginThrottle;
use crate::db::{unix_now, Db};
use crate::state::AppState;

/// `settings` key holding the server secret used to derive CSRF tokens.
const SETTING_WEB_SECRET: &str = "web.secret";

#[derive(Debug, Parser)]
#[command(
    name = "panel-web",
    version,
    about = "Unprivileged web UI of Kodimans Server Panel"
)]
struct Cli {
    /// Path to panel.toml
    #[arg(long, short, env = "PANEL_CONFIG")]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "panel_web=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let config = match &cli.config {
        Some(path) => Config::load(path)?,
        None => Config::load_env()?,
    };
    let layout = config.layout();

    let db_path = config.db_path();
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "cannot create {} for the database; in a packaged install systemd \
                 creates it via StateDirectory, otherwise create it by hand",
                parent.display()
            )
        })?;
    }
    let db = Db::open(&db_path).await?;
    let secret = match db.setting(SETTING_WEB_SECRET).await? {
        Some(secret) => secret,
        None => {
            let secret = auth::new_token();
            db.put_setting(SETTING_WEB_SECRET, &secret, unix_now())
                .await?;
            tracing::info!("generated a new server secret for CSRF tokens");
            secret
        }
    };

    // The daemon may legitimately start after the UI (e.g. during setup): the
    // UI runs without a token and simply reports the daemon as unreachable.
    let token = match std::fs::read_to_string(layout.token_path()) {
        Ok(raw) if !raw.trim().is_empty() => Some(raw.trim().to_string()),
        Ok(_) => None,
        Err(err) => {
            tracing::warn!(
                path = %layout.token_path().display(),
                error = %err,
                "no IPC token yet; starting without daemon access"
            );
            None
        }
    };

    let addr: SocketAddr = config
        .listen
        .parse()
        .with_context(|| format!("invalid listen address `{}`", config.listen))?;

    if !addr.ip().is_loopback() {
        bail!(
            "panel-web serves plain HTTP and refuses to bind {addr}; \
             keep it on loopback and terminate TLS in a reverse proxy"
        );
    }

    match db.purge_expired_sessions(unix_now()).await {
        Ok(0) => {}
        Ok(removed) => tracing::info!(removed, "purged expired sessions"),
        Err(err) => tracing::warn!(error = %err, "cannot purge expired sessions"),
    }

    let users = db.user_count().await.unwrap_or(0);
    let state = Arc::new(AppState {
        config,
        layout,
        token,
        db,
        secret,
        throttle: LoginThrottle::new(),
        hooks: crate::hook::HookLimiter::new(),
    });

    // Housekeeping: expired sessions are dead weight, and the lockout map must
    // not grow forever.
    tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(15 * 60));
            ticker.tick().await; // the first tick completes immediately
            loop {
                ticker.tick().await;
                state.throttle.prune(Duration::from_secs(60 * 60));
                match state.db.purge_expired_sessions(unix_now()).await {
                    Ok(0) => {}
                    Ok(removed) => tracing::debug!(removed, "purged expired sessions"),
                    Err(err) => tracing::warn!(error = %err, "cannot purge expired sessions"),
                }
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot bind {addr}"))?;

    tracing::info!(
        %addr,
        url = %format!("http://{addr}"),
        users,
        setup_required = users == 0,
        "panel-web listening"
    );

    axum::serve(
        listener,
        routes::router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
