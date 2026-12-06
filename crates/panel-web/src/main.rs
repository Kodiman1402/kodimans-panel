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
//! `http`, routing hardening in `hook`, the mascot in `brand` and rendering in
//! `view`.

mod auth;
mod brand;
mod csv;
mod db;
mod hook;
mod http;
mod routes;
mod siteform;
mod state;
#[cfg(test)]
mod tests;
mod totp;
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

/// Apply the audit retention and record it in the log itself.
///
/// Runs in the UI process because that is the only writer of `audit_log`: no
/// root, no timer, no second SQLite client with its own idea of the schema.
/// `None` means "keep everything" and costs nothing. The entry this writes is
/// newer than the cutoff, so it survives its own prune — the log keeps the
/// proof that part of it was removed, with the count.
async fn prune_audit(db: &Db, keep_days: Option<u32>) {
    let Some(days) = keep_days else {
        return;
    };
    let cutoff = unix_now() - i64::from(days) * 86_400;
    match db.audit_prune(cutoff).await {
        Ok(0) => {}
        Ok(removed) => {
            let detail = prune_detail(removed, days);
            let entry = db
                .audit("system", "audit_prune", None, Some(&detail), None)
                .await;
            if let Err(err) = entry {
                tracing::warn!(error = %err, "cannot record the audit prune");
            }
            tracing::info!(removed, days, "pruned the audit log");
        }
        Err(err) => tracing::warn!(error = %err, "cannot prune the audit log"),
    }
}

/// `1 Eintrag älter als 1 Tag`, but `3 Einträge älter als 90 Tage`.
///
/// The entry is a sentence a person reads in the audit log, so both the count
/// and the unit are inflected; `1 Einträge älter als 1 Tage` is what a plain
/// `format!` produced.
fn prune_detail(removed: u64, days: u32) -> String {
    let entries = if removed == 1 { "Eintrag" } else { "Einträge" };
    let unit = if days == 1 { "Tag" } else { "Tage" };
    format!("{removed} {entries} älter als {days} {unit}")
}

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

// POSIX `tzset`: let the C library re-read `TZ` and drop its cached zone.
//
// Declared by hand because `libc` exports `tzset` for Windows only. The
// `libc::tzset` this replaces sat behind `#[cfg(target_os = "linux")]`, so the
// arm was dropped on the macOS dev machine and only the VM build ever compiled
// it - where it failed with E0425. glibc and Apple's libc both export the
// symbol.
#[cfg(unix)]
unsafe extern "C" {
    fn tzset();
}

/// Point the process at the zone `panel.toml` asks for.
///
/// `panel_system::clock::local_stamp` formats through `localtime_r`, which reads
/// `TZ`; setting it here is what makes `timezone` a real setting instead of a
/// field the page shows and the panel ignores. An empty value keeps the host's
/// `/etc/localtime`. `tzset` is needed because the C library caches the zone
/// from an earlier call (the tracing subscriber formats timestamps on startup).
fn apply_timezone(zone: &str) {
    let zone = zone.trim();
    if zone.is_empty() {
        return;
    }
    std::env::set_var("TZ", zone);
    // SAFETY: `tzset` only reads `TZ` and updates the C library's own state; it
    // is called before the first request and before any worker thread exists.
    #[cfg(unix)]
    unsafe {
        tzset();
    }
    tracing::info!(zone, "using the configured time zone");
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
    apply_timezone(&config.timezone);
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
    // This copy is only a fallback — `state::call` reads the file again on
    // every request, because paneld writes a new token on each start.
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

    // Retention on startup, so a restart applies a new `audit_keep_days` right
    // away instead of waiting for the daily tick.
    prune_audit(&db, config.audit_keep_days).await;

    let users = db.user_count().await.unwrap_or(0);
    let config_path = Config::path_env();
    let policy = state::Policy::from_config(&config, config_path);
    let state = Arc::new(AppState {
        config,
        layout,
        token,
        db,
        secret,
        throttle: LoginThrottle::new(),
        hooks: crate::hook::HookLimiter::new(),
        policy: std::sync::RwLock::new(policy),
    });

    // Housekeeping: expired sessions are dead weight, and the lockout map must
    // not grow forever.
    tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(15 * 60));
            ticker.tick().await; // the first tick completes immediately
                                 // Unix seconds of the last audit prune; the loop runs every 15
                                 // minutes, the prune once a day. `None` until the first tick after
                                 // the startup prune above.
            let mut pruned_at = Some(unix_now());
            loop {
                ticker.tick().await;
                state.throttle.prune(Duration::from_secs(60 * 60));
                match state.db.purge_expired_sessions(unix_now()).await {
                    Ok(0) => {}
                    Ok(removed) => tracing::debug!(removed, "purged expired sessions"),
                    Err(err) => tracing::warn!(error = %err, "cannot purge expired sessions"),
                }
                if state.config.audit_keep_days.is_some() {
                    let now = unix_now();
                    if pruned_at.is_none_or(|last| now - last >= 86_400) {
                        prune_audit(&state.db, state.config.audit_keep_days).await;
                        pruned_at = Some(now);
                    }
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
