//! Backup overview: the browser side of `Request::BackupList` / `BackupRun`.
//!
//! Reading is open to every role — a viewer must be able to tell an admin that
//! the nightly copy stopped. Starting a run changes the host, so it needs
//! `admin` or `operator` and is audited.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::unix_now;
use crate::http::{html, internal_error, redirect};
use crate::routes::page_for;
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, Flash};

use super::guard_write;
use super::sites::CsrfOnly;

/// `csrf` + `slug` + `file` of the restore form.
#[derive(Debug, Deserialize)]
pub struct RestoreForm {
    pub csrf: String,
    pub slug: String,
    pub file: String,
}

/// `?ok=started` / `?err=start` after the POST.
#[derive(Debug, Default, Deserialize)]
pub struct BackupQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
}

fn flash(query: &BackupQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("started"), _) => Some(Flash {
            ok: true,
            text: "Backup gestartet. Der Helfer schreibt zuerst die Datenbank; lade die Seite in \
                   ein paar Sekunden neu, um den neuen Stand zu sehen.",
        }),
        (_, Some("start")) => Some(Flash {
            ok: false,
            text: "Der Daemon konnte panel-backup.service nicht starten. Der Grund steht im Log \
                   von paneld (journalctl -u paneld).",
        }),
        (Some("restored"), _) => Some(Flash {
            ok: true,
            text: "Site aus dem Backup als neues Release wiederhergestellt und aktiviert. Die \
                   vorherige Version bleibt in der Release-Historie.",
        }),
        (_, Some("restore")) => Some(Flash {
            ok: false,
            text: "Der Restore ist fehlgeschlagen; die Site läuft unverändert weiter. Der Grund \
                   steht im Log von paneld (journalctl -u paneld).",
        }),
        _ => None,
    }
}

pub async fn page(
    State(state): State<SharedState>,
    Query(query): Query<BackupQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Backups");

    // The restore form needs the sites to choose from; a viewer never sees it,
    // so there is no reason to read them.
    let sites = if session.can_write() {
        match state.db.list_sites().await {
            Ok(sites) => sites,
            Err(err) => return internal_error(&err),
        }
    } else {
        Vec::new()
    };

    match state::call(&state, &Request::BackupList).await {
        Ok(IpcResponse::Backups(report)) => html(
            StatusCode::OK,
            view::backups(
                &page,
                &report,
                &sites,
                session.can_write(),
                flash(&query).as_ref(),
                unix_now(),
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected BackupList response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Restore one site from a `www-*.tgz` backup into a new release.
///
/// The daemon validates the file name again and resolves it inside its own
/// backup directory; the form only carries the name it just displayed.
pub async fn restore(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RestoreForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let request = Request::SiteRestore {
        slug: form.slug.clone(),
        file: form.file.clone(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::SiteRestored(report)) => {
            let detail = format!(
                "{} -> {} (aus {}, {} Dateien)",
                report.file, report.release, report.source_release, report.files
            );
            super::audit(
                &state,
                &session.user.username,
                "site_restore",
                Some(&report.slug),
                Some(&detail),
                &ip,
            )
            .await;
            redirect("/backups?ok=restored")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteRestore response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            let detail = format!("{}: {}", error.code, error.message);
            super::audit(
                &state,
                &session.user.username,
                "site_restore_failed",
                Some(&form.slug),
                Some(&detail),
                &ip,
            )
            .await;
            tracing::warn!(slug = %form.slug, file = %form.file, error = %detail, "restore failed");
            redirect("/backups?err=restore")
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Start one run of `panel-backup.service`.
pub async fn start(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnly>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(&state, &Request::BackupRun).await {
        Ok(IpcResponse::BackupStarted { unit }) => {
            super::audit(
                &state,
                &session.user.username,
                "backup_start",
                None,
                Some(&unit),
                &ip,
            )
            .await;
            redirect("/backups?ok=started")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected BackupRun response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            let detail = format!("{}: {}", error.code, error.message);
            super::audit(
                &state,
                &session.user.username,
                "backup_start_failed",
                None,
                Some(&detail),
                &ip,
            )
            .await;
            redirect("/backups?err=start")
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
