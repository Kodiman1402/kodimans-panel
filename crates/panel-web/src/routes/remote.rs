//! Remote copies of the backup directory: the browser side of
//! `Request::RemoteBackup*`.
//!
//! Admin and operator only: the page can delete copies and pull one back into
//! the local directory, which the restore route then uses.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{RemoteBackupReport, Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct ActionForm {
    pub csrf: String,
    #[serde(default)]
    pub action: String,
}

#[derive(Debug, Deserialize)]
pub struct FileForm {
    pub csrf: String,
    pub file: String,
    /// `download` or `delete`.
    #[serde(default)]
    pub action: String,
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("uploaded"), _) => Some(Flash {
            ok: true,
            text: "Die neueste Kopie wurde hochgeladen; die Aufbewahrung ist angewendet.",
        }),
        (Some("pruned"), _) => Some(Flash {
            ok: true,
            text: "Aufbewahrung angewendet: nur die neuesten Kopien bleiben.",
        }),
        (Some("downloaded"), _) => Some(Flash {
            ok: true,
            text: "Kopie liegt jetzt im lokalen Backup-Verzeichnis — Wiederherstellen wie gewohnt.",
        }),
        (Some("downloaded_locked"), _) => Some(Flash {
            ok: true,
            text: "Kopie liegt verschlüsselt im lokalen Backup-Verzeichnis. Zum Wiederherstellen \
                   zuerst mit `age --decrypt --identity <schlüssel>` öffnen oder in panel.toml \
                   backup.age_identity setzen.",
        }),
        (Some("deleted"), _) => Some(Flash {
            ok: true,
            text: "Kopie auf dem Ziel gelöscht.",
        }),
        _ => None,
    }
}

struct Notice<'a> {
    flash: Option<Flash<'static>>,
    error: Option<&'a str>,
    status: StatusCode,
}

impl<'a> Notice<'a> {
    fn read(flash: Option<Flash<'static>>) -> Self {
        Notice {
            flash,
            error: None,
            status: StatusCode::OK,
        }
    }

    fn refused(error: &'a str) -> Self {
        Notice {
            flash: None,
            error: Some(error),
            status: StatusCode::UNPROCESSABLE_ENTITY,
        }
    }
}

/// Ask the daemon for the report and render the page.
async fn render(
    state: &AppState,
    session: &state::Session,
    report: Option<RemoteBackupReport>,
    notice: Notice<'_>,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Remote-Backups", Nav::Backups);

    let report = match report {
        Some(report) => report,
        None => match state::call(state, &Request::RemoteBackupStatus).await {
            Ok(IpcResponse::RemoteBackup(report)) => report,
            Ok(other) => {
                tracing::error!(?other, "unexpected RemoteBackupStatus response");
                return internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"));
            }
            Err(DaemonError::Remote(error)) => {
                return html(
                    notice.status,
                    view::remote_backups_failed(&page, &error.message),
                )
            }
            Err(error) if error.is_unavailable() => {
                return super::daemon_down(state, session, &error)
            }
            Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
        },
    };

    html(
        notice.status,
        view::remote_backups(
            &page,
            &report,
            session.can_write(),
            notice.flash.as_ref(),
            notice.error,
        ),
    )
}

/// The page; every account may look, changing is for writers.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    render(&state, &session, None, Notice::read(flash(&query))).await
}

/// Upload the newest copy, or prune: the hidden field picks.
pub async fn act(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ActionForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let (request, action, ok) = match form.action.as_str() {
        "prune" => (Request::RemoteBackupPrune, "backup_remote_prune", "pruned"),
        "upload" => (
            Request::RemoteBackupUpload,
            "backup_remote_upload",
            "uploaded",
        ),
        other => {
            return render(
                &state,
                &session,
                None,
                Notice::refused(&format!("Unbekannte Aktion `{other}`.")),
            )
            .await
        }
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::RemoteBackup(report)) => {
            audit(
                &state,
                &session.user.username,
                action,
                report.uploaded.as_deref().or(report.target.as_deref()),
                report.note.as_deref(),
                &ip,
            )
            .await;
            redirect(&format!("/backups/remote?ok={ok}"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected remote backup response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(&state, &session, None, Notice::refused(&error.message)).await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Download one copy into the local directory, or delete it on the target.
pub async fn file(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<FileForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let (request, action, ok) = match form.action.as_str() {
        "delete" => (
            Request::RemoteBackupDelete {
                file: form.file.clone(),
            },
            "backup_remote_delete",
            "deleted",
        ),
        _ => (
            Request::RemoteBackupDownload {
                file: form.file.clone(),
            },
            "backup_remote_download",
            "downloaded",
        ),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::RemoteBackup(report)) => {
            audit(
                &state,
                &session.user.username,
                action,
                Some(&form.file),
                None,
                &ip,
            )
            .await;
            // A copy that stays encrypted is not something the restore path
            // can use, so the redirect says which of the two happened.
            let ok = if report.downloaded_encrypted {
                "downloaded_locked"
            } else {
                ok
            };
            redirect(&format!("/backups/remote?ok={ok}"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected remote file response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(&state, &session, None, Notice::refused(&error.message)).await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
