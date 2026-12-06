//! Backup overview: the browser side of `Request::BackupList` / `BackupRun` /
//! `BackupRemove`.
//!
//! Reading is open to every role — a viewer must be able to tell an admin that
//! the nightly copy stopped. Starting a run and deleting a copy change the
//! host, so both need `admin` or `operator`, a confirmation step and an audit
//! entry.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::unix_now;
use crate::http::{forbidden, html, internal_error, not_found, redirect};
use crate::routes::page_for;
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

use super::guard_write;
use super::sites::CsrfOnly;

/// `csrf` + `slug` + `file` of the restore form.
#[derive(Debug, Deserialize)]
pub struct RestoreForm {
    pub csrf: String,
    pub slug: String,
    pub file: String,
}

/// `csrf` + `file` of the delete form.
#[derive(Debug, Deserialize)]
pub struct FileForm {
    pub csrf: String,
    pub file: String,
}

/// `?file=` of the delete confirmation page.
#[derive(Debug, Default, Deserialize)]
pub struct FileQuery {
    pub file: Option<String>,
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
                   ein paar Sekunden neu, um den neuen Stand zu sehen. Liegt für heute schon \
                   eine Kopie, trägt die neue die Uhrzeit im Namen.",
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
        (Some("deleted"), _) => Some(Flash {
            ok: true,
            text: "Backup gelöscht. Die Datei ist endgültig weg; der nächste Lauf schreibt eine \
                   neue Kopie des aktuellen Stands unter eigenem Namen.",
        }),
        (_, Some("delete")) => Some(Flash {
            ok: false,
            text: "Der Daemon konnte die Datei nicht löschen. Sie liegt unverändert im \
                   Backup-Verzeichnis; der Grund steht im Log von paneld (journalctl -u paneld).",
        }),
        (Some("probe"), _) => Some(Flash {
            ok: true,
            text: "Restore-Probe gestartet. Sie liest die vier Teile, entpackt nichts und prüft \
                   die Prüfsummen der aktiven Releases gegen ihre Manifeste; das Ergebnis \
                   erscheint auf dieser Seite, sobald der Lauf fertig ist.",
        }),
        (_, Some("probe_busy")) => Some(Flash {
            ok: false,
            text: "Es läuft bereits eine Restore-Probe. Ihr Ergebnis erscheint hier, sobald sie \
                   fertig ist.",
        }),
        (_, Some("probe")) => Some(Flash {
            ok: false,
            text: "Der Daemon konnte die Restore-Probe nicht starten. Der Grund steht im Log \
                   von paneld (journalctl -u paneld).",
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
    let page = page_for(&state, &session, &csrf, "Backups", Nav::Backups);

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
        Ok(IpcResponse::Backups(report)) => {
            // The probe report is a second, cheap request: the daemon reads one
            // small file. Asking separately keeps `BackupList` unchanged for
            // `panelctl` and the tests.
            let probe = match state::call(&state, &Request::BackupProbe).await {
                Ok(IpcResponse::BackupProbe(probe)) => probe,
                Ok(other) => {
                    tracing::error!(?other, "unexpected BackupProbe response");
                    return internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"));
                }
                Err(error) if error.is_unavailable() => {
                    return super::daemon_down(&state, &session, &error)
                }
                Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
            };
            html(
                StatusCode::OK,
                view::backups(
                    &page,
                    &report,
                    &probe,
                    &sites,
                    session.can_write(),
                    flash(&query).as_ref(),
                    unix_now(),
                ),
            )
        }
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

/// Confirmation page before one backup file is deleted.
///
/// The name arrives as `?file=`, so the entry is looked up in the daemon's own
/// list: the size and age on the page are the ones of the file that will be
/// deleted, and a name that is not in the directory is a 404 instead of a form
/// for a file that does not exist.
pub async fn delete_confirm(
    State(state): State<SharedState>,
    Query(query): Query<FileQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let entry = match state::call(&state, &Request::BackupList).await {
        Ok(IpcResponse::Backups(report)) => query
            .file
            .as_deref()
            .and_then(|name| report.entries.into_iter().find(|entry| entry.file == name)),
        Ok(other) => {
            tracing::error!(?other, "unexpected BackupList response");
            return internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"));
        }
        Err(error) if error.is_unavailable() => {
            return super::daemon_down(&state, &session, &error)
        }
        Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
    };
    let Some(entry) = entry else {
        return not_found();
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Backup löschen", Nav::Backups);
    html(
        StatusCode::OK,
        view::backup_delete(&page, &entry, unix_now(), &csrf),
    )
}

/// `POST /backups/delete` — remove exactly the file the page just showed.
///
/// The daemon validates the name again and refuses anything that is not a
/// regular file inside its own directory; a failure keeps the file and returns
/// to the overview with a message.
pub async fn destroy(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<FileForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let request = Request::BackupRemove {
        file: form.file.clone(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::BackupRemoved { file }) => {
            super::audit(
                &state,
                &session.user.username,
                "backup_remove",
                Some(&file),
                None,
                &ip,
            )
            .await;
            redirect("/backups?ok=deleted")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected BackupRemove response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            let detail = format!("{}: {}", error.code, error.message);
            super::audit(
                &state,
                &session.user.username,
                "backup_remove_failed",
                Some(&form.file),
                Some(&detail),
                &ip,
            )
            .await;
            tracing::warn!(file = %form.file, error = %detail, "cannot delete the backup");
            redirect("/backups?err=delete")
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Start one restore probe through the daemon.
///
/// Same guard as every other write: `admin` or `operator`, CSRF token, audit
/// entry. A probe reads gigabytes, so the daemon accepts the job and answers
/// immediately; the result appears on this page when the report file is written.
pub async fn probe(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnly>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(&state, &Request::BackupProbeRun).await {
        Ok(IpcResponse::BackupProbeStarted) => {
            super::audit(
                &state,
                &session.user.username,
                "backup_probe",
                None,
                None,
                &ip,
            )
            .await;
            redirect("/backups?ok=probe")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected BackupProbeRun response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) if error.code == "busy" => {
            tracing::info!("restore probe already running");
            redirect("/backups?err=probe_busy")
        }
        Err(DaemonError::Remote(error)) => {
            let detail = format!("{}: {}", error.code, error.message);
            super::audit(
                &state,
                &session.user.username,
                "backup_probe_failed",
                None,
                Some(&detail),
                &ip,
            )
            .await;
            tracing::warn!(error = %detail, "cannot start the restore probe");
            redirect("/backups?err=probe")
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
