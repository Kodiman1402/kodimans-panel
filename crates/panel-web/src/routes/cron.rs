//! Cron jobs of one site: the browser side of `Request::CronList` /
//! `CronSave` / `CronRemove`.
//!
//! The crontab file belongs to root, so `panel-web` never touches it: it sends
//! the job and the daemon validates, writes and reports. Every mutation is a
//! POST with a session-bound CSRF token and is audited; a rejected job is shown
//! with the daemon's message and the submitted values, so a typo does not force
//! the operator to retype the command.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::Site;
use crate::http::{forbidden, html, internal_error, not_found, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_admin, guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, CronDraft, Flash, Nav, SystemCronDraft};
use panel_ipc::{CronRunReport, SystemCronJobReport};

#[derive(Debug, Deserialize)]
pub struct CronForm {
    pub csrf: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub schedule: String,
    #[serde(default)]
    pub command: String,
}

#[derive(Debug, Deserialize)]
pub struct CronRemoveForm {
    pub csrf: String,
    pub name: String,
}

/// How many runs the site page shows; the daemon clamps its own limit too.
const RUNS_SHOWN: u32 = 20;

/// The last recorded runs of the site's jobs; a failure is an empty list.
///
/// The run log is a bonus, not the page: if the daemon cannot answer this
/// second call, the job list above it is still what the operator came for.
async fn runs_of(state: &AppState, slug: &str) -> Vec<CronRunReport> {
    let request = Request::CronRuns {
        slug: slug.to_string(),
        limit: RUNS_SHOWN,
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::CronRuns(runs)) => runs,
        Ok(other) => {
            tracing::warn!(?other, "unexpected CronRuns response");
            Vec::new()
        }
        Err(error) => {
            tracing::warn!(error = %error.message(), "cannot read the cron run log");
            Vec::new()
        }
    }
}

/// Redirect feedback. Only fixed strings are rendered, never query input.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("saved"), _) => Some(Flash {
            ok: true,
            text: "Cron-Job gespeichert. cron liest die Datei innerhalb einer Minute.",
        }),
        (Some("removed"), _) => Some(Flash {
            ok: true,
            text: "Cron-Job entfernt.",
        }),
        _ => None,
    }
}

/// Read-only list plus the add form.
pub async fn page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Cron", Nav::Sites);
    let request = Request::CronList {
        slug: slug.as_str().to_string(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::CronJobs(report)) => {
            let runs = runs_of(&state, slug.as_str()).await;
            html(
                StatusCode::OK,
                view::site_cron(
                    &page,
                    &site,
                    &report,
                    session.can_write(),
                    &CronDraft::default(),
                    view::CronExtra {
                        runs: &runs,
                        flash: flash(&query).as_ref(),
                        error: None,
                    },
                ),
            )
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected CronList response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_cron_failed(&page, &site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Add or replace one job.
pub async fn save(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CronForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let request = Request::CronSave {
        slug: slug.as_str().to_string(),
        name: form.name.clone(),
        schedule: form.schedule.clone(),
        command: form.command.clone(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::CronSaved { name, .. }) => {
            audit(
                &state,
                &session.user.username,
                "cron_save",
                Some(slug.as_str()),
                Some(&name),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{slug}/cron?ok=saved"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected CronSave response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            // Show the daemon's reason next to the submitted values; the list
            // itself is re-read so the page stays complete.
            let draft = CronDraft {
                name: form.name,
                schedule: form.schedule,
                command: form.command,
            };
            rejected(&state, &session, &site, &draft, &error.message).await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Re-render the page with the daemon's complaint and the submitted values.
async fn rejected(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    draft: &CronDraft,
    message: &str,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Cron", Nav::Sites);
    let request = Request::CronList {
        slug: site.slug.clone(),
    };

    match state::call(state, &request).await {
        Ok(IpcResponse::CronJobs(report)) => {
            let runs = runs_of(state, &site.slug).await;
            html(
                StatusCode::UNPROCESSABLE_ENTITY,
                view::site_cron(
                    &page,
                    site,
                    &report,
                    true,
                    draft,
                    view::CronExtra {
                        runs: &runs,
                        flash: None,
                        error: Some(message),
                    },
                ),
            )
        }
        _ => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::site_cron_failed(&page, site, message),
        ),
    }
}

/// Remove one job. The name comes from a form, so the request is a POST.
pub async fn remove(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CronRemoveForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let request = Request::CronRemove {
        slug: slug.as_str().to_string(),
        name: form.name.clone(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::CronRemoved { name, .. }) => {
            audit(
                &state,
                &session.user.username,
                "cron_remove",
                Some(slug.as_str()),
                Some(&name),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{slug}/cron?ok=removed"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected CronRemove response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            rejected(
                &state,
                &session,
                &site,
                &CronDraft::default(),
                &error.message,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

#[derive(Debug, Deserialize)]
pub struct SystemCronForm {
    pub csrf: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub schedule: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub target: String,
}

#[derive(Debug, Deserialize)]
pub struct SystemCronRemoveForm {
    pub csrf: String,
    pub name: String,
}

/// `/cron`: the host-wide job file. Admin-only, because these jobs run as root.
pub async fn system_page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.is_admin() {
        return forbidden();
    }

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Cron (System)", Nav::Cron);

    match state::call(&state, &Request::SystemCronList).await {
        Ok(IpcResponse::SystemCron(report)) => html(
            StatusCode::OK,
            view::system_cron(
                &page,
                &report,
                true,
                &SystemCronDraft::default(),
                system_flash(&query).as_ref(),
                None,
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected SystemCronList response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::system_cron_failed(&page, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Redirect feedback for the system page. Only fixed strings are rendered.
fn system_flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("saved") => Some(Flash {
            ok: true,
            text: "System-Job gespeichert. cron liest die Datei innerhalb einer Minute.",
        }),
        Some("removed") => Some(Flash {
            ok: true,
            text: "System-Job entfernt.",
        }),
        _ => None,
    }
}

/// Re-render the system page at 422 with the daemon's complaint.
async fn system_rejected(
    state: &AppState,
    session: &state::Session,
    draft: &SystemCronDraft,
    message: &str,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Cron (System)", Nav::Cron);

    match state::call(state, &Request::SystemCronList).await {
        Ok(IpcResponse::SystemCron(report)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::system_cron(&page, &report, true, draft, None, Some(message)),
        ),
        _ => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::system_cron_failed(&page, message),
        ),
    }
}

/// Add or replace one host-wide job.
pub async fn system_save(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SystemCronForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let draft = SystemCronDraft {
        name: form.name.clone(),
        schedule: form.schedule.clone(),
        kind: form.kind.clone(),
        target: form.target.clone(),
    };
    let request = Request::SystemCronSave {
        job: SystemCronJobReport {
            name: form.name.clone(),
            schedule: form.schedule.clone(),
            kind: form.kind.clone(),
            target: form.target.clone(),
            command: String::new(),
        },
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::SystemCron(_)) => {
            let name = form.name.trim().to_string();
            let kind = form.kind.trim().to_string();
            audit(
                &state,
                &session.user.username,
                "system_cron_save",
                Some(&name),
                Some(&kind),
                &ip,
            )
            .await;
            redirect("/cron?ok=saved")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SystemCronSave response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            system_rejected(&state, &session, &draft, &error.message).await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Remove one host-wide job.
pub async fn system_remove(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SystemCronRemoveForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let name = form.name.trim().to_string();
    let request = Request::SystemCronRemove { name: name.clone() };

    match state::call(&state, &request).await {
        Ok(IpcResponse::SystemCron(_)) => {
            audit(
                &state,
                &session.user.username,
                "system_cron_remove",
                Some(&name),
                None,
                &ip,
            )
            .await;
            redirect("/cron?ok=removed")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SystemCronRemove response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            system_rejected(
                &state,
                &session,
                &SystemCronDraft::default(),
                &error.message,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
