//! `/docker/daemon`: the browser side of `Request::DockerDaemon*`.
//!
//! One form, one save, one restart. The page says what a save costs before the
//! button is pressed: every container on the host stops and starts again, and
//! a file that keeps the daemon from starting is rolled back by the daemon —
//! but a restart is still a restart.
//!
//! Admin-only, like the images and the registries: these settings are
//! host-wide.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct DaemonQuery {
    #[serde(default)]
    pub ok: Option<String>,
    #[serde(default)]
    pub err: Option<String>,
}

/// The whole form. Booleans arrive as `on`/`off`/empty — a checkbox can only
/// say "set", so the empty value is what removes the key.
#[derive(Debug, Deserialize)]
pub struct DaemonForm {
    pub csrf: String,
    #[serde(default)]
    pub registry_mirrors: String,
    #[serde(default)]
    pub log_driver: String,
    #[serde(default)]
    pub log_max_size: String,
    #[serde(default)]
    pub log_max_file: String,
    #[serde(default)]
    pub cgroup_driver: String,
    #[serde(default)]
    pub iptables: String,
    #[serde(default)]
    pub ipv6: String,
}

/// `on`/`off`/empty → `Option<bool>`; anything else is a stale page.
fn boolean(raw: &str) -> Result<Option<bool>, &'static str> {
    match raw.trim() {
        "on" | "true" | "1" => Ok(Some(true)),
        "off" | "false" | "0" => Ok(Some(false)),
        "" => Ok(None),
        _ => Err("Unbekannter Schalterwert — bitte die Seite neu laden."),
    }
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &DaemonQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("saved") => Some(Flash {
            ok: true,
            text: "Gespeichert und der Daemon neu gestartet.",
        }),
        Some("unchanged") => Some(Flash {
            ok: true,
            text: "Nichts geändert — der Daemon wurde nicht neu gestartet.",
        }),
        _ => None,
    }
}

/// Render the page from a fresh report.
async fn render(
    state: &AppState,
    session: &state::Session,
    flash: Option<Flash<'static>>,
    error: Option<&str>,
    draft: Option<&view::DockerDaemonDraft>,
    status: StatusCode,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Docker-Daemon", Nav::Docker);

    match state::call(state, &Request::DockerDaemonSettings).await {
        Ok(IpcResponse::DockerDaemon(report)) => html(
            status,
            view::docker_daemon(
                &page,
                &report,
                session.is_admin(),
                flash.as_ref(),
                error,
                draft,
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerDaemonSettings response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(remote)) => {
            html(status, view::docker_daemon_failed(&page, &remote.message))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The page.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<DaemonQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    render(
        &state,
        &session,
        flash(&query),
        query.err.as_deref(),
        None,
        StatusCode::OK,
    )
    .await
}

/// Save the form: merge, restart, roll back if the daemon stays away.
pub async fn save(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<DaemonForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let draft = view::DockerDaemonDraft {
        registry_mirrors: form.registry_mirrors.clone(),
        log_driver: form.log_driver.clone(),
        log_max_size: form.log_max_size.clone(),
        log_max_file: form.log_max_file.clone(),
        cgroup_driver: form.cgroup_driver.clone(),
        iptables: form.iptables.clone(),
        ipv6: form.ipv6.clone(),
    };

    let (iptables, ipv6) = match (boolean(&form.iptables), boolean(&form.ipv6)) {
        (Ok(iptables), Ok(ipv6)) => (iptables, ipv6),
        (Err(message), _) | (_, Err(message)) => {
            return rejected(&state, &session, &draft, message).await
        }
    };

    match state::call(
        &state,
        &Request::DockerDaemonSave {
            registry_mirrors: form.registry_mirrors.clone(),
            log_driver: form.log_driver.clone(),
            log_max_size: form.log_max_size.clone(),
            log_max_file: form.log_max_file.clone(),
            cgroup_driver: form.cgroup_driver.clone(),
            iptables,
            ipv6,
        },
    )
    .await
    {
        Ok(IpcResponse::DockerDaemon(report)) => {
            if report.changed.is_empty() {
                redirect("/docker/daemon?ok=unchanged")
            } else {
                audit(
                    &state,
                    &session.user.username,
                    "docker_daemon_save",
                    Some(&report.path),
                    Some(&report.changed.join(", ")),
                    &ip,
                )
                .await;
                redirect("/docker/daemon?ok=saved")
            }
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerDaemonSave response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => rejected(&state, &session, &draft, &error.message).await,
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Re-render with the daemon's complaint and the submitted values.
async fn rejected(
    state: &AppState,
    session: &state::Session,
    draft: &view::DockerDaemonDraft,
    message: &str,
) -> Response {
    render(
        state,
        session,
        None,
        Some(message),
        Some(draft),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await
}
