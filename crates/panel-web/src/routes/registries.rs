//! Private container registries: the browser side of
//! `Request::DockerRegistries` / `DockerRegistryLogin` / `DockerRegistryLogout`.
//!
//! The panel keeps no registry password. The form sends it once, the daemon
//! hands it to `docker login` on stdin, and docker writes it into its own
//! `config.json` (`0600`). The page therefore renders a list of servers plus a
//! login form — never a stored secret, never a decoded `auth` field.
//!
//! Admin-only: an image pulled from a private registry is shared by every
//! account, exactly like `pull` on `/docker`.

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
pub struct RegistriesQuery {
    #[serde(default)]
    pub ok: Option<String>,
    #[serde(default)]
    pub err: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub csrf: String,
    pub server: String,
    pub username: String,
    /// Only forwarded; the panel stores nothing and echoes nothing back.
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct LogoutForm {
    pub csrf: String,
    pub server: String,
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &RegistriesQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("login") => Some(Flash {
            ok: true,
            text: "Anmeldung gespeichert — docker hält sie in seiner eigenen Konfiguration.",
        }),
        Some("logout") => Some(Flash {
            ok: true,
            text: "Anmeldung entfernt.",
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
    status: StatusCode,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Registries", Nav::Docker);

    match state::call(state, &Request::DockerRegistries).await {
        Ok(IpcResponse::DockerRegistries(report)) => html(
            status,
            view::docker_registries(&page, &report, session.is_admin(), flash.as_ref(), error),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerRegistries response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(remote)) => html(
            status,
            view::docker_registries_failed(&page, &remote.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The page: which registries docker knows, and the login form.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<RegistriesQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    render(
        &state,
        &session,
        flash(&query),
        query.err.as_deref(),
        StatusCode::OK,
    )
    .await
}

/// `docker login`. The password is forwarded, never echoed, never audited.
pub async fn login(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DockerRegistryLogin {
            server: form.server.trim().to_string(),
            username: form.username.trim().to_string(),
            password: form.password.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::DockerRegistries(_)) => {
            audit(
                &state,
                &session.user.username,
                "docker_registry_login",
                Some(form.server.trim()),
                Some(form.username.trim()),
                &ip,
            )
            .await;
            redirect("/docker/registries?ok=login")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerRegistryLogin response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                None,
                Some(&error.message),
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// `docker logout` for one server.
pub async fn logout(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DockerRegistryLogout {
            server: form.server.trim().to_string(),
        },
    )
    .await
    {
        Ok(IpcResponse::DockerRegistries(_)) => {
            audit(
                &state,
                &session.user.username,
                "docker_registry_logout",
                Some(form.server.trim()),
                None,
                &ip,
            )
            .await;
            redirect("/docker/registries?ok=logout")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerRegistryLogout response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                None,
                Some(&error.message),
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
