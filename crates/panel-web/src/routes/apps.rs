//! Administration of the three fixed multi-service installers.
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::protocol::AppSettings;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{forbidden, html, plain, redirect};
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Nav};

#[derive(Deserialize)]
pub struct AppQuery {
    app: String,
}

// No Debug or form echo. Only the name of the app goes to the audit trail.
#[derive(Deserialize)]
pub struct SetupForm {
    csrf: String,
    app: String,
    port: u16,
    #[serde(default)]
    bind: String,
    #[serde(default)]
    lan_ip: String,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    socket: bool,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    telegram_token: String,
    #[serde(default)]
    telegram_user: String,
}

fn known(app: &str) -> bool {
    matches!(app, "dockhand" | "openclaw" | "hermes")
}

#[derive(Deserialize)]
pub struct Approval {
    csrf: String,
    request_id: String,
}

pub async fn approve(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<Approval>,
) -> Response {
    let guard = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => guard,
        Err(response) => return *response,
    };
    let id = form.request_id.trim();
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return render(
            &state,
            &guard.session,
            "openclaw".into(),
            Some("Bitte gib die vollständige Anfrage-ID im UUID-Format ein."),
        )
        .await;
    }
    match state::call(
        &state,
        &Request::AppApprove {
            request_id: id.into(),
        },
    )
    .await
    {
        Ok(IpcResponse::AppStatus(_)) => {
            audit(
                &state,
                &guard.session.user.username,
                "docker_app_approve",
                Some("openclaw"),
                None,
                &guard.ip,
            )
            .await;
            redirect("/docker/apps?app=openclaw")
        }
        Err(DaemonError::Remote(remote)) => {
            render(
                &state,
                &guard.session,
                "openclaw".into(),
                Some(&remote.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &guard.session, &error),
        _ => plain(
            StatusCode::BAD_GATEWAY,
            "Die Gerätefreigabe konnte nicht bestätigt werden.",
        ),
    }
}

async fn render(
    state: &AppState,
    session: &state::Session,
    app: String,
    error: Option<&str>,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "App einrichten", Nav::Docker);
    match state::call(state, &Request::AppStatus { app: app.clone() }).await {
        Ok(IpcResponse::AppStatus(report)) => html(
            if error.is_some() {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::OK
            },
            view::apps::setup(&page, &app, &report, error),
        ),
        Err(DaemonError::Remote(remote)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::docker_failed(&page, &remote.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        _ => plain(StatusCode::BAD_GATEWAY, "App-Status nicht verfügbar."),
    }
}

pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<AppQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.is_admin() {
        return forbidden();
    }
    if !known(&query.app) {
        return plain(StatusCode::NOT_FOUND, "Unbekannte App.");
    }
    render(&state, &session, query.app, None).await
}

pub async fn install(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    let guard = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => guard,
        Err(response) => return *response,
    };
    let app = form.app;
    if !known(&app) {
        return plain(StatusCode::NOT_FOUND, "Unbekannte App.");
    }
    // The daemon accepts the legacy wildcard only for an existing wildcard binding.
    let legacy = form.lan_ip == "0.0.0.0" || (form.lan_ip.is_empty() && form.bind == "0.0.0.0");
    let settings = AppSettings {
        app: app.clone(),
        port: form.port,
        bind: if legacy { "0.0.0.0" } else { "127.0.0.1" }.into(),
        lan_ip: if legacy || form.lan_ip == "local" {
            String::new()
        } else {
            form.lan_ip
        },
        provider: form.provider,
        model: form.model.trim().into(),
        api_key: form.api_key.trim().into(),
        password: form.password,
        socket: form.socket,
        origin: form.origin.trim().into(),
        telegram_token: form.telegram_token.trim().into(),
        telegram_user: form.telegram_user.trim().into(),
    };
    match state::call(&state, &Request::AppInstall(Box::new(settings))).await {
        Ok(IpcResponse::AppStatus(_)) => {
            audit(
                &state,
                &guard.session.user.username,
                "docker_app_install",
                Some(&app),
                None,
                &guard.ip,
            )
            .await;
            redirect(&format!("/docker/apps?app={app}"))
        }
        Err(DaemonError::Remote(remote)) => {
            render(&state, &guard.session, app, Some(&remote.message)).await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &guard.session, &error),
        _ => plain(
            StatusCode::BAD_GATEWAY,
            "Der Installationsauftrag konnte nicht bestätigt werden. Bitte prüfe den App-Status.",
        ),
    }
}
