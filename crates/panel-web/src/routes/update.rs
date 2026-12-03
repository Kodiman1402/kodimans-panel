//! Package updates: the browser side of `Request::UpdateStatus` /
//! `Request::UpdateStart`.
//!
//! Reading versions is open to every signed-in account; starting a run is
//! admin-only, because it needs root and may restart services. The run itself
//! happens in its own systemd unit (see `panel_system::update`), so the answer
//! is a redirect and the page shows the result afterwards — a panel update would
//! otherwise kill the request that asked for it.
//!
//! The form sends exactly one value, `panel` or `docker`; the daemon checks it
//! again and builds the apt command from its own constants.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct StartForm {
    pub csrf: String,
    /// `panel` or `docker`; the daemon validates it again.
    pub target: String,
}

/// The refresh form has no field besides the token: `apt-get update` takes no
/// argument the browser could choose.
#[derive(Debug, Deserialize)]
pub struct RefreshForm {
    pub csrf: String,
}

/// Fixed redirect feedback; the query value itself is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("panel") => Some(Flash {
            ok: true,
            text: "Panel-Update gestartet — der Lauf steht unten.",
        }),
        Some("docker") => Some(Flash {
            ok: true,
            text: "Docker-Update gestartet — der Lauf steht unten.",
        }),
        Some("index") => Some(Flash {
            ok: true,
            text: "Paketindex wird aufgefrischt — der Lauf steht unten.",
        }),
        _ => None,
    }
}

/// `/update`.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Updates", Nav::Update);

    match state::call(&state, &Request::UpdateStatus).await {
        Ok(IpcResponse::Update(report)) => html(
            StatusCode::OK,
            view::update_page(
                &page,
                session.is_admin(),
                &report,
                flash(&query).as_ref(),
                None,
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected UpdateStatus response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            html(StatusCode::OK, view::update_failed(&page, &error.message))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Re-render the page with the daemon's complaint.
async fn rejected(state: &AppState, session: &state::Session, message: &str) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Updates", Nav::Update);

    match state::call(state, &Request::UpdateStatus).await {
        Ok(IpcResponse::Update(report)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::update_page(&page, session.is_admin(), &report, None, Some(message)),
        ),
        _ => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::update_failed(&page, message),
        ),
    }
}

/// Start one detached upgrade. Admin only.
pub async fn start(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<StartForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let target = form.target.trim();
    if !matches!(target, "panel" | "docker") {
        return rejected(
            &state,
            &session,
            "Unbekanntes Ziel — bitte die Seite neu laden.",
        )
        .await;
    }

    let request = Request::UpdateStart {
        target: target.to_string(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::Update(_)) => {
            audit(
                &state,
                &session.user.username,
                "update_start",
                Some(target),
                Some("apt-get"),
                &ip,
            )
            .await;
            redirect(&format!("/update?ok={target}"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected UpdateStart response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => rejected(&state, &session, &error.message).await,
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Refresh the package index (`apt-get update`) without installing anything.
/// Admin only — it needs root; it changes nothing but the lists.
pub async fn refresh(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RefreshForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(&state, &Request::UpdateRefresh).await {
        Ok(IpcResponse::Update(_)) => {
            audit(
                &state,
                &session.user.username,
                "update_refresh",
                Some("index"),
                Some("apt-get update"),
                &ip,
            )
            .await;
            redirect("/update?ok=index")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected UpdateRefresh response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => rejected(&state, &session, &error.message).await,
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
