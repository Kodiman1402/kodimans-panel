//! Systemd units: the browser side of `Request::ServiceList` /
//! `Request::ServiceAction`.
//!
//! `panel-web` never calls `systemctl`: it sends the unit and the verb and
//! renders the report the daemon answers with. That report is always the state
//! after the action, so a table row cannot claim "restarting" while the unit
//! actually failed.
//!
//! Reading is open to every signed-in account; acting is admin-only, because a
//! stopped nginx takes every site down at once.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse, ServiceAction};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct ServiceActionForm {
    pub csrf: String,
    /// `nginx` or `php8.3-fpm`; the daemon checks it against its catalog again.
    pub unit: String,
    /// `start`, `stop`, `restart` or `reload`.
    pub action: String,
}

/// Redirect feedback. Only fixed strings are rendered, never query input.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("start") => Some(Flash {
            ok: true,
            text: "Dienst gestartet.",
        }),
        Some("stop") => Some(Flash {
            ok: true,
            text: "Dienst gestoppt.",
        }),
        Some("restart") => Some(Flash {
            ok: true,
            text: "Dienst neu gestartet.",
        }),
        Some("reload") => Some(Flash {
            ok: true,
            text: "Dienst hat die Konfiguration neu geladen.",
        }),
        _ => None,
    }
}

/// The table of units, with one button group per row.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Dienste", Nav::Services);

    match state::call(&state, &Request::ServiceList).await {
        Ok(IpcResponse::Services(report)) => html(
            StatusCode::OK,
            view::services(
                &page,
                session.is_admin(),
                &report,
                flash(&query).as_ref(),
                None,
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected ServiceList response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            html(StatusCode::OK, view::services_failed(&page, &error.message))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Re-render the page with the daemon's complaint.
async fn rejected(state: &AppState, session: &state::Session, message: &str) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Dienste", Nav::Services);

    match state::call(state, &Request::ServiceList).await {
        Ok(IpcResponse::Services(report)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::services(&page, session.is_admin(), &report, None, Some(message)),
        ),
        _ => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::services_failed(&page, message),
        ),
    }
}

/// Start, stop, restart or reload one unit.
pub async fn act(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ServiceActionForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let Some(action) = ServiceAction::parse(form.action.trim()) else {
        return rejected(
            &state,
            &session,
            "Unbekannte Aktion — bitte die Seite neu laden.",
        )
        .await;
    };

    let unit = form.unit.trim();
    let request = Request::ServiceAction {
        unit: unit.to_string(),
        action,
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::Services(_)) => {
            audit(
                &state,
                &session.user.username,
                "service_action",
                Some(unit),
                Some(action.as_str()),
                &ip,
            )
            .await;
            redirect(&format!("/services?ok={}", action.as_str()))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected ServiceAction response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => rejected(&state, &session, &error.message).await,
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
