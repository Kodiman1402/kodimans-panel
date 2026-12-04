//! `/net`: `ping` and `traceroute` from the browser.
//!
//! The page sends only two values, `kind` and `target`, and the daemon validates
//! both before a process starts. Reading is open to every session; a probe sends
//! traffic, so starting one needs write access.
//!
//! The result is rendered on the same page at `200` — a probe that finds no
//! answer is an answer. Only a refused request (bad kind, bad target, missing
//! tool reported as an error) comes back as `422` with the daemon's message.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::{guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Nav};

#[derive(Debug, Deserialize)]
pub struct ProbeForm {
    pub csrf: String,
    /// `ping` or `traceroute`.
    pub kind: String,
    /// Address or host name; the daemon checks it again.
    pub target: String,
}

/// The page without a result: both probes and their explanation.
pub async fn page(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Netz", Nav::Net);

    html(
        StatusCode::OK,
        view::net_page(&page, None, "", session.can_write(), None),
    )
}

/// Run one probe and render its output.
pub async fn probe(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ProbeForm>,
) -> Response {
    let session = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => guard.session,
        Err(response) => return *response,
    };

    let kind = form.kind.trim();
    let target = form.target.trim();
    if kind.is_empty() || target.is_empty() {
        return rejected(
            &state,
            &session,
            "Prüfung und Ziel dürfen nicht leer sein.",
            target,
        )
        .await;
    }

    let request = Request::NetDiagnose {
        kind: kind.to_string(),
        target: target.to_string(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::NetDiagnose(report)) => {
            let csrf = session.csrf(&state);
            let page = page_for(&state, &session, &csrf, "Netz", Nav::Net);
            html(
                StatusCode::OK,
                view::net_page(&page, Some(&report), "", session.can_write(), None),
            )
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected NetDiagnose response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => rejected(&state, &session, &error.message, target).await,
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Re-render the page at 422 with the daemon's reason and the typed target.
async fn rejected(
    state: &AppState,
    session: &state::Session,
    message: &str,
    target: &str,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Netz", Nav::Net);

    html(
        StatusCode::UNPROCESSABLE_ENTITY,
        view::net_page(&page, None, target, session.can_write(), Some(message)),
    )
}
