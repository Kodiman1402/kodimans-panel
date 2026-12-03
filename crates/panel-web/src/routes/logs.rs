//! Host logs: the browser side of `Request::HostLog`.
//!
//! The page is read-only and open to every signed-in account — the same rule as
//! the site logs. It shows one source at a time; the switcher is built from the
//! daemon's answer, so a source that does not exist on this host (no journald,
//! no fail2ban) is never offered as a link.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::page_for;
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, Nav};

#[derive(Debug, Deserialize)]
pub struct LogQuery {
    /// Source id from the daemon's list. `None` (and an empty value) asks for
    /// the daemon's default — its first source, `paneld`. A name the daemon
    /// does not know is *not* turned into a fallback here: the daemon refuses
    /// it and `logs_failed` names the problem, so a stale link never shows a
    /// different log than it claims.
    pub source: Option<String>,
    pub lines: Option<u32>,
}

/// The log page. `state::call` is the only path to the daemon.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<LogQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Logs", Nav::Logs);

    let request = Request::HostLog {
        source: query.source.clone().unwrap_or_default(),
        lines: query.lines.unwrap_or(0),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::HostLog(report)) => html(StatusCode::OK, view::logs(&page, &report)),
        Ok(other) => {
            tracing::error!(?other, "unexpected HostLog response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            // An unknown source is a stale or hand-written link. The page names
            // the problem and links back to the default source instead of
            // guessing what the client meant.
            html(StatusCode::OK, view::logs_failed(&page, &error.message))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
