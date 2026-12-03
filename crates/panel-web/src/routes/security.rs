//! Hardening check: the browser side of `Request::SecurityAudit`.
//!
//! The page only renders verdicts. Every measurement happens in `paneld`: it
//! runs `sshd -T`, asks `ufw` and `fail2ban-client`, inspects the certificates,
//! the update report, the backup directory and the PHP trees. The web layer
//! adds the one thing the daemon cannot see — the accounts of `panel.db` — and
//! sends them along as plain facts.
//!
//! Reading is open to every signed-in account: the report contains no secret,
//! only file modes, ports and names.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use panel_ipc::{Request, Response as IpcResponse};

use crate::http::{html, internal_error, redirect};
use crate::routes::{page_for, security_admins};
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, Nav};

/// Overall state, twelve checks, no buttons.
pub async fn page(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Sicherheit", Nav::Security);

    let request = Request::SecurityAudit {
        admins: security_admins(&state).await,
    };
    match state::call(&state, &request).await {
        Ok(IpcResponse::Security(report)) => html(StatusCode::OK, view::security(&page, &report)),
        Ok(other) => {
            tracing::error!(?other, "unexpected SecurityAudit response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            html(StatusCode::OK, view::security_failed(&page, &error.message))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
