//! Certificate overview: the browser side of `Request::CertificateList`.
//!
//! Read-only and open to every role, like the log page: the overview shows what
//! nginx serves today, and finding an expired certificate is exactly what an
//! operator with "viewer" rights needs to report to whoever can renew it.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use panel_ipc::{Request, Response as IpcResponse};

use crate::http::{html, internal_error, redirect};
use crate::routes::page_for;
use crate::state::{self, SharedState};
use crate::view::{self, Nav};

pub async fn page(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    // Names for slugs: the daemon only knows certificate directories.
    let sites = match state.db.list_sites().await {
        Ok(sites) => sites,
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Zertifikate", Nav::Certificates);

    match state::call(&state, &Request::CertificateList).await {
        Ok(IpcResponse::Certificates(report)) => {
            html(StatusCode::OK, view::certificates(&page, &report, &sites))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected CertificateList response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
