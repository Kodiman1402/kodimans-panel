//! Integrity page of one site: the active release compared with its SHA-256
//! manifest (`Request::SiteIntegrity`).
//!
//! Reading is open to `admin` and `operator` — the same roles that may look into
//! the files. Accepting a new reference writes the manifest and is therefore
//! `admin` only and audited as `integrity_accept`: without that, every change
//! would become "the new normal" and the comparison would say nothing.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{forbidden, html, internal_error, not_found, redirect};
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, Nav};

#[derive(Debug, Deserialize)]
pub struct AcceptForm {
    pub csrf: String,
}

/// Load the site or answer with the right error page.
async fn site_or_error(state: &SharedState, slug: &str) -> Result<crate::db::Site, Box<Response>> {
    let Ok(slug) = Slug::parse(slug) else {
        return Err(Box::new(not_found()));
    };
    match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => Ok(site),
        Ok(None) => Err(Box::new(not_found())),
        Err(err) => Err(Box::new(internal_error(&err))),
    }
}

/// `GET /sites/{slug}/integrity`
pub async fn page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let request = Request::SiteIntegrity {
        slug: site.slug.clone(),
    };
    render(&state, &session, &site, request).await
}

/// `POST /sites/{slug}/integrity` — accept the current state.
///
/// The manifest of the active release is rewritten, so the next comparison is
/// empty. Admin only: the operator can look, but not declare a change "fine".
pub async fn accept(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Form(form): Form<AcceptForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let request = Request::IntegrityAccept {
        slug: site.slug.clone(),
    };
    match state::call(&state, &request).await {
        Ok(IpcResponse::Integrity(report)) => {
            audit(
                &state,
                &session.user.username,
                "integrity_accept",
                Some(&site.slug),
                Some(&format!(
                    "release {} ({} Dateien, {} Bytes)",
                    report.release, report.manifest_files, report.manifest_bytes
                )),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{}/integrity", site.slug))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected IntegrityAccept response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            let csrf = session.csrf(&state);
            let page = page_for(&state, &session, &csrf, "Integrität", Nav::Sites);
            html(
                StatusCode::UNPROCESSABLE_ENTITY,
                view::site_integrity_failed(&page, &site, &error.message),
            )
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Ask the daemon for the comparison and render the page (or the failure page).
async fn render(
    state: &SharedState,
    session: &state::Session,
    site: &crate::db::Site,
    request: Request,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Integrität", Nav::Sites);

    match state::call(state, &request).await {
        Ok(IpcResponse::Integrity(report)) => html(
            StatusCode::OK,
            view::site_integrity(&page, site, &report, session.is_admin()),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteIntegrity response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_integrity_failed(&page, site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
