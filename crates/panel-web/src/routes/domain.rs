//! `/sites/<slug>/check`: the DNS traffic light of one site.
//!
//! Read-only and open to every role, like the certificate overview: the page
//! answers "will this domain resolve, and may the CA issue for it" — facts an
//! operator with view rights needs to report. The daemon asks the resolver of
//! the host, so `panel-web` stays free of network code.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use panel_core::Slug;
use panel_ipc::{Request, Response as IpcResponse};

use crate::http::{html, internal_error, not_found, redirect};
use crate::routes::page_for;
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, Nav};

/// The page, including the check it triggers.
///
/// A site without domains is not an error: the page explains that TLS needs a
/// name before anything can be looked up.
pub async fn check(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Domain-Prüfung", Nav::Sites);

    if site.domains.is_empty() {
        return html(
            StatusCode::OK,
            view::site_domain_check(&page, &site, None, None),
        );
    }

    let request = Request::DomainCheck {
        domains: site.domains.clone(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::DomainCheck(report)) => html(
            StatusCode::OK,
            view::site_domain_check(&page, &site, Some(&report), None),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected DomainCheck response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        // A refused name (the form can only send what the site holds, so this
        // is rare) is shown on the page, not as a 500.
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_domain_check(&page, &site, None, Some(&error.message)),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
