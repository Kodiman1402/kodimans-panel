//! The WordPress installation of one site.
//!
//! Read-only: the panel reports what is installed, which plugins and themes
//! exist, whether the core was modified and whether updates are pending. Every
//! account may look — none of it is a secret and none of it changes the host.
//!
//! The login link is the only part the web layer adds: the domain comes from
//! `panel.db`, the scheme from the site's TLS mode.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use panel_core::Slug;
use panel_ipc::{Request, Response as IpcResponse};

use crate::http::{html, internal_error, not_found, redirect};
use crate::routes::page_for;
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Nav};

/// `http://` or `https://` for the site's login link.
fn scheme(tls: &str) -> &'static str {
    if tls == "plain" {
        "http"
    } else {
        "https"
    }
}

async fn render(state: &AppState, session: &state::Session, site: &crate::db::Site) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "WordPress", Nav::Sites);

    match state::call(
        state,
        &Request::WordPressStatus {
            slug: site.slug.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::WordPress(report)) => {
            let domain = site.domains.first().map(String::as_str).unwrap_or_default();
            let login = if domain.is_empty() {
                None
            } else {
                Some(format!("{}://{domain}/wp-login.php", scheme(&site.tls)))
            };
            html(
                StatusCode::OK,
                view::site_wordpress(&page, site, &report, login.as_deref()),
            )
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected WordPressStatus response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::site_wordpress_failed(&page, site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The WordPress page; every signed-in account may look.
pub async fn page(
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

    render(&state, &session, &site).await
}
