//! Directory protection of one site: the browser side of the `Protect*`
//! requests.
//!
//! The `htpasswd` file and the nginx include belong to the daemon; the panel
//! only collects a name and a password. Every answer — read or mutation —
//! carries the complete state, so the page always shows what is written instead
//! of guessing what a click did.
//!
//! A password is never audited and never rendered back: it leaves the browser
//! once and the daemon stores only the bcrypt hash.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::Site;
use crate::http::{html, internal_error, not_found, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct EnableForm {
    pub csrf: String,
    #[serde(default)]
    pub realm: String,
}

#[derive(Debug, Deserialize)]
pub struct UserForm {
    pub csrf: String,
    pub name: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct RemoveForm {
    pub csrf: String,
    pub name: String,
}

/// Switching off needs nothing but the token; the users stay.
#[derive(Debug, Deserialize)]
pub struct DisableForm {
    pub csrf: String,
}

/// One mutation as the audit log and the redirect see it.
struct Change<'a> {
    /// The audit action, e.g. `protect_enable`.
    action: &'a str,
    /// What the audit log records; never a password.
    detail: &'a str,
    /// The flash key the redirect carries.
    ok: &'a str,
}

/// Run one mutation, audit it and send the operator back to the page.
///
/// The daemon's answer is the new state; a refusal is shown next to the form
/// instead of a bare error page, so the operator sees what is still written.
async fn mutated(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    request: Request,
    change: &Change<'_>,
    ip: &str,
) -> Response {
    match state::call(state, &request).await {
        Ok(IpcResponse::Protect(_)) => {
            audit(
                state,
                &session.user.username,
                change.action,
                Some(&site.slug),
                Some(change.detail),
                ip,
            )
            .await;
            redirect(&format!("/sites/{}/protect?ok={}", site.slug, change.ok))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected Protect response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                state,
                session,
                site,
                None,
                Some(&error.message),
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The page; every signed-in account may look at realm and user names.
pub async fn page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    render(&state, &session, &site, flash(&query), None, StatusCode::OK).await
}

/// Switch protection on, or replace the realm.
pub async fn enable(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<EnableForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let request = Request::ProtectEnable {
        slug: site.slug.clone(),
        realm: form.realm.clone(),
    };
    let detail = format!("realm {}", form.realm.trim());
    let change = Change {
        action: "protect_enable",
        detail: &detail,
        ok: "on",
    };
    mutated(&state, &session, &site, request, &change, &ip).await
}

/// Switch protection off; the users stay in the file.
pub async fn disable(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<DisableForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let request = Request::ProtectDisable {
        slug: site.slug.clone(),
    };
    let change = Change {
        action: "protect_disable",
        detail: "off",
        ok: "off",
    };
    mutated(&state, &session, &site, request, &change, &ip).await
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("on"), _) => Some(Flash {
            ok: true,
            text: "Verzeichnisschutz eingeschaltet.",
        }),
        (Some("off"), _) => Some(Flash {
            ok: true,
            text: "Verzeichnisschutz abgeschaltet — die Benutzer bleiben gespeichert.",
        }),
        (Some("user"), _) => Some(Flash {
            ok: true,
            text: "Benutzer gespeichert.",
        }),
        (Some("removed"), _) => Some(Flash {
            ok: true,
            text: "Benutzer entfernt.",
        }),
        _ => None,
    }
}

/// Load the site or answer with the right error page.
///
/// Boxed, because a `Response` is large and the happy path returns a `Site`.
async fn site_or_error(state: &SharedState, slug: &str) -> Result<Site, Box<Response>> {
    let Ok(slug) = Slug::parse(slug) else {
        return Err(Box::new(not_found()));
    };
    match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => Ok(site),
        Ok(None) => Err(Box::new(not_found())),
        Err(err) => Err(Box::new(internal_error(&err))),
    }
}

/// Read the state and render the page.
async fn render(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    flash: Option<Flash<'static>>,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Schutz", Nav::Sites);
    let request = Request::ProtectStatus {
        slug: site.slug.clone(),
    };

    match state::call(state, &request).await {
        Ok(IpcResponse::Protect(report)) => html(
            status,
            view::site_protect(
                &page,
                site,
                &report,
                session.can_write(),
                flash.as_ref(),
                error,
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected ProtectStatus response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            status,
            view::site_protect_failed(&page, site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Add a user, or replace the password of an existing one.
///
/// The password is forwarded and then forgotten: it is neither logged nor
/// audited, and the daemon stores only the hash.
pub async fn add_user(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<UserForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let request = Request::ProtectUser {
        slug: site.slug.clone(),
        name: form.name.clone(),
        password: form.password.clone(),
    };
    let detail = format!("user {}", form.name.trim());
    let change = Change {
        action: "protect_user",
        detail: &detail,
        ok: "user",
    };
    mutated(&state, &session, &site, request, &change, &ip).await
}

/// Remove one user.
pub async fn remove_user(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let request = Request::ProtectRemoveUser {
        slug: site.slug.clone(),
        name: form.name.clone(),
    };
    let detail = format!("user {}", form.name.trim());
    let change = Change {
        action: "protect_remove_user",
        detail: &detail,
        ok: "removed",
    };
    mutated(&state, &session, &site, request, &change, &ip).await
}
