//! Route table of the panel UI.
//!
//! Every mutating handler starts with one of the [`guard_session`],
//! [`guard_write`] or [`guard_admin`] checks, so session, CSRF and role are
//! verified in exactly one place.

pub mod account;
pub mod audit;
pub mod backups;
pub mod certificates;
pub mod cron;
pub mod databases;
pub mod deploy;
pub mod firewall;
pub mod git;
pub mod sites;
pub mod status;
pub mod users;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;

use crate::auth;
use crate::hook;
use crate::http::{csrf_failure, forbidden, html, redirect};
use crate::state::{self, AppState, DaemonError};
use crate::view::{self, Nav, Page};

/// How much a request must prove before the handler runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    /// Any valid session (`/account`).
    Session,
    /// `admin` or `operator` (site CRUD).
    Write,
    /// `admin` only (user management).
    Admin,
}

/// A session that passed the CSRF and role gate.
pub(crate) struct Guard {
    pub session: state::Session,
    pub ip: String,
}

async fn guard_with(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&Extension<ConnectInfo<SocketAddr>>>,
    csrf: &str,
    need: Need,
) -> Result<Guard, Box<Response>> {
    let Some(session) = state::session(state, headers).await else {
        return Err(Box::new(redirect("/login")));
    };
    if !auth::const_eq(&session.csrf(state), csrf) {
        return Err(Box::new(csrf_failure()));
    }
    let allowed = match need {
        Need::Session => true,
        Need::Write => session.can_write(),
        Need::Admin => session.is_admin(),
    };
    if !allowed {
        return Err(Box::new(forbidden()));
    }
    Ok(Guard {
        session,
        ip: state::client_ip(state, headers, peer).addr,
    })
}

pub(crate) async fn guard_session(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&Extension<ConnectInfo<SocketAddr>>>,
    csrf: &str,
) -> Result<Guard, Box<Response>> {
    guard_with(state, headers, peer, csrf, Need::Session).await
}

/// `admin` or `operator`: may create and remove sites.
pub(crate) async fn guard_write(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&Extension<ConnectInfo<SocketAddr>>>,
    csrf: &str,
) -> Result<Guard, Box<Response>> {
    guard_with(state, headers, peer, csrf, Need::Write).await
}

/// `admin` only: may manage accounts.
pub(crate) async fn guard_admin(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&Extension<ConnectInfo<SocketAddr>>>,
    csrf: &str,
) -> Result<Guard, Box<Response>> {
    guard_with(state, headers, peer, csrf, Need::Admin).await
}

/// Page chrome for a logged-in request. `nav` is the entry of the menu bar that
/// belongs to the page and gets the "current" colour.
pub(crate) fn page_for<'a>(
    state: &'a AppState,
    session: &'a state::Session,
    csrf: &'a str,
    title: &'a str,
    nav: Nav,
) -> Page<'a> {
    Page {
        title,
        profile: state.config.profile.as_str(),
        user: Some(session.user.username.as_str()),
        role: Some(session.user.role.as_str()),
        csrf: Some(csrf),
        nav,
    }
}

/// Audit helper that never fails the request it belongs to.
pub(crate) async fn audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: Option<&str>,
    detail: Option<&str>,
    ip: &str,
) {
    if let Err(err) = state
        .db
        .audit(actor, action, target, detail, Some(ip))
        .await
    {
        tracing::warn!(error = %err, action = action, "cannot write audit entry");
    }
}

/// Standard page when the daemon socket or token is missing. It replaces the
/// page the user asked for, so no menu entry is marked current.
pub(crate) fn daemon_down(
    state: &AppState,
    session: &state::Session,
    error: &DaemonError,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Daemon nicht erreichbar", Nav::None);
    html(
        StatusCode::SERVICE_UNAVAILABLE,
        view::daemon_down(
            &page,
            &state.layout.socket_path().display().to_string(),
            &error.message(),
        ),
    )
}

/// All routes of the panel. `with_state` lives here, so handlers only see
/// `State<Arc<AppState>>`.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(status::index))
        .route("/healthz", get(status::healthz))
        .route("/api/diagnose", get(status::api_diagnose))
        // A test message leaves the host; the handler is admin-only.
        .route("/notify/test", post(status::notify_test))
        .route(
            "/setup",
            get(account::setup_page).post(account::setup_submit),
        )
        .route(
            "/login",
            get(account::login_page).post(account::login_submit),
        )
        .route(
            "/login/2fa",
            get(account::login_two_factor_page).post(account::login_two_factor_submit),
        )
        .route("/logout", post(account::logout))
        .route("/account", get(account::account_page))
        .route("/account/password", post(account::change_password))
        .route("/account/sessions/revoke", post(account::revoke_sessions))
        // Second factor: setup and confirmation are separate posts, because the
        // secret only becomes a credential after one valid code.
        .route("/account/2fa", get(account::two_factor_page))
        .route("/account/2fa/start", post(account::two_factor_start))
        .route("/account/2fa/confirm", post(account::two_factor_confirm))
        .route("/account/2fa/disable", post(account::two_factor_disable))
        .route("/sites", get(sites::list).post(sites::create))
        .route("/sites/new", get(sites::new_form))
        // Static path, so it wins over `/sites/{slug}` regardless of order.
        .route("/sites/import", get(sites::import_form).post(sites::import))
        .route(
            // Prefilled form and rewrite of one site; the slug is the identity,
            // so the route stays put while the display name may change.
            "/sites/{slug}",
            get(sites::edit_form).post(sites::update),
        )
        .route(
            // Read-only: the daemon returns the tail of nginx's vhost log.
            "/sites/{slug}/logs",
            get(sites::logs),
        )
        .route(
            // Read-only: validity, issuer and SANs of the site's certificate.
            "/sites/{slug}/certificate",
            get(sites::certificate),
        )
        .route(
            // Recursive chown of the active release to `web_user`; the form sits
            // on the edit page, because that is where an operator looks after a
            // "permission denied" in the site.
            "/sites/{slug}/fix-ownership",
            post(sites::fix_ownership),
        )
        .route(
            // The daemon owns /etc/cron.d; this page reads and rewrites the
            // site's file. Removing a job is a second POST because its name
            // must not travel in a link.
            "/sites/{slug}/cron",
            get(cron::page).post(cron::save),
        )
        .route("/sites/{slug}/cron/remove", post(cron::remove))
        .route(
            // Read-only overview of every certificate the daemon knows about.
            "/certificates",
            get(certificates::page),
        )
        .route("/backups", get(backups::page))
        .route(
            // Read-only for every account; adding, deleting and switching a
            // rule is admin-only because a wrong rule cuts the SSH connection.
            "/firewall",
            get(firewall::page),
        )
        .route("/firewall/add", post(firewall::add))
        .route("/firewall/remove", post(firewall::remove))
        .route("/firewall/toggle", post(firewall::toggle))
        .route("/databases", get(databases::page))
        .route("/databases/create", post(databases::create))
        .route("/databases/rotate", post(databases::rotate))
        // Two steps: the drop itself is a POST behind a confirmation page.
        .route("/databases/delete", get(databases::delete_confirm))
        .route("/databases/drop", post(databases::drop))
        .route(
            // Starts panel-backup.service; admin or operator only, audited.
            "/backups/start",
            post(backups::start),
        )
        .route(
            // Restores one site from a www-*.tgz archive into a new release.
            "/backups/restore",
            post(backups::restore),
        )
        .route(
            // Deleting a copy is permanent: confirmation page first, then the
            // POST. The file name travels as a query parameter, not a path
            // segment, because it may contain dots only.
            "/backups/delete",
            get(backups::delete_confirm).post(backups::destroy),
        )
        .route(
            // The archive is the only request body in the panel that is larger
            // than axum's 2 MiB default, so the limit is raised per route.
            "/sites/{slug}/deploy",
            get(deploy::page)
                .post(deploy::upload)
                .layer(DefaultBodyLimit::max(deploy::MAX_BODY_BYTES)),
        )
        .route(
            "/sites/{slug}/delete",
            get(sites::delete_confirm).post(sites::destroy),
        )
        .route(
            // Rollback: only the `current` symlink moves, the body is a form.
            "/sites/{slug}/deploy/activate",
            post(deploy::activate),
        )
        .route(
            // Store the Git source; `action=pull` also deploys right away.
            "/sites/{slug}/deploy/git",
            post(git::save),
        )
        .route(
            // A new token invalidates the old webhook URL immediately.
            "/sites/{slug}/deploy/git/token",
            post(git::rotate_token),
        )
        .route(
            // The only route without a session: the token in the path is the
            // credential, so the handler compares it in constant time and
            // audits every attempt. Bodies are forge payloads, never uploads.
            "/hooks/git/{slug}/{token}",
            post(git::webhook).layer(DefaultBodyLimit::max(hook::MAX_BODY_BYTES)),
        )
        .route(
            // The webhook secret is optional; an empty value removes it.
            "/sites/{slug}/deploy/git/secret",
            post(git::set_secret),
        )
        .route(
            // Deleting a release is permanent: confirmation page first, then the
            // POST. The release name is a path segment, so no query parsing.
            "/sites/{slug}/deploy/remove/{release}",
            get(deploy::remove_confirm).post(deploy::remove),
        )
        .route("/users", get(users::list).post(users::create))
        .route(
            // Read-only, so a plain GET without CSRF token is fine; the role
            // check happens inside the handler.
            "/audit",
            get(audit::page),
        )
        .route(
            // Same filters as the page, no paging: the export is a download.
            "/audit.csv",
            get(audit::export),
        )
        .route("/users/{id}/role", post(users::change_role))
        .route(
            "/users/{id}/delete",
            get(users::delete_confirm).post(users::destroy),
        )
        .with_state(state)
        .fallback(fallback)
}

/// Axum only accepts async handlers, so the shared 404 builder gets a shim.
async fn fallback() -> Response {
    crate::http::not_found()
}
