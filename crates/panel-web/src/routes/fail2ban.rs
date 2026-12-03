//! fail2ban: the browser side of `Request::JailStatus` and its three mutations.
//!
//! `panel-web` never calls `fail2ban-client`: it sends the jail and the address
//! and renders the report the daemon answers with. Because every mutation
//! answers with the full state, a row cannot claim "banned" while the daemon
//! refused, and a lift that changed nothing still shows the real counters.
//!
//! Reading is open to every signed-in account; banning, lifting a ban and
//! switching a jail are admin-only — a wrong ban cuts a customer off, and a
//! stopped jail stops the brute-force protection.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct BanForm {
    pub csrf: String,
    /// Jail name as printed on the page; the daemon checks it again.
    pub jail: String,
    /// One IPv4 or IPv6 address.
    pub ip: String,
}

#[derive(Debug, Deserialize)]
pub struct ToggleForm {
    pub csrf: String,
    pub jail: String,
    /// `on` or `off`; anything else re-renders the page with an error.
    pub target: String,
}

/// Redirect feedback. Only fixed strings are rendered, never query input.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("ban") => Some(Flash {
            ok: true,
            text: "Adresse gesperrt.",
        }),
        Some("unban") => Some(Flash {
            ok: true,
            text: "Sperre aufgehoben.",
        }),
        Some("on") => Some(Flash {
            ok: true,
            text: "Jail eingeschaltet.",
        }),
        Some("off") => Some(Flash {
            ok: true,
            text: "Jail ausgeschaltet.",
        }),
        _ => None,
    }
}

/// The page: one card per jail with its counters and banned addresses.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Fail2ban", Nav::Fail2ban);

    match state::call(&state, &Request::JailStatus).await {
        Ok(IpcResponse::Jails(report)) => html(
            StatusCode::OK,
            view::fail2ban(
                &page,
                session.is_admin(),
                &report,
                flash(&query).as_ref(),
                None,
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected JailStatus response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            html(StatusCode::OK, view::fail2ban_failed(&page, &error.message))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Re-render the page at 422 with the daemon's complaint.
///
/// The state comes from a fresh read, so the page shows what is true *now*
/// even though the click did not go through.
async fn rejected(state: &AppState, session: &state::Session, message: &str) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Fail2ban", Nav::Fail2ban);

    match state::call(state, &Request::JailStatus).await {
        Ok(IpcResponse::Jails(report)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::fail2ban(&page, session.is_admin(), &report, None, Some(message)),
        ),
        Ok(IpcResponse::Error(error)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::fail2ban_failed(&page, &error.message),
        ),
        _ => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::fail2ban_failed(&page, message),
        ),
    }
}

/// How one mutation is audited and confirmed.
struct Outcome<'a> {
    action: &'a str,
    /// `Some` for a ban or an unban (the address), `None` for a switch.
    target: Option<&'a str>,
    detail: &'a str,
    ok: &'a str,
}

/// Shared answer handling for the three mutations.
async fn finish(
    state: &AppState,
    session: state::Session,
    ip: &str,
    request: Request,
    outcome: Outcome<'_>,
) -> Response {
    match state::call(state, &request).await {
        Ok(IpcResponse::Jails(_)) => {
            audit(
                state,
                &session.user.username,
                outcome.action,
                outcome.target,
                Some(outcome.detail),
                ip,
            )
            .await;
            redirect(&format!("/fail2ban?ok={}", outcome.ok))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected fail2ban mutation response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => rejected(state, &session, &error.message).await,
        Err(error) if error.is_unavailable() => super::daemon_down(state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Ban one address.
pub async fn ban(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<BanForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let jail = form.jail.trim();
    let address = form.ip.trim();
    if jail.is_empty() || address.is_empty() {
        return rejected(&state, &session, "Jail und Adresse dürfen nicht leer sein.").await;
    }

    finish(
        &state,
        session,
        &ip,
        Request::JailBan {
            jail: jail.to_string(),
            ip: address.to_string(),
        },
        Outcome {
            action: "jail_ban",
            target: Some(address),
            detail: jail,
            ok: "ban",
        },
    )
    .await
}

/// Lift one ban.
pub async fn unban(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<BanForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let jail = form.jail.trim();
    let address = form.ip.trim();
    if jail.is_empty() || address.is_empty() {
        return rejected(&state, &session, "Jail und Adresse dürfen nicht leer sein.").await;
    }

    finish(
        &state,
        session,
        &ip,
        Request::JailUnban {
            jail: jail.to_string(),
            ip: address.to_string(),
        },
        Outcome {
            action: "jail_unban",
            target: Some(address),
            detail: jail,
            ok: "unban",
        },
    )
    .await
}

/// Switch one jail on or off.
pub async fn toggle(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ToggleForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let enabled = match form.target.trim() {
        "on" => true,
        "off" => false,
        _ => {
            return rejected(
                &state,
                &session,
                "Unbekannter Schalter — bitte die Seite neu laden.",
            )
            .await
        }
    };

    let jail = form.jail.trim();
    if jail.is_empty() {
        return rejected(&state, &session, "Der Jail-Name fehlt.").await;
    }

    finish(
        &state,
        session,
        &ip,
        Request::JailToggle {
            jail: jail.to_string(),
            enabled,
        },
        Outcome {
            action: "jail_toggle",
            target: Some(jail),
            detail: if enabled { "on" } else { "off" },
            ok: if enabled { "on" } else { "off" },
        },
    )
    .await
}
