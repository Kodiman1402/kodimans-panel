//! SSH settings: the browser side of `Request::SshStatus` / `Request::SshSave`.
//!
//! The page never builds the fragment. It sends four values, gets a report back
//! and renders what the daemon did — including the difference between "what the
//! panel wrote" and "what `sshd -T` applies". Writing needs write access: a port
//! or a password-login switch is a host-wide decision, not a site setting.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::{audit, guard_write, page_for};
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

/// `?ok=saved` / `?err=…` after a redirect.
#[derive(Debug, Default, Deserialize)]
pub struct FlashQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SshForm {
    pub csrf: String,
    /// Numbers travel as text so a typo lands on the form with a reason instead
    /// of a `400` from the extractor.
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub max_auth_tries: String,
    /// Unchecked boxes arrive as nothing at all.
    #[serde(default)]
    pub password_auth: Option<String>,
    #[serde(default)]
    pub root_login: Option<String>,
}

/// Read-only view plus the form.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "SSH", Nav::Security);
    let flash = flash(&query);

    match state::call(&state, &Request::SshStatus).await {
        Ok(IpcResponse::Ssh(report)) => {
            let draft = view::SshDraft::from_report(&report);
            let writable = session.can_write();
            html(
                StatusCode::OK,
                view::ssh(&page, &report, &draft, None, flash, writable),
            )
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SshStatus response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::ssh_failed(&page, &error.message, flash),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("saved"), _) => Some(Flash {
            ok: true,
            text: "SSH-Einstellungen gespeichert.",
        }),
        (_, Some(_)) => Some(Flash {
            ok: false,
            text: "Die Änderung wurde nicht übernommen.",
        }),
        _ => None,
    }
}

/// Write the four settings.
pub async fn save(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SshForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let draft = view::SshDraft {
        port: form.port.trim().to_string(),
        max_auth_tries: form.max_auth_tries.trim().to_string(),
        password_auth: form.password_auth.is_some(),
        root_login: form.root_login.is_some(),
    };

    // Parse here so a typo is a page with a reason and the typed values, not a
    // `400` from a typed extractor.
    let (port, max_auth_tries) = match draft.parse() {
        Ok(values) => values,
        Err(message) => return re_render(&state, &session, draft, &message).await,
    };

    let request = Request::SshSave {
        port,
        password_auth: draft.password_auth,
        root_login: draft.root_login,
        max_auth_tries,
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::Ssh(report)) => {
            let detail = format!(
                "Port {}, Passwort-Anmeldung {}, Root-Anmeldung {}, MaxAuthTries {}",
                report
                    .settings
                    .map(|settings| settings.port)
                    .unwrap_or(port),
                if draft.password_auth { "an" } else { "aus" },
                if draft.root_login { "an" } else { "aus" },
                max_auth_tries,
            );
            audit(
                &state,
                &session.user.username,
                "ssh_save",
                None,
                Some(&detail),
                &ip,
            )
            .await;
            redirect("/security/ssh?ok=saved")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SshSave response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => re_render(&state, &session, draft, &error.message).await,
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Re-render the page with a reason and the submitted values (`422`).
async fn re_render(
    state: &SharedState,
    session: &state::Session,
    draft: view::SshDraft,
    message: &str,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "SSH", Nav::Security);
    let writable = session.can_write();
    match state::call(state, &Request::SshStatus).await {
        Ok(IpcResponse::Ssh(report)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::ssh(&page, &report, &draft, Some(message), None, writable),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected SshStatus response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(error) => html(
            StatusCode::OK,
            view::ssh_failed(&page, &error.message(), None),
        ),
    }
}
