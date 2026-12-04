//! `/php`: the PHP modules of every installed version.
//!
//! The browser side of `Request::PhpExtensions` and `PhpExtensionInstall`.
//! `panel-web` never calls `apt-get`: it sends the version and the module name,
//! the daemon validates the name against its allowlist and answers with the
//! full report. A module the package manager refused therefore never appears as
//! installed.
//!
//! Reading is open to every signed-in account; installing is admin-only and
//! audited with version and module. The audit line is the only record — the
//! panel keeps no second list of what it installed.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::HeaderMap;
use axum::http::StatusCode;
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
pub struct InstallForm {
    pub csrf: String,
    /// Installed version the page showed; the daemon checks it again.
    pub version: String,
    /// Module name from the card's select; validated against the allowlist.
    pub module: String,
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("installed") => Some(Flash {
            ok: true,
            text: "Erweiterung installiert; php-fpm hat sie neu geladen.",
        }),
        Some("installed-noreload") => Some(Flash {
            ok: true,
            text: "Erweiterung installiert, aber php-fpm ließ sich nicht neu laden — bitte den \
                   Dienst unter „Dienste“ neu starten, bevor die Site sie nutzt.",
        }),
        Some("already") => Some(Flash {
            ok: true,
            text: "Die Erweiterung war bereits installiert — es wurde nichts verändert.",
        }),
        _ => None,
    }
}

/// The page: one card per installed PHP version.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "PHP", Nav::Php);

    match state::call(&state, &Request::PhpExtensions).await {
        Ok(IpcResponse::PhpExtensions(report)) => html(
            StatusCode::OK,
            view::php_extensions(
                &page,
                &report,
                session.is_admin(),
                flash(&query).as_ref(),
                None,
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected PhpExtensions response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::php_extensions_failed(&page, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Re-render at 422 with the daemon's complaint and the fresh state.
async fn rejected(state: &AppState, session: &state::Session, message: &str) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "PHP", Nav::Php);

    match state::call(state, &Request::PhpExtensions).await {
        Ok(IpcResponse::PhpExtensions(report)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::php_extensions(&page, &report, session.is_admin(), None, Some(message)),
        ),
        _ => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::php_extensions_failed(&page, message),
        ),
    }
}

/// Install one module and redirect with a fixed confirmation.
pub async fn install(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<InstallForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let version = form.version.trim();
    let module = form.module.trim();
    if version.is_empty() || module.is_empty() {
        return rejected(
            &state,
            &session,
            "Version und Erweiterung dürfen nicht leer sein.",
        )
        .await;
    }

    let request = Request::PhpExtensionInstall {
        version: version.to_string(),
        module: module.to_string(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::PhpExtensions(report)) => {
            audit(
                &state,
                &session.user.username,
                "php_module_install",
                Some(module),
                Some(version),
                &ip,
            )
            .await;

            let ok = match (report.installed_now.is_some(), report.reloaded) {
                (false, _) => "already",
                (true, true) => "installed",
                (true, false) => "installed-noreload",
            };
            redirect(&format!("/php?ok={ok}"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected PhpExtensionInstall response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => rejected(&state, &session, &error.message).await,
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
