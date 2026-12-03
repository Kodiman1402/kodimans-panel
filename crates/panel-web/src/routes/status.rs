//! Dashboard, public liveness probe and the JSON diagnose API.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::unix_now;
use crate::http::{html, internal_error, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_admin, security_admins};
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, DashboardExtra, Flash, Nav, Page};

pub async fn index(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = Page {
        title: "Status",
        profile: state.config.profile.as_str(),
        user: Some(session.user.username.as_str()),
        role: Some(session.user.role.as_str()),
        csrf: Some(csrf.as_str()),
        nav: Nav::Status,
    };

    let audit_entries = state.db.audit_count().await.unwrap_or(0);

    // Best effort: the dashboard must render even when these calls fail.
    let stats = match state::call(&state, &Request::SystemStats).await {
        Ok(IpcResponse::SystemStats(stats)) => Some(stats),
        _ => None,
    };
    // Best effort, like the stats: the card explains "off" itself, and a
    // stopped daemon already turned `diagnose` into the error page below.
    let notify = match state::call(&state, &Request::NotifyStatus).await {
        Ok(IpcResponse::Notify(report)) => Some(report),
        _ => None,
    };
    // The counter card on the dashboard; the host checks behind it are cached
    // in the daemon for a minute, so this does not run `openssl` per site.
    let security = match state::call(
        &state,
        &Request::SecurityAudit {
            admins: security_admins(&state).await,
        },
    )
    .await
    {
        Ok(IpcResponse::Security(report)) => Some(report),
        _ => None,
    };
    let extra = DashboardExtra {
        stats: stats.as_ref(),
        warnings: dashboard_warnings(&state).await,
        notify: notify.as_ref(),
        security: security.as_ref(),
        flash: flash(&query),
    };

    match state::diagnose(&state).await {
        Ok(report) => html(
            StatusCode::OK,
            view::dashboard(&report, &page, &state.config.listen, audit_entries, &extra),
        ),
        Err(error) => html(
            StatusCode::SERVICE_UNAVAILABLE,
            view::daemon_down(
                &page,
                &state.layout.socket_path().display().to_string(),
                &error.message(),
            ),
        ),
    }
}

/// Redirect feedback for the dashboard. Fixed strings only, never query input.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("notify_sent") => Some(Flash {
            ok: true,
            text: "Testnachricht an alle konfigurierten Kanäle übergeben.",
        }),
        Some("notify_partial") => Some(Flash {
            ok: false,
            text: "Testnachricht gesendet, aber mindestens ein Kanal ist \
                   fehlgeschlagen — Details im Journal (`journalctl -u paneld`).",
        }),
        Some("notify_failed") => Some(Flash {
            ok: false,
            text: "Testnachricht nicht gesendet: Konfiguration prüfen, Details im \
                   Journal (`journalctl -u paneld`).",
        }),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
pub struct NotifyTestForm {
    pub csrf: String,
}

/// Deliver the configured test message.
///
/// Admin-only: this is the one page action that leaves the host on its own.
pub async fn notify_test(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<NotifyTestForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(&state, &Request::NotifyTest).await {
        Ok(IpcResponse::NotifyTested {
            delivered,
            failures,
        }) => {
            let detail = format!("{delivered} Kanal/Kanäle, {} Fehler", failures.len());
            audit(
                &state,
                &session.user.username,
                "notify_test",
                Some("notify"),
                Some(&detail),
                &ip,
            )
            .await;

            if failures.is_empty() {
                redirect("/?ok=notify_sent")
            } else {
                tracing::warn!(?failures, "notification test partially failed");
                redirect("/?ok=notify_partial")
            }
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected NotifyTest response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            tracing::warn!(error = %error.message, "notification test refused");
            redirect("/?ok=notify_failed")
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
/// Warnings that need more than `Diagnose`: certificates close to expiry and a
/// backup that is older than the nightly timer would allow.
async fn dashboard_warnings(state: &SharedState) -> Vec<String> {
    let mut warnings = Vec::new();

    if let Ok(IpcResponse::Certificates(list)) = state::call(state, &Request::CertificateList).await
    {
        let expiring: Vec<String> = list
            .certs
            .iter()
            .filter(|cert| cert.days_left.is_some_and(|days| days <= 30))
            .map(|cert| {
                let days = cert.days_left.unwrap_or_default();
                let when = if days < 0 {
                    format!("ist seit {} Tagen abgelaufen", days.unsigned_abs())
                } else {
                    format!("läuft in {days} Tagen ab")
                };
                format!("Zertifikat für `{}` {when}.", cert.slug)
            })
            .collect();
        warnings.extend(expiring);
    }

    if let Ok(IpcResponse::Backups(report)) = state::call(state, &Request::BackupList).await {
        let now = unix_now();
        match report.entries.iter().map(|entry| entry.modified).max() {
            Some(newest) if now - newest > 48 * 3_600 => warnings.push(
                "Die jüngste Sicherung ist älter als zwei Tage — läuft \
                 panel-backup.timer?"
                    .to_string(),
            ),
            None if !report.missing => {
                warnings.push("Im Backup-Verzeichnis liegt keine Sicherung.".to_string())
            }
            _ => {}
        }
    }

    warnings
}

/// Public liveness probe: no session, no secrets, no paths.
pub async fn healthz(State(state): State<SharedState>) -> Response {
    let setup = state.db.user_count().await.map(|n| n > 0).unwrap_or(false);

    match state::diagnose(&state).await {
        Ok(report) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "profile": report.profile,
                "paneld": report.version,
                "sites": report.sites.len(),
                "setup": setup,
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "degraded",
                "error": err.message(),
                "setup": setup,
            })),
        )
            .into_response(),
    }
}

pub async fn api_diagnose(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if state::session(&state, &headers).await.is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "nicht angemeldet" })),
        )
            .into_response();
    }

    match state::diagnose(&state).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": err.message() })),
        )
            .into_response(),
    }
}
