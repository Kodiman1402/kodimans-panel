//! Dashboard, public liveness probe and the JSON diagnose API.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use panel_ipc::{Request, Response as IpcResponse};

use crate::db::unix_now;
use crate::http::{html, redirect};
use crate::state::{self, SharedState};
use crate::view::{self, DashboardExtra, Page};

pub async fn index(State(state): State<SharedState>, headers: HeaderMap) -> Response {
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
    };

    let audit_entries = state.db.audit_count().await.unwrap_or(0);

    // Best effort: the dashboard must render even when these calls fail.
    let stats = match state::call(&state, &Request::SystemStats).await {
        Ok(IpcResponse::SystemStats(stats)) => Some(stats),
        _ => None,
    };
    let extra = DashboardExtra {
        stats: stats.as_ref(),
        warnings: dashboard_warnings(&state).await,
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
