//! Dashboard, public liveness probe and the JSON diagnose API.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};

use crate::http::{html, redirect};
use crate::state::{self, SharedState};
use crate::view::{self, Page};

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

    match state::diagnose(&state).await {
        Ok(report) => html(
            StatusCode::OK,
            view::dashboard(&report, &page, &state.config.listen, audit_entries),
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
