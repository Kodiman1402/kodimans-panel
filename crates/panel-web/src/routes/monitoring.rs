//! `/monitoring`: the recorded host history.
//!
//! Read-only for every session — the page answers "what happened at 03:12",
//! not "may I change it". The window is a whitelist, not a number from the
//! query: an arbitrary value would only reach the daemon's clamp, and a
//! canonical redirect keeps the links shareable.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::html;
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, Nav};

use super::{daemon_down, page_for};

/// Windows the page offers, in hours. `720` is thirty days, the retention.
pub const WINDOWS: [u32; 4] = [1, 24, 168, 720];

#[derive(Debug, Deserialize)]
pub struct WindowQuery {
    pub hours: Option<u32>,
}

pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<WindowQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return crate::http::redirect("/login");
    };

    let hours = window(query.hours);
    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Monitoring", Nav::Monitoring);

    match state::call(&state, &Request::MetricsHistory { hours }).await {
        Ok(IpcResponse::Metrics(report)) => {
            // The probe cache is optional: a host without sites still has a
            // history, and a daemon that does not know `Request::Uptime` must
            // not take the page down with it.
            let uptime = state::uptime(&state).await.ok();
            html(
                StatusCode::OK,
                view::monitoring(&page, &report, uptime.as_ref()),
            )
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected MetricsHistory response");
            html(
                StatusCode::INTERNAL_SERVER_ERROR,
                view::monitoring_failed(&page, "unerwartete Antwort vom Daemon"),
            )
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::BAD_GATEWAY,
            view::monitoring_failed(&page, &error.message),
        ),
        Err(error) if error.is_unavailable() => daemon_down(&state, &session, &error),
        Err(error) => html(
            StatusCode::INTERNAL_SERVER_ERROR,
            view::monitoring_failed(&page, &error.message()),
        ),
    }
}

/// One of [`WINDOWS`], or the default of 24 hours.
///
/// `?hours=0` and `?hours=99999` fall back to the default instead of being
/// forwarded: the daemon clamps anyway, but the page would then show a window
/// its own switcher cannot express. The JSON API uses the same rule, so the
/// same URL means the same window on both.
pub(super) fn window(requested: Option<u32>) -> u32 {
    match requested {
        Some(hours) if WINDOWS.contains(&hours) => hours,
        _ => 24,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_offered_windows_are_accepted() {
        assert_eq!(window(Some(1)), 1);
        assert_eq!(window(Some(720)), 720);
        // Everything else is the default, so the page cannot show a range the
        // switcher does not offer.
        assert_eq!(window(None), 24);
        assert_eq!(window(Some(0)), 24);
        assert_eq!(window(Some(2)), 24);
        assert_eq!(window(Some(99_999)), 24);
    }
}
