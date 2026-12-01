//! Audit log: read-only view of `audit_log` with filters and paging.
//!
//! Open to `admin` and `operator`: both roles act on the panel, and the log is
//! what explains those actions afterwards. `viewer` accounts do not see it,
//! because the entries contain IP addresses and failed login attempts of other
//! accounts.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;

use crate::csv;
use crate::db::{unix_now, AuditFilter, AUDIT_EXPORT_MAX, AUDIT_PAGE_SIZE};
use crate::http::{attachment, forbidden, html, internal_error, redirect};
use crate::routes::page_for;
use crate::state::{self, SharedState};
use crate::view::{self, utc_iso, AuditFilterState, AuditView, Nav};

/// Query string of `/audit`; every field is user input and treated as such.
#[derive(Debug, Default, Deserialize)]
pub struct AuditQuery {
    pub actor: Option<String>,
    pub action: Option<String>,
    pub q: Option<String>,
    /// Parsed defensively: `?page=abc` falls back to the first page.
    pub page: Option<String>,
}

/// A blank form field means "no filter", not "match the empty string".
fn param(value: Option<&String>) -> Option<&str> {
    value
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

/// 1-based page number from the query, clamped into `1..=pages`.
fn page_number(raw: Option<&str>, pages: i64) -> i64 {
    raw.and_then(|raw| raw.trim().parse::<i64>().ok())
        .unwrap_or(1)
        .clamp(1, pages.max(1))
}

/// The filter both the page and the export use; `page` is not part of it.
fn filter_of(query: &AuditQuery) -> AuditFilter<'_> {
    AuditFilter {
        actor: param(query.actor.as_ref()),
        action: param(query.action.as_ref()),
        query: param(query.q.as_ref()),
    }
}

pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let filter = filter_of(&query);

    let total = match state.db.audit_matches(&filter).await {
        Ok(total) => total,
        Err(err) => return internal_error(&err),
    };
    let pages = ((total + AUDIT_PAGE_SIZE - 1) / AUDIT_PAGE_SIZE).max(1);
    let page_no = page_number(query.page.as_deref(), pages);

    let (rows, actions, actors) = match tokio::try_join!(
        state
            .db
            .audit_page(&filter, AUDIT_PAGE_SIZE, (page_no - 1) * AUDIT_PAGE_SIZE),
        state.db.audit_actions(),
        state.db.audit_actors(),
    ) {
        Ok(result) => result,
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(&state);
    let chrome = page_for(&state, &session, &csrf, "Audit-Log", Nav::Audit);
    html(
        StatusCode::OK,
        view::audit(
            &chrome,
            &AuditView {
                rows: &rows,
                actions: &actions,
                actors: &actors,
                filter: AuditFilterState {
                    actor: filter.actor,
                    action: filter.action,
                    query: filter.query,
                },
                total,
                page: page_no,
                pages,
                keep_days: state.config.audit_keep_days,
            },
        ),
    )
}

/// `GET /audit.csv` — the filtered log as a download.
///
/// Same gate as the page (session plus write role) and the same filters, but no
/// pager: an export that silently contained only the first page would be worse
/// than none. The upper bound [`AUDIT_EXPORT_MAX`] keeps one request from
/// pulling an unbounded table into memory; the page tells the operator when it
/// applies.
pub async fn export(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let filter = filter_of(&query);
    let rows = match state.db.audit_export(&filter, AUDIT_EXPORT_MAX).await {
        Ok(rows) => rows,
        Err(err) => return internal_error(&err),
    };

    // The export takes IP addresses and failed logins out of the panel, so it
    // leaves a trace like every other action.
    let detail = if rows.len() == 1 {
        "1 Eintrag".to_string()
    } else {
        format!("{} Einträge", rows.len())
    };
    let ip = state::client_ip(&state, &headers, None).addr;
    super::audit(
        &state,
        &session.user.username,
        "audit_export",
        None,
        Some(&detail),
        &ip,
    )
    .await;

    // `utc_iso` is ASCII, so the first ten bytes are the date of the file name.
    let stamp = utc_iso(unix_now());
    let filename = format!("audit-{}.csv", &stamp[..10]);
    attachment(csv::audit(&rows), "text/csv; charset=utf-8", &filename)
}
