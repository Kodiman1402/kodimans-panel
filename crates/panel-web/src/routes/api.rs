//! Read-only JSON API v1: `/api/v1/sites`, `/api/v1/monitoring`,
//! `/api/v1/certificates`.
//!
//! The three answers are the same numbers the pages render, nothing else: the
//! daemon's `MetricsReport` and `CertificateListReport` are passed through
//! unchanged, and only the site list is assembled here, because it comes from
//! the panel's own database rather than from an IPC report.
//!
//! Two rules hold for every route in this module:
//!
//! * **Reading only.** There is no `POST` under `/api/v1/`, and nothing here
//!   changes a file, a unit or the database. That is why the whole surface is
//!   one file: a write endpoint would have to come with CSRF, audit and the
//!   write scope, i.e. a second design.
//! * **`read` scope.** A bearer token has to carry [`Scope::Read`]; a cookie
//!   session has it by construction (even `viewer` may look at everything). The
//!   check lives in [`allow_read`], so no handler repeats it.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use panel_ipc::{
    CertificateListReport, MetricsReport, Request, Response as IpcResponse, UptimeState,
};
use serde::Serialize;

use crate::http::{api_error, json};
use crate::state::{self, DaemonError, Scope, SharedState};

use super::monitoring::{window, WindowQuery};

/// A session that may read, or the refusal to send.
///
/// `401` means "no credential at all" — the client may retry with one. `403`
/// means "this credential is not allowed to read", which no retry fixes: the
/// token needs the `read` scope at `/account/tokens`.
///
/// The error is a [`Refusal`] and not a `Response`, so this `Result` stays
/// small enough to pass through `?`-free call sites without boxing: the caller
/// turns it into a response with [`Refusal::response`].
pub(super) async fn allow_read(
    state: &SharedState,
    headers: &HeaderMap,
) -> Result<state::Session, Refusal> {
    let Some(session) = state::session(state, headers).await else {
        return Err(Refusal {
            status: StatusCode::UNAUTHORIZED,
            message:
                "nicht angemeldet — Bearer-Token fehlt, ist abgelaufen oder die Sitzung ist beendet",
        });
    };
    if let Some(token) = &session.token {
        if !token.allows(Scope::Read) {
            return Err(Refusal {
                status: StatusCode::FORBIDDEN,
                message: "diesem Token fehlt der Scope 'read' — neu anlegen unter /account/tokens",
            });
        }
    }
    Ok(session)
}

/// The answer of [`allow_read`]: a status code and one sentence, no body yet.
pub(super) struct Refusal {
    status: StatusCode,
    message: &'static str,
}

impl Refusal {
    /// Render the refusal as the same JSON object every API error uses.
    pub(super) fn response(self) -> Response {
        api_error(self.status, self.message)
    }
}

/// `GET /api/v1/sites`: every site the panel knows, with the daemon's view.
pub async fn sites(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(refusal) = allow_read(&state, &headers).await {
        return refusal.response();
    }

    let sites = match state.db.list_sites().await {
        Ok(sites) => sites,
        Err(err) => {
            tracing::error!(error = %err, "api: cannot read the site list");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "die Site-Liste ließ sich nicht lesen — Details im Log von panel-web",
            );
        }
    };

    // Both daemon answers stay optional: the inventory is the database, and a
    // stopped daemon must not turn a listing into an error. `None` therefore
    // means "not known right now", which is a different statement from `false`.
    let active = state::diagnose(&state)
        .await
        .ok()
        .map(|report| report.sites);
    let uptime = state::uptime(&state).await.ok();

    let sites: Vec<ApiSite> = sites
        .into_iter()
        .map(|site| {
            let enabled = active
                .as_ref()
                .map(|slugs| slugs.iter().any(|slug| slug == &site.slug));
            let reachable = uptime
                .as_ref()
                .and_then(|report| report.site(&site.slug))
                .map(|probe| probe.state() == UptimeState::Up);
            ApiSite {
                slug: site.slug,
                name: site.name,
                kind: site.kind,
                status: site.status,
                tls: site.tls,
                php: site.php,
                domains: site.domains,
                enabled,
                reachable,
                quota_bytes: site.quota_bytes,
                database_engine: site.database_engine,
            }
        })
        .collect();

    json(StatusCode::OK, &SiteList { sites })
}

/// The envelope of [`sites`]. An object instead of a bare array, so a later
/// version can add a field (a count, a timestamp) without breaking a client.
#[derive(Debug, Serialize)]
struct SiteList {
    sites: Vec<ApiSite>,
}

/// One site as the API shows it.
///
/// Deliberately not the whole database row: `git_token`, `hook_secret` and the
/// project environment are credentials, and a read-only monitoring token has no
/// business reading them out of a dashboard's log.
#[derive(Debug, Serialize)]
struct ApiSite {
    slug: String,
    name: String,
    kind: String,
    /// `active`, `failed` — what the last deploy left behind.
    status: String,
    /// `plain`, `letsencrypt`, `imported`, `selfsigned`.
    tls: String,
    /// PHP version of the site's own pool; `null` when `.php` answers `404`.
    php: Option<String>,
    domains: Vec<String>,
    /// `true` when the daemon currently has an enabled vhost for this slug,
    /// `null` while the daemon cannot be asked.
    enabled: Option<bool>,
    /// Verdict of the daemon's probe cache; `null` when nothing was measured
    /// yet or the daemon is away.
    reachable: Option<bool>,
    /// Monthly allowance in bytes; `null` is unlimited.
    quota_bytes: Option<u64>,
    /// `mariadb` or `postgres` — the engine "Datenbank anlegen" uses for this
    /// site (migration 0016). Additive: clients that do not know it ignore it.
    database_engine: String,
}

/// `GET /api/v1/monitoring?hours=1|24|168|720`: the recorded host history.
///
/// The window is the whitelist of the page, not a free number: an arbitrary
/// value would only meet the daemon's clamp and make the answer incomparable
/// with what `/monitoring` shows for the same URL.
pub async fn monitoring(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<WindowQuery>,
) -> Response {
    if let Err(refusal) = allow_read(&state, &headers).await {
        return refusal.response();
    }

    let hours = window(query.hours);
    match state::call(&state, &Request::MetricsHistory { hours }).await {
        Ok(IpcResponse::Metrics(report)) => {
            json(StatusCode::OK, &MonitoringAnswer { monitoring: report })
        }
        Ok(other) => {
            tracing::error!(?other, "api: unexpected MetricsHistory response");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "unerwartete Antwort vom Daemon",
            )
        }
        Err(error) => daemon_error(&error),
    }
}

#[derive(Debug, Serialize)]
struct MonitoringAnswer {
    monitoring: MetricsReport,
}

/// `GET /api/v1/certificates`: every certificate and the CT report.
///
/// `certificates.ct` is `null` when the monitor is switched off — not an empty
/// list, which would read as "checked, nothing found".
pub async fn certificates(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(refusal) = allow_read(&state, &headers).await {
        return refusal.response();
    }

    match state::call(&state, &Request::CertificateList).await {
        Ok(IpcResponse::Certificates(report)) => json(
            StatusCode::OK,
            &CertificateAnswer {
                certificates: report,
            },
        ),
        Ok(other) => {
            tracing::error!(?other, "api: unexpected CertificateList response");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "unerwartete Antwort vom Daemon",
            )
        }
        Err(error) => daemon_error(&error),
    }
}

#[derive(Debug, Serialize)]
struct CertificateAnswer {
    certificates: CertificateListReport,
}

/// Why a daemon call failed, as a status code and one sentence.
///
/// The split is the same as on the HTML pages: "not reachable" is `503` (the
/// daemon may come back), a structured refusal (`nginx -t` said no) is `502`
/// (the request was fine, the answer is a failure), and an unexpected shape is
/// `500` — a bug, not a state.
fn daemon_error(error: &DaemonError) -> Response {
    match error {
        DaemonError::Unavailable(detail) => api_error(StatusCode::SERVICE_UNAVAILABLE, detail),
        DaemonError::Remote(remote) => api_error(
            StatusCode::BAD_GATEWAY,
            &format!("{}: {}", remote.code, remote.message),
        ),
        DaemonError::Unexpected(detail) => api_error(StatusCode::INTERNAL_SERVER_ERROR, detail),
    }
}
