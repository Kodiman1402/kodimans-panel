//! `/system`: processes, filesystems and network probes.
//!
//! Reading is open to every signed-in account (the same numbers are on the
//! dashboard). Signalling a process is admin-only and audited: a wrong PID ends
//! a service, and the audit log is the only place that records who did it.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{DiskReport, NetReport, ProcessReport, Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Nav};

/// The diagnosis form. Both fields are optional: without `target` the page just
/// lists processes and filesystems.
#[derive(Debug, Deserialize, Default)]
pub struct ProbeQuery {
    #[serde(default)]
    pub target: String,
    /// Empty means "only resolve the name".
    #[serde(default)]
    pub port: String,
}

/// One kill request. The value comes from the button that was clicked, so the
/// form needs no second confirmation page: `SIGTERM` is the default and
/// `SIGKILL` names itself.
#[derive(Debug, Deserialize)]
pub struct KillForm {
    pub csrf: String,
    pub pid: u32,
    #[serde(default)]
    pub signal: String,
}

/// Everything the page renders, gathered once so the normal and the error path
/// cannot drift apart.
struct Snapshot {
    processes: ProcessReport,
    disks: DiskReport,
    net: Option<NetReport>,
    /// A complaint about the form itself (an unparsable port).
    note: Option<String>,
}

fn unexpected(response: IpcResponse) -> DaemonError {
    tracing::error!(?response, "unexpected response on /system");
    DaemonError::Unexpected("unerwartete Antwort vom Daemon".to_string())
}

async fn snapshot(state: &AppState, query: &ProbeQuery) -> Result<Snapshot, DaemonError> {
    let processes = match state::call(
        state,
        &Request::ProcessList {
            limit: panel_ipc::MAX_PROCESSES,
        },
    )
    .await?
    {
        IpcResponse::Processes(report) => report,
        other => return Err(unexpected(other)),
    };
    let disks = match state::call(state, &Request::DiskList).await? {
        IpcResponse::Disks(report) => report,
        other => return Err(unexpected(other)),
    };

    let target = query.target.trim();
    let mut net = None;
    let mut note = None;
    if !target.is_empty() {
        let port = query.port.trim();
        let (request, complaint) = if port.is_empty() {
            (
                Request::NetProbe {
                    target: target.to_string(),
                    port: None,
                },
                None,
            )
        } else {
            match port.parse::<u16>() {
                Ok(port) if port > 0 => (
                    Request::NetProbe {
                        target: target.to_string(),
                        port: Some(port),
                    },
                    None,
                ),
                _ => (
                    Request::NetProbe {
                        target: target.to_string(),
                        port: None,
                    },
                    Some(format!(
                        "„{port}“ ist kein Port zwischen 1 und 65535 — nur der Name wurde aufgelöst."
                    )),
                ),
            }
        };
        note = complaint;
        match state::call(state, &request).await? {
            IpcResponse::Net(report) => net = Some(report),
            other => return Err(unexpected(other)),
        }
    }

    Ok(Snapshot {
        processes,
        disks,
        net,
        note,
    })
}

/// Render the page from a snapshot. `error` wins over the form's own note.
fn render(
    state: &AppState,
    session: &state::Session,
    snapshot: Snapshot,
    query: &ProbeQuery,
    status: StatusCode,
    error: Option<&str>,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "System", Nav::System);
    let message = error.or(snapshot.note.as_deref()).map(str::to_string);
    html(
        status,
        view::system_page(
            &page,
            session.is_admin(),
            &snapshot.processes,
            &snapshot.disks,
            snapshot.net.as_ref(),
            &query.target,
            &query.port,
            message.as_deref(),
        ),
    )
}

/// The page: process table, filesystems and the diagnosis form.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<ProbeQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    match snapshot(&state, &query).await {
        Ok(snapshot) => render(&state, &session, snapshot, &query, StatusCode::OK, None),
        // A refused probe (bad target) is the form's problem: the tables stay.
        Err(DaemonError::Remote(error)) => {
            let empty = Snapshot {
                processes: ProcessReport::default(),
                disks: DiskReport::default(),
                net: None,
                note: None,
            };
            render(
                &state,
                &session,
                empty,
                &query,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(&error.message),
            )
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Signal one process.
pub async fn kill(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<KillForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    // Anything but an explicit `kill` is a `SIGTERM`; the button decides.
    let force = form.signal == "kill";
    let request = Request::ProcessKill {
        pid: form.pid,
        force,
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::Processes(_)) => {
            audit(
                &state,
                &session.user.username,
                "process_kill",
                Some(&form.pid.to_string()),
                Some(if force { "SIGKILL" } else { "SIGTERM" }),
                &ip,
            )
            .await;
            redirect("/system")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected ProcessKill response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        // The daemon refused (protected name, PID gone): show why, with the
        // current tables, so the operator does not have to reload.
        Err(DaemonError::Remote(error)) => {
            let query = ProbeQuery::default();
            match snapshot(&state, &query).await {
                Ok(snapshot) => render(
                    &state,
                    &session,
                    snapshot,
                    &query,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Some(&error.message),
                ),
                Err(_) => super::daemon_down(&state, &session, &DaemonError::Remote(error)),
            }
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
