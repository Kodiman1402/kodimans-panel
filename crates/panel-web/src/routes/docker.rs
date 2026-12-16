//! Containers of one host: the browser side of `Request::Docker*`.
//!
//! Read-only for every account; starting, stopping and restarting is for
//! writers and only for containers the daemon's allowlist covers. The log is
//! the same page with `?id=` — no second route for a tail of text.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse, ServiceAction, StackVerb};
use serde::Deserialize;

use crate::http::{forbidden, html, internal_error, redirect};
use crate::routes::{audit, guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

/// Query of the page: the container whose log is shown.
#[derive(Debug, Deserialize)]
pub struct PageQuery {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub ok: Option<String>,
    #[serde(default)]
    pub err: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ActionForm {
    pub csrf: String,
    pub id: String,
    pub action: String,
}

/// Removing a container: the id and nothing else.
#[derive(Debug, Deserialize)]
pub struct RemoveForm {
    pub csrf: String,
    pub id: String,
}

/// Pulling or removing one image: its reference (`nginx:alpine`) or id.
#[derive(Debug, Deserialize)]
pub struct ImageForm {
    pub csrf: String,
    pub reference: String,
}

/// One compose stack and the verb the page posts.
#[derive(Debug, Deserialize)]
pub struct StackForm {
    pub csrf: String,
    pub name: String,
    pub action: String,
}

/// The three values the create form may send — nothing else.
#[derive(Debug, Deserialize)]
pub struct CreateForm {
    pub csrf: String,
    pub template: String,
    pub name: String,
    #[serde(default)]
    pub tag: String,
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &PageQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("started") => Some(Flash {
            ok: true,
            text: "Container gestartet.",
        }),
        Some("stopped") => Some(Flash {
            ok: true,
            text: "Container gestoppt.",
        }),
        Some("restarted") => Some(Flash {
            ok: true,
            text: "Container neu gestartet.",
        }),
        Some("created") => Some(Flash {
            ok: true,
            text: "Container angelegt.",
        }),
        Some("removed") => Some(Flash {
            ok: true,
            text: "Container gelöscht.",
        }),
        Some("pulled") => Some(Flash {
            ok: true,
            text: "Pull gestartet — der Verlauf steht unten, sobald systemd die Unit meldet.",
        }),
        Some("image-removed") => Some(Flash {
            ok: true,
            text: "Image gelöscht.",
        }),
        Some("stack-up") => Some(Flash {
            ok: true,
            text: "Stapel startet — der Verlauf steht auf der Karte des Stapels.",
        }),
        Some("stack-down") => Some(Flash {
            ok: true,
            text: "Stapel wird heruntergefahren (Volumes bleiben).",
        }),
        Some("stack-restart") => Some(Flash {
            ok: true,
            text: "Stapel wird neu gestartet.",
        }),
        _ => None,
    }
}

/// Never pass an arbitrary Docker selector from a non-admin to the daemon.
fn public_log_id<'a>(report: &'a panel_ipc::DockerReport, id: &str) -> Option<&'a str> {
    let mut matches = report.containers.iter().filter(|c| c.id == id);
    let container = matches.next()?;
    if !report.available
        || matches.next().is_some()
        || panel_system::docker::admin_only_logs(&container.name)
    {
        return None;
    }
    Some(&container.id)
}

#[allow(clippy::too_many_arguments)]
async fn render(
    state: &AppState,
    session: &state::Session,
    id: &str,
    flash: Option<Flash<'static>>,
    error: Option<&str>,
    draft: Option<&view::DockerDraft>,
    status: StatusCode,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Container", Nav::Docker);

    let report = match state::call(state, &Request::DockerStatus).await {
        Ok(IpcResponse::Docker(report)) => report,
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerStatus response");
            return internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"));
        }
        Err(DaemonError::Remote(remote)) => {
            return html(status, view::docker_failed(&page, &remote.message))
        }
        Err(error) if error.is_unavailable() => return super::daemon_down(state, session, &error),
        Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
    };

    let log = if id.is_empty() {
        None
    } else {
        let id = if session.is_admin() {
            id
        } else if let Some(id) = public_log_id(&report, id) {
            id
        } else {
            return forbidden();
        };
        let lines = match state::call(
            state,
            &Request::DockerLogs {
                id: id.to_string(),
                lines: view::DOCKER_LOG_LINES,
            },
        )
        .await
        {
            Ok(IpcResponse::DockerLogs { lines }) => Some(lines),
            // The log is a convenience: a failure must not hide the list.
            Ok(other) => {
                tracing::warn!(?other, "unexpected DockerLogs response");
                None
            }
            Err(error) => {
                tracing::warn!(error = %error.message(), "cannot read the container log");
                None
            }
        };
        Some(view::DockerLog { id, lines })
    };

    html(
        status,
        view::docker_page(
            &page,
            &report,
            log,
            session.can_write(),
            session.is_admin(),
            flash.as_ref(),
            error,
            draft,
        ),
    )
}

/// The container page.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    render(
        &state,
        &session,
        &query.id,
        flash(&query),
        query.err.as_deref(),
        None,
        StatusCode::OK,
    )
    .await
}

/// Start, stop or restart one container. `admin` or `operator` only.
pub async fn act(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ActionForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let Some(action) = ServiceAction::parse(&form.action) else {
        return render(
            &state,
            &session,
            &form.id,
            None,
            Some("Unbekannte Aktion."),
            None,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    };

    match state::call(
        &state,
        &Request::DockerAction {
            id: form.id.clone(),
            action,
        },
    )
    .await
    {
        Ok(IpcResponse::Docker(_)) => {
            audit(
                &state,
                &session.user.username,
                "docker_action",
                Some(&form.id),
                Some(action.as_str()),
                &ip,
            )
            .await;
            let ok = match action {
                ServiceAction::Start => "started",
                ServiceAction::Stop => "stopped",
                _ => "restarted",
            };
            redirect(&format!("/docker?ok={ok}"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerAction response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                &form.id,
                None,
                Some(&error.message),
                None,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Create one container from a template. `admin` or `operator` only.
///
/// The form carries template, name and tag; everything that would make a
/// container root (`image`, ports, host paths) is fixed in `panel.toml`.
pub async fn create(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CreateForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let draft = view::DockerDraft {
        template: form.template.clone(),
        name: form.name.clone(),
        tag: form.tag.clone(),
    };

    match state::call(
        &state,
        &Request::DockerCreate {
            template: form.template.clone(),
            name: form.name.clone(),
            tag: form.tag.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Docker(_)) => {
            audit(
                &state,
                &session.user.username,
                "docker_create",
                Some(&form.name),
                Some(&form.template),
                &ip,
            )
            .await;
            redirect("/docker?ok=created")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerCreate response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                "",
                None,
                Some(&error.message),
                Some(&draft),
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Remove one container. `admin` or `operator` only.
///
/// Only a stopped container: the daemon refuses a running one, so the page
/// offers the button only where it works. Nothing is deleted with `--force`.
pub async fn remove(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DockerRemove {
            id: form.id.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Docker(_)) => {
            audit(
                &state,
                &session.user.username,
                "docker_remove",
                Some(&form.id),
                None,
                &ip,
            )
            .await;
            redirect("/docker?ok=removed")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerRemove response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                "",
                None,
                Some(&error.message),
                None,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Pull one image. **Admin only**: an image is host-wide, and a pull writes
/// into the daemon's store — no allowlist narrows that down.
pub async fn image_pull(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ImageForm>,
) -> Response {
    let (session, ip) = match super::guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await
    {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DockerImagePull {
            reference: form.reference.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Docker(_)) => {
            audit(
                &state,
                &session.user.username,
                "docker_image_pull",
                Some(&form.reference),
                None,
                &ip,
            )
            .await;
            redirect("/docker?ok=pulled#images")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerImagePull response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                "",
                None,
                Some(&error.message),
                None,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Remove one image (`docker rmi`). **Admin only**, same reason as the pull.
pub async fn image_remove(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ImageForm>,
) -> Response {
    let (session, ip) = match super::guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await
    {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DockerImageRemove {
            reference: form.reference.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Docker(_)) => {
            audit(
                &state,
                &session.user.username,
                "docker_image_remove",
                Some(&form.reference),
                None,
                &ip,
            )
            .await;
            redirect("/docker?ok=image-removed#images")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerImageRemove response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                "",
                None,
                Some(&error.message),
                None,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// `up`, `down` or `restart` for one stack. **Admin only**: the containers a
/// stack starts are not narrowed by `docker_allowed_prefixes`.
pub async fn stack_act(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<StackForm>,
) -> Response {
    let (session, ip) = match super::guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await
    {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let Some(action) = StackVerb::parse(&form.action) else {
        return render(
            &state,
            &session,
            "",
            None,
            Some("Unbekannte Aktion für einen Stapel."),
            None,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    };

    match state::call(
        &state,
        &Request::DockerStackAction {
            name: form.name.clone(),
            action,
        },
    )
    .await
    {
        Ok(IpcResponse::Docker(_)) => {
            audit(
                &state,
                &session.user.username,
                "docker_stack_action",
                Some(&form.name),
                Some(action.as_str()),
                &ip,
            )
            .await;
            let ok = match action {
                StackVerb::Up => "stack-up",
                StackVerb::Down => "stack-down",
                StackVerb::Restart => "stack-restart",
            };
            redirect(&format!("/docker?ok={ok}#stacks"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DockerStackAction response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                "",
                None,
                Some(&error.message),
                None,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
