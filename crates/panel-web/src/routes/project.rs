//! The application project of one site: the browser side of
//! `Request::Project*`.
//!
//! Saving does two things in one request, in this order: the daemon writes and
//! starts the unit, then the panel re-applies the site's vhost with
//! `SiteKind::ReverseProxy` towards `127.0.0.1:<port>`. The order matters — a
//! vhost that points at a port nobody listens on is a 502 with no explanation.
//! If the unit works and the vhost does not, the project stays saved and the
//! page says which half failed.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::{AppProject, Runtime, Slug};
use panel_ipc::{Request, Response as IpcResponse, ServiceAction};
use serde::Deserialize;

use crate::db::{unix_now, Site};
use crate::http::{html, internal_error, not_found, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_write, page_for};
use crate::siteform::SiteDraft;
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav, ProjectDraft};

/// Lines the page shows under the form.
const LOG_LINES: u32 = 50;

#[derive(Debug, Deserialize)]
pub struct ProjectForm {
    pub csrf: String,
    #[serde(default)]
    pub runtime: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub port: String,
    /// One `KEY=VALUE` per line.
    #[serde(default)]
    pub env: String,
}

impl ProjectForm {
    fn draft(&self) -> ProjectDraft {
        ProjectDraft {
            runtime: self.runtime.clone(),
            version: self.version.clone(),
            command: self.command.clone(),
            port: self.port.clone(),
            env: self.env.clone(),
        }
    }

    /// Build the project from the typed values.
    ///
    /// Only the *shape* is checked here (a known runtime, a number as port);
    /// the bounds are the daemon's rules and come back as its message.
    fn project(&self) -> Result<AppProject, String> {
        let Some(runtime) = Runtime::parse(&self.runtime) else {
            return Err("Bitte eine Laufzeit wählen: Node.js, Python oder Go.".into());
        };
        let port: u16 = self
            .port
            .trim()
            .parse()
            .map_err(|_| "Der Port muss eine ganze Zahl sein.".to_string())?;
        let project = AppProject::new(
            runtime,
            &self.version,
            &self.command,
            port,
            AppProject::parse_env(&self.env),
        );
        project.validate().map_err(|err| err.to_string())?;
        Ok(project)
    }
}

/// Form of the start/stop/restart buttons.
#[derive(Debug, Deserialize)]
pub struct ActionForm {
    pub csrf: String,
    pub action: String,
}

/// Form of the remove button.
#[derive(Debug, Deserialize)]
pub struct RemoveForm {
    pub csrf: String,
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("saved"), _) => Some(Flash {
            ok: true,
            text: "Projekt gespeichert, Unit gestartet und Proxy verdrahtet.",
        }),
        (Some("removed"), _) => Some(Flash {
            ok: true,
            text:
                "Projekt entfernt: Unit gestoppt und gelöscht. Der Vhost zeigt weiter auf den Port.",
        }),
        (Some("started"), _) => Some(Flash {
            ok: true,
            text: "Unit gestartet.",
        }),
        (Some("stopped"), _) => Some(Flash {
            ok: true,
            text: "Unit gestoppt.",
        }),
        (Some("restarted"), _) => Some(Flash {
            ok: true,
            text: "Unit neu gestartet.",
        }),
        _ => None,
    }
}

/// What the page says above the form.
struct Notice<'a> {
    flash: Option<Flash<'static>>,
    error: Option<&'a str>,
    status: StatusCode,
}

impl<'a> Notice<'a> {
    fn read(flash: Option<Flash<'static>>) -> Self {
        Notice {
            flash,
            error: None,
            status: StatusCode::OK,
        }
    }

    fn refused(error: &'a str) -> Self {
        Notice {
            flash: None,
            error: Some(error),
            status: StatusCode::UNPROCESSABLE_ENTITY,
        }
    }
}

/// Read the unit state and the journal, then render the page.
async fn render(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    draft: ProjectDraft,
    notice: Notice<'_>,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Projekt", Nav::Sites);

    let report = match state::call(
        state,
        &Request::ProjectStatus {
            slug: site.slug.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Project(report)) => report,
        Ok(other) => {
            tracing::error!(?other, "unexpected ProjectStatus response");
            return internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"));
        }
        Err(DaemonError::Remote(error)) => {
            return html(
                notice.status,
                view::site_project_failed(&page, site, error.message.as_str()),
            )
        }
        Err(error) if error.is_unavailable() => return super::daemon_down(state, session, &error),
        Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
    };

    let logs = if report.exists {
        match state::call(
            state,
            &Request::ProjectLogs {
                slug: site.slug.clone(),
                lines: LOG_LINES,
            },
        )
        .await
        {
            Ok(IpcResponse::ProjectLogs { lines }) => lines,
            // The log is a convenience: a failed read must not hide the unit.
            Ok(other) => {
                tracing::warn!(?other, "unexpected ProjectLogs response");
                Vec::new()
            }
            Err(error) => {
                tracing::warn!(error = %error.message(), "cannot read the project journal");
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    html(
        notice.status,
        view::site_project(
            &page,
            site,
            &report,
            &logs,
            &draft,
            session.can_write(),
            view::ProjectNotice {
                flash: notice.flash.as_ref(),
                error: notice.error,
            },
        ),
    )
}

/// The project page; every signed-in account may look.
pub async fn page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    render(
        &state,
        &session,
        &site,
        site_draft(&site),
        Notice::read(flash(&query)),
    )
    .await
}

/// The stored project, or an empty form.
fn site_draft(site: &Site) -> ProjectDraft {
    match site.project.as_ref() {
        Some(project) => ProjectDraft::new(project),
        None => ProjectDraft::default(),
    }
}

/// The site's spec with the project's port as upstream.
///
/// Built from the stored row, so the domains, TLS mode and vhost options stay
/// exactly as the operator left them; only the kind changes.
fn spec_for(site: &Site, project: &AppProject) -> Result<panel_core::SiteSpec, String> {
    let slug = Slug::parse(&site.slug).map_err(|err| err.to_string())?;
    let mut draft = SiteDraft::from_site(site);
    draft.kind = "reverse_proxy".to_string();
    draft.upstream = project.upstream();
    // PHP and a proxy exclude each other; the site form refuses this too.
    draft.php = String::new();
    draft.to_spec_for(&slug)
}

/// Store the project and the site status in one place.
///
/// Every failure is logged but never returned: the two rows belong together,
/// and a half-written pair is worse than a status that stays on `active`.
async fn remember(
    state: &AppState,
    site: &Site,
    project: &AppProject,
    error: Option<&str>,
    username: &str,
    now: i64,
) {
    // Erst den bisherigen Zustand festhalten: das Projekt ist Teil der
    // Site-Konfiguration, und ein falscher Port oder Befehl ist genau der Fall,
    // für den es den Verlauf gibt.
    if let Err(err) = state
        .db
        .snapshot_site(site, "project_save", username, now)
        .await
    {
        tracing::warn!(slug = %site.slug, error = %err, "cannot store the change log entry");
    }
    if let Err(err) = state
        .db
        .set_site_project(site.slug.as_str(), Some(project), now)
        .await
    {
        tracing::warn!(slug = %site.slug, error = %err, "cannot store the project");
    }
    let status = if error.is_some() { "error" } else { "active" };
    if let Err(err) = state
        .db
        .set_site_status(site.slug.as_str(), status, error, now)
        .await
    {
        tracing::warn!(slug = %site.slug, error = %err, "cannot store the site status");
    }
}

/// Write the unit, start it and wire the vhost. `admin` or `operator` only.
pub async fn save(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ProjectForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(parsed) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(parsed.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let project = match form.project() {
        Ok(project) => project,
        Err(message) => {
            return render(
                &state,
                &session,
                &site,
                form.draft(),
                Notice::refused(&message),
            )
            .await
        }
    };

    // 1. The unit. A refusal here changed nothing on the host.
    let report = match state::call(
        &state,
        &Request::ProjectApply {
            slug: site.slug.clone(),
            project: project.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Project(report)) => report,
        Ok(other) => {
            tracing::error!(?other, "unexpected ProjectApply response");
            return internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"));
        }
        Err(DaemonError::Remote(error)) => {
            return render(
                &state,
                &session,
                &site,
                form.draft(),
                Notice::refused(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => {
            return super::daemon_down(&state, &session, &error)
        }
        Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
    };

    // 2. The vhost, pointing at the port the unit reads.
    let now = unix_now();
    let detail = format!(
        "{} {} `{}` · Port {} · Unit {}{}",
        project.runtime,
        project.version,
        project.command,
        project.port,
        report.active_state,
        if report.reachable {
            " · erreichbar"
        } else {
            ""
        },
    );
    audit(
        &state,
        &session.user.username,
        "site_project_save",
        Some(parsed.as_str()),
        Some(&detail),
        &ip,
    )
    .await;

    let spec = match spec_for(&site, &project) {
        Ok(spec) => spec,
        Err(message) => {
            // The unit runs, the vhost cannot be built: keep the project, mark
            // the site as broken and show why.
            remember(
                &state,
                &site,
                &project,
                Some(&message),
                &session.user.username,
                now,
            )
            .await;
            return render(
                &state,
                &session,
                &site,
                form.draft(),
                Notice::refused(&message),
            )
            .await;
        }
    };

    match state::call(&state, &Request::SiteApply { spec }).await {
        Ok(IpcResponse::SiteApplied(_)) => {
            remember(&state, &site, &project, None, &session.user.username, now).await;
            redirect(&format!("/sites/{parsed}/project?ok=saved"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteApply response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            remember(
                &state,
                &site,
                &project,
                Some(&error.message),
                &session.user.username,
                now,
            )
            .await;
            render(
                &state,
                &session,
                &site,
                form.draft(),
                Notice::refused(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Remove the unit. `admin` or `operator` only.
pub async fn remove(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(parsed) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(parsed.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    match state::call(
        &state,
        &Request::ProjectRemove {
            slug: site.slug.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Project(_)) => {
            let now = unix_now();
            if let Err(err) = state
                .db
                .snapshot_site(&site, "project_remove", &session.user.username, now)
                .await
            {
                tracing::warn!(slug = %parsed, error = %err, "cannot store the change log entry");
            }
            if let Err(err) = state.db.set_site_project(parsed.as_str(), None, now).await {
                tracing::warn!(slug = %parsed, error = %err, "cannot clear the project");
            }
            audit(
                &state,
                &session.user.username,
                "site_project_remove",
                Some(parsed.as_str()),
                None,
                &ip,
            )
            .await;
            redirect(&format!("/sites/{parsed}/project?ok=removed"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected ProjectRemove response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                &site,
                site_draft(&site),
                Notice::refused(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Start, stop or restart the unit. `admin` or `operator` only.
pub async fn act(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ActionForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(parsed) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(parsed.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let Some(action) = ServiceAction::parse(&form.action) else {
        return render(
            &state,
            &session,
            &site,
            site_draft(&site),
            Notice::refused("Unbekannte Aktion."),
        )
        .await;
    };

    match state::call(
        &state,
        &Request::ProjectAction {
            slug: site.slug.clone(),
            action,
        },
    )
    .await
    {
        Ok(IpcResponse::Project(_)) => {
            audit(
                &state,
                &session.user.username,
                "site_project_action",
                Some(parsed.as_str()),
                Some(action.as_str()),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{parsed}/project?ok={}", action.as_str()))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected ProjectAction response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                &site,
                site_draft(&site),
                Notice::refused(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
