//! The project unit of one site: render, apply, remove, act and read the log.
//!
//! Thin layer over `panel_system::project`: it parses the slug (the only place a
//! request string becomes a path), maps the IPC form of the action onto the
//! system one and turns the installer's answer into a [`ProjectReport`]. The
//! installer validates the project again — the web form is not trusted.

use panel_core::{AppProject, Slug};
use panel_ipc::{ProjectReport, Response, RpcError, ServiceAction};
use panel_system::{ProjectInstaller, ProjectStatus};

/// Map the IPC verb onto the installer's own enum.
///
/// `Reload` has no meaning for a program: a reload would be a restart, and
/// pretending otherwise would silently kill the process' state.
fn action_of(action: ServiceAction) -> Option<panel_system::ProjectAction> {
    match action {
        ServiceAction::Start => Some(panel_system::ProjectAction::Start),
        ServiceAction::Stop => Some(panel_system::ProjectAction::Stop),
        ServiceAction::Restart => Some(panel_system::ProjectAction::Restart),
        ServiceAction::Reload => None,
    }
}

/// Turn the installer's struct into the wire format.
pub fn report(slug: &Slug, status: &ProjectStatus) -> ProjectReport {
    ProjectReport {
        slug: slug.as_str().to_string(),
        unit: status.unit.clone(),
        unit_path: status.unit_path.display().to_string(),
        exists: status.exists,
        active_state: status.active_state.clone(),
        sub_state: status.sub_state.clone(),
        main_pid: status.main_pid,
        restarts: status.restarts,
        since: status.since.clone(),
        reachable: status.reachable,
        port: status.port,
    }
}

fn error(err: &panel_system::SystemError) -> RpcError {
    let code = match err {
        panel_system::SystemError::Invalid(_) => "validation",
        panel_system::SystemError::Command { .. } => "systemd",
        _ => "internal",
    };
    RpcError::new(code, err.to_string())
}

/// `Request::ProjectStatus`
pub fn status(installer: &ProjectInstaller, raw_slug: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };
    match installer.status(&slug) {
        Ok(status) => Response::Project(report(&slug, &status)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::ProjectApply`
pub fn apply(installer: &ProjectInstaller, raw_slug: &str, project: AppProject) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };
    if let Err(err) = project.validate() {
        return Response::Error(RpcError::from_validation(&err));
    }
    match installer.apply(&slug, &project) {
        Ok(status) => Response::Project(report(&slug, &status)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::ProjectRemove`
pub fn remove(installer: &ProjectInstaller, raw_slug: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };
    match installer
        .remove(&slug)
        .and_then(|_| installer.status(&slug))
    {
        Ok(status) => Response::Project(report(&slug, &status)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::ProjectAction`
pub fn act(installer: &ProjectInstaller, raw_slug: &str, verb: ServiceAction) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };
    let Some(action) = action_of(verb) else {
        return Response::Error(RpcError::new(
            "validation",
            "a project can be started, stopped or restarted, not reloaded",
        ));
    };
    match installer.act(&slug, action) {
        Ok(status) => Response::Project(report(&slug, &status)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::ProjectLogs`
pub fn logs(installer: &ProjectInstaller, raw_slug: &str, lines: u32) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };
    match installer.logs(&slug, lines) {
        Ok(lines) => Response::ProjectLogs { lines },
        Err(err) => Response::Error(error(&err)),
    }
}
