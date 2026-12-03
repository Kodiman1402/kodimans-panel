//! `Request::DockerDaemon*`: `/etc/docker/daemon.json`.
//!
//! The file is merged, the daemon restarted and — if it does not answer —
//! rolled back inside `panel_system::dockerdaemon`. This layer only maps the
//! report onto the wire and turns the validation error into one sentence.

use panel_ipc::{DockerDaemonReport, Response, RpcError};
use panel_system::dockerdaemon::{self, CommandRunner, Runner};

/// Where docker reads its daemon configuration. `dockerd` can be started with
/// another `--config-file`; then the operator edits that file by hand, and this
/// page says so instead of guessing.
pub const DIR: &str = "/etc/docker";

fn failure(err: &panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(err), err.to_string()))
}

/// The report for a given settings state.
fn report(settings: dockerdaemon::Settings, changed: Vec<String>) -> DockerDaemonReport {
    DockerDaemonReport {
        path: settings.path.display().to_string(),
        configured: settings.configured,
        registry_mirrors: settings.registry_mirrors,
        log_driver: settings.log_driver,
        log_max_size: settings.log_max_size,
        log_max_file: settings.log_max_file,
        cgroup_driver: settings.cgroup_driver,
        iptables: settings.iptables,
        ipv6: settings.ipv6,
        other_keys: settings.other_keys,
        other_log_opts: settings.other_log_opts,
        changed,
    }
}

/// Read the file without touching anything.
pub fn settings() -> Response {
    match dockerdaemon::read(std::path::Path::new(DIR)) {
        Ok(settings) => Response::DockerDaemon(report(settings, Vec::new())),
        Err(err) => failure(&err),
    }
}

/// Validate the form, merge the file, restart the daemon, roll back on failure.
#[allow(clippy::too_many_arguments)]
pub fn save(
    config: &panel_system::Config,
    mirrors: &str,
    log_driver: &str,
    log_max_size: &str,
    log_max_file: &str,
    cgroup_driver: &str,
    iptables: Option<bool>,
    ipv6: Option<bool>,
) -> Response {
    let draft = match dockerdaemon::parse_form(
        mirrors,
        log_driver,
        log_max_size,
        log_max_file,
        cgroup_driver,
        iptables,
        ipv6,
    ) {
        Ok(draft) => draft,
        Err(err) => return failure(&err),
    };

    let runner = CommandRunner::new(config.docker_bin.clone());
    let dir = std::path::Path::new(DIR);
    let applied = match dockerdaemon::apply(&runner as &dyn Runner, dir, &draft) {
        Ok(applied) => applied,
        Err(err) => return failure(&err),
    };

    if !applied.changed.is_empty() {
        tracing::info!(changed = ?applied.changed, "docker daemon settings written");
    }
    match dockerdaemon::read(dir) {
        Ok(settings) => Response::DockerDaemon(report(settings, applied.changed)),
        Err(err) => failure(&err),
    }
}
