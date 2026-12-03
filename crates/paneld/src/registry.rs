//! `Request::DockerRegistries*`: private container registries.
//!
//! `docker login` talks to the registry, not to the daemon — a host whose
//! daemon is stopped can still be logged in. The password is forwarded to
//! docker on stdin and is never written by the panel; the report carries only
//! server names and whether credentials exist.

use panel_ipc::{DockerRegistryEntryReport, DockerRegistryReport, Response, RpcError};
use panel_system::registry::{self, CommandRunner, Runner};

fn failure(err: &panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(err), err.to_string()))
}

/// The runner the daemon uses: `docker` from `panel.toml` or the `PATH`.
fn runner(config: &panel_system::Config) -> CommandRunner {
    CommandRunner::new(config.docker_bin.clone())
}

fn report() -> Result<DockerRegistryReport, Box<Response>> {
    let status = registry::read(&registry::config_dir()).map_err(|err| Box::new(failure(&err)))?;

    Ok(DockerRegistryReport {
        path: status.path.display().to_string(),
        configured: status.configured,
        entries: status
            .entries
            .into_iter()
            .map(|entry| DockerRegistryEntryReport {
                server: entry.server,
                has_credentials: entry.has_credentials,
            })
            .collect(),
        helper: status.helper,
    })
}

/// Read the registries docker is logged in to.
pub fn status() -> Response {
    match report() {
        Ok(report) => Response::DockerRegistries(report),
        Err(response) => *response,
    }
}

/// Log in to one registry and answer with the new list.
pub fn login(config: &panel_system::Config, server: &str, user: &str, password: &str) -> Response {
    let docker = runner(config);
    if let Err(err) = registry::login(&docker as &dyn Runner, server, user, password) {
        return failure(&err);
    }
    // The server, not the user's password: the log says who logged in where,
    // and that is everything an audit needs.
    tracing::info!(server = %server.trim(), user = %user.trim(), "docker login");
    status()
}

/// Forget one registry and answer with the new list.
pub fn logout(config: &panel_system::Config, server: &str) -> Response {
    let docker = runner(config);
    if let Err(err) = registry::logout(&docker as &dyn Runner, server) {
        return failure(&err);
    }
    tracing::info!(server = %server.trim(), "docker logout");
    status()
}
