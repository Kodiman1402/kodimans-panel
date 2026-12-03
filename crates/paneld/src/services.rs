//! `Request::ServiceList` / `Request::ServiceAction`: the host's systemd units.
//!
//! The daemon asks systemd once for every unit it tracks and answers with the
//! states it got back. Every mutation answers with the *fresh* list, so a page
//! that acts on a unit immediately shows what systemd says afterwards — not
//! what the daemon hoped the action would do.
//!
//! `paneld` and `panel-web` are part of the report but not actionable: the
//! answer to `systemctl stop panel-web` would be written by the process that
//! just went away.

use std::path::Path;

use panel_ipc::{Response, RpcError, ServiceAction, ServiceListReport, ServiceUnitReport};
use panel_system::services::{self, Action, Runner};

fn failure(err: &panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(err), err.to_string()))
}

/// `nginx` for `nginx.service`; everything the catalog check takes.
fn alias(unit: &str) -> &str {
    unit.strip_suffix(".service").unwrap_or(unit)
}

fn action(action: ServiceAction) -> Action {
    match action {
        ServiceAction::Start => Action::Start,
        ServiceAction::Stop => Action::Stop,
        ServiceAction::Restart => Action::Restart,
        ServiceAction::Reload => Action::Reload,
    }
}

/// Read every unit of the catalog.
fn report(runner: &dyn Runner, php_etc: &Path) -> Result<ServiceListReport, Box<Response>> {
    let units = services::catalog(php_etc);
    let states = services::status(runner, &units).map_err(|err| Box::new(failure(&err)))?;

    Ok(ServiceListReport {
        units: states
            .into_iter()
            .map(|state| ServiceUnitReport {
                controllable: services::is_controllable(alias(&state.unit)),
                unit: state.unit,
                description: state.description,
                active_state: state.active_state,
                sub_state: state.sub_state,
                main_pid: state.main_pid,
                memory_bytes: state.memory_bytes,
                restarts: state.restarts,
                since: state.since,
            })
            .collect(),
    })
}

/// The units this host runs, in catalog order.
pub fn list(runner: &dyn Runner, php_etc: &Path) -> Response {
    match report(runner, php_etc) {
        Ok(report) => Response::Services(report),
        Err(response) => *response,
    }
}

/// Run one `systemctl` verb and answer with the state afterwards.
pub fn act(runner: &dyn Runner, php_etc: &Path, unit: &str, verb: ServiceAction) -> Response {
    if let Err(err) = services::act(runner, unit, action(verb)) {
        return failure(&err);
    }

    tracing::info!(unit, action = verb.as_str(), "acted on a systemd unit");
    list(runner, php_etc)
}
#[cfg(test)]
mod tests {
    use super::*;
    use panel_system::SystemError;
    use std::sync::Mutex;

    struct FakeRunner {
        calls: Mutex<Vec<Vec<String>>>,
        show: String,
        failure: Option<String>,
    }

    impl FakeRunner {
        fn new(show: &str) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                show: show.to_string(),
                failure: None,
            }
        }

        fn failing(message: &str) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                show: String::new(),
                failure: Some(message.to_string()),
            }
        }

        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for FakeRunner {
        fn run(&self, args: &[&str]) -> Result<String, SystemError> {
            self.calls
                .lock()
                .unwrap()
                .push(args.iter().map(|arg| arg.to_string()).collect());
            match &self.failure {
                Some(message) => Err(SystemError::Command {
                    cmd: "systemctl".into(),
                    stderr: message.clone(),
                }),
                None => Ok(self.show.clone()),
            }
        }

        fn available(&self) -> bool {
            true
        }
    }

    const SHOW: &str = "Id=nginx.service
Description=A high performance web server
LoadState=loaded
ActiveState=active
SubState=running
MainPID=812
MemoryCurrent=12345678
NRestarts=0
ExecMainStartTimestamp=Mon 2026-12-01 12:00:00 CET

Id=paneld.service
Description=Kodimans Server Panel daemon
LoadState=loaded
ActiveState=active
SubState=running
MainPID=800
MemoryCurrent=4096
NRestarts=0
ExecMainStartTimestamp=Mon 2026-12-01 11:59:00 CET
";

    /// An empty PHP tree: the catalog is the base units, which is all the fake
    /// `systemctl show` answers for anyway.
    fn php_etc() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn the_list_marks_the_panels_own_unit_as_not_controllable() {
        let dir = php_etc();
        let runner = FakeRunner::new(SHOW);

        let Response::Services(report) = list(&runner, dir.path()) else {
            panic!("expected a services report");
        };

        assert_eq!(report.units.len(), 2);
        let nginx = &report.units[0];
        assert_eq!(nginx.unit, "nginx.service");
        assert_eq!(nginx.short_name(), "nginx");
        assert!(nginx.running());
        assert!(nginx.controllable);
        assert_eq!(nginx.memory_bytes, Some(12_345_678));

        let paneld = &report.units[1];
        assert!(paneld.running());
        assert!(
            !paneld.controllable,
            "the panel must not offer to stop itself"
        );
    }

    #[test]
    fn an_action_answers_with_the_state_afterwards() {
        let dir = php_etc();
        let runner = FakeRunner::new(SHOW);

        let Response::Services(report) = act(&runner, dir.path(), "nginx", ServiceAction::Restart)
        else {
            panic!("expected a services report");
        };

        assert_eq!(report.units.len(), 2);
        let calls = runner.calls();
        assert_eq!(calls[0], vec!["restart".to_string(), "nginx".to_string()]);
        assert_eq!(calls[1][0], "show", "the answer is a fresh read");
    }

    #[test]
    fn an_action_on_the_panel_is_refused_without_calling_systemd() {
        let dir = php_etc();
        let runner = FakeRunner::new(SHOW);

        let Response::Error(err) = act(&runner, dir.path(), "paneld", ServiceAction::Stop) else {
            panic!("expected an error");
        };

        assert_eq!(err.code, "validation");
        assert!(err.message.contains("SSH"), "{}", err.message);
        assert!(runner.calls().is_empty(), "nothing may be executed");
    }

    #[test]
    fn a_failing_systemctl_becomes_a_command_error() {
        let dir = php_etc();
        let failing = FakeRunner::failing("Job for nginx.service failed.");

        let Response::Error(err) = act(&failing, dir.path(), "nginx", ServiceAction::Start) else {
            panic!("expected an error");
        };
        assert_eq!(err.code, "command");
        assert!(
            err.message.contains("Job for nginx.service failed"),
            "{}",
            err.message
        );

        // A read of a broken host is an error as well, not an empty page.
        let broken = FakeRunner::failing("Failed to connect to bus");
        let Response::Error(err) = list(&broken, dir.path()) else {
            panic!("expected an error");
        };
        assert_eq!(err.code, "command");
    }
}
