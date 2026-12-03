//! `Request::UpdateStatus` / `Request::UpdateStart` / `Request::UpdateRefresh`:
//! apt for the panel package and for the container engine.
//!
//! The upgrade itself does not run in this process: `panel_system::update`
//! hands it to `systemd-run`, because a panel upgrade restarts `paneld`. This
//! module only maps the report and refuses a target it does not know.

use panel_ipc::{Response, RpcError, UpdateJobReport, UpdatePackageReport, UpdateReport};
use panel_system::{UpdateTarget, Updater};

fn convert(report: &panel_system::UpdateReport) -> UpdateReport {
    UpdateReport {
        available: report.available,
        note: report.note.clone(),
        packages: report
            .packages
            .iter()
            .map(|package| UpdatePackageReport {
                id: package.target.id().to_string(),
                label: package.target.label().to_string(),
                package: package.package.clone(),
                installed: package.installed.clone(),
                candidate: package.candidate.clone(),
                service: package.service.clone(),
            })
            .collect(),
        jobs: report
            .jobs
            .iter()
            .map(|job| UpdateJobReport {
                id: match job.target {
                    Some(target) => UpdateTarget::id(target).to_string(),
                    // The `apt-get update` unit belongs to no target.
                    None => "index".to_string(),
                },
                unit: job.unit.clone(),
                active_state: job.active_state.clone(),
                log: job.log.clone(),
            })
            .collect(),
    }
}

fn failure(err: &panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(err), err.to_string()))
}

/// `Request::UpdateStatus`
pub fn status(updater: &Updater) -> Response {
    Response::Update(convert(&updater.report()))
}

/// `Request::UpdateStart`
pub fn start(updater: &Updater, target: &str) -> Response {
    let Some(target) = UpdateTarget::parse(target.trim()) else {
        return Response::Error(RpcError::new(
            "validation",
            "Unbekanntes Ziel — erlaubt sind `panel` und `docker`.",
        ));
    };

    match updater.start(target) {
        Ok(report) => {
            tracing::info!(target = target.id(), "package update started");
            Response::Update(convert(&report))
        }
        Err(err) => failure(&err),
    }
}

/// `Request::UpdateRefresh` — `apt-get update` and nothing else.
///
/// No argument reaches apt: the daemon builds the whole command from its own
/// constants, so a client can only ask for "refresh the index", never for a
/// repository, an option or a package.
pub fn refresh(updater: &Updater) -> Response {
    match updater.refresh() {
        Ok(report) => {
            tracing::info!("package index refresh started");
            Response::Update(convert(&report))
        }
        Err(err) => failure(&err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_system::update::{Runner, Tool};
    use panel_system::SystemError;
    use std::sync::{Arc, Mutex};

    const PANEL: &str = "kodimans-panel:\n  Installed: 0.2.2\n  Candidate: 0.2.3\n";
    const DOCKER: &str = "docker.io:\n  Installed: (none)\n  Candidate: 24.0\n";

    type Calls = Arc<Mutex<Vec<(Tool, Vec<String>)>>>;

    #[derive(Clone)]
    struct FakeRunner {
        calls: Calls,
        policy: Vec<(&'static str, &'static str)>,
        show: Vec<(&'static str, &'static str)>,
    }

    impl FakeRunner {
        fn new() -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                policy: Vec::new(),
                show: Vec::new(),
            }
        }

        fn policy(mut self, package: &'static str, body: &'static str) -> Self {
            self.policy.push((package, body));
            self
        }

        fn unit(mut self, unit: &'static str, state: &'static str) -> Self {
            self.show.push((unit, state));
            self
        }
    }

    impl Runner for FakeRunner {
        fn run(&self, tool: Tool, args: &[&str]) -> Result<String, SystemError> {
            self.calls
                .lock()
                .unwrap()
                .push((tool, args.iter().map(|arg| arg.to_string()).collect()));

            match tool {
                Tool::AptCache => {
                    let package = args.get(1).copied().unwrap_or_default();
                    Ok(self
                        .policy
                        .iter()
                        .find(|(name, _)| *name == package)
                        .map(|(_, body)| (*body).to_string())
                        .unwrap_or_default())
                }
                Tool::Systemctl => {
                    let unit = args.last().copied().unwrap_or_default();
                    let state = self
                        .show
                        .iter()
                        .find(|(name, _)| *name == unit)
                        .map(|(_, state)| *state)
                        .unwrap_or("inactive");
                    Ok(format!("{state}\n"))
                }
                _ => Ok(String::new()),
            }
        }

        fn available(&self) -> bool {
            true
        }
    }

    fn updater(runner: FakeRunner) -> Updater {
        Updater::new(Box::new(runner))
    }

    #[test]
    fn the_status_becomes_a_report_with_both_targets() {
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL)
            .policy("docker.io", DOCKER)
            .unit("docker", "active");

        let Response::Update(report) = status(&updater(runner)) else {
            panic!("expected an update report");
        };

        assert!(report.available);
        assert_eq!(report.packages.len(), 2);
        assert_eq!(report.package("panel").unwrap().label, "Panel");
        assert!(report.package("panel").unwrap().upgradable());
        assert_eq!(
            report.package("docker").unwrap().status_text(),
            "nicht installiert"
        );
        assert!(report.package("docker").unwrap().service_running());
        assert_eq!(report.job("panel").unwrap().unit, "kodimans-update-panel");
        // The index run belongs to no target and carries its own id.
        assert_eq!(report.jobs.len(), 3, "Index plus zwei Ziele");
        assert_eq!(report.job("index").unwrap().unit, "kodimans-update-index");
    }

    #[test]
    fn a_refresh_starts_the_index_unit_and_reports_it() {
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL)
            .policy("docker.io", DOCKER);
        let calls = runner.calls.clone();

        let Response::Update(report) = refresh(&updater(runner)) else {
            panic!("expected an update report");
        };

        let args = calls
            .lock()
            .unwrap()
            .iter()
            .find(|(tool, _)| *tool == Tool::SystemdRun)
            .map(|(_, args)| args.clone())
            .expect("systemd-run was never called");
        assert!(
            args.contains(&"kodimans-update-index".to_string()),
            "{args:?}"
        );
        assert_eq!(args.last().unwrap(), "update", "{args:?}");
        assert!(!args.contains(&"install".to_string()), "{args:?}");

        let job = report.job("index").expect("der Index steht im Bericht");
        assert_eq!(job.unit, "kodimans-update-index");
        assert_eq!(job.active_state, "activating", "die Seite zeigt den Lauf");
    }

    #[test]
    fn start_refuses_an_unknown_target_without_touching_apt() {
        let runner = FakeRunner::new();
        let calls = runner.calls.clone();

        let Response::Error(err) = start(&updater(runner), "nginx") else {
            panic!("expected an error");
        };

        assert_eq!(err.code, "validation");
        assert!(err.message.contains("panel"), "{}", err.message);
        assert!(calls.lock().unwrap().is_empty());
    }

    #[test]
    fn start_hands_the_job_to_systemd_run() {
        let runner = FakeRunner::new().policy("kodimans-panel", PANEL);
        let calls = runner.calls.clone();

        let Response::Update(_) = start(&updater(runner), "panel") else {
            panic!("expected an update report");
        };

        let calls = calls.lock().unwrap();
        let (_, args) = calls
            .iter()
            .find(|(tool, _)| *tool == Tool::SystemdRun)
            .expect("systemd-run was never called");
        assert!(args.contains(&"--only-upgrade".to_string()), "{args:?}");
        assert_eq!(args.last().unwrap(), "kodimans-panel");
    }

    #[test]
    fn a_target_without_a_repository_is_rejected_with_the_daemons_code() {
        // Neither docker-ce nor docker.io: apt knows nothing about docker.
        let runner = FakeRunner::new().policy("kodimans-panel", PANEL);

        let Response::Error(err) = start(&updater(runner), "docker") else {
            panic!("expected an error");
        };

        assert_eq!(err.code, "validation");
        assert!(err.message.contains("Docker"), "{}", err.message);
    }
}
