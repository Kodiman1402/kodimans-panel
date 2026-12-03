//! `Request::Jail*`: fail2ban jails, bans and the on/off switch.
//!
//! The daemon is the only process that may call `fail2ban-client`. The web
//! layer names a jail and an address; both are typed and checked again here
//! (`panel_system::fail2ban`), so a crafted IPC client cannot reach the command
//! line with anything else.
//!
//! Every mutation answers with the complete, freshly read report. A page
//! therefore never shows a ban that did not happen, and an address that was not
//! banned is not reported as a failure — the state is what the operator asked
//! for.

use panel_ipc::{JailReport, JailStatusReport, Response, RpcError};
use panel_system::fail2ban::{self, Runner};

fn failure(err: &panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(err), err.to_string()))
}

/// Convert the module's report into the wire format.
fn report(runner: &dyn Runner, etc: &std::path::Path) -> Result<JailReport, Box<Response>> {
    let report = fail2ban::report(runner, etc);

    Ok(JailReport {
        available: report.available,
        note: report.note,
        jails: report
            .jails
            .into_iter()
            .map(|jail| JailStatusReport {
                name: jail.name,
                on: jail.running,
                configured: jail.configured,
                currently_failed: jail.currently_failed,
                total_failed: jail.total_failed,
                currently_banned: jail.currently_banned,
                total_banned: jail.total_banned,
                banned_ips: jail.banned_ips,
                banned_truncated: jail.banned_truncated,
                note: jail.note,
            })
            .collect(),
    })
}

/// Read the jails without changing anything.
pub fn status(runner: &dyn Runner, etc: &std::path::Path) -> Response {
    match report(runner, etc) {
        Ok(report) => Response::Jails(report),
        Err(response) => *response,
    }
}

/// Ban one address and answer with the new state.
pub fn ban(runner: &dyn Runner, etc: &std::path::Path, jail: &str, ip: &str) -> Response {
    match fail2ban::ban(runner, etc, jail, ip) {
        Ok(_) => {
            tracing::info!(jail, ip, "fail2ban: address banned");
            status(runner, etc)
        }
        Err(err) => failure(&err),
    }
}

/// Lift one ban and answer with the new state.
pub fn unban(runner: &dyn Runner, etc: &std::path::Path, jail: &str, ip: &str) -> Response {
    match fail2ban::unban(runner, etc, jail, ip) {
        Ok(_) => {
            tracing::info!(jail, ip, "fail2ban: ban lifted");
            status(runner, etc)
        }
        Err(err) => failure(&err),
    }
}

/// Start or stop one jail and answer with the new state.
pub fn toggle(runner: &dyn Runner, etc: &std::path::Path, jail: &str, enabled: bool) -> Response {
    match fail2ban::toggle(runner, etc, jail, enabled) {
        Ok(_) => {
            tracing::info!(jail, enabled, "fail2ban: jail toggled");
            status(runner, etc)
        }
        Err(err) => failure(&err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Answers with canned `fail2ban-client` output and records every call.
    struct Fake {
        installed: bool,
        answers: Vec<(String, String)>,
        calls: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(answers: &[(&str, &str)]) -> Self {
            Self {
                installed: true,
                answers: answers
                    .iter()
                    .map(|(args, out)| (args.to_string(), out.to_string()))
                    .collect(),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn missing() -> Self {
            Self {
                installed: false,
                answers: Vec::new(),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for Fake {
        fn run(&self, args: &[&str]) -> panel_system::Result<String> {
            let line = args.join(" ");
            self.calls.lock().unwrap().push(line.clone());
            match self.answers.iter().find(|(pattern, _)| *pattern == line) {
                Some((_, out)) => Ok(out.clone()),
                None => Err(panel_system::SystemError::Command {
                    cmd: format!("fail2ban-client {line}"),
                    stderr: "ERROR: jail not found".to_string(),
                }),
            }
        }

        fn available(&self) -> bool {
            self.installed
        }
    }

    const STATUS: &str = "Status\n`- Jail list:\tsshd\n";

    const SSHD: &str = "\
`- Actions
   |- Currently banned:\t1
   |- Total banned:\t2
   `- Banned IP list:\t203.0.113.7
";

    fn report_of(response: Response) -> JailReport {
        match response {
            Response::Jails(report) => report,
            other => panic!("expected a jail report, got {other:?}"),
        }
    }

    fn etc() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("jail.local"), "[sshd]\nenabled = true\n").unwrap();
        dir
    }

    #[test]
    fn status_maps_the_module_report_into_the_wire_format() {
        let fake = Fake::new(&[("status", STATUS), ("status sshd", SSHD)]);
        let dir = etc();

        let report = report_of(status(&fake, dir.path()));

        assert!(report.available);
        assert!(report.note.is_none());
        assert_eq!(report.jails.len(), 1);
        let jail = &report.jails[0];
        assert_eq!(jail.name, "sshd");
        assert!(jail.on && jail.configured);
        assert_eq!(jail.currently_banned, 1);
        assert_eq!(jail.total_banned, 2);
        assert_eq!(jail.banned_ips, vec!["203.0.113.7"]);
        assert!(!jail.banned_truncated);
    }

    #[test]
    fn a_host_without_fail2ban_reports_available_false() {
        let report = report_of(status(
            &Fake::missing(),
            std::path::Path::new("/etc/fail2ban"),
        ));

        assert!(!report.available);
        assert!(report.jails.is_empty());
        assert!(report.note.unwrap().contains("fail2ban-client"));
    }

    #[test]
    fn ban_validates_before_the_client_runs() {
        let fake = Fake::new(&[("status", STATUS), ("status sshd", SSHD)]);
        let dir = etc();

        let Response::Error(error) = ban(&fake, dir.path(), "sshd", "203.0.113.0/24") else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(
            fake.calls().iter().all(|call| !call.starts_with("set ")),
            "the client must not have banned anything"
        );
    }

    #[test]
    fn ban_and_unban_answer_with_the_new_state() {
        let fake = Fake::new(&[
            ("status", STATUS),
            ("status sshd", SSHD),
            ("set sshd banip 203.0.113.9", ""),
            ("set sshd unbanip 203.0.113.9", ""),
        ]);
        let dir = etc();

        let report = report_of(ban(&fake, dir.path(), "sshd", "203.0.113.9"));
        assert_eq!(
            report.jails[0].currently_banned, 1,
            "the counters are re-read"
        );

        let calls = fake.calls();
        assert!(calls
            .iter()
            .any(|call| call == "set sshd banip 203.0.113.9"));
        assert!(calls.iter().any(|call| call == "status sshd"));

        let _ = report_of(unban(&fake, dir.path(), "sshd", "203.0.113.9"));
        let calls = fake.calls();
        assert!(calls
            .iter()
            .any(|call| call == "set sshd unbanip 203.0.113.9"));
    }

    #[test]
    fn toggle_answers_with_the_new_state() {
        let fake = Fake::new(&[("status", STATUS), ("status sshd", SSHD), ("stop sshd", "")]);
        let dir = etc();

        let report = report_of(toggle(&fake, dir.path(), "sshd", false));
        assert!(report.available);
        assert!(fake.calls().iter().any(|call| call == "stop sshd"));
    }
}
