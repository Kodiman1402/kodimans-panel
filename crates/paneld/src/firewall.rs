//! `Request::Firewall*`: the host firewall (`ufw`).
//!
//! The daemon is the only process that may call `ufw`, and it re-validates
//! every field: `action`, `proto` and `from` are parsed into the typed rule
//! model of `panel_system::firewall`, so a crafted IPC client cannot smuggle
//! extra arguments into the command line.
//!
//! Every mutation answers with the complete, freshly read report. The page
//! therefore shows the truth after an action, including rules the daemon added
//! implicitly (IPv6 counterparts) and rules it does not manage at all.

use panel_ipc::{FirewallReport, FirewallRuleReport, FirewallUnmanagedReport, Response, RpcError};
use panel_system::firewall::{self, Runner};

fn failure(err: &panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(err), err.to_string()))
}

/// Convert the live `ufw` state into the wire format.
fn report(runner: &dyn Runner, ssh_port: u16) -> Result<FirewallReport, Box<Response>> {
    let status = firewall::read(runner).map_err(|err| Box::new(failure(&err)))?;

    Ok(FirewallReport {
        available: status.available,
        enabled: status.enabled,
        default_incoming: status.default_incoming,
        default_outgoing: status.default_outgoing,
        ssh_port,
        rules: status
            .rules
            .into_iter()
            .map(|rule| FirewallRuleReport {
                action: rule.action.as_str().to_string(),
                port: rule.port,
                proto: rule.proto.as_str().to_string(),
                from: rule.from,
                ipv6: rule.ipv6,
            })
            .collect(),
        unmanaged: status
            .unmanaged
            .into_iter()
            .map(|rule| FirewallUnmanagedReport {
                target: rule.target,
                action: rule.action,
                from: rule.from,
            })
            .collect(),
    })
}

/// Read the firewall without changing anything.
pub fn status(runner: &dyn Runner, ssh_port: u16) -> Response {
    match report(runner, ssh_port) {
        Ok(report) => Response::Firewall(report),
        Err(response) => *response,
    }
}

/// Add one rule and answer with the new state.
pub fn add(
    runner: &dyn Runner,
    ssh_port: u16,
    action: &str,
    port: Option<u16>,
    proto: &str,
    from: Option<&str>,
) -> Response {
    let rule = match firewall::Rule::parse(action, port, proto, from) {
        Ok(rule) => rule,
        Err(err) => return failure(&err),
    };

    if let Err(err) = firewall::add(runner, &rule) {
        return failure(&err);
    }
    tracing::info!(
        rule = %rule.target(),
        from = rule.from.as_deref().unwrap_or("anywhere"),
        "firewall rule added"
    );

    status(runner, ssh_port)
}

/// Remove one rule and answer with the new state.
pub fn remove(
    runner: &dyn Runner,
    ssh_port: u16,
    action: &str,
    port: Option<u16>,
    proto: &str,
    from: Option<&str>,
) -> Response {
    let rule = match firewall::Rule::parse(action, port, proto, from) {
        Ok(rule) => rule,
        Err(err) => return failure(&err),
    };

    if let Err(err) = firewall::remove(runner, &rule, ssh_port) {
        return failure(&err);
    }
    tracing::info!(
        rule = %rule.target(),
        from = rule.from.as_deref().unwrap_or("anywhere"),
        "firewall rule removed"
    );

    status(runner, ssh_port)
}

/// Activate or deactivate the firewall and answer with the new state.
pub fn toggle(runner: &dyn Runner, ssh_port: u16, enabled: bool) -> Response {
    if let Err(err) = firewall::set_enabled(runner, enabled, ssh_port) {
        return failure(&err);
    }
    tracing::info!(enabled, ssh_port, "firewall toggled");

    status(runner, ssh_port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_system::firewall::{Action, Proto, Rule};
    use std::sync::Mutex;

    /// Answers with a canned `ufw status verbose` and records the commands.
    struct Fake {
        installed: bool,
        output: String,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl Fake {
        fn new(output: &str) -> Self {
            Self {
                installed: true,
                output: output.to_string(),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn missing() -> Self {
            Self {
                installed: false,
                output: String::new(),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for Fake {
        fn run(&self, args: &[&str]) -> panel_system::Result<String> {
            self.calls
                .lock()
                .unwrap()
                .push(args.iter().map(|arg| arg.to_string()).collect());
            Ok(self.output.clone())
        }

        fn available(&self) -> bool {
            self.installed
        }
    }

    const OPEN_SSH: &str = "\
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
Apache Full                ALLOW IN    Anywhere
";

    fn report_of(response: Response) -> FirewallReport {
        match response {
            Response::Firewall(report) => report,
            other => panic!("expected a firewall report, got {other:?}"),
        }
    }

    #[test]
    fn status_reports_rules_and_unmanaged_entries() {
        let fake = Fake::new(OPEN_SSH);
        let report = report_of(status(&fake, 22));

        assert!(report.available);
        assert!(report.enabled);
        assert_eq!(report.default_incoming, "deny");
        assert_eq!(report.ssh_port, 22);
        assert_eq!(report.rules.len(), 1);
        assert_eq!(report.rules[0].action, "allow");
        assert_eq!(report.rules[0].proto, "tcp");
        assert!(report.rules[0].ipv6);
        assert_eq!(report.unmanaged.len(), 1);
        assert_eq!(report.unmanaged[0].target, "Apache Full");
    }

    #[test]
    fn a_host_without_ufw_reports_available_false() {
        let fake = Fake::missing();
        let report = report_of(status(&fake, 22));

        assert!(!report.available);
        assert!(!report.enabled);
        assert!(report.rules.is_empty());
    }

    #[test]
    fn add_validates_before_it_calls_ufw() {
        let fake = Fake::new(OPEN_SSH);

        let Response::Error(error) = add(&fake, 22, "permit", Some(443), "tcp", None) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(fake.calls().is_empty(), "ufw must not have been called");
    }

    #[test]
    fn add_sends_the_rule_and_answers_with_the_new_state() {
        let fake = Fake::new(OPEN_SSH);

        let report = report_of(add(
            &fake,
            22,
            "allow",
            Some(443),
            "tcp",
            Some("203.0.113.0/24"),
        ));
        assert!(report.available);
        assert_eq!(
            fake.calls()[0],
            vec![
                "allow",
                "from",
                "203.0.113.0/24",
                "to",
                "any",
                "port",
                "443",
                "proto",
                "tcp"
            ]
        );
    }

    #[test]
    fn add_rejects_a_bad_source() {
        let fake = Fake::new(OPEN_SSH);

        let Response::Error(error) = add(&fake, 22, "allow", Some(443), "tcp", Some("Anywhere"))
        else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn remove_refuses_a_rule_that_is_not_there() {
        let fake = Fake::new(OPEN_SSH);

        let Response::Error(error) = remove(&fake, 22, "allow", Some(443), "tcp", None) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert_eq!(fake.calls().len(), 1, "only the status was read");
    }

    #[test]
    fn toggle_refuses_to_lock_ssh_out() {
        let fake = Fake::new(
            "\
Status: inactive
Default: deny (incoming), allow (outgoing), disabled (routed)
",
        );

        let Response::Error(error) = toggle(&fake, 22, true) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(error.message.contains("22"), "{}", error.message);
        assert!(fake.calls().iter().all(|call| call[0] != "--force"));
    }

    #[test]
    fn the_configured_ssh_port_is_part_of_the_report() {
        let fake = Fake::new(OPEN_SSH);
        let report = report_of(status(&fake, 2222));

        assert_eq!(report.ssh_port, 2222);
    }

    #[test]
    fn rules_are_typed_before_the_command_is_built() {
        // The guard against argument injection lives in `Rule::parse`: a
        // source with a space never reaches the command line.
        let fake = Fake::new(OPEN_SSH);

        let Response::Error(error) = add(
            &fake,
            22,
            "allow",
            Some(443),
            "tcp",
            Some("203.0.113.7 && rm -rf /"),
        ) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(fake.calls().is_empty());

        let rule = Rule::new(Action::Allow, Some(22), Proto::Tcp, None).unwrap();
        assert!(rule.allows_ssh(22));
    }
}
