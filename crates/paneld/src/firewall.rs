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

use panel_ipc::{
    FirewallForwardReport, FirewallReport, FirewallRuleReport, FirewallUnmanagedReport, Response,
    RpcError,
};
use panel_system::firewall::{self, Runner};
use panel_system::ufwfiles::{self, Forward, Host, Paths, State};

fn failure(err: &panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(err), err.to_string()))
}

/// Der verwaltete Teil von `before.rules` als Antwortteil.
///
/// Fehlt die Datei, ist das kein Fehler: `available` bleibt dann, was `ufw`
/// sagt, und `before_rules: false` sagt der Seite, dass sie weder den
/// Ping-Schalter noch eine Weiterleitung anbieten darf.
fn managed(host: &dyn Host, paths: &Paths) -> Result<Option<State>, Box<Response>> {
    ufwfiles::read_state(host, paths).map_err(|err| Box::new(failure(&err)))
}

/// Convert the live `ufw` state into the wire format.
fn report(
    runner: &dyn Runner,
    host: &dyn Host,
    paths: &Paths,
    ssh_port: u16,
) -> Result<FirewallReport, Box<Response>> {
    let status = firewall::read(runner).map_err(|err| Box::new(failure(&err)))?;
    let managed = managed(host, paths)?;
    let (icmp_echo_request, forwards) = match &managed {
        Some(state) => (
            state.icmp.echo_request,
            state
                .forwards
                .iter()
                .map(|rule| FirewallForwardReport {
                    proto: rule.proto.as_str().to_string(),
                    port: rule.port,
                    to: rule.to.to_string(),
                    to_port: rule.to_port,
                    masquerade: rule.masquerade,
                    iface: rule.iface.clone(),
                })
                .collect(),
        ),
        None => (true, Vec::new()),
    };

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
        icmp_echo_request,
        before_rules: managed.is_some(),
        forwards,
    })
}

/// Read the firewall without changing anything.
pub fn status(runner: &dyn Runner, host: &dyn Host, paths: &Paths, ssh_port: u16) -> Response {
    match report(runner, host, paths, ssh_port) {
        Ok(report) => Response::Firewall(report),
        Err(response) => *response,
    }
}

/// Add one rule and answer with the new state.
#[allow(clippy::too_many_arguments)]
pub fn add(
    runner: &dyn Runner,
    host: &dyn Host,
    paths: &Paths,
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

    status(runner, host, paths, ssh_port)
}

/// Remove one rule and answer with the new state.
#[allow(clippy::too_many_arguments)]
pub fn remove(
    runner: &dyn Runner,
    host: &dyn Host,
    paths: &Paths,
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

    status(runner, host, paths, ssh_port)
}

/// Activate or deactivate the firewall and answer with the new state.
pub fn toggle(
    runner: &dyn Runner,
    host: &dyn Host,
    paths: &Paths,
    ssh_port: u16,
    enabled: bool,
) -> Response {
    if let Err(err) = firewall::set_enabled(runner, enabled, ssh_port) {
        return failure(&err);
    }
    tracing::info!(enabled, ssh_port, "firewall toggled");

    status(runner, host, paths, ssh_port)
}

/// Der Satz, den jeder Schreibversuch ohne `before.rules` bekommt.
const NO_BEFORE: &str = "`/etc/ufw/before.rules` fehlt auf diesem Server — ohne die Datei lässt \
                         sich weder der Ping-Schalter noch eine Weiterleitung schreiben. Ist \
                         `ufw` installiert?";

/// Liest den verwalteten Zustand, ändert ihn und schreibt ihn zurück.
///
/// Jede Änderung geht denselben Weg: lesen, prüfen, [`ufwfiles::apply`] (das
/// sichert, schreibt und lädt neu) und mit dem frischen Bericht antworten.
fn mutate(
    runner: &dyn Runner,
    host: &dyn Host,
    paths: &Paths,
    ssh_port: u16,
    change: impl FnOnce(State) -> panel_system::Result<State>,
) -> Response {
    let state = match ufwfiles::read_state(host, paths) {
        Ok(Some(state)) => state,
        Ok(None) => {
            return failure(&panel_system::SystemError::Invalid(NO_BEFORE.into()));
        }
        Err(err) => return failure(&err),
    };

    let next = match change(state) {
        Ok(next) => next,
        Err(err) => return failure(&err),
    };

    if let Err(err) = ufwfiles::apply(host, paths, &next) {
        return failure(&err);
    }

    status(runner, host, paths, ssh_port)
}

/// Ping von außen erlauben oder abschalten.
pub fn icmp(
    runner: &dyn Runner,
    host: &dyn Host,
    paths: &Paths,
    ssh_port: u16,
    echo_request: bool,
) -> Response {
    tracing::info!(echo_request, "firewall icmp policy changed");
    mutate(runner, host, paths, ssh_port, |state| {
        Ok(State {
            icmp: ufwfiles::Icmp { echo_request },
            ..state
        })
    })
}

/// Add one forwarding rule.
#[allow(clippy::too_many_arguments)]
pub fn forward_add(
    runner: &dyn Runner,
    host: &dyn Host,
    paths: &Paths,
    ssh_port: u16,
    proto: &str,
    port: u16,
    to: &str,
    to_port: u16,
    masquerade: bool,
    iface: Option<&str>,
) -> Response {
    let forward = match Forward::new(
        match firewall::Proto::parse(proto) {
            Ok(proto) => proto,
            Err(err) => return failure(&err),
        },
        port,
        to,
        to_port,
        masquerade,
        iface,
    ) {
        Ok(forward) => forward,
        Err(err) => return failure(&err),
    };

    tracing::info!(
        rule = %forward.describe(),
        masquerade,
        "firewall forward added"
    );
    mutate(runner, host, paths, ssh_port, |state| {
        state.with_forward(forward)
    })
}

/// Remove one forwarding rule.
pub fn forward_remove(
    runner: &dyn Runner,
    host: &dyn Host,
    paths: &Paths,
    ssh_port: u16,
    proto: &str,
    port: u16,
    to_port: u16,
) -> Response {
    let proto = match firewall::Proto::parse(proto) {
        Ok(proto) => proto,
        Err(err) => return failure(&err),
    };

    let removed = mutate(runner, host, paths, ssh_port, |state| {
        let forward = state.find_forward(port, proto, to_port)?.clone();
        Ok(state.without_forward(&forward))
    });
    if matches!(removed, panel_ipc::Response::Firewall(_)) {
        tracing::info!(
            port,
            proto = proto.as_str(),
            to_port,
            "firewall forward removed"
        );
    }
    removed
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

    /// Ein Host mit einer `before.rules` und einer `sysctl.conf` im Speicher.
    struct FakeFiles {
        files: Mutex<std::collections::HashMap<std::path::PathBuf, String>>,
    }

    impl FakeFiles {
        fn new() -> Self {
            let mut files = std::collections::HashMap::new();
            files.insert(
                paths().before,
                "# /etc/ufw/before.rules\n*filter\n# ok icmp codes for INPUT\nCOMMIT\n".to_string(),
            );
            files.insert(paths().sysctl, "net/ipv4/ip_forward=0\n".to_string());
            Self {
                files: Mutex::new(files),
            }
        }

        /// Ein Host ohne `ufw`-Dateien — der Dev-Sandkasten.
        fn empty() -> Self {
            Self {
                files: Mutex::new(std::collections::HashMap::new()),
            }
        }

        fn text(&self, path: &std::path::Path) -> String {
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .unwrap_or_default()
        }
    }

    impl panel_system::ufwfiles::Host for FakeFiles {
        fn read(&self, path: &std::path::Path) -> panel_system::Result<Option<String>> {
            Ok(self.files.lock().unwrap().get(path).cloned())
        }

        fn write(&self, path: &std::path::Path, text: &str) -> panel_system::Result<()> {
            self.files
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), text.to_string());
            Ok(())
        }

        fn reload(&self) -> panel_system::Result<()> {
            Ok(())
        }

        fn iptables(&self, _args: &[&str]) -> panel_system::Result<Option<String>> {
            // Kein `iptables` im Sandkasten: es gibt nichts zu räumen.
            Ok(None)
        }
    }

    fn paths() -> Paths {
        Paths::default()
    }

    /// Kurzform: der übliche Aufruf mit einem frischen Speicher-Host.
    fn status_of(fake: &Fake, port: u16) -> Response {
        let files = FakeFiles::new();
        status(fake, &files, &paths(), port)
    }

    #[test]
    fn status_reports_rules_and_unmanaged_entries() {
        let fake = Fake::new(OPEN_SSH);
        let report = report_of(status_of(&fake, 22));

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
        assert!(report.before_rules, "die Speicher-Datei ist da");
        assert!(report.icmp_echo_request);
        assert!(report.forwards.is_empty());
    }

    #[test]
    fn a_host_without_ufw_reports_available_false() {
        let fake = Fake::missing();
        let report = report_of(status_of(&fake, 22));

        assert!(!report.available);
        assert!(!report.enabled);
        assert!(report.rules.is_empty());
    }

    #[test]
    fn add_validates_before_it_calls_ufw() {
        let fake = Fake::new(OPEN_SSH);

        let Response::Error(error) = add(
            &fake,
            &FakeFiles::new(),
            &paths(),
            22,
            "permit",
            Some(443),
            "tcp",
            None,
        ) else {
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
            &FakeFiles::new(),
            &paths(),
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

        let Response::Error(error) = add(
            &fake,
            &FakeFiles::new(),
            &paths(),
            22,
            "allow",
            Some(443),
            "tcp",
            Some("Anywhere"),
        ) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn remove_refuses_a_rule_that_is_not_there() {
        let fake = Fake::new(OPEN_SSH);

        let Response::Error(error) = remove(
            &fake,
            &FakeFiles::new(),
            &paths(),
            22,
            "allow",
            Some(443),
            "tcp",
            None,
        ) else {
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

        let Response::Error(error) = toggle(&fake, &FakeFiles::new(), &paths(), 22, true) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(error.message.contains("22"), "{}", error.message);
        assert!(fake.calls().iter().all(|call| call[0] != "--force"));
    }

    #[test]
    fn the_configured_ssh_port_is_part_of_the_report() {
        let fake = Fake::new(OPEN_SSH);
        let report = report_of(status_of(&fake, 2222));

        assert_eq!(report.ssh_port, 2222);
    }

    #[test]
    fn rules_are_typed_before_the_command_is_built() {
        // The guard against argument injection lives in `Rule::parse`: a
        // source with a space never reaches the command line.
        let fake = Fake::new(OPEN_SSH);

        let Response::Error(error) = add(
            &fake,
            &FakeFiles::new(),
            &paths(),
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

    #[test]
    fn the_ping_switch_writes_the_managed_block() {
        let fake = Fake::new(OPEN_SSH);
        let files = FakeFiles::new();

        let report = report_of(icmp(&fake, &files, &paths(), 22, false));

        assert!(!report.icmp_echo_request);
        assert!(report.before_rules);
        let written = files.text(&paths().before);
        assert!(written.contains("--icmp-type echo-request -j DROP"));
        assert!(written.contains("--icmp-type time-exceeded -j ACCEPT"));
    }

    #[test]
    fn switching_the_ping_back_on_restores_the_file() {
        let fake = Fake::new(OPEN_SSH);
        let files = FakeFiles::new();
        let before = files.text(&paths().before);

        icmp(&fake, &files, &paths(), 22, false);
        let report = report_of(icmp(&fake, &files, &paths(), 22, true));

        assert!(report.icmp_echo_request);
        assert_eq!(files.text(&paths().before), before);
    }

    #[test]
    fn a_host_without_before_rules_refuses_the_ping_switch() {
        let fake = Fake::new(OPEN_SSH);
        let files = FakeFiles::empty();

        let Response::Error(error) = icmp(&fake, &files, &paths(), 22, false) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(error.message.contains("before.rules"), "{}", error.message);
    }

    #[test]
    fn a_forward_is_added_and_reported() {
        let fake = Fake::new(OPEN_SSH);
        let files = FakeFiles::new();

        let report = report_of(forward_add(
            &fake,
            &files,
            &paths(),
            22,
            "tcp",
            8080,
            "10.0.0.5",
            80,
            true,
            Some("eth0"),
        ));

        assert_eq!(report.forwards.len(), 1);
        assert_eq!(report.forwards[0].to, "10.0.0.5");
        assert_eq!(report.forwards[0].to_port, 80);
        assert!(report.forwards[0].masquerade);
        let written = files.text(&paths().before);
        assert!(written.contains("-j DNAT --to-destination 10.0.0.5:80"));
        assert!(written.contains("-j MASQUERADE"));
        assert!(files
            .text(&paths().sysctl)
            .contains("net/ipv4/ip_forward=1"));
    }

    #[test]
    fn the_cloud_metadata_address_never_becomes_a_forward() {
        let fake = Fake::new(OPEN_SSH);
        let files = FakeFiles::new();

        let Response::Error(error) = forward_add(
            &fake,
            &files,
            &paths(),
            22,
            "tcp",
            8080,
            "169.254.169.254",
            80,
            true,
            None,
        ) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(files.text(&paths().before).contains("ok icmp codes"));
        assert!(!files.text(&paths().before).contains("DNAT"));
    }

    #[test]
    fn removing_an_unknown_forward_is_an_error() {
        let fake = Fake::new(OPEN_SSH);
        let files = FakeFiles::new();

        let Response::Error(error) = forward_remove(&fake, &files, &paths(), 22, "tcp", 8080, 80)
        else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(error.message.contains("veraltet"), "{}", error.message);
    }

    #[test]
    fn a_forward_round_trips_through_add_and_remove() {
        let fake = Fake::new(OPEN_SSH);
        let files = FakeFiles::new();
        let before = files.text(&paths().before);

        forward_add(
            &fake,
            &files,
            &paths(),
            22,
            "udp",
            51820,
            "10.8.0.2",
            51820,
            false,
            None,
        );
        let report = report_of(forward_remove(
            &fake,
            &files,
            &paths(),
            22,
            "udp",
            51820,
            51820,
        ));

        assert!(report.forwards.is_empty());
        assert_eq!(
            files.text(&paths().before),
            before,
            "die Datei ist wieder leer"
        );
    }
}
