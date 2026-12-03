//! Host firewall via `ufw`.
//!
//! The panel never edits `/etc/ufw/*`: rules are applied through `ufw` itself
//! and the page always renders what `ufw status verbose` reports, so a rule
//! added on the shell shows up in the UI as well.
//!
//! Two rules of the house shape this module:
//! * **Read is a state, not an error.** A host without `ufw` (a macOS sandbox,
//!   a container) answers `available: false` and the page explains it.
//! * **The UI cannot lock the operator out.** Activating the firewall is
//!   refused while no rule allows the SSH port, and the last rule that allows
//!   it cannot be removed while the firewall is active. Both checks look at the
//!   live `ufw` state, not at what the form claims — including the rules a
//!   disabled firewall stops printing in `ufw status` but still keeps, which
//!   [`added_allows_ssh`] reads back from `ufw show added`.
//!
//! Rules the panel cannot express — application profiles like `OpenSSH`,
//! port lists like `80,443/tcp`, forwarding rules — are reported separately as
//! "unmanaged": visible, but not editable through the panel.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Result, SystemError};

/// Port the SSH guard checks; configurable through `panel.toml`.
pub const DEFAULT_SSH_PORT: u16 = 22;

/// What a rule does with matching packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Deny,
    /// Allow, but log and throttle repeats (ufw's `limit`).
    Limit,
}

impl Action {
    /// Verb the panel sends to `ufw`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Deny => "deny",
            Action::Limit => "limit",
        }
    }

    /// German label for the table.
    pub fn label(&self) -> &'static str {
        match self {
            Action::Allow => "erlauben",
            Action::Deny => "sperren",
            Action::Limit => "begrenzen",
        }
    }

    /// Parse a value that came from a form or the IPC client.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Action::Allow),
            "deny" => Ok(Action::Deny),
            "limit" => Ok(Action::Limit),
            other => Err(SystemError::Invalid(format!(
                "Unbekannte Aktion `{other}` — erlaubt sind allow, deny und limit."
            ))),
        }
    }

    /// `ALLOW`, `DENY`, `LIMIT` as printed by `ufw status`.
    fn from_status(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ALLOW" => Some(Action::Allow),
            "DENY" => Some(Action::Deny),
            "LIMIT" => Some(Action::Limit),
            _ => None,
        }
    }
}

/// Transport protocol of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    /// Both; `ufw` writes this as a bare port number.
    Any,
}

impl Proto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Any => "any",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
            Proto::Any => "TCP+UDP",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Proto::Tcp),
            "udp" => Ok(Proto::Udp),
            "any" | "" => Ok(Proto::Any),
            other => Err(SystemError::Invalid(format!(
                "Unbekanntes Protokoll `{other}` — erlaubt sind tcp, udp und any."
            ))),
        }
    }

    fn from_status(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            "" => Some(Proto::Any),
            _ => None,
        }
    }
}

/// One rule the panel can create, show and delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub action: Action,
    /// `None` is "every port" — only allowed together with a source, which is
    /// how an address gets blocked everywhere at once (`ufw deny from <ip>`).
    pub port: Option<u16>,
    pub proto: Proto,
    /// `None` is "Anywhere"; otherwise a literal address or CIDR block.
    pub from: Option<String>,
    /// `true` when ufw also installed the IPv6 counterpart.
    pub ipv6: bool,
}

impl Rule {
    /// Validate and build a rule from untrusted parts.
    pub fn new(
        action: Action,
        port: Option<u16>,
        proto: Proto,
        from: Option<&str>,
    ) -> Result<Self> {
        if port == Some(0) {
            return Err(SystemError::Invalid(
                "Port 0 gibt es nicht — erlaubt sind 1 bis 65535. Leer heißt „alle Ports“, \
                 und das nur zusammen mit einer Quelle."
                    .into(),
            ));
        }
        let from = match from.map(str::trim).filter(|raw| !raw.is_empty()) {
            Some(raw) => Some(validate_source(raw)?),
            None => None,
        };

        if port.is_none() {
            // `ufw deny` without a port and without a source blocks the whole
            // host, `ufw allow` without both opens it — neither is a button the
            // page should offer.
            if from.is_none() {
                return Err(SystemError::Invalid(
                    "Eine Regel ohne Port braucht eine Quelle — ohne beides gilt sie für jede \
                     Adresse und jeden Port."
                        .into(),
                ));
            }
            if proto != Proto::Any {
                return Err(SystemError::Invalid(
                    "Eine Regel ohne Port gilt für TCP und UDP — bitte das Protokoll auf \
                     „TCP+UDP“ stellen."
                        .into(),
                ));
            }
        }

        Ok(Self {
            action,
            port,
            proto,
            from,
            ipv6: false,
        })
    }

    /// Parse the string fields of an IPC request.
    pub fn parse(action: &str, port: Option<u16>, proto: &str, from: Option<&str>) -> Result<Self> {
        Self::new(Action::parse(action)?, port, Proto::parse(proto)?, from)
    }

    /// `22/tcp`, `53`, `443/udp` or `alle Ports` — the way `ufw` prints the
    /// target, with the portless case spelled out for the operator.
    pub fn target(&self) -> String {
        match (self.port, self.proto) {
            (None, _) => "alle Ports".to_string(),
            (Some(port), Proto::Any) => port.to_string(),
            (Some(port), other) => format!("{port}/{}", other.as_str()),
        }
    }

    /// Whether this rule opens the SSH port for every source.
    pub fn allows_ssh(&self, ssh_port: u16) -> bool {
        self.port == Some(ssh_port)
            && self.from.is_none()
            && matches!(self.action, Action::Allow | Action::Limit)
    }

    /// The same rule without its IPv6 annotation, i.e. its identity.
    fn same_rule(&self, other: &Self) -> bool {
        self.action == other.action
            && self.port == other.port
            && self.proto == other.proto
            && self.from == other.from
    }
}

/// A rule the panel only displays (application profile, port list, forward).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmanagedRule {
    pub target: String,
    pub action: String,
    pub from: String,
}

/// Live view of the host firewall.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// `false` when `ufw` is not installed; every other field is then empty.
    pub available: bool,
    pub enabled: bool,
    pub default_incoming: String,
    pub default_outgoing: String,
    pub rules: Vec<Rule>,
    pub unmanaged: Vec<UnmanagedRule>,
}

impl Status {
    /// Whether any reported rule opens `ssh_port` for every source.
    pub fn ssh_allowed(&self, ssh_port: u16) -> bool {
        self.rules.iter().any(|rule| rule.allows_ssh(ssh_port))
    }
}

/// Runs one `ufw` command. The trait exists so that tests can simulate the
/// host without touching its packet filter.
pub trait Runner: Send + Sync {
    /// Execute `ufw <args>` and return stdout; non-zero exit is an error.
    fn run(&self, args: &[&str]) -> Result<String>;
    /// `false` when the binary cannot be executed at all (`ufw` not installed).
    fn available(&self) -> bool;
}

/// The real thing: `/usr/sbin/ufw` (or whatever `panel.toml` names).
#[derive(Debug, Clone)]
pub struct CommandRunner {
    bin: PathBuf,
}

impl CommandRunner {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }
}

impl Default for CommandRunner {
    fn default() -> Self {
        Self::new("ufw")
    }
}

impl Runner for CommandRunner {
    fn run(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(&self.bin)
            .args(args)
            // ufw itself is not interactive for these sub-commands, but an
            // inherited stdin would let it block on a prompt.
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    SystemError::Other(format!(
                        "`{}` ist nicht installiert oder nicht im PATH.",
                        self.bin.display()
                    ))
                } else {
                    SystemError::io(&self.bin, err)
                }
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if output.status.success() {
            return Ok(stdout);
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("{} {}", self.bin.display(), args.join(" ")),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        })
    }

    fn available(&self) -> bool {
        Command::new(&self.bin)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
}

/// Read the live state. A host without `ufw` is a state, not an error: the
/// daemon reports `available: false` and the page explains what to install.
pub fn read(runner: &dyn Runner) -> Result<Status> {
    if !runner.available() {
        return Ok(Status::default());
    }

    let output = runner.run(&["status", "verbose"])?;
    let mut status = parse_status(&output);
    status.available = true;
    Ok(status)
}

/// Add one rule. The daemon validates before this point; the runner still
/// turns a refusal of `ufw` into an error the UI can show.
pub fn add(runner: &dyn Runner, rule: &Rule) -> Result<()> {
    require_available(runner)?;
    runner.run(&as_args(&rule_command(rule)))?;
    Ok(())
}

/// Delete one rule the panel can express.
///
/// Two refusals protect the operator: a rule that is not there is an error
/// (a stale page must not look like a success), and the last rule that opens
/// SSH cannot be deleted while the firewall is active.
pub fn remove(runner: &dyn Runner, rule: &Rule, ssh_port: u16) -> Result<()> {
    require_available(runner)?;
    let status = read(runner)?;

    let Some(existing) = status.rules.iter().find(|entry| entry.same_rule(rule)) else {
        return Err(SystemError::Invalid(format!(
            "Die Regel für `{}` steht nicht in der Firewall — die Seite ist veraltet, bitte neu laden.",
            rule.target()
        )));
    };

    if status.enabled && existing.allows_ssh(ssh_port) {
        let remaining = status
            .rules
            .iter()
            .filter(|entry| !entry.same_rule(existing) && entry.allows_ssh(ssh_port))
            .count();
        if remaining == 0 {
            return Err(SystemError::Invalid(format!(
                "Die letzte Regel für SSH (Port {ssh_port}) lässt sich nicht entfernen, \
                 solange die Firewall aktiv ist — der Server wäre danach gesperrt. \
                 Erlaube zuerst SSH von einer anderen Quelle oder über einen anderen Port."
            )));
        }
    }

    let mut args = vec!["delete".to_string()];
    args.extend(rule_command(rule));
    runner.run(&as_args(&args))?;
    Ok(())
}

/// Does `ufw show added` list a rule that opens `ssh_port` for every source?
///
/// `ufw status` prints no rule table while the firewall is disabled, so a host
/// that was switched off from this page still keeps its allow rules in
/// `/etc/ufw/user.rules` — invisible to [`parse_status`]. `ufw show added`
/// prints the commands that created those rules (`ufw allow 22/tcp`), which is
/// why this parses arguments instead of a table.
///
/// Only rules without a source count: `ufw allow from 10.0.0.0/8 to any port
/// 22` does not keep the operator's own connection alive. Application profiles
/// (`ufw allow OpenSSH`) are not resolved either — the panel always writes port
/// rules, and guessing a profile's ports could enable the firewall over a
/// closed port.
pub fn added_allows_ssh(output: &str, ssh_port: u16) -> bool {
    let bare = ssh_port.to_string();
    let tcp = format!("{ssh_port}/tcp");

    output.lines().any(|line| {
        let Some(rest) = line.trim().strip_prefix("ufw ") else {
            return false;
        };
        let words: Vec<&str> = rest.split_whitespace().collect();
        if words.len() != 2 || !matches!(words[0], "allow" | "limit") {
            return false;
        }
        words[1] == tcp || words[1] == bare
    })
}

/// Activate or deactivate the firewall.
///
/// Activating is refused while no rule opens the SSH port: ufw would then drop
/// the connection this very request came over, and the operator could not undo
/// it from the panel. A disabled firewall prints no rules at all, so the check
/// falls back to `ufw show added` — and a failing call there counts as "no
/// rule", which refuses instead of guessing.
pub fn set_enabled(runner: &dyn Runner, enabled: bool, ssh_port: u16) -> Result<()> {
    let status = read(runner)?;
    if !status.available {
        return Err(SystemError::Other(
            "`ufw` ist nicht installiert — die Firewall lässt sich hier nicht schalten.".into(),
        ));
    }
    if status.enabled == enabled {
        return Ok(());
    }

    if enabled && !status.ssh_allowed(ssh_port) {
        // A disabled firewall has no rule table in `ufw status`, so its allow
        // rules are invisible even though ufw still holds them. Ask
        // `ufw show added` before refusing: without that, a firewall switched
        // off from this page could never be switched on again.
        let added = runner.run(&["show", "added"]).unwrap_or_default();
        if !added_allows_ssh(&added, ssh_port) {
            return Err(SystemError::Invalid(format!(
                "Die Firewall lässt sich nicht aktivieren, solange keine Regel SSH (Port {ssh_port}) \
                 erlaubt — die laufende Verbindung würde sofort abbrechen. \
                 Erlaube zuerst Port {ssh_port}/tcp."
            )));
        }
    }

    if enabled {
        runner.run(&["--force", "enable"])?;
    } else {
        runner.run(&["disable"])?;
    }
    Ok(())
}

fn require_available(runner: &dyn Runner) -> Result<()> {
    if runner.available() {
        Ok(())
    } else {
        Err(SystemError::Other(
            "`ufw` ist nicht installiert oder nicht ausführbar.".into(),
        ))
    }
}

/// `ufw` speaks `allow 22/tcp`, `allow from 203.0.113.0/24 to any port 22 proto
/// tcp` and — without a port — `deny from 203.0.113.7`.
fn rule_command(rule: &Rule) -> Vec<String> {
    let mut args = vec![rule.action.as_str().to_string()];
    match (&rule.from, rule.port) {
        (None, Some(_)) => args.push(rule.target()),
        (Some(source), Some(port)) => {
            args.push("from".to_string());
            args.push(source.clone());
            args.push("to".to_string());
            args.push("any".to_string());
            args.push("port".to_string());
            args.push(port.to_string());
            if matches!(rule.proto, Proto::Tcp | Proto::Udp) {
                args.push("proto".to_string());
                args.push(rule.proto.as_str().to_string());
            }
        }
        // Every port, for one source: `ufw` takes the bare source and applies
        // the action to TCP and UDP.
        (Some(source), None) => {
            args.push("from".to_string());
            args.push(source.clone());
        }
        // Refused in `Rule::new`; keep the function total anyway.
        (None, None) => unreachable!("a rule without port and source is rejected"),
    }
    args
}

fn as_args(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// A literal address or CIDR block; `ufw` would otherwise read `Anywhere` as a
/// host name, which fails much later and with a worse message.
fn validate_source(raw: &str) -> Result<String> {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SystemError::Invalid(format!(
            "Die Quelle `{raw}` darf keine Leerzeichen enthalten."
        )));
    }

    let (address, prefix) = match raw.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (raw, None),
    };

    let Ok(ip) = address.parse::<IpAddr>() else {
        return Err(SystemError::Invalid(format!(
            "Die Quelle `{raw}` ist keine IP-Adresse und kein Netz — Beispiele: \
             203.0.113.7 oder 203.0.113.0/24."
        )));
    };

    if let Some(prefix) = prefix {
        let limit = if ip.is_ipv4() { 32 } else { 128 };
        match prefix.parse::<u16>() {
            Ok(bits) if bits <= limit => {}
            _ => {
                return Err(SystemError::Invalid(format!(
                    "Das Netz `{raw}` hat eine ungültige Präfixlänge — für diese Adresse \
                     sind 0 bis {limit} erlaubt."
                )))
            }
        }
    }

    Ok(raw.to_string())
}

/// Parse `ufw status verbose`.
///
/// The table is column aligned with at least two spaces between columns, but
/// single words inside a column contain single spaces (`Apache Full`,
/// `Anywhere (v6)`) — so splitting on whitespace would be wrong.
pub fn parse_status(output: &str) -> Status {
    let mut status = Status::default();
    let mut in_table = false;

    for line in output.lines() {
        let line = line.trim_end();

        if let Some(rest) = line.strip_prefix("Status:") {
            status.enabled = rest.trim().eq_ignore_ascii_case("active");
            continue;
        }
        if let Some(rest) = line.strip_prefix("Default:") {
            let (incoming, outgoing) = parse_defaults(rest);
            status.default_incoming = incoming;
            status.default_outgoing = outgoing;
            continue;
        }
        if !in_table {
            in_table = line.starts_with("To") && line.contains("Action");
            continue;
        }
        if line.trim().is_empty() || line.starts_with("--") {
            continue;
        }

        let cols = columns(line);
        if cols.len() < 3 {
            continue;
        }

        let target_raw = strip_index(&cols[0]);
        let (target, target_v6) = match target_raw.strip_suffix(" (v6)") {
            Some(rest) => (rest, true),
            None => (target_raw, false),
        };
        let action_words: Vec<&str> = cols[1].split_whitespace().collect();
        let Some(action) = action_words
            .first()
            .and_then(|word| Action::from_status(word))
        else {
            status.unmanaged.push(UnmanagedRule {
                target: cols[0].clone(),
                action: cols[1].clone(),
                from: cols[2].clone(),
            });
            continue;
        };
        // `ALLOW FWD` is a forwarding rule; the panel does not manage those.
        if action_words
            .iter()
            .any(|word| word.eq_ignore_ascii_case("FWD"))
        {
            status.unmanaged.push(UnmanagedRule {
                target: cols[0].clone(),
                action: cols[1].clone(),
                from: cols[2].clone(),
            });
            continue;
        }

        let (from, from_v6) = if cols[2].starts_with("Anywhere") {
            (None, cols[2].contains("(v6)"))
        } else {
            (Some(cols[2].clone()), false)
        };

        let Some((port, proto)) = parse_target(target) else {
            status.unmanaged.push(UnmanagedRule {
                target: cols[0].clone(),
                action: cols[1].clone(),
                from: cols[2].clone(),
            });
            continue;
        };

        let rule = Rule {
            action,
            port,
            proto,
            from,
            ipv6: target_v6 || from_v6,
        };

        // ufw prints an IPv4 and an IPv6 copy; the panel shows one row.
        if rule.ipv6 {
            if let Some(existing) = status
                .rules
                .iter_mut()
                .find(|entry| !entry.ipv6 && entry.same_rule(&rule))
            {
                existing.ipv6 = true;
                continue;
            }
        }
        status.rules.push(rule);
    }

    status
}

/// `deny (incoming), allow (outgoing), disabled (routed)` → `("deny", "allow")`.
fn parse_defaults(rest: &str) -> (String, String) {
    let mut incoming = String::new();
    let mut outgoing = String::new();

    for part in rest.split(',') {
        let part = part.trim();
        if let Some(value) = part.strip_suffix("(incoming)") {
            incoming = value.trim().to_string();
        } else if let Some(value) = part.strip_suffix("(outgoing)") {
            outgoing = value.trim().to_string();
        }
    }

    (incoming, outgoing)
}

/// `22/tcp`, `53`, `443/udp`, `Anywhere` → `(Some(22), Tcp)`, `(Some(53), Any)`,
/// `(None, Any)`.
///
/// `Anywhere` in the target column is a portless rule (`ufw deny from <ip>`),
/// which the panel shows and can delete. Anything else (`80,443/tcp`,
/// `Apache Full`, `22:23/tcp`) is not a single port and therefore not
/// manageable through the panel.
fn parse_target(target: &str) -> Option<(Option<u16>, Proto)> {
    if target == "Anywhere" {
        return Some((None, Proto::Any));
    }
    let (port, proto) = match target.split_once('/') {
        Some((port, proto)) => (port, Proto::from_status(proto)?),
        None => (target, Proto::Any),
    };

    if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    (port > 0).then_some((Some(port), proto))
}

/// Split a table row on runs of two or more spaces.
fn columns(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut spaces = 0;

    for ch in line.chars() {
        if ch == ' ' {
            spaces += 1;
            continue;
        }
        if spaces >= 2 && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        } else if spaces == 1 && !current.is_empty() {
            current.push(' ');
        }
        current.push(ch);
        spaces = 0;
    }
    if !current.is_empty() {
        out.push(current);
    }

    out
}

/// `[ 3] 22/tcp` → `22/tcp` (defensive: the panel does not pass `--numbered`).
fn strip_index(target: &str) -> &str {
    let trimmed = target.trim_start();
    match trimmed.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((_, tail)) => tail.trim_start(),
            None => trimmed,
        },
        None => trimmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records every command and answers with a canned `ufw status verbose`.
    #[derive(Default)]
    struct FakeUfw {
        installed: bool,
        output: String,
        /// Answer for `ufw show added`; `None` repeats [`Self::output`].
        added: Option<String>,
        failure: Option<String>,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl FakeUfw {
        fn new(output: &str) -> Self {
            Self {
                installed: true,
                output: output.to_string(),
                added: None,
                failure: None,
                calls: Mutex::new(Vec::new()),
            }
        }

        /// A firewall whose `ufw status` says nothing about the rules but whose
        /// `ufw show added` still lists them — the state after `ufw disable`.
        fn with_added(output: &str, added: &str) -> Self {
            Self {
                added: Some(added.to_string()),
                ..Self::new(output)
            }
        }

        fn missing() -> Self {
            Self::default()
        }

        fn failing(message: &str) -> Self {
            Self {
                installed: true,
                failure: Some(message.to_string()),
                ..Self::default()
            }
        }

        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for FakeUfw {
        fn run(&self, args: &[&str]) -> Result<String> {
            self.calls
                .lock()
                .unwrap()
                .push(args.iter().map(|arg| arg.to_string()).collect());
            if let Some(message) = &self.failure {
                return Err(SystemError::Other(message.clone()));
            }
            match (args, &self.added) {
                (["show", "added"], Some(added)) => Ok(added.clone()),
                _ => Ok(self.output.clone()),
            }
        }

        fn available(&self) -> bool {
            self.installed
        }
    }

    const ACTIVE: &str = "\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
80/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
80/tcp (v6)                ALLOW IN    Anywhere (v6)
";

    #[test]
    fn parses_an_active_status_and_merges_the_ipv6_copies() {
        let status = parse_status(ACTIVE);

        assert!(status.enabled);
        assert_eq!(status.default_incoming, "deny");
        assert_eq!(status.default_outgoing, "allow");
        assert_eq!(
            status.rules,
            vec![
                Rule {
                    action: Action::Allow,
                    port: Some(22),
                    proto: Proto::Tcp,
                    from: None,
                    ipv6: true,
                },
                Rule {
                    action: Action::Allow,
                    port: Some(80),
                    proto: Proto::Tcp,
                    from: None,
                    ipv6: true,
                },
            ]
        );
        assert!(status.unmanaged.is_empty());
        assert!(status.ssh_allowed(22));
        assert!(!status.ssh_allowed(2222));
    }

    #[test]
    fn parses_sources_protocols_and_actions() {
        let status = parse_status(
            "\
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
3306                       LIMIT IN    203.0.113.0/24
443/udp                    ALLOW IN    Anywhere
53                         DENY IN     2001:db8::/32
",
        );

        assert_eq!(status.rules.len(), 3);
        assert_eq!(status.rules[0].action, Action::Limit);
        assert_eq!(status.rules[0].proto, Proto::Any);
        assert_eq!(status.rules[0].from.as_deref(), Some("203.0.113.0/24"));
        assert_eq!(status.rules[1].proto, Proto::Udp);
        assert_eq!(status.rules[2].action, Action::Deny);
        assert_eq!(status.rules[2].from.as_deref(), Some("2001:db8::/32"));
        // A source-restricted rule never opens SSH for everyone.
        assert!(!status.ssh_allowed(3306));
    }

    #[test]
    fn keeps_profiles_port_lists_and_forward_rules_as_unmanaged() {
        let status = parse_status(
            "\
Status: active

To                         Action      From
--                         ------      ----
Apache Full                ALLOW IN    Anywhere
80,443/tcp                 DENY IN     203.0.113.0/24
6000:6001/tcp              ALLOW IN    Anywhere
22/tcp                     ALLOW FWD   10.0.0.0/8
",
        );

        assert!(status.rules.is_empty());
        assert_eq!(status.unmanaged.len(), 4);
        assert_eq!(status.unmanaged[0].target, "Apache Full");
        assert_eq!(status.unmanaged[1].target, "80,443/tcp");
        assert_eq!(status.unmanaged[3].action, "ALLOW FWD");
    }

    #[test]
    fn an_inactive_firewall_has_no_table_and_no_defaults() {
        let status = parse_status("Status: inactive\n");

        assert!(!status.enabled);
        assert!(status.rules.is_empty());
        assert!(status.unmanaged.is_empty());
        assert!(status.default_incoming.is_empty());
        assert!(!status.ssh_allowed(22));
    }

    #[test]
    fn reading_without_ufw_is_a_state_not_an_error() {
        let runner = FakeUfw::missing();
        let status = read(&runner).unwrap();

        assert!(!status.available);
        assert!(!status.enabled);
        assert!(status.rules.is_empty());
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn reading_asks_for_the_verbose_status() {
        let runner = FakeUfw::new(ACTIVE);
        let status = read(&runner).unwrap();

        assert!(status.available);
        assert_eq!(runner.calls(), vec![vec!["status", "verbose"]]);
    }

    const INACTIVE_WITH_RULES: &str = "\
Status: inactive
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
";

    #[test]
    fn adding_a_rule_sends_the_ufw_syntax() {
        let runner = FakeUfw::new(ACTIVE);

        let open = Rule::new(Action::Allow, Some(443), Proto::Tcp, None).unwrap();
        add(&runner, &open).unwrap();
        assert_eq!(runner.calls()[0], vec!["allow", "443/tcp"]);

        let scoped = Rule::new(
            Action::Limit,
            Some(3306),
            Proto::Any,
            Some("203.0.113.0/24"),
        )
        .unwrap();
        add(&runner, &scoped).unwrap();
        assert_eq!(
            runner.calls()[1],
            vec![
                "limit",
                "from",
                "203.0.113.0/24",
                "to",
                "any",
                "port",
                "3306"
            ]
        );

        let udp = Rule::new(Action::Deny, Some(53), Proto::Udp, Some("198.51.100.7")).unwrap();
        add(&runner, &udp).unwrap();
        assert_eq!(
            runner.calls()[2],
            vec![
                "deny",
                "from",
                "198.51.100.7",
                "to",
                "any",
                "port",
                "53",
                "proto",
                "udp"
            ]
        );
    }

    #[test]
    fn adding_without_ufw_is_an_error() {
        let runner = FakeUfw::missing();
        let rule = Rule::new(Action::Allow, Some(22), Proto::Tcp, None).unwrap();

        let err = add(&runner, &rule).unwrap_err();
        assert!(err.to_string().contains("ufw"), "got: {err}");
        assert!(runner.calls().is_empty());
    }

    /// A source without a port is "this address, everywhere" — the short form
    /// `ufw deny from <ip>`, without `to any port`.
    #[test]
    fn a_source_rule_without_a_port_covers_every_port() {
        let runner = FakeUfw::new(ACTIVE);
        let rule = Rule::new(Action::Deny, None, Proto::Any, Some("203.0.113.7")).unwrap();

        assert_eq!(rule.target(), "alle Ports");
        add(&runner, &rule).unwrap();
        assert_eq!(runner.calls()[0], vec!["deny", "from", "203.0.113.7"]);
    }

    /// Without a port, a source is mandatory and the protocol is both — the
    /// two ways a portless rule could still mean "the whole host" are refused
    /// before `ufw` sees them.
    #[test]
    fn a_portless_rule_needs_a_source_and_both_protocols() {
        let err = Rule::new(Action::Deny, None, Proto::Any, None).unwrap_err();
        assert!(err.to_string().contains("Quelle"), "got: {err}");

        let err = Rule::new(Action::Deny, None, Proto::Any, Some("   ")).unwrap_err();
        assert!(err.to_string().contains("Quelle"), "got: {err}");

        let err = Rule::new(Action::Deny, None, Proto::Tcp, Some("203.0.113.7")).unwrap_err();
        assert!(err.to_string().contains("TCP und UDP"), "got: {err}");

        // Port 0 stays a mistake, not a second spelling of "every port".
        let err = Rule::new(Action::Deny, Some(0), Proto::Any, Some("203.0.113.7")).unwrap_err();
        assert!(err.to_string().contains("Port 0"), "got: {err}");
    }

    /// `ufw status` prints a portless rule with `Anywhere` in the target
    /// column; the panel shows it as its own row and can delete it again.
    #[test]
    fn a_portless_rule_is_parsed_and_removable() {
        let output = "\
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
Anywhere                   DENY IN     203.0.113.0/24
Anywhere (v6)              DENY IN     203.0.113.0/24
22/tcp                     ALLOW IN    Anywhere
";
        let status = parse_status(output);
        assert_eq!(status.rules.len(), 2, "{:?}", status.rules);
        assert_eq!(status.rules[0].port, None);
        assert_eq!(status.rules[0].action, Action::Deny);
        assert_eq!(status.rules[0].from.as_deref(), Some("203.0.113.0/24"));
        assert!(
            status.rules[0].ipv6,
            "die v6-Zeile gehört zur selben Regel: {:?}",
            status.rules[0]
        );
        // A blocked source is not an open SSH port.
        assert!(status.ssh_allowed(22));

        let runner = FakeUfw::new(output);
        let rule = Rule::new(Action::Deny, None, Proto::Any, Some("203.0.113.0/24")).unwrap();
        remove(&runner, &rule, 22).unwrap();
        assert_eq!(
            runner.calls()[1],
            vec!["delete", "deny", "from", "203.0.113.0/24"],
            "gelöscht wird genau die portlose Regel"
        );
    }

    #[test]
    fn a_failing_ufw_command_is_reported() {
        let runner = FakeUfw::failing("ERROR: You need to be root");

        let err = read(&runner).unwrap_err();
        assert!(
            err.to_string().contains("You need to be root"),
            "got: {err}"
        );
    }

    #[test]
    fn removing_a_rule_deletes_exactly_that_rule() {
        let runner = FakeUfw::new(ACTIVE);
        let rule = Rule::new(Action::Allow, Some(80), Proto::Tcp, None).unwrap();

        remove(&runner, &rule, 22).unwrap();
        assert_eq!(runner.calls()[1], vec!["delete", "allow", "80/tcp"]);
    }

    #[test]
    fn removing_an_unknown_rule_is_an_error_and_deletes_nothing() {
        let runner = FakeUfw::new(ACTIVE);
        let rule = Rule::new(Action::Deny, Some(9999), Proto::Tcp, None).unwrap();

        let err = remove(&runner, &rule, 22).unwrap_err();
        assert!(matches!(err, SystemError::Invalid(_)));
        assert_eq!(runner.calls().len(), 1, "only the status was read");
    }

    #[test]
    fn the_last_ssh_rule_survives_while_the_firewall_is_active() {
        let runner = FakeUfw::new(ACTIVE);
        let ssh = Rule::new(Action::Allow, Some(22), Proto::Tcp, None).unwrap();

        let err = remove(&runner, &ssh, 22).unwrap_err();
        assert!(err.to_string().contains("SSH"), "got: {err}");
        assert_eq!(runner.calls().len(), 1, "no delete was sent");
    }

    #[test]
    fn a_redundant_ssh_rule_can_be_removed() {
        let runner = FakeUfw::new(
            "\
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
22/tcp                     LIMIT IN    Anywhere
",
        );
        let allow = Rule::new(Action::Allow, Some(22), Proto::Tcp, None).unwrap();

        remove(&runner, &allow, 22).unwrap();
        assert_eq!(runner.calls()[1], vec!["delete", "allow", "22/tcp"]);
    }

    #[test]
    fn an_inactive_firewall_allows_removing_the_ssh_rule() {
        let runner = FakeUfw::new(INACTIVE_WITH_RULES);
        let ssh = Rule::new(Action::Allow, Some(22), Proto::Tcp, None).unwrap();

        remove(&runner, &ssh, 22).unwrap();
        assert_eq!(runner.calls()[1], vec!["delete", "allow", "22/tcp"]);
    }

    #[test]
    fn enabling_is_refused_without_an_ssh_rule() {
        let runner = FakeUfw::new("Status: inactive\n");

        let err = set_enabled(&runner, true, 22).unwrap_err();
        assert!(matches!(err, SystemError::Invalid(_)));
        assert!(err.to_string().contains("22"), "got: {err}");
        assert!(
            runner.calls().iter().all(|call| call[0] != "--force"),
            "ufw must not have been enabled"
        );
    }

    #[test]
    fn enabling_runs_force_enable_once_ssh_is_open() {
        let runner = FakeUfw::new(INACTIVE_WITH_RULES);

        set_enabled(&runner, true, 22).unwrap();
        assert_eq!(runner.calls()[1], vec!["--force", "enable"]);
    }

    /// `ufw show added` prints the commands that created the rules, not a
    /// table — the only source while the firewall is disabled.
    const SHOW_ADDED: &str = "\
Added user rules (see 'ufw status' for running firewall):
ufw allow 22/tcp
ufw allow 80/tcp
";

    #[test]
    fn a_firewall_switched_off_here_can_be_switched_on_again() {
        // `ufw status` prints no table while it is disabled; the rules live on
        // in `/etc/ufw/user.rules` and only `ufw show added` still shows them.
        // Without reading it, a firewall disabled from this page could never be
        // enabled again.
        let runner = FakeUfw::with_added("Status: inactive\n", SHOW_ADDED);

        set_enabled(&runner, true, 22).unwrap();
        assert_eq!(runner.calls()[1], vec!["show", "added"]);
        assert_eq!(runner.calls()[2], vec!["--force", "enable"]);
    }

    #[test]
    fn show_added_does_not_excuse_a_closed_ssh_port() {
        // No SSH rule, only another port that merely contains "22".
        let runner = FakeUfw::with_added(
            "Status: inactive\n",
            "Added user rules (see 'ufw status' for running firewall):\nufw allow 2222/tcp\n",
        );

        let err = set_enabled(&runner, true, 22).unwrap_err();
        assert!(matches!(err, SystemError::Invalid(_)));
        assert!(
            runner.calls().iter().all(|call| call[0] != "--force"),
            "ufw must not have been enabled"
        );
    }

    #[test]
    fn show_added_counts_only_unscoped_port_rules() {
        // A deny, a source-restricted rule, a profile and the wrong protocol do
        // not keep the operator's own connection alive.
        let restricted = "\
ufw deny 22/tcp
ufw allow from 203.0.113.0/24 to any port 22 proto tcp
ufw allow OpenSSH
ufw allow 22/udp
";
        assert!(!added_allows_ssh(restricted, 22));
        // Both spellings ufw writes for `allow 22/tcp` and `allow 22`.
        assert!(added_allows_ssh("ufw allow 22/tcp\n", 22));
        assert!(added_allows_ssh("ufw allow 22\n", 22));
        // `limit` is an allow with logging.
        assert!(added_allows_ssh("ufw limit 22/tcp\n", 22));
        // The configured SSH port counts, not the default.
        assert!(added_allows_ssh("ufw allow 2222/tcp\n", 2222));
        // The header of `ufw show added` is not a rule.
        assert!(!added_allows_ssh(
            "Added user rules (see 'ufw status' for running firewall):\n",
            22
        ));
    }

    #[test]
    fn disabling_runs_disable() {
        let runner = FakeUfw::new(ACTIVE);

        set_enabled(&runner, false, 22).unwrap();
        assert_eq!(runner.calls()[1], vec!["disable"]);
    }

    #[test]
    fn toggling_to_the_current_state_does_nothing() {
        let runner = FakeUfw::new(ACTIVE);

        set_enabled(&runner, true, 22).unwrap();
        assert_eq!(runner.calls(), vec![vec!["status", "verbose"]]);
    }

    #[test]
    fn enabling_without_ufw_explains_it() {
        let runner = FakeUfw::missing();

        let err = set_enabled(&runner, true, 22).unwrap_err();
        assert!(err.to_string().contains("nicht installiert"), "got: {err}");
    }

    #[test]
    fn rules_reject_zero_and_bad_sources() {
        assert!(Rule::new(Action::Allow, Some(0), Proto::Tcp, None).is_err());

        for bad in [
            "Anywhere",
            "example.com",
            "10.0.0.0/33",
            "2001:db8::/129",
            "1.2.3/24",
            "10.0.0.1/24/8",
        ] {
            let err = Rule::new(Action::Allow, Some(22), Proto::Tcp, Some(bad)).unwrap_err();
            assert!(
                matches!(err, SystemError::Invalid(_)),
                "{bad} should be rejected, got: {err}"
            );
        }
    }

    #[test]
    fn valid_sources_survive_and_blank_means_anywhere() {
        for good in ["203.0.113.0/24", "203.0.113.7", "2001:db8::/32"] {
            let rule = Rule::new(Action::Allow, Some(22), Proto::Tcp, Some(good)).unwrap();
            assert_eq!(rule.from.as_deref(), Some(good));
        }

        let any = Rule::new(Action::Allow, Some(22), Proto::Tcp, Some("   ")).unwrap();
        assert!(any.from.is_none());
    }

    #[test]
    fn ipc_strings_are_parsed_strictly() {
        let rule = Rule::parse("allow", Some(22), "tcp", None).unwrap();
        assert_eq!(rule.action, Action::Allow);
        assert_eq!(rule.proto, Proto::Tcp);

        assert!(Rule::parse("permit", Some(22), "tcp", None).is_err());
        assert!(Rule::parse("allow", Some(22), "sctp", None).is_err());
    }

    #[test]
    fn targets_are_rendered_the_way_ufw_prints_them() {
        let tcp = Rule::new(Action::Allow, Some(22), Proto::Tcp, None).unwrap();
        let any = Rule::new(Action::Allow, Some(53), Proto::Any, None).unwrap();
        let udp = Rule::new(Action::Allow, Some(443), Proto::Udp, None).unwrap();

        assert_eq!(tcp.target(), "22/tcp");
        assert_eq!(any.target(), "53");
        assert_eq!(udp.target(), "443/udp");
    }
}
