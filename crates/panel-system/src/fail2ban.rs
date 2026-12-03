//! fail2ban: jails, banned addresses, and the three mutations a page offers.
//!
//! The panel never edits `/etc/fail2ban` while it runs: jails are listed from
//! the configuration (so a jail that is currently stopped still appears) and
//! counted through `fail2ban-client status <jail>`, so what the page shows is
//! what the running instance does. Bans and unbans go through the same client,
//! which talks to fail2ban's own socket — exactly like an operator on the shell.
//!
//! Two rules of the house shape this module:
//! * **Read is a state, not an error.** A host without fail2ban, or with a
//!   stopped server, answers `available: false` plus a reason instead of
//!   failing the page. `fail2ban` is optional; the panel works without it.
//! * **Only names this host knows.** Every mutation names a jail that was read
//!   from the configuration or the live status a moment ago, and an address
//!   that parses as `IpAddr`. A crafted request therefore cannot reach a
//!   command line with anything else.
//!
//! Stopping a jail is a runtime decision (`fail2ban-client stop <jail>`); it
//! survives until fail2ban restarts. The page says so instead of pretending it
//! rewrote `jail.local` — the panel does not touch that file.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Result, SystemError};

/// Banned addresses reported per jail.
///
/// A jail that has been running for weeks can hold thousands of addresses; the
/// page is a status view, not a database. The report says when the list was cut
/// so nobody mistakes [`MAX_BANNED_IPS`] for the real count — the counter next
/// to it is unfiltered.
pub const MAX_BANNED_IPS: usize = 200;

/// One jail as the report shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Jail {
    pub name: String,
    /// Listed in the live status: fail2ban is counting for this jail.
    pub running: bool,
    /// Defined in `jail.conf`, `jail.local` or `jail.d/*.conf` with
    /// `enabled = true`.
    pub configured: bool,
    /// `Currently failed` — addresses inside their retry window.
    pub currently_failed: u64,
    /// `Total failed` since fail2ban started.
    pub total_failed: u64,
    /// `Currently banned`.
    pub currently_banned: u64,
    /// `Total banned` since fail2ban started.
    pub total_banned: u64,
    /// `Banned IP list`, capped at [`MAX_BANNED_IPS`], as printed.
    pub banned_ips: Vec<String>,
    /// More addresses are banned than [`banned_ips`](Jail::banned_ips) shows.
    pub banned_truncated: bool,
    /// Why the detail call failed (jail stopped between the two calls, socket
    /// gone). `None` for a clean read.
    pub note: Option<String>,
}

/// Result of [`report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// `false` when `fail2ban-client` is missing or the server does not answer.
    pub available: bool,
    /// Why [`available`](Report::available) is false.
    pub note: Option<String>,
    /// Sorted by name; running and stopped jails together.
    pub jails: Vec<Jail>,
}

impl Report {
    /// Jails that are counted right now.
    pub fn running(&self) -> usize {
        self.jails.iter().filter(|jail| jail.running).count()
    }

    /// Sum of `currently_banned` over every jail.
    pub fn banned_total(&self) -> u64 {
        self.jails.iter().map(|jail| jail.currently_banned).sum()
    }
}

/// Runs one `fail2ban-client` command. The trait exists so that tests can
/// simulate a host with and without fail2ban.
pub trait Runner: Send + Sync {
    fn run(&self, args: &[&str]) -> Result<String>;
    /// `false` when the binary cannot be executed at all.
    fn available(&self) -> bool;
}

/// The real thing: `fail2ban-client`, which talks to
/// `/run/fail2ban/fail2ban.sock`.
#[derive(Debug, Clone)]
pub struct CommandRunner {
    bin: PathBuf,
}

impl CommandRunner {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    /// `/usr/bin/fail2ban-client` when it exists, otherwise the bare name.
    pub fn locate() -> Self {
        for candidate in ["/usr/bin/fail2ban-client", "/usr/local/bin/fail2ban-client"] {
            if Path::new(candidate).is_file() {
                return Self::new(candidate);
            }
        }
        Self::new("fail2ban-client")
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }
}

impl Runner for CommandRunner {
    fn run(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(&self.bin)
            .args(args)
            // The client never reads stdin, but a prompt would wait forever on
            // a request that has no terminal.
            .stdin(std::process::Stdio::null())
            .env("LANG", "C")
            .env("LC_ALL", "C")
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

/// True for a name that may be handed to `fail2ban-client` as a jail.
///
/// The names come from fail2ban's own configuration, but a hand-written file
/// could carry anything. A leading `-` is refused so the name can never be read
/// as an option, and the character set keeps shell metacharacters out even
/// though no shell is involved.
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The files that define jails, in the order fail2ban merges them.
///
/// `jail.conf` first, `jail.local` (the admin's overrides) next, then
/// `jail.d/*.conf` alphabetically — later entries win, which is exactly
/// fail2ban's own rule.
fn config_files(etc: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for name in ["jail.conf", "jail.local"] {
        let path = etc.join(name);
        if path.is_file() {
            files.push(path);
        }
    }

    let mut drop_ins: Vec<PathBuf> = std::fs::read_dir(etc.join("jail.d"))
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .filter(|path| {
                    path.extension()
                        .map(|ext| ext.eq_ignore_ascii_case("conf"))
                        .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    drop_ins.sort();
    files.extend(drop_ins);
    files
}

/// Parse one fail2ban configuration file into `(section, enabled)` pairs.
///
/// Only `[name]` sections with an `enabled` key matter here; `[DEFAULT]` and
/// `[INCLUDES]` are not jails. Comments start with `#` or `;`, and a key may be
/// repeated — the last one wins, like in fail2ban's own parser.
fn parse_enabled(text: &str) -> Vec<(String, bool)> {
    let mut sections: Vec<(String, bool)> = Vec::new();
    let mut current: Option<String> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        if let Some(rest) = line.strip_prefix('[') {
            let name = rest
                .split(']')
                .next()
                .unwrap_or_default()
                .trim()
                .to_string();
            current = if name.is_empty()
                || name.eq_ignore_ascii_case("DEFAULT")
                || name.eq_ignore_ascii_case("INCLUDES")
            {
                None
            } else {
                Some(name)
            };
            continue;
        }

        let Some(section) = &current else { continue };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("enabled") {
            continue;
        }

        let value = value
            .split(['#', ';'])
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let enabled = matches!(value.as_str(), "true" | "yes" | "1" | "on");

        match sections.iter_mut().find(|(name, _)| name == section) {
            Some(entry) => entry.1 = enabled,
            None => sections.push((section.clone(), enabled)),
        }
    }

    sections
}

/// Jails the configuration enables, sorted by name.
///
/// A jail that no file mentions `enabled` for is *not* listed: fail2ban itself
/// ships `enabled = false` in `jail.conf` and an operator turns jails on in
/// `jail.local` or a drop-in.
pub fn configured(etc: &Path) -> Vec<String> {
    let mut state: BTreeMap<String, bool> = BTreeMap::new();

    for path in config_files(etc) {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for (name, enabled) in parse_enabled(&text) {
            if is_valid_name(&name) {
                state.insert(name, enabled);
            }
        }
    }

    state
        .into_iter()
        .filter(|(_, enabled)| *enabled)
        .map(|(name, _)| name)
        .collect()
}

/// Parse `fail2ban-client status` into the list of running jails.
fn parse_jail_list(output: &str) -> Vec<String> {
    for raw in output.lines() {
        let line = trim_tree(raw);
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("Jail list") {
            continue;
        }
        return value
            .split(',')
            .map(|name| name.trim().to_string())
            .filter(|name| is_valid_name(name))
            .collect();
    }
    Vec::new()
}

/// Drop the `|`, backtick and `-` characters a tree-style answer draws with.
fn trim_tree(raw: &str) -> &str {
    raw.trim_start_matches(['|', '`', '-', ' ', '\t'])
}

/// Parse one counter out of a `Key: value` line, if it is there.
fn counter(text: &str, key: &str) -> Option<u64> {
    for raw in text.lines() {
        let line = trim_tree(raw);
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case(key) {
            return value.trim().parse::<u64>().ok();
        }
    }
    None
}

/// Parse `fail2ban-client status <jail>` into the counters of one jail.
fn parse_detail(output: &str) -> Jail {
    let mut ips: Vec<String> = Vec::new();
    for raw in output.lines() {
        let line = trim_tree(raw);
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("Banned IP list") {
            ips = value
                .split_whitespace()
                .map(|ip| ip.trim().to_string())
                .filter(|ip| !ip.is_empty())
                .collect();
        }
    }

    let mut truncated = false;
    let mut banned_ips = ips;
    if banned_ips.len() > MAX_BANNED_IPS {
        banned_ips.truncate(MAX_BANNED_IPS);
        truncated = true;
    }

    Jail {
        currently_failed: counter(output, "Currently failed").unwrap_or(0),
        total_failed: counter(output, "Total failed").unwrap_or(0),
        currently_banned: counter(output, "Currently banned").unwrap_or(banned_ips.len() as u64),
        total_banned: counter(output, "Total banned").unwrap_or(0),
        banned_ips,
        banned_truncated: truncated,
        ..Jail::default()
    }
}

/// Read the live state: configuration plus counters.
///
/// Never an error: a missing client or a stopped server is reported in
/// [`Report::note`], because the page has to render something either way.
pub fn report(runner: &dyn Runner, etc: &Path) -> Report {
    if !runner.available() {
        return Report {
            available: false,
            note: Some(
                "`fail2ban-client` ist auf diesem Server nicht installiert — ohne fail2ban \
                 gibt es keine Jails."
                    .to_string(),
            ),
            jails: Vec::new(),
        };
    }

    let running: Vec<String> = match runner.run(&["status"]) {
        Ok(output) => parse_jail_list(&output),
        Err(err) => {
            return Report {
                available: false,
                note: Some(format!(
                    "fail2ban antwortet nicht: {err} — läuft der Dienst \
                     (`systemctl status fail2ban`)?"
                )),
                jails: Vec::new(),
            };
        }
    };

    let configured = configured(etc);
    let mut names: Vec<String> = configured.clone();
    for name in &running {
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    names.sort();

    let mut jails = Vec::with_capacity(names.len());
    for name in names {
        let mut jail = Jail {
            name: name.clone(),
            running: running.contains(&name),
            configured: configured.contains(&name),
            ..Jail::default()
        };

        if jail.running {
            match runner.run(&["status", &name]) {
                Ok(output) => {
                    let detail = parse_detail(&output);
                    jail.currently_failed = detail.currently_failed;
                    jail.total_failed = detail.total_failed;
                    jail.currently_banned = detail.currently_banned;
                    jail.total_banned = detail.total_banned;
                    jail.banned_ips = detail.banned_ips;
                    jail.banned_truncated = detail.banned_truncated;
                }
                Err(err) => {
                    // The jail vanished between the two calls or the socket is
                    // gone: it is not running any more, and the page says why
                    // instead of showing zeros without a reason.
                    jail.running = false;
                    jail.note = Some(err.to_string());
                }
            }
        }

        jails.push(jail);
    }

    Report {
        available: true,
        note: None,
        jails,
    }
}

/// Refuse a jail this host does not know.
fn check_jail(runner: &dyn Runner, etc: &Path, jail: &str) -> Result<()> {
    if !is_valid_name(jail) {
        return Err(SystemError::Invalid(format!(
            "`{jail}` ist kein gültiger Jail-Name."
        )));
    }

    let known = runner
        .run(&["status"])
        .map(|output| parse_jail_list(&output))
        .unwrap_or_default();
    if known.iter().any(|name| name == jail) || configured(etc).iter().any(|name| name == jail) {
        return Ok(());
    }

    Err(SystemError::Invalid(format!(
        "`{jail}` ist auf diesem Server kein Jail — die Liste kommt aus der \
         fail2ban-Konfiguration und dem laufenden Dienst."
    )))
}

/// Parse the address a form or an IPC client sent.
fn parse_ip(raw: &str) -> Result<IpAddr> {
    raw.trim().parse::<IpAddr>().map_err(|_| {
        SystemError::Invalid(format!(
            "`{raw}` ist keine IP-Adresse — erlaubt sind einzelne IPv4- und \
             IPv6-Adressen, keine Bereiche."
        ))
    })
}

/// Ban one address in one jail and answer with the fresh report.
pub fn ban(runner: &dyn Runner, etc: &Path, jail: &str, ip: &str) -> Result<Report> {
    check_jail(runner, etc, jail)?;
    let ip = parse_ip(ip)?;

    runner.run(&["set", jail, "banip", &ip.to_string()])?;
    Ok(report(runner, etc))
}

/// Lift one ban and answer with the fresh report.
///
/// An address that is not banned is not an error: fail2ban prints a message and
/// exits 0, and the page would otherwise claim a failure for a state it just
/// wanted to reach.
pub fn unban(runner: &dyn Runner, etc: &Path, jail: &str, ip: &str) -> Result<Report> {
    check_jail(runner, etc, jail)?;
    let ip = parse_ip(ip)?;

    runner.run(&["set", jail, "unbanip", &ip.to_string()])?;
    Ok(report(runner, etc))
}

/// Start or stop one jail for the lifetime of the running instance.
pub fn toggle(runner: &dyn Runner, etc: &Path, jail: &str, enabled: bool) -> Result<Report> {
    check_jail(runner, etc, jail)?;

    let verb = if enabled { "start" } else { "stop" };
    runner.run(&[verb, jail])?;
    Ok(report(runner, etc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A runner that answers per command and records every call.
    struct Fake {
        installed: bool,
        /// `args.join(" ")` -> stdout
        answers: Vec<(String, String)>,
        calls: Mutex<Vec<Vec<String>>>,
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
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|call| call.join(" "))
                .collect()
        }
    }

    impl Runner for Fake {
        fn run(&self, args: &[&str]) -> Result<String> {
            let line = args.join(" ");
            self.calls
                .lock()
                .unwrap()
                .push(args.iter().map(|arg| arg.to_string()).collect());

            match self.answers.iter().find(|(pattern, _)| *pattern == line) {
                Some((_, out)) => Ok(out.clone()),
                // Mutations answer with nothing on success; the state is read
                // again afterwards, which is what the assertions look at.
                None if line.starts_with("set ")
                    || line.starts_with("start ")
                    || line.starts_with("stop ") =>
                {
                    Ok(String::new())
                }
                None => Err(SystemError::Command {
                    cmd: format!("fail2ban-client {line}"),
                    stderr: "ERROR: jail not found".to_string(),
                }),
            }
        }

        fn available(&self) -> bool {
            self.installed
        }
    }

    const STATUS: &str = "\
Status
|- Number of jail:\t2
`- Jail list:\tsshd, nginx-http-auth
";

    const SSHD: &str = "\
Status for the jail: sshd
|- Filter
|  |- Currently failed:\t0
|  |- Total failed:\t4
|  `- File list:\t/var/log/auth.log
`- Actions
   |- Currently banned:\t2
   |- Total banned:\t3
   `- Banned IP list:\t203.0.113.7 198.51.100.9
";

    const NGINX: &str = "\
Status for the jail: nginx-http-auth
|- Filter
|  |- Currently failed:\t1
|  |- Total failed:\t9
|  `- File list:\t/var/log/nginx/error.log
`- Actions
   |- Currently banned:\t0
   |- Total banned:\t0
   `- Banned IP list:\t
";

    fn etc_with(jail_local: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("jail.local"), jail_local).unwrap();
        dir
    }

    fn runner() -> Fake {
        Fake::new(&[
            ("status", STATUS),
            ("status sshd", SSHD),
            ("status nginx-http-auth", NGINX),
            ("status recidive", NGINX),
        ])
    }

    #[test]
    fn a_host_without_fail2ban_is_a_state_not_an_error() {
        let report = report(&Fake::missing(), Path::new("/etc/fail2ban"));

        assert!(!report.available);
        assert!(report.jails.is_empty());
        assert!(report.note.unwrap().contains("fail2ban-client"));
    }

    #[test]
    fn a_stopped_server_explains_itself() {
        let fake = Fake::new(&[]);

        let report = report(&fake, Path::new("/etc/fail2ban"));

        assert!(!report.available);
        let note = report.note.unwrap();
        assert!(note.contains("antwortet nicht"), "{note}");
        assert!(note.contains("systemctl"), "{note}");
    }

    #[test]
    fn running_jails_come_with_their_counters_and_addresses() {
        let dir = etc_with("[sshd]\nenabled = true\n");
        let fake = runner();

        let report = report(&fake, dir.path());

        assert!(report.available);
        assert_eq!(report.jails.len(), 2);
        assert_eq!(report.running(), 2);
        assert_eq!(report.banned_total(), 2);

        let sshd = report
            .jails
            .iter()
            .find(|jail| jail.name == "sshd")
            .unwrap();
        assert!(sshd.running && sshd.configured);
        assert_eq!(sshd.currently_failed, 0);
        assert_eq!(sshd.total_failed, 4);
        assert_eq!(sshd.currently_banned, 2);
        assert_eq!(sshd.total_banned, 3);
        assert_eq!(sshd.banned_ips, vec!["203.0.113.7", "198.51.100.9"]);
        assert!(!sshd.banned_truncated);

        let nginx = report
            .jails
            .iter()
            .find(|jail| jail.name == "nginx-http-auth")
            .unwrap();
        assert!(
            nginx.running,
            "a running jail counts even without a config line"
        );
        assert!(!nginx.configured);
        assert!(nginx.banned_ips.is_empty());
    }

    #[test]
    fn a_configured_but_stopped_jail_is_listed_without_counters() {
        let dir = etc_with("[recidive]\nenabled = true\n");
        let fake = runner();

        let report = report(&fake, dir.path());

        let recidive = report
            .jails
            .iter()
            .find(|jail| jail.name == "recidive")
            .unwrap();
        assert!(recidive.configured);
        assert!(!recidive.running);
        assert_eq!(recidive.currently_banned, 0);
        assert!(!fake.calls().iter().any(|call| call == "status recidive"));
    }

    #[test]
    fn a_jail_that_vanishes_between_the_calls_says_so() {
        // `sshd` is in the list, but its detail call fails.
        let fake = Fake::new(&[("status", STATUS)]);

        let report = report(&fake, Path::new("/etc/fail2ban"));

        let sshd = report
            .jails
            .iter()
            .find(|jail| jail.name == "sshd")
            .unwrap();
        assert!(!sshd.running);
        assert!(sshd.note.as_deref().unwrap().contains("jail not found"));
    }

    #[test]
    fn the_banned_list_is_capped_and_says_so() {
        let mut list = String::new();
        for last in 1..=(MAX_BANNED_IPS + 5) {
            list.push_str(&format!("10.0.{}.{} ", last / 250, last % 250));
        }
        let detail = format!(
            "Status for the jail: sshd\n`- Actions\n   |- Currently banned:\t{}\n   \
             |- Total banned:\t{}\n   `- Banned IP list:\t{}\n",
            MAX_BANNED_IPS + 5,
            MAX_BANNED_IPS + 5,
            list.trim_end()
        );
        let fake = Fake::new(&[
            ("status", "Status\n`- Jail list:\tsshd\n"),
            ("status sshd", &detail),
        ]);

        let report = report(&fake, Path::new("/etc/fail2ban"));

        let sshd = &report.jails[0];
        assert_eq!(sshd.banned_ips.len(), MAX_BANNED_IPS);
        assert!(sshd.banned_truncated);
        // The counter is the real number, not the list length.
        assert_eq!(sshd.currently_banned, (MAX_BANNED_IPS + 5) as u64);
    }

    #[test]
    fn jail_names_come_from_the_configuration_in_fail2ban_order() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("jail.conf"),
            "[DEFAULT]\nenabled = true\n\n[sshd]\nenabled = false\n\n[recidive]\nenabled = true\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("jail.d")).unwrap();
        std::fs::write(
            dir.path().join("jail.d/10-nginx.conf"),
            "[nginx-http-auth]\nenabled = true\n",
        )
        .unwrap();
        // Wins over both: the drop-in is merged last.
        std::fs::write(
            dir.path().join("jail.d/20-recidive.conf"),
            "[recidive]\nenabled = false\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("jail.d/README.md"), "ignored").unwrap();

        assert_eq!(configured(dir.path()), vec!["nginx-http-auth"]);
    }

    #[test]
    fn a_jail_local_switch_wins_over_jail_conf() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("jail.conf"), "[sshd]\nenabled = false\n").unwrap();
        std::fs::write(
            dir.path().join("jail.local"),
            "# comment\n[sshd]\nenabled = true ; trailing comment\n",
        )
        .unwrap();

        assert_eq!(configured(dir.path()), vec!["sshd"]);
    }

    #[test]
    fn a_missing_configuration_is_simply_empty() {
        assert!(configured(Path::new("/nonexistent/fail2ban")).is_empty());
    }

    #[test]
    fn ban_validates_the_jail_and_the_address_before_calling_anything() {
        let dir = etc_with("[sshd]\nenabled = true\n");
        let fake = runner();

        let err = ban(&fake, dir.path(), "sshd", "203.0.113.0/24")
            .unwrap_err()
            .to_string();
        assert!(err.contains("IP-Adresse"), "{err}");
        assert!(
            fake.calls().iter().all(|call| !call.starts_with("set ")),
            "no command may ban anything"
        );

        let fake = runner();
        let err = ban(&fake, dir.path(), "sshd;reboot", "203.0.113.7")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Jail-Name"), "{err}");
        assert!(fake.calls().is_empty(), "no command may run");
    }

    #[test]
    fn ban_refuses_a_jail_the_host_does_not_have() {
        let dir = etc_with("[sshd]\nenabled = true\n");
        let fake = runner();

        let err = ban(&fake, dir.path(), "postfix", "203.0.113.7")
            .unwrap_err()
            .to_string();
        assert!(err.contains("kein Jail"), "{err}");
        assert!(!fake.calls().iter().any(|call| call.starts_with("set ")));
    }

    #[test]
    fn ban_and_unban_send_one_set_call_and_answer_with_the_new_state() {
        let dir = etc_with("[sshd]\nenabled = true\n");
        let fake = runner();

        let report = ban(&fake, dir.path(), "sshd", "203.0.113.7").unwrap();
        assert_eq!(report.jails.len(), 2);
        let calls = fake.calls();
        assert!(
            calls
                .iter()
                .any(|call| call == "set sshd banip 203.0.113.7"),
            "{calls:?}"
        );

        let fake = runner();
        unban(&fake, dir.path(), "sshd", "203.0.113.7").unwrap();
        let calls = fake.calls();
        assert!(
            calls
                .iter()
                .any(|call| call == "set sshd unbanip 203.0.113.7"),
            "{calls:?}"
        );
    }

    #[test]
    fn an_ipv6_address_travels_as_its_canonical_form() {
        let dir = etc_with("[sshd]\nenabled = true\n");
        let fake = runner();

        ban(&fake, dir.path(), "sshd", "2001:0db8::0001").unwrap();

        let calls = fake.calls();
        assert!(
            calls
                .iter()
                .any(|call| call == "set sshd banip 2001:db8::1"),
            "{calls:?}"
        );
    }

    #[test]
    fn toggle_starts_and_stops_one_jail() {
        let dir = etc_with("[recidive]\nenabled = true\n");
        let fake = runner();

        toggle(&fake, dir.path(), "recidive", true).unwrap();
        assert!(fake.calls().iter().any(|call| call == "start recidive"));

        let fake = runner();
        toggle(&fake, dir.path(), "recidive", false).unwrap();
        assert!(fake.calls().iter().any(|call| call == "stop recidive"));
    }

    #[test]
    fn toggle_refuses_a_name_that_is_not_a_jail() {
        let dir = etc_with("[sshd]\nenabled = true\n");
        let fake = runner();

        let err = toggle(&fake, dir.path(), "--force", true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Jail-Name"), "{err}");
        assert!(fake.calls().iter().all(|call| !call.starts_with("start")));
    }

    #[test]
    fn only_plain_jail_names_are_accepted() {
        assert!(is_valid_name("sshd"));
        assert!(is_valid_name("nginx-http-auth"));
        assert!(is_valid_name("php_fpm.2"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("-x"));
        assert!(!is_valid_name("a b"));
        assert!(!is_valid_name("a;b"));
        assert!(!is_valid_name("$(id)"));
        assert!(!is_valid_name(&"x".repeat(65)));
    }
}
