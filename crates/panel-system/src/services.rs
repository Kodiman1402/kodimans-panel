//! systemd units: read their state, and start/stop/restart a short allowlist.
//!
//! The panel deliberately does not talk to systemd's D-Bus. One
//! `systemctl show` call answers for every unit at once, which keeps the page
//! cheap on a host with several PHP versions, and `systemctl start|stop|…` is
//! the same path an operator would use on the shell — including its own
//! polkit/root check.
//!
//! Two rules protect the panel from itself:
//! * Only units from [`catalog`] are addressed. A request cannot name
//!   `ssh.service` or a template unit, so a typo cannot take the host's login
//!   away through this page.
//! * `paneld` and `panel-web` are shown but not controlled: stopping them ends
//!   the request that would have to report the result, and the operator would
//!   have to use SSH to see why the panel went away.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Result, SystemError};

/// Units every host is asked about. A unit the host does not have is dropped
/// from the report instead of shown as "not-found": `mariadb` on a host with
/// MySQL, `fail2ban` on a host without it, `docker` before the container
/// engine is installed, are normal.
const BASE_UNITS: [&str; 7] = [
    "nginx",
    "paneld",
    "panel-web",
    "mariadb",
    "fail2ban",
    "cron",
    "docker",
];

/// What a client may ask systemd to do with a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    Restart,
    Reload,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "start" => Some(Self::Start),
            "stop" => Some(Self::Stop),
            "restart" => Some(Self::Restart),
            "reload" => Some(Self::Reload),
            _ => None,
        }
    }
}

/// One unit as `systemctl show` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitState {
    /// `nginx.service` — the name systemd uses, not the alias we asked for.
    pub unit: String,
    pub description: String,
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: Option<u32>,
    /// `MemoryCurrent`; `None` when systemd reports `[not set]`.
    pub memory_bytes: Option<u64>,
    pub restarts: Option<u32>,
    /// `ExecMainStartTimestamp`, as systemd prints it.
    pub since: Option<String>,
}

impl UnitState {
    /// True for `active`/`reloading`/`activating` — what the page paints green.
    pub fn running(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "active" | "reloading" | "activating"
        )
    }

    /// True for `failed`.
    pub fn failed(&self) -> bool {
        self.active_state == "failed"
    }
}
/// Runs one `systemctl` command. The trait exists so that tests can simulate a
/// host without touching its service manager.
pub trait Runner: Send + Sync {
    fn run(&self, args: &[&str]) -> Result<String>;
    /// `false` when the binary cannot be executed at all.
    fn available(&self) -> bool;
}

/// The real thing: `/usr/bin/systemctl` (or whatever the unit's `PATH` finds).
#[derive(Debug, Clone)]
pub struct CommandRunner {
    bin: PathBuf,
}

impl CommandRunner {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    /// `/usr/bin/systemctl` when it exists, otherwise the bare name.
    pub fn locate() -> Self {
        for candidate in ["/usr/bin/systemctl", "/bin/systemctl"] {
            if Path::new(candidate).is_file() {
                return Self::new(candidate);
            }
        }
        Self::new("systemctl")
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }
}

impl Runner for CommandRunner {
    fn run(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(&self.bin)
            .args(args)
            // `systemctl` may open a pager or ask for a confirmation; both would
            // block a request that has no terminal to answer them.
            .stdin(std::process::Stdio::null())
            .env("SYSTEMD_PAGER", "cat")
            .env("SYSTEMD_COLORS", "0")
            .env("LANG", "C")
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

/// `php8.3-fpm`: a unit the panel may add to the catalog and control.
fn is_php_unit(unit: &str) -> bool {
    let Some(rest) = unit.strip_prefix("php") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix("-fpm") else {
        return false;
    };
    let Some((major, minor)) = rest.split_once('.') else {
        return false;
    };
    let numeric = |part: &str| {
        !part.is_empty()
            && part.len() <= 2
            && part.chars().all(|c| c.is_ascii_digit())
            && !part.starts_with('0')
    };
    numeric(major) && numeric(minor)
}

/// The catalog's spelling of a unit.
///
/// `docker.service` and `docker` are the same unit, and the two callers spell it
/// differently: the page posts the short form from [`catalog`], while a shell
/// types `panelctl service restart docker.service` (that is what `systemctl`
/// prints). Live on the test VM the long form was answered with "steht nicht auf
/// der Liste" although `service list` had just listed it as controllable.
fn canonical(unit: &str) -> &str {
    unit.strip_suffix(".service").unwrap_or(unit)
}

/// True for a unit the daemon may address at all.
pub fn is_allowed(unit: &str) -> bool {
    let unit = canonical(unit);
    BASE_UNITS.contains(&unit) || is_php_unit(unit)
}

/// Units the panel may stop or restart.
///
/// The panel's own two units are excluded (see the module comment); everything
/// else in the catalog is fair game, because an operator who may reach this
/// page already has root-equivalent power over the sites.
pub fn is_controllable(unit: &str) -> bool {
    let unit = canonical(unit);
    is_allowed(unit) && unit != "paneld" && unit != "panel-web"
}

/// Units the page asks about: the base list plus every installed PHP version.
///
/// The PHP units come from `<php_etc>` rather than from a fixed list, so a host
/// with PHP 8.2 and 8.3 shows both and a host with none shows neither.
pub fn catalog(php_etc: &Path) -> Vec<String> {
    let mut units: Vec<String> = BASE_UNITS.iter().map(|unit| unit.to_string()).collect();
    units.extend(php_units(php_etc));
    units
}

/// `php8.3-fpm` for every version directory that has a pool directory.
fn php_units(php_etc: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(php_etc) else {
        return Vec::new();
    };

    let mut units: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_dir())
        .filter(|entry| {
            let path = entry.path();
            path.join("fpm").join("pool.d").is_dir() || path.join("php-fpm.d").is_dir()
        })
        .filter_map(|entry| entry.file_name().into_string().ok())
        .map(|version| format!("php{version}-fpm"))
        .filter(|unit| is_php_unit(unit))
        .collect();
    units.sort();
    units
}
/// Properties asked for in one `systemctl show` call.
const PROPERTIES: &str = "Id,Description,LoadState,ActiveState,SubState,MainPID,MemoryCurrent,NRestarts,ExecMainStartTimestamp";

/// Read the live state of `units`.
///
/// Units the host does not know (`LoadState=not-found`) are skipped: the page
/// lists what exists. A host without systemd is an error, because then the page
/// would show an empty list that looks like "nothing is running".
pub fn status(runner: &dyn Runner, units: &[String]) -> Result<Vec<UnitState>> {
    if units.is_empty() {
        return Ok(Vec::new());
    }
    if !runner.available() {
        return Err(SystemError::Other(
            "`systemctl` ist nicht verfügbar — dieser Host nutzt kein systemd.".into(),
        ));
    }

    let property = format!("--property={PROPERTIES}");
    let mut args: Vec<&str> = vec!["show", "--no-pager", &property];
    args.extend(units.iter().map(String::as_str));

    let output = runner.run(&args)?;
    Ok(parse_show(&output))
}

/// Parse the block output of `systemctl show`.
///
/// Empty lines separate units; every other line is `Key=Value`. Unknown keys
/// are ignored so that a newer systemd cannot break the page.
fn parse_show(output: &str) -> Vec<UnitState> {
    let mut states = Vec::new();

    for block in output.split("\n\n") {
        let mut unit = None;
        let mut description = String::new();
        let mut load_state = String::new();
        let mut active_state = String::new();
        let mut sub_state = String::new();
        let mut main_pid = None;
        let mut memory_bytes = None;
        let mut restarts = None;
        let mut since = None;

        for line in block.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key {
                "Id" => unit = Some(value.to_string()),
                "Description" => description = value.to_string(),
                "LoadState" => load_state = value.to_string(),
                "ActiveState" => active_state = value.to_string(),
                "SubState" => sub_state = value.to_string(),
                "MainPID" => main_pid = value.parse::<u32>().ok().filter(|pid| *pid > 0),
                "MemoryCurrent" => memory_bytes = value.parse::<u64>().ok(),
                "NRestarts" => restarts = value.parse::<u32>().ok(),
                "ExecMainStartTimestamp" => {
                    since = Some(value.to_string()).filter(|text| !text.is_empty())
                }
                _ => {}
            }
        }

        // `not-found` units come back with only a few fields set; they are not
        // part of what this host runs.
        if let Some(unit) = unit {
            if load_state != "not-found" {
                states.push(UnitState {
                    unit,
                    description,
                    active_state,
                    sub_state,
                    main_pid,
                    memory_bytes,
                    restarts,
                    since,
                });
            }
        }
    }

    states
}

/// Run `action` against `unit`.
///
/// The unit and the action are checked again here: the web layer already did,
/// but this function builds a command line, and a command line is built from
/// validated input only.
pub fn act(runner: &dyn Runner, unit: &str, action: Action) -> Result<()> {
    if !is_allowed(unit) {
        return Err(SystemError::Invalid(format!(
            "`{unit}` steht nicht auf der Liste der Dienste, die das Panel kennt."
        )));
    }
    if !is_controllable(unit) {
        return Err(SystemError::Invalid(format!(
            "`{unit}` lässt sich nicht über das Panel steuern — der Befehl würde die \
             Verbindung kappen, die seine Antwort übermittelt. Bitte über SSH."
        )));
    }

    // The catalog's spelling: `systemctl restart docker` and
    // `systemctl restart docker.service` are the same call, and the short form
    // is what `catalog()` knows.
    runner.run(&[action.as_str(), canonical(unit)])?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A runner that answers with canned output and records the calls.
    struct FakeRunner {
        calls: Mutex<Vec<Vec<String>>>,
        show: String,
        failure: Option<String>,
        available: bool,
    }

    impl FakeRunner {
        fn new(show: &str) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                show: show.to_string(),
                failure: None,
                available: true,
            }
        }

        fn failing(message: &str) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                show: String::new(),
                failure: Some(message.to_string()),
                available: true,
            }
        }

        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for FakeRunner {
        fn run(&self, args: &[&str]) -> Result<String> {
            self.calls
                .lock()
                .unwrap()
                .push(args.iter().map(|arg| arg.to_string()).collect());
            if let Some(message) = &self.failure {
                return Err(SystemError::Other(message.clone()));
            }
            Ok(self.show.clone())
        }

        fn available(&self) -> bool {
            self.available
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

Id=php8.3-fpm.service
Description=The PHP 8.3 FastCGI Process Manager
LoadState=loaded
ActiveState=failed
SubState=failed
MainPID=0
MemoryCurrent=[not set]
NRestarts=3
ExecMainStartTimestamp=Mon 2026-12-01 12:01:00 CET

Id=fail2ban.service
Description=fail2ban
LoadState=not-found
ActiveState=inactive
SubState=dead
";

    fn units() -> Vec<String> {
        vec!["nginx".to_string(), "php8.3-fpm".to_string()]
    }

    #[test]
    fn reads_one_call_for_every_unit_and_parses_the_blocks() {
        let runner = FakeRunner::new(SHOW);

        let states = status(&runner, &units()).unwrap();

        assert_eq!(states.len(), 2, "a not-found unit is not part of the host");
        let nginx = &states[0];
        assert_eq!(nginx.unit, "nginx.service");
        assert_eq!(nginx.description, "A high performance web server");
        assert_eq!(nginx.active_state, "active");
        assert_eq!(nginx.sub_state, "running");
        assert_eq!(nginx.main_pid, Some(812));
        assert_eq!(nginx.memory_bytes, Some(12_345_678));
        assert_eq!(nginx.restarts, Some(0));
        assert_eq!(nginx.since.as_deref(), Some("Mon 2026-12-01 12:00:00 CET"));
        assert!(nginx.running());
        assert!(!nginx.failed());

        let php = &states[1];
        assert!(php.failed());
        assert!(!php.running());
        assert_eq!(php.main_pid, None, "PID 0 means no process");
        assert_eq!(php.memory_bytes, None, "`[not set]` is not a number");
    }

    #[test]
    fn the_show_call_carries_every_unit_and_keeps_the_pager_away() {
        let runner = FakeRunner::new(SHOW);

        status(&runner, &units()).unwrap();

        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0][0], "show");
        assert!(calls[0].iter().any(|arg| arg == "--no-pager"));
        assert!(calls[0].iter().any(|arg| arg == "nginx"));
        assert!(calls[0].iter().any(|arg| arg == "php8.3-fpm"));
    }

    #[test]
    fn an_empty_unit_list_asks_nobody() {
        let runner = FakeRunner::new(SHOW);

        assert!(status(&runner, &[]).unwrap().is_empty());
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn a_host_without_systemd_is_an_error_not_an_empty_list() {
        let mut runner = FakeRunner::new(SHOW);
        runner.available = false;

        let err = status(&runner, &units()).unwrap_err().to_string();

        assert!(err.contains("systemctl"), "{err}");
    }

    #[test]
    fn the_php_units_come_from_the_installed_versions() {
        let dir = tempfile::tempdir().unwrap();
        let php = dir.path();
        for version in ["8.2", "8.3"] {
            std::fs::create_dir_all(php.join(version).join("fpm").join("pool.d")).unwrap();
        }
        // A half-installed tree and a stray file are not PHP versions.
        std::fs::create_dir_all(php.join("7.4").join("fpm")).unwrap();
        std::fs::write(php.join("README"), "x").unwrap();

        let units = catalog(php);

        assert!(units.contains(&"nginx".to_string()));
        assert!(units.contains(&"php8.2-fpm".to_string()));
        assert!(units.contains(&"php8.3-fpm".to_string()));
        assert!(!units.contains(&"php7.4-fpm".to_string()));
        assert!(units.iter().all(|unit| is_allowed(unit)));
    }

    #[test]
    fn a_missing_php_tree_yields_only_the_base_units() {
        let dir = tempfile::tempdir().unwrap();

        assert_eq!(catalog(&dir.path().join("nichts")), BASE_UNITS);
    }
    #[test]
    fn only_the_base_units_and_php_pools_are_addressable() {
        assert!(is_allowed("nginx"));
        assert!(is_allowed("php8.3-fpm"));
        // Anything else would let a typo reach units the panel does not own.
        assert!(!is_allowed("ssh"));
        assert!(!is_allowed("ssh.service"));
        assert!(!is_allowed("php-fpm"));
        assert!(!is_allowed("php8-fpm"));
        // The suffix is the same unit — `systemctl` prints `php8.3-fpm.service`,
        // and `panelctl service list` lists it. Only the catalog decides access.
        assert!(is_allowed("php8.3-fpm.service"));
        assert!(!is_allowed("php8.3-fpm;reboot"));
        assert!(!is_allowed("../../etc/passwd"));
        assert!(!is_allowed("php08.3-fpm"));
        assert!(!is_allowed(""));
    }

    #[test]
    fn the_panels_own_units_are_shown_but_not_controllable() {
        assert!(is_allowed("paneld"));
        assert!(!is_controllable("paneld"));
        assert!(!is_controllable("panel-web"));
        assert!(is_controllable("nginx"));
        assert!(is_controllable("php8.3-fpm"));
    }

    #[test]
    fn act_runs_the_sub_command_and_reports_a_failure() {
        let runner = FakeRunner::new("");

        act(&runner, "nginx", Action::Restart).unwrap();
        assert_eq!(
            runner.calls(),
            vec![vec!["restart".to_string(), "nginx".to_string()]]
        );

        let failing = FakeRunner::failing(
            "Job for nginx.service failed because the control process exited with error code.",
        );
        let err = act(&failing, "nginx", Action::Start)
            .unwrap_err()
            .to_string();
        assert!(err.contains("failed"), "{err}");
    }

    #[test]
    fn act_refuses_a_unit_that_is_not_in_the_catalog() {
        let runner = FakeRunner::new("");

        let err = act(&runner, "ssh", Action::Stop).unwrap_err().to_string();
        assert!(err.contains("Liste"), "{err}");
        assert!(runner.calls().is_empty(), "nothing may be executed");

        let err = act(&runner, "paneld", Action::Stop)
            .unwrap_err()
            .to_string();
        assert!(err.contains("SSH"), "{err}");
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn the_shell_suffix_is_the_same_unit() {
        // `panelctl service restart docker.service` — the id `systemctl` prints.
        let runner = FakeRunner::new("");
        act(&runner, "docker.service", Action::Restart).expect("docker.service is in the catalog");
        assert_eq!(
            runner.calls(),
            vec![vec!["restart".to_string(), "docker".to_string()]],
            "systemctl gets the catalog's spelling"
        );

        // The protection of the panel's own units must not be the one thing that
        // a suffix slips past.
        let err = act(&runner, "paneld.service", Action::Stop).unwrap_err();
        assert!(err.to_string().contains("SSH"), "{err}");
        let err = act(&runner, "panel-web.service", Action::Stop).unwrap_err();
        assert!(err.to_string().contains("SSH"), "{err}");
    }

    #[test]
    fn the_action_spellings_travel_as_snake_case_words() {
        for (raw, action) in [
            ("start", Action::Start),
            ("stop", Action::Stop),
            ("restart", Action::Restart),
            ("reload", Action::Reload),
        ] {
            assert_eq!(Action::parse(raw), Some(action));
            assert_eq!(action.as_str(), raw);
        }
        assert_eq!(Action::parse("poweroff"), None);
    }
}
