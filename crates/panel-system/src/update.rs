//! Package upkeep: which version apt offers for the panel and for docker, and
//! the detached run that installs it.
//!
//! Three things make this module different from the other adapters:
//!
//! * **The run is detached.** `apt-get install kodimans-panel` restarts
//!   `paneld` from its maintainer script. A synchronous call would be killed by
//!   the very upgrade it asked for, and the page would show a broken request
//!   instead of a result. [`Updater::start`] therefore hands the command to
//!   `systemd-run`, which survives the restart, and returns the unit name. The
//!   page polls [`Updater::report`] afterwards: systemd's `ActiveState` plus the
//!   journal tail of that unit are the only truth about how it ended.
//! * **Nothing from the browser reaches apt.** The targets are a closed enum;
//!   the package names, the arguments and the flags are constants here. A
//!   request carries `"panel"` or `"docker"` and nothing else.
//!
//! `--only-upgrade` is used for the panel: an upgrade must never install the
//! package on a host that does not have it. Docker is the opposite case — the
//! panel is allowed to install it — so that target runs a plain
//! `apt-get install -y`.
//!
//! * **The package index is refreshed on purpose.** `apt-cache policy` answers
//!   from the lists that `apt-get update` wrote last, so on a host whose lists
//!   are days old the page shows a version that is no longer on offer — and
//!   hides one that is. [`Updater::start`] therefore runs `apt-get update` as
//!   the unit's `ExecStartPre`, and [`Updater::refresh`] does nothing else: the
//!   page and `panelctl update refresh` can make the "Verfügbar"-Spalte true
//!   again without installing anything.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Result, SystemError};

/// Seconds apt may wait for the dpkg lock (`unattended-upgrades` holds it in
/// the morning). Without this the detached run fails immediately on a busy
/// host, and the operator sees "Could not get lock" instead of a waiting job.
const LOCK_TIMEOUT: &str = "120";

/// Prefix every detached unit carries, so `journalctl -u 'kodimans-update-*'`
/// finds all of them.
pub const UNIT_PREFIX: &str = "kodimans-update-";

/// The unit of a plain `apt-get update` (see [`Updater::refresh`]).
///
/// Separate from the install units because it installs nothing: a host whose
/// lists are stale needs a way to refresh them without asking for an upgrade
/// that may not exist.
pub const INDEX_UNIT: &str = "kodimans-update-index";

/// External programs this module runs. One enum instead of one trait method per
/// binary: a test double matches the tool and the argument vector, and a typo
/// in a binary name is a compile error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// `apt-get` — the install/upgrade itself, always inside the detached unit.
    AptGet,
    /// `apt-cache policy` — installed and candidate version.
    AptCache,
    /// `systemd-run` — creates the transient unit.
    SystemdRun,
    /// `systemctl show` — state of that unit.
    Systemctl,
    /// `journalctl` — the log of that unit, including the last finished run.
    Journalctl,
}

impl Tool {
    /// The binary name, as `PATH` resolves it.
    pub fn bin(self) -> &'static str {
        match self {
            Self::AptGet => "apt-get",
            Self::AptCache => "apt-cache",
            Self::SystemdRun => "systemd-run",
            Self::Systemctl => "systemctl",
            Self::Journalctl => "journalctl",
        }
    }

    /// Absolute path when the usual location exists — the same rule
    /// [`crate::services::CommandRunner::locate`] follows, so a `PATH` that a
    /// unit's `Environment=` shortened cannot hide the tool.
    fn locate(self) -> PathBuf {
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let candidate = Path::new(dir).join(self.bin());
            if candidate.is_file() {
                return candidate;
            }
        }
        PathBuf::from(self.bin())
    }
}

/// Runs one of the [`Tool`]s. The trait exists so that tests can simulate a
/// host without touching its package manager.
pub trait Runner: Send + Sync {
    fn run(&self, tool: Tool, args: &[&str]) -> Result<String>;
    /// `false` when `apt-get` cannot be executed at all: a host without apt is
    /// a state the page has to render, not an error.
    fn available(&self) -> bool;
}

/// The real thing: `apt-get`, `apt-cache`, `systemd-run`, `systemctl` and
/// `journalctl` behind one non-interactive environment.
#[derive(Debug, Clone)]
pub struct CommandRunner {
    /// `None`: resolved on each call ([`Tool::locate`]), so a tool that appears
    /// after the daemon started is found without a restart.
    bin_dir: Option<PathBuf>,
}

impl CommandRunner {
    pub fn new() -> Self {
        Self { bin_dir: None }
    }

    /// Every tool below this directory — for tests and for a host that keeps
    /// apt outside `PATH`.
    pub fn with_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            bin_dir: Some(dir.into()),
        }
    }

    fn path(&self, tool: Tool) -> PathBuf {
        match &self.bin_dir {
            Some(dir) => dir.join(tool.bin()),
            None => tool.locate(),
        }
    }
}

impl Default for CommandRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl Runner for CommandRunner {
    fn run(&self, tool: Tool, args: &[&str]) -> Result<String> {
        let bin = self.path(tool);
        let output = Command::new(&bin)
            .args(args)
            // apt asks before it removes or reconfigures anything, and
            // `needrestart` asks per service. Both would block a request that
            // has no terminal to answer them.
            .stdin(Stdio::null())
            .env("DEBIAN_FRONTEND", "noninteractive")
            .env("APT_LISTCHANGES_FRONTEND", "none")
            .env("NEEDRESTART_MODE", "a")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .output()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    SystemError::Other(format!(
                        "`{}` ist nicht installiert oder nicht im PATH.",
                        bin.display()
                    ))
                } else {
                    SystemError::io(&bin, err)
                }
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if output.status.success() {
            return Ok(stdout);
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("{} {}", bin.display(), args.join(" ")),
            stderr: if stderr.is_empty() {
                stdout.trim().to_string()
            } else {
                stderr
            },
        })
    }

    fn available(&self) -> bool {
        Command::new(self.path(Tool::AptGet))
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
}

/// What the page may ask to update. A closed enum: no package name, no apt
/// argument and no unit name ever comes from a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// The panel's own Debian package.
    Panel,
    /// The container engine.
    Docker,
}

impl Target {
    /// Both targets, in the order the page lists them.
    pub const ALL: [Target; 2] = [Target::Panel, Target::Docker];

    /// The value of a request (`Request::UpdateStart.target`).
    pub fn id(self) -> &'static str {
        match self {
            Self::Panel => "panel",
            Self::Docker => "docker",
        }
    }

    /// German label for the page.
    pub fn label(self) -> &'static str {
        match self {
            Self::Panel => "Panel",
            Self::Docker => "Docker",
        }
    }

    /// apt packet names, most specific first.
    ///
    /// Docker is the interesting case: a host that added Docker's own
    /// repository has `docker-ce`, everybody else has Ubuntu's `docker.io`.
    /// Installing the other one on top is a conflict (both ship
    /// `/usr/bin/docker`), so [`Updater::state`] takes the first package that
    /// is installed — and only falls back to "what could be installed" when
    /// none is.
    pub fn packages(self) -> &'static [&'static str] {
        match self {
            Self::Panel => &["kodimans-panel"],
            Self::Docker => &["docker-ce", "docker.io"],
        }
    }

    /// The systemd unit the target's program runs as, when it has one.
    pub fn unit(self) -> Option<&'static str> {
        match self {
            Self::Panel => None,
            Self::Docker => Some("docker"),
        }
    }

    /// True for the target whose upgrade must not install anything: the panel
    /// package is on the host because somebody installed it, and an update
    /// button must not be a hidden "install me".
    fn only_upgrade(self) -> bool {
        matches!(self, Self::Panel)
    }

    /// Where the panel finds a newer version, for the hint on the page.
    pub fn source_hint(self) -> &'static str {
        match self {
            Self::Panel => {
                "Neue Versionen kommen aus dem signierten Repository \
                 (`kodimans-panel-archive`, siehe docs/INSTALL-UBUNTU.md)."
            }
            Self::Docker => {
                "Installiert wird `docker-ce`, wenn das Docker-Repository eingetragen ist, \
                 sonst Ubuntus `docker.io`."
            }
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "panel" => Some(Self::Panel),
            "docker" => Some(Self::Docker),
            _ => None,
        }
    }

    /// `kodimans-update-panel` — the transient unit name.
    pub fn job_unit(self) -> String {
        format!("{UNIT_PREFIX}{}", self.id())
    }
}

/// One target as apt reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageState {
    pub target: Target,
    /// The package apt was asked about: `docker-ce`, `docker.io`,
    /// `kodimans-panel`.
    pub package: String,
    /// `Installed:` from `apt-cache policy`; `None` when the package is not
    /// installed.
    pub installed: Option<String>,
    /// `Candidate:` — what `apt-get install` would put on the host.
    pub candidate: Option<String>,
    /// `active`/`inactive`/`failed`/`unknown` of [`Target::unit`], `None` for
    /// a target without a service.
    pub service: Option<String>,
}

impl PackageState {
    /// True when apt knows the package at all. `false` means no repository
    /// carries it — the page then says so instead of offering a button that
    /// could only fail.
    pub fn known(&self) -> bool {
        self.installed.is_some() || self.candidate.is_some()
    }

    /// True when the host already has it.
    pub fn installed_now(&self) -> bool {
        self.installed.is_some()
    }

    /// True when apt offers something other than what is installed.
    ///
    /// This compares strings, it does not order versions: `1.10` and `1.9` are
    /// different, which is all the page needs. Whether the difference is an
    /// upgrade, a downgrade or a rebuild decides apt, and the operator sees its
    /// output in the job log.
    pub fn upgradable(&self) -> bool {
        match (&self.installed, &self.candidate) {
            (Some(installed), Some(candidate)) => installed != candidate,
            (None, Some(_)) => true,
            _ => false,
        }
    }

    /// `installiert`, `Update verfügbar`, `nicht installiert`, `unbekannt`.
    pub fn status_text(&self) -> &'static str {
        match (&self.installed, &self.candidate) {
            (Some(_), Some(_)) if self.upgradable() => "Update verfügbar",
            (Some(_), _) => "aktuell",
            (None, Some(_)) => "nicht installiert",
            (None, None) => "unbekannt",
        }
    }

    /// The unit is up — only meaningful when [`Self::service`] is set.
    pub fn service_running(&self) -> bool {
        matches!(
            self.service.as_deref(),
            Some("active" | "activating" | "reloading")
        )
    }
}

/// The last (or running) detached unit — one per target, plus the index refresh
/// [`INDEX_UNIT`], which belongs to no target (`target: None`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobState {
    pub target: Option<Target>,
    /// `kodimans-update-panel`.
    pub unit: String,
    /// systemd's `ActiveState`: `inactive`, `activating`, `active`, `failed`.
    pub active_state: String,
    /// Journal tail of the unit, oldest first. It survives `--collect`, because
    /// journald keeps the unit field after the unit is gone.
    pub log: Vec<String>,
}

impl JobState {
    /// The unit is running right now.
    pub fn running(&self) -> bool {
        matches!(self.active_state.as_str(), "active" | "activating")
    }

    /// systemd gave up on it.
    pub fn failed(&self) -> bool {
        self.active_state == "failed"
    }

    /// True when nothing ever ran — a host that never used the page.
    pub fn empty(&self) -> bool {
        self.unit.is_empty() || (self.log.is_empty() && !self.running() && !self.failed())
    }
}

/// What `/update` shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateReport {
    /// `apt-get` answered `--version`.
    pub available: bool,
    /// Why not, or what else to know.
    pub note: Option<String>,
    pub packages: Vec<PackageState>,
    /// One entry per target, and the index refresh first: it is the run that
    /// decides how old the "Verfügbar"-Spalte is.
    pub jobs: Vec<JobState>,
}

impl UpdateReport {
    pub fn package(&self, target: Target) -> Option<&PackageState> {
        self.packages.iter().find(|state| state.target == target)
    }

    pub fn job(&self, target: Target) -> Option<&JobState> {
        self.jobs.iter().find(|job| job.target == Some(target))
    }

    /// The last `apt-get update` — the only job without a target.
    pub fn index_job(&self) -> Option<&JobState> {
        self.jobs.iter().find(|job| job.target.is_none())
    }

    /// True while any detached unit of this report is still running.
    pub fn busy(&self) -> bool {
        self.jobs.iter().any(JobState::running)
    }
}

/// Reads what apt offers and starts the detached upgrade.
pub struct Updater {
    runner: Box<dyn Runner>,
}

impl Updater {
    pub fn new(runner: Box<dyn Runner>) -> Self {
        Self { runner }
    }

    /// Version of every target plus the state of its last job.
    ///
    /// A failing read never fails the page: a host whose `apt-cache` is
    /// missing, or a target without a repository, becomes a `note` — the other
    /// rows stay readable.
    pub fn report(&self) -> UpdateReport {
        if !self.runner.available() {
            return UpdateReport {
                available: false,
                note: Some(
                    "`apt-get` ist auf diesem Host nicht verfügbar — Updates lassen sich hier \
                     nicht verwalten."
                        .to_string(),
                ),
                packages: Vec::new(),
                jobs: Vec::new(),
            };
        }

        let mut report = UpdateReport {
            available: true,
            ..UpdateReport::default()
        };
        let mut notes = Vec::new();

        // The index first: it is the run that explains a stale "Verfügbar"
        // column, and it belongs to no target.
        report.jobs.push(self.index_job());

        for target in Target::ALL {
            match self.state(target) {
                Ok(state) => report.packages.push(state),
                Err(err) => notes.push(format!("{}: {err}", target.label())),
            }
            report.jobs.push(self.job(target));
        }

        if !notes.is_empty() {
            report.note = Some(notes.join(" "));
        }
        report
    }

    /// Which package of the target applies on this host, and which versions apt
    /// has for it.
    fn state(&self, target: Target) -> Result<PackageState> {
        let mut installable: Option<PackageState> = None;

        for package in target.packages() {
            let raw = self.runner.run(Tool::AptCache, &["policy", package])?;
            let (installed, candidate) = parse_policy(&raw);
            let state = PackageState {
                target,
                package: (*package).to_string(),
                installed,
                candidate,
                service: None,
            };

            // An installed package wins over an installable one: `docker-ce`
            // and `docker.io` both ship `/usr/bin/docker`, so the host must not
            // get the second one on top.
            if state.installed_now() {
                return Ok(self.with_service(state));
            }
            if state.known() && installable.is_none() {
                installable = Some(state);
            }
        }

        Ok(match installable {
            Some(state) => self.with_service(state),
            None => PackageState {
                target,
                package: target.packages()[0].to_string(),
                installed: None,
                candidate: None,
                service: None,
            },
        })
    }

    fn with_service(&self, mut state: PackageState) -> PackageState {
        if let Some(unit) = state.target.unit() {
            state.service = self.unit_state(unit);
        }
        state
    }

    /// `ActiveState` of one unit; `None` when systemd cannot be asked.
    fn unit_state(&self, unit: &str) -> Option<String> {
        let raw = self
            .runner
            .run(
                Tool::Systemctl,
                &["show", "-p", "ActiveState", "--value", unit],
            )
            .ok()?;
        first_line(&raw)
    }

    /// State and log tail of the target's last detached run.
    fn job(&self, target: Target) -> JobState {
        self.job_of(target.job_unit(), Some(target))
    }

    /// State and log tail of the last `apt-get update` (see [`Self::refresh`]).
    fn index_job(&self) -> JobState {
        self.job_of(INDEX_UNIT.to_string(), None)
    }

    /// One unit's `ActiveState` plus its journal tail.
    fn job_of(&self, unit: String, target: Option<Target>) -> JobState {
        let active_state = self
            .unit_state(&unit)
            .unwrap_or_else(|| "unknown".to_string());
        let log = self
            .runner
            .run(
                Tool::Journalctl,
                &["--no-pager", "-o", "cat", "-n", "20", "-u", &unit],
            )
            .map(|raw| {
                raw.lines()
                    .flat_map(progress_segments)
                    .filter(|line| !line.is_empty() && line != "-- No entries --")
                    // `--collect` removes the transient unit after the run, and
                    // systemd keeps logging that it cannot find the file
                    // afterwards ("<unit>: Failed to open /run/systemd/
                    // transient/…"). It is noise about a unit that is gone on
                    // purpose, not output of the upgrade.
                    .filter(|line| !line.contains(TRANSIENT_UNIT_NOISE))
                    .collect()
            })
            .unwrap_or_default();

        JobState {
            target,
            unit,
            active_state,
            log,
        }
    }

    /// Hand one target's upgrade to `systemd-run` and answer with the fresh
    /// report.
    ///
    /// The command runs in its own unit, so it survives the `paneld` restart
    /// that a panel upgrade triggers. Nothing from the request reaches the
    /// argument vector: the package name comes from [`Target::packages`], the
    /// unit name from [`Target::job_unit`].
    ///
    /// `apt-get update` runs first, as the unit's `ExecStartPre`: the versions
    /// this method compares come from `apt-cache policy`, i.e. from the lists of
    /// the *last* refresh, and an install must not act on those.
    pub fn start(&self, target: Target) -> Result<UpdateReport> {
        if !self.runner.available() {
            return Err(SystemError::Invalid(
                "`apt-get` ist auf diesem Host nicht verfügbar.".to_string(),
            ));
        }

        let state = self.state(target)?;
        if !state.known() {
            return Err(SystemError::Invalid(format!(
                "apt findet kein Paket für {}. {}",
                target.label(),
                target.source_hint()
            )));
        }
        if target.only_upgrade() && !state.installed_now() {
            return Err(SystemError::Invalid(
                "Das Panel-Paket ist auf diesem Host nicht installiert — eine \
                 Tarball-Installation wird mit `packaging/proxmox/push-and-test.sh` \
                 aktualisiert, nicht mit apt."
                    .to_string(),
            ));
        }
        if state.installed_now() && !state.upgradable() {
            return Err(SystemError::Invalid(format!(
                "{} ist bereits aktuell ({}) laut Paketindex. Falls der Index veraltet ist: \
                 \"Index aktualisieren\" auf der Seite bzw. `panelctl update refresh`.",
                target.label(),
                state.installed.as_deref().unwrap_or("unbekannt")
            )));
        }

        let running = self.job(target);
        if running.running() {
            return Err(SystemError::Invalid(format!(
                "Für {} läuft bereits ein Update ({}). Bitte den Lauf abwarten.",
                target.label(),
                running.unit
            )));
        }

        // An install refreshes the index itself; a refresh that is already
        // running would only fight it for the dpkg lock.
        let index = self.index_job();
        if index.running() {
            return Err(SystemError::Invalid(format!(
                "Der Paketindex wird gerade aktualisiert ({}). Bitte kurz warten und \
                 erneut starten.",
                index.unit
            )));
        }

        let unit = target.job_unit();
        let description = format!("Kodimans Panel: {}", target.label());
        let apt = Tool::AptGet.locate();
        let apt = apt.to_str().unwrap_or("apt-get");
        let lock = format!("DPkg::Lock::Timeout={LOCK_TIMEOUT}");
        // A property line systemd parses, not a shell command: the value is the
        // argument vector of `apt-get update` and carries no request data.
        let refresh = format!("ExecStartPre={apt} -q -o {lock} update");

        let mut command: Vec<String> = vec![
            "install".into(),
            "-y".into(),
            "-q".into(),
            "-o".into(),
            lock,
        ];
        if target.only_upgrade() {
            command.push("--only-upgrade".into());
        }
        command.push(state.package.clone());

        let mut args: Vec<&str> = vec![
            "--collect",
            "--unit",
            &unit,
            "--description",
            &description,
            "--property",
            &refresh,
            "--setenv",
            "DEBIAN_FRONTEND=noninteractive",
            "--setenv",
            "NEEDRESTART_MODE=a",
            "--",
            apt,
        ];
        args.extend(command.iter().map(String::as_str));

        self.runner.run(Tool::SystemdRun, &args)?;

        let mut report = self.report();
        mark_running(&mut report, Some(target));
        Ok(report)
    }

    /// Refresh the package index without installing anything (`apt-get
    /// update`, detached).
    ///
    /// [`Self::report`] and [`Self::start`] read what `apt-cache policy` says,
    /// and that is the index `apt-get update` wrote last. On a host whose lists
    /// are old the page therefore shows a version that is gone and hides the one
    /// that is — with no button to do anything about it. This is that button: it
    /// changes nothing on the host except the lists, and it runs in its own unit
    /// for the same reason the upgrades do (root, a slow network, no request
    /// that could time out).
    pub fn refresh(&self) -> Result<UpdateReport> {
        if !self.runner.available() {
            return Err(SystemError::Invalid(
                "`apt-get` ist auf diesem Host nicht verfügbar.".to_string(),
            ));
        }

        let index = self.index_job();
        if index.running() {
            return Err(SystemError::Invalid(format!(
                "Der Paketindex wird bereits aktualisiert ({}). Bitte den Lauf abwarten.",
                index.unit
            )));
        }

        // An upgrade refreshes the index itself; starting a refresh next to it
        // would only wait for the dpkg lock and repeat what that run does anyway.
        if let Some(job) = self
            .report()
            .jobs
            .into_iter()
            .find(|job| job.target.is_some() && job.running())
        {
            return Err(SystemError::Invalid(format!(
                "Für {} läuft gerade ein Update ({}); dieser Lauf aktualisiert den Index \
                 ohnehin — bitte abwarten.",
                job.target.map(Target::label).unwrap_or("ein Ziel"),
                job.unit
            )));
        }

        let apt = Tool::AptGet.locate();
        let apt = apt.to_str().unwrap_or("apt-get");
        let lock = format!("DPkg::Lock::Timeout={LOCK_TIMEOUT}");

        let args: Vec<&str> = vec![
            "--collect",
            "--unit",
            INDEX_UNIT,
            "--description",
            "Kodimans Panel: Paketindex",
            "--setenv",
            "DEBIAN_FRONTEND=noninteractive",
            "--",
            apt,
            "-q",
            "-o",
            &lock,
            "update",
        ];
        self.runner.run(Tool::SystemdRun, &args)?;

        let mut report = self.report();
        mark_running(&mut report, None);
        Ok(report)
    }
}

/// `systemd-run` returns as soon as the unit exists, and `ActiveState` may still
/// read `inactive` for a moment. The page then says "läuft" instead of "nichts
/// passiert". `None` is the index unit, which belongs to no target.
fn mark_running(report: &mut UpdateReport, target: Option<Target>) {
    if let Some(job) = report.jobs.iter_mut().find(|job| job.target == target) {
        if !job.running() {
            job.active_state = "activating".to_string();
        }
    }
}

/// `systemd`'s complaint after `--collect` removed the transient unit file;
/// the run itself is over at that point.
const TRANSIENT_UNIT_NOISE: &str = "Failed to open /run/systemd/transient/";

/// One journal line, split at the carriage returns `dpkg` writes for its
/// progress meter.
///
/// `apt-get` reads the dpkg status database on every run and reports it as
/// `(Lese Datenbank ... 5%\r…10%\r…100%)`, one line for the whole ramp. Seen on
/// the page that is one absurdly long line whose visible part is the *first*
/// percentage, not the last. The last non-empty segment is the state the line
/// ended in, so that is what the operator gets.
fn progress_segments(line: &str) -> Vec<String> {
    let segments: Vec<String> = line
        .split('\r')
        .map(|segment| segment.trim_end().to_string())
        .filter(|segment| !segment.is_empty())
        .collect();
    match segments.len() {
        0 => Vec::new(),
        1 => segments,
        _ => segments
            .into_iter()
            .last()
            .map(|last| vec![last])
            .unwrap_or_default(),
    }
}

/// The first non-empty, trimmed line — `systemctl --value` prints exactly one.
fn first_line(raw: &str) -> Option<String> {
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

/// `Installed:`/`Candidate:` out of `apt-cache policy <pkg>`.
fn parse_policy(raw: &str) -> (Option<String>, Option<String>) {
    let mut installed = None;
    let mut candidate = None;

    for line in raw.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Installed:") {
            installed = policy_version(value);
        } else if let Some(value) = line.strip_prefix("Candidate:") {
            candidate = policy_version(value);
        }
    }

    (installed, candidate)
}

/// `(none)` is apt's word for "no version", not a version string.
fn policy_version(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty() || value == "(none)" {
        None
    } else {
        Some(value.to_string())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    const PANEL_UPGRADE: &str = "kodimans-panel:\n  Installed: 0.1.0-rc1\n  Candidate: 0.1.0-rc2\n  Version table:\n     0.1.0-rc2 500\n";
    const PANEL_CURRENT: &str = "kodimans-panel:\n  Installed: 0.1.0-rc2\n  Candidate: 0.1.0-rc2\n";
    const PANEL_MISSING: &str = "kodimans-panel:\n  Installed: (none)\n  Candidate: 0.1.0-rc2\n";
    const DOCKER_UBUNTU: &str = "docker.io:\n  Installed: (none)\n  Candidate: 24.0.7-0ubuntu4\n";
    const DOCKER_CE_CURRENT: &str =
        "docker-ce:\n  Installed: 5:27.3.1-1\n  Candidate: 5:27.3.1-1\n";
    const DOCKER_UBUNTU_UPGRADE: &str =
        "docker.io:\n  Installed: 24.0.7-0ubuntu3\n  Candidate: 24.0.7-0ubuntu4\n";

    type Calls = Arc<Mutex<Vec<(Tool, Vec<String>)>>>;

    /// A host whose apt and systemd answer from fixed strings.
    #[derive(Clone)]
    struct FakeRunner {
        calls: Calls,
        available: bool,
        policy: Vec<(&'static str, &'static str)>,
        show: Vec<(&'static str, &'static str)>,
        journal: &'static str,
    }

    impl FakeRunner {
        fn new() -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                available: true,
                policy: Vec::new(),
                show: Vec::new(),
                journal: "",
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

        fn journal(mut self, log: &'static str) -> Self {
            self.journal = log;
            self
        }
    }

    impl Runner for FakeRunner {
        fn run(&self, tool: Tool, args: &[&str]) -> Result<String> {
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
                Tool::Journalctl => Ok(self.journal.to_string()),
                Tool::SystemdRun | Tool::AptGet => Ok(String::new()),
            }
        }

        fn available(&self) -> bool {
            self.available
        }
    }

    fn updater(runner: FakeRunner) -> Updater {
        Updater::new(Box::new(runner))
    }

    fn systemd_run_args(calls: &Calls) -> Vec<String> {
        calls
            .lock()
            .unwrap()
            .iter()
            .find(|(tool, _)| *tool == Tool::SystemdRun)
            .map(|(_, args)| args.clone())
            .expect("systemd-run was never called")
    }

    #[test]
    fn the_report_names_both_targets_and_their_versions() {
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL_CURRENT)
            .policy("docker.io", DOCKER_UBUNTU)
            .unit("docker", "active")
            .journal("Setting up kodimans-panel (0.1.0-rc2) ...\n");

        let report = updater(runner).report();

        assert!(report.available);
        assert_eq!(report.packages.len(), 2);

        let panel = report.package(Target::Panel).unwrap();
        assert_eq!(panel.installed.as_deref(), Some("0.1.0-rc2"));
        assert_eq!(panel.status_text(), "aktuell");
        assert!(!panel.upgradable());

        let docker = report.package(Target::Docker).unwrap();
        assert_eq!(docker.package, "docker.io");
        assert_eq!(docker.status_text(), "nicht installiert");
        assert!(docker.upgradable());
        assert!(docker.service_running(), "docker läuft");

        let job = report.job(Target::Panel).unwrap();
        assert_eq!(job.unit, "kodimans-update-panel");
        assert_eq!(job.active_state, "inactive");
        assert_eq!(job.log, vec!["Setting up kodimans-panel (0.1.0-rc2) ..."]);
    }

    #[test]
    fn an_installed_docker_ce_wins_over_the_distribution_package() {
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL_CURRENT)
            .policy("docker-ce", DOCKER_CE_CURRENT)
            .policy("docker.io", DOCKER_UBUNTU);

        let report = updater(runner).report();
        let docker = report.package(Target::Docker).unwrap();

        assert_eq!(
            docker.package, "docker-ce",
            "docker.io und docker-ce kollidieren — das installierte Paket zählt"
        );
        assert!(docker.installed_now());
        assert!(!docker.upgradable());
    }

    #[test]
    fn a_panel_update_runs_detached_and_only_upgrades() {
        let runner = FakeRunner::new().policy("kodimans-panel", PANEL_UPGRADE);
        let calls = runner.calls.clone();

        let report = updater(runner).start(Target::Panel).expect("start");
        let args = systemd_run_args(&calls);

        assert!(args
            .windows(2)
            .any(|pair| pair == ["--unit", "kodimans-update-panel"]));
        assert!(args.iter().any(|arg| arg == "--collect"));
        assert!(args.contains(&"--only-upgrade".to_string()), "{args:?}");
        assert_eq!(args.last().unwrap(), "kodimans-panel");
        assert!(
            !args.iter().any(|arg| arg == "-c" || arg == "sh"),
            "keine Shell: {args:?}"
        );

        let job = report.job(Target::Panel).unwrap();
        assert_eq!(job.active_state, "activating", "die Seite zeigt den Lauf");
    }

    #[test]
    fn a_docker_run_may_install_and_takes_the_available_package() {
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL_CURRENT)
            .policy("docker.io", DOCKER_UBUNTU);
        let calls = runner.calls.clone();

        updater(runner).start(Target::Docker).expect("start");
        let args = systemd_run_args(&calls);

        assert!(!args.contains(&"--only-upgrade".to_string()), "{args:?}");
        assert_eq!(args.last().unwrap(), "docker.io");
        assert!(args.contains(&"kodimans-update-docker".to_string()));
    }

    #[test]
    fn an_up_to_date_target_is_not_started_again() {
        let runner = FakeRunner::new().policy("kodimans-panel", PANEL_CURRENT);
        let calls = runner.calls.clone();

        let err = updater(runner).start(Target::Panel).unwrap_err();

        assert!(err.to_string().contains("bereits aktuell"), "{err}");
        assert!(
            calls
                .lock()
                .unwrap()
                .iter()
                .all(|(tool, _)| *tool != Tool::SystemdRun),
            "nichts darf gestartet werden"
        );
    }

    #[test]
    fn a_running_job_blocks_a_second_start() {
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL_UPGRADE)
            .unit("kodimans-update-panel", "active");
        let calls = runner.calls.clone();

        let err = updater(runner).start(Target::Panel).unwrap_err();

        assert!(err.to_string().contains("läuft bereits"), "{err}");
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .all(|(tool, _)| *tool != Tool::SystemdRun));
    }

    #[test]
    fn a_panel_without_the_debian_package_gets_the_tarball_hint() {
        let runner = FakeRunner::new().policy("kodimans-panel", PANEL_MISSING);

        let err = updater(runner).start(Target::Panel).unwrap_err();

        assert!(err.to_string().contains("nicht installiert"), "{err}");
        assert!(err.to_string().contains("push-and-test.sh"), "{err}");
    }

    #[test]
    fn a_host_without_a_repository_is_a_state_not_an_error() {
        // Neither docker-ce nor docker.io: apt knows nothing about docker.
        let runner = FakeRunner::new().policy("kodimans-panel", PANEL_CURRENT);

        let report = updater(runner).report();
        let docker = report.package(Target::Docker).unwrap();

        assert!(!docker.known());
        assert_eq!(docker.status_text(), "unbekannt");
        assert!(report.note.is_none(), "keine Fehlermeldung nötig");
    }

    #[test]
    fn a_host_without_apt_renders_a_note() {
        let mut runner = FakeRunner::new();
        runner.available = false;

        let report = updater(runner).report();

        assert!(!report.available);
        assert!(report.packages.is_empty());
        assert!(report.note.unwrap().contains("apt-get"));
    }

    #[test]
    fn apts_none_is_not_a_version() {
        assert_eq!(
            parse_policy(PANEL_MISSING),
            (None, Some("0.1.0-rc2".into()))
        );
        assert_eq!(
            parse_policy(DOCKER_UBUNTU_UPGRADE),
            (
                Some("24.0.7-0ubuntu3".into()),
                Some("24.0.7-0ubuntu4".into())
            )
        );
        assert_eq!(parse_policy(""), (None, None));
    }

    #[test]
    fn the_collect_noise_of_a_finished_run_is_not_a_log_line() {
        // Live on the test VM: after `--collect` removed the unit file, systemd
        // kept logging that it could not open it. The line looks like a failure
        // and the run was fine.
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL_CURRENT)
            .journal(
                "Setting up kodimans-panel (0.2.4) ...\n\
                 kodimans-update-panel.service: Deactivated successfully.\n\
                 kodimans-update-panel.service: Failed to open \
                 /run/systemd/transient/kodimans-update-panel.service: \
                 No such file or directory\n",
            );

        let report = updater(runner).report();
        let job = report.job(Target::Panel).unwrap();

        assert_eq!(job.log.len(), 2, "log: {:?}", job.log);
        assert!(job.log.iter().all(|line| !line.contains("Failed to open")));
    }

    #[test]
    fn a_carriage_return_progress_line_keeps_its_last_segment() {
        // `dpkg` reports "reading the database" with `\r` between the steps; the
        // page showed the whole ramp as one line, starting at 5%.
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL_CURRENT)
            .journal(
                "(Lese Datenbank ... 5%\r(Lese Datenbank ... 50%\r\
                 (Lese Datenbank ... 100%\n\
                 Entpacken von kodimans-panel (0.2.4) über (0.2.3) ...\n",
            );

        let report = updater(runner).report();
        let job = report.job(Target::Panel).unwrap();

        assert_eq!(
            job.log,
            vec![
                "(Lese Datenbank ... 100%".to_string(),
                "Entpacken von kodimans-panel (0.2.4) über (0.2.3) ...".to_string(),
            ]
        );
    }

    #[test]
    fn an_empty_journal_is_no_log() {
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL_CURRENT)
            .journal("-- No entries --\n");

        let report = updater(runner).report();
        let job = report.job(Target::Panel).unwrap();

        assert!(job.log.is_empty(), "journalctl sagt nur „keine Einträge“");
        assert!(job.empty(), "ohne Lauf gibt es keine Karte");
    }

    #[test]
    fn the_real_runner_is_a_note_without_apt() {
        // The real `CommandRunner`: a dev laptop has no apt, and that path has
        // to answer a note instead of an error.
        let runner = CommandRunner::new();
        if runner.available() {
            return;
        }

        let report = Updater::new(Box::new(runner)).report();
        assert!(!report.available);
        assert!(report.note.is_some());
        assert!(report.packages.is_empty());
    }

    #[test]
    fn every_target_roundtrips_through_its_request_value() {
        for target in Target::ALL {
            assert_eq!(Target::parse(target.id()), Some(target));
            assert!(target.job_unit().starts_with(UNIT_PREFIX));
        }
        assert_eq!(Target::parse("nginx"), None);
        assert!(
            INDEX_UNIT.starts_with(UNIT_PREFIX),
            "`journalctl -u 'kodimans-update-*'` muss den Refresh mitfinden"
        );
    }

    #[test]
    fn every_install_refreshes_the_index_before_it_installs() {
        // `apt-cache policy` answers from the lists of the last refresh; an
        // install must not act on a week-old candidate.
        let runner = FakeRunner::new().policy("kodimans-panel", PANEL_UPGRADE);
        let calls = runner.calls.clone();

        updater(runner).start(Target::Panel).expect("start");
        let args = systemd_run_args(&calls);

        let property = args
            .iter()
            .position(|arg| arg == "--property")
            .unwrap_or_else(|| panic!("kein --property in {args:?}"));
        let value = &args[property + 1];
        assert!(value.starts_with("ExecStartPre="), "{value}");
        assert!(value.contains("apt-get"), "{value}");
        assert!(
            value.ends_with(" update"),
            "der Vortrab ist genau `apt-get update`: {value}"
        );
        assert!(
            !value.contains("install"),
            "kein zweiter Install-Lauf: {value}"
        );
        assert_eq!(args.last().unwrap(), "kodimans-panel");
    }

    #[test]
    fn a_refresh_runs_apt_get_update_in_its_own_unit() {
        let runner = FakeRunner::new().policy("kodimans-panel", PANEL_CURRENT);
        let calls = runner.calls.clone();

        let report = updater(runner).refresh().expect("refresh");
        let args = systemd_run_args(&calls);

        assert!(
            args.windows(2)
                .any(|pair| pair == ["--unit", "kodimans-update-index"]),
            "{args:?}"
        );
        assert!(args.contains(&"--collect".to_string()));
        assert_eq!(args.last().unwrap(), "update");
        assert!(
            !args.iter().any(|arg| arg == "install"),
            "ein Refresh installiert nichts: {args:?}"
        );
        assert!(
            !args.iter().any(|arg| arg == "-c" || arg == "sh"),
            "keine Shell: {args:?}"
        );

        let job = report.index_job().expect("der Index steht im Bericht");
        assert_eq!(job.unit, "kodimans-update-index");
        assert!(job.target.is_none(), "der Index gehört zu keinem Ziel");
        assert_eq!(job.active_state, "activating");
    }

    #[test]
    fn a_running_refresh_is_not_started_twice() {
        let runner = FakeRunner::new().unit("kodimans-update-index", "active");
        let calls = runner.calls.clone();

        let err = updater(runner).refresh().unwrap_err();

        assert!(err.to_string().contains("bereits aktualisiert"), "{err}");
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .all(|(tool, _)| *tool != Tool::SystemdRun));
    }

    #[test]
    fn an_install_waits_for_a_refresh_that_is_running() {
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL_UPGRADE)
            .unit("kodimans-update-index", "activating");
        let calls = runner.calls.clone();

        let err = updater(runner).start(Target::Panel).unwrap_err();

        assert!(err.to_string().contains("Paketindex"), "{err}");
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .all(|(tool, _)| *tool != Tool::SystemdRun));
    }

    #[test]
    fn a_refresh_waits_for_an_install_that_is_running() {
        let runner = FakeRunner::new()
            .policy("kodimans-panel", PANEL_UPGRADE)
            .unit("kodimans-update-panel", "active");
        let calls = runner.calls.clone();

        let err = updater(runner).refresh().unwrap_err();

        assert!(err.to_string().contains("kodimans-update-panel"), "{err}");
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .all(|(tool, _)| *tool != Tool::SystemdRun));
    }

    #[test]
    fn the_report_starts_with_the_index_job() {
        let runner = FakeRunner::new().policy("kodimans-panel", PANEL_CURRENT);

        let report = updater(runner).report();

        assert_eq!(report.jobs.len(), 3, "Index plus zwei Ziele");
        assert!(report.jobs[0].target.is_none());
        assert_eq!(report.jobs[0].unit, INDEX_UNIT);
    }
}
