//! Application projects: one hardened systemd unit per site.
//!
//! A site that runs a Node, Python or Go program needs three things the panel
//! can generate: a unit that starts the program in the active release, a
//! restart after every deploy, and a vhost that proxies to the port the
//! program listens on. This module owns the first two; the third is the normal
//! vhost pipeline with `SiteKind::ReverseProxy`.
//!
//! Invariants, mirroring the nginx and PHP adapters:
//! * A unit file is only kept when `systemd` accepted it. A failed
//!   `daemon-reload`/`restart` restores the previous file byte for byte.
//! * Nothing is reloaded on a host without systemd (the dev sandbox on macOS):
//!   the file is rendered and reported, but no reload is claimed.
//! * Every interpolated value is validated in `panel_core::AppProject` and
//!   quoted here, so a start command cannot become a second directive.
//!
//! Why not `DynamicUser=yes` in production: the release belongs to `web_user`
//! and a dynamic user cannot read a tree that is not world-readable. The unit
//! therefore runs as the site user and gets `ProtectSystem=strict` with
//! `ReadWritePaths=<site_root>` — the site's own tree is the only place it may
//! write. Without a `web_user` (dev profile) the unit falls back to
//! `DynamicUser=yes`, which needs no account at all.

use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use panel_core::{AppProject, Slug};

use crate::config::{Config, ProfileKind};
use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::nginx::{conf_path, write_atomic};

/// Directory name every generated unit starts with.
pub const UNIT_PREFIX: &str = "kodimans-";

/// Lines a log request returns when the caller does not ask for a count.
pub const DEFAULT_LOG_LINES: u32 = 50;
/// Upper bound for [`ProjectInstaller::logs`].
pub const MAX_LOG_LINES: u32 = 500;

/// `kodimans-<slug>.service` — the name systemd uses.
pub fn unit_name(slug: &Slug) -> String {
    format!("{UNIT_PREFIX}{}.service", slug.as_str())
}

/// The three verbs a project page offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    Restart,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

/// Runs one `systemctl` call. The trait exists so that tests can drive the
/// installer on a host without touching its service manager.
pub trait Runner: Send + Sync {
    fn run(&self, args: &[&str]) -> Result<String>;
    /// The tail of the unit's journal, oldest first.
    fn journal(&self, unit: &str, lines: u32) -> Result<String>;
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

    fn journal(&self, unit: &str, lines: u32) -> Result<String> {
        let bin = journal_bin();
        let count = format!("-n{lines}");
        let output = Command::new(&bin)
            .args(["--unit", unit, &count, "--no-pager", "--output=short-iso"])
            .stdin(std::process::Stdio::null())
            .env("SYSTEMD_PAGER", "cat")
            .env("SYSTEMD_COLORS", "0")
            .env("LANG", "C")
            .output()
            .map_err(|err| SystemError::io(&bin, err))?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if output.status.success() {
            return Ok(stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("{} --unit {unit} {count}", bin.display()),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        })
    }
}

/// `journalctl` lives next to `systemctl` on every systemd host.
fn journal_bin() -> PathBuf {
    for candidate in ["/usr/bin/journalctl", "/bin/journalctl"] {
        if Path::new(candidate).is_file() {
            return PathBuf::from(candidate);
        }
    }
    PathBuf::from("journalctl")
}

/// What the project page shows about the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectStatus {
    /// `kodimans-<slug>.service`
    pub unit: String,
    /// `<units>/kodimans-<slug>.service`
    pub unit_path: PathBuf,
    /// The unit file exists.
    pub exists: bool,
    /// `active`, `failed`, `inactive` — systemd's own words.
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: Option<u32>,
    pub restarts: Option<u32>,
    /// `ExecMainStartTimestamp`, as systemd prints it.
    pub since: Option<String>,
    /// The program accepted a TCP connection on its port.
    pub reachable: bool,
    /// Port from the rendered unit; `None` when it cannot be read.
    pub port: Option<u16>,
}

impl ProjectStatus {
    /// `active`, `reloading` and `activating` are "up" for an operator.
    pub fn running(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "active" | "reloading" | "activating"
        )
    }

    pub fn failed(&self) -> bool {
        self.active_state == "failed"
    }
}

/// Writes, starts and removes one project unit.
pub struct ProjectInstaller {
    config: Config,
    layout: Layout,
    runner: Box<dyn Runner>,
}

impl ProjectInstaller {
    pub fn new(config: Config) -> Self {
        let layout = config.layout();
        Self {
            config,
            layout,
            runner: Box::new(CommandRunner::locate()),
        }
    }

    /// Drive the installer with a different `systemctl` (tests).
    pub fn with_runner(mut self, runner: Box<dyn Runner>) -> Self {
        self.runner = runner;
        self
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// `<units>/kodimans-<slug>.service`
    pub fn unit_path(&self, slug: &Slug) -> PathBuf {
        self.layout.units.join(unit_name(slug))
    }

    /// The unit file of `slug` if the panel wrote one.
    pub fn existing_unit(&self, slug: &Slug) -> Option<PathBuf> {
        let path = self.unit_path(slug);
        path.is_file().then_some(path)
    }

    /// True on a host where a unit can actually be started.
    fn systemd(&self) -> bool {
        self.config.profile == ProfileKind::Production && self.runner.available()
    }
}

/// Quote a value for a systemd directive.
///
/// `WorkingDirectory=` and `Environment=` accept C-style escapes inside double
/// quotes; paths with a space (the macOS sandbox below `Application Support`)
/// are the reason this exists at all.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Port from a rendered unit (`Environment="PORT=3000"`).
///
/// Reading it back instead of passing it around keeps [`ProjectStatus`] honest:
/// the number a probe uses is the number the running unit carries.
pub fn port_from_unit(text: &str) -> Option<u16> {
    text.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix("Environment=")?;
        let rest = rest.trim().trim_matches('"');
        let value = rest.strip_prefix("PORT=")?;
        value.trim_matches('"').parse::<u16>().ok()
    })
}

/// Whether anything accepts a TCP connection on `127.0.0.1:port`.
///
/// A few short attempts, because a unit that just restarted needs a moment to
/// bind. The whole probe stays below a second and a half.
pub fn port_open(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    for _ in 0..5 {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

impl ProjectInstaller {
    /// Render the unit file for `slug`. Pure function: no filesystem writes.
    pub fn render_unit(&self, slug: &Slug, project: &AppProject) -> Result<String> {
        project.validate()?;

        let docroot = quote(&conf_path(&self.layout.docroot(slug))?);
        let site_root = quote(&conf_path(&self.layout.site_root(slug))?);

        let mut out = String::new();
        out.push_str("# managed by kodimans-server-panel - do not edit, changes are overwritten\n");
        out.push_str(&format!(
            "# site: {slug} · runtime: {runtime}{version}\n",
            runtime = project.runtime,
            version = if project.version.is_empty() {
                String::new()
            } else {
                format!(" {}", project.version)
            }
        ));
        out.push_str("\n[Unit]\n");
        out.push_str(&format!(
            "Description=Kodimans project {slug} ({label})\n\
             After=network-online.target\n\
             Wants=network-online.target\n",
            label = project.runtime.label()
        ));
        out.push_str(&format!("SyslogIdentifier={UNIT_PREFIX}{slug}\n"));

        out.push_str("\n[Service]\n");
        out.push_str("Type=simple\n");
        out.push_str(&format!("WorkingDirectory={docroot}\n"));
        match self.config.web_user.as_deref() {
            // The site user owns the release; a dynamic user could not read it.
            Some(user) => out.push_str(&format!("User={user}\nGroup={user}\n")),
            // No site user on this host (dev profile): systemd allocates one.
            None => out.push_str("DynamicUser=yes\n"),
        }
        out.push_str(&format!(
            "Environment={}\n",
            quote(&format!("PORT={}", project.port))
        ));
        for var in &project.env {
            out.push_str(&format!(
                "Environment={}\n",
                quote(&format!("{}={}", var.name, var.value))
            ));
        }
        out.push_str(&format!("ExecStart={}\n", project.command));

        // Restart policy: an application that crashes should come back, and a
        // deploy does not have to remember to start it.
        out.push_str("Restart=always\nRestartSec=2s\nTimeoutStopSec=20s\n");
        out.push_str("StandardOutput=journal\nStandardError=journal\n");

        // Hardening. `MemoryDenyWriteExecute` is deliberately absent: V8 and
        // PyPy allocate executable memory for their JIT, and the directive
        // would break every Node project. `SystemCallFilter=@system-service`
        // is the set systemd recommends for network daemons.
        out.push_str(
            "NoNewPrivileges=yes\n\
             PrivateTmp=yes\n\
             PrivateDevices=yes\n\
             ProtectSystem=strict\n\
             ProtectHome=yes\n\
             ProtectKernelTunables=yes\n\
             ProtectKernelModules=yes\n\
             ProtectKernelLogs=yes\n\
             ProtectControlGroups=yes\n\
             ProtectClock=yes\n\
             ProtectHostname=yes\n\
             RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n\
             RestrictNamespaces=yes\n\
             RestrictRealtime=yes\n\
             RestrictSUIDSGID=yes\n\
             LockPersonality=yes\n\
             CapabilityBoundingSet=\n\
             AmbientCapabilities=\n\
             SystemCallArchitectures=native\n\
             SystemCallFilter=@system-service\n\
             SystemCallErrorNumber=EPERM\n\
             UMask=0027\n",
        );
        // Under `ProtectSystem=strict` the whole tree is read-only; the site's
        // own directory is the one place an upload or a cache may go.
        out.push_str(&format!("ReadWritePaths={site_root}\n"));

        out.push_str("\n[Install]\nWantedBy=multi-user.target\n");

        Ok(out)
    }
}

impl ProjectInstaller {
    /// Write the unit, reload systemd and (re)start the program.
    ///
    /// A failure anywhere after the write restores the previous file and reloads
    /// again, so a broken command cannot leave the host with a unit that fails
    /// on every boot.
    pub fn apply(&self, slug: &Slug, project: &AppProject) -> Result<ProjectStatus> {
        let body = self.render_unit(slug, project)?;
        let path = self.unit_path(slug);
        let previous = std::fs::read_to_string(&path).ok();
        write_atomic(&path, &body)?;

        if !self.systemd() {
            // Sandbox / host without systemd: the file is the whole result, and
            // nothing claims to have been started.
            return self.status(slug);
        }

        let unit = unit_name(slug);

        if let Err(err) = self.runner.run(&["daemon-reload"]) {
            let _ = self.rollback(slug, previous.as_deref());
            return Err(err);
        }
        // `enable` is idempotent and only decides what happens at boot; a
        // failure still has to roll back, because the operator asked for a
        // project that survives a reboot.
        if let Err(err) = self.runner.run(&["enable", &unit]) {
            let _ = self.rollback(slug, previous.as_deref());
            return Err(err);
        }
        if let Err(err) = self.runner.run(&["restart", &unit]) {
            let _ = self.rollback(slug, previous.as_deref());
            // The previous unit, if there was one, is running again.
            if previous.is_some() {
                let _ = self.runner.run(&["restart", &unit]);
            }
            return Err(err);
        }

        self.status(slug)
    }

    /// Stop, disable and delete the unit. `Ok(false)` means there was none.
    pub fn remove(&self, slug: &Slug) -> Result<bool> {
        let path = self.unit_path(slug);
        if !path.is_file() {
            return Ok(false);
        }

        // Stopping is best effort: a unit that cannot stop (already dead, a
        // typo in the command) must not keep the file on disk forever.
        if self.systemd() {
            let unit = unit_name(slug);
            let _ = self.runner.run(&["stop", &unit]);
            let _ = self.runner.run(&["disable", &unit]);
        }

        std::fs::remove_file(&path).map_err(|err| SystemError::io(&path, err))?;

        if self.systemd() {
            self.runner.run(&["daemon-reload"])?;
        }
        Ok(true)
    }
}

impl ProjectInstaller {
    /// Start, stop or restart the unit.
    ///
    /// Refused when there is no unit: a page that offers "start" for a site
    /// without a project would otherwise report a systemd error nobody can fix
    /// from the panel.
    pub fn act(&self, slug: &Slug, action: Action) -> Result<ProjectStatus> {
        if !self.unit_path(slug).is_file() {
            return Err(SystemError::Invalid(format!(
                "site `{slug}` has no project unit; save the project first"
            )));
        }
        if self.systemd() {
            self.runner.run(&[action.as_str(), &unit_name(slug)])?;
        }
        self.status(slug)
    }

    /// The unit state plus a port probe. `Ok` with `exists: false` when the
    /// site has no project.
    pub fn status(&self, slug: &Slug) -> Result<ProjectStatus> {
        let path = self.unit_path(slug);
        let text = std::fs::read_to_string(&path).ok();
        let exists = text.is_some();
        let port = text.as_deref().and_then(port_from_unit);

        let mut status = ProjectStatus {
            unit: unit_name(slug),
            unit_path: path,
            exists,
            active_state: if exists { "unknown" } else { "absent" }.to_string(),
            sub_state: String::new(),
            main_pid: None,
            restarts: None,
            since: None,
            reachable: false,
            port,
        };

        if !exists {
            return Ok(status);
        }

        if !self.systemd() {
            // The file exists, the host cannot run it: that is a state, not an
            // error (the dev sandbox on macOS is exactly this case).
            status.active_state = "written".to_string();
            status.sub_state = "no-systemd".to_string();
            return Ok(status);
        }

        let output = self
            .runner
            .run(&["show", "--no-pager", PROPERTIES, &status.unit])?;
        if let Some(parsed) = parse_unit_show(&output) {
            status.active_state = parsed.active_state;
            status.sub_state = parsed.sub_state;
            status.main_pid = parsed.main_pid;
            status.restarts = parsed.restarts;
            status.since = parsed.since;
        }
        status.reachable = status.running() && port.map(port_open).unwrap_or(false);
        Ok(status)
    }

    /// The tail of the unit's journal, oldest first.
    pub fn logs(&self, slug: &Slug, lines: u32) -> Result<Vec<String>> {
        if !self.systemd() {
            return Ok(Vec::new());
        }
        let lines = lines.clamp(1, MAX_LOG_LINES);
        let output = self.runner.journal(&unit_name(slug), lines)?;
        let mut entries: Vec<String> = output
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_string)
            .collect();
        // `journalctl -n` already limits; the slice protects against a stub or
        // a future option that returns more.
        if entries.len() > lines as usize {
            entries.drain(..entries.len() - lines as usize);
        }
        Ok(entries)
    }

    /// Restart the unit if the site has one; called after every deploy.
    ///
    /// Returns whether a unit was restarted. Never fails: the deploy itself
    /// worked, and the project page shows a failed restart.
    pub fn restart_if_present(&self, slug: &Slug) -> bool {
        if !self.unit_path(slug).is_file() || !self.systemd() {
            return false;
        }
        match self.runner.run(&["restart", &unit_name(slug)]) {
            Ok(_) => {
                tracing::info!(slug = %slug, "project restarted after a deploy");
                true
            }
            Err(err) => {
                tracing::warn!(
                    slug = %slug,
                    error = %err,
                    "cannot restart the project after a deploy"
                );
                false
            }
        }
    }

    /// Put the previous unit back (or remove a new one) and reload.
    fn rollback(&self, slug: &Slug, previous: Option<&str>) -> Result<()> {
        let path = self.unit_path(slug);
        match previous {
            Some(old) => write_atomic(&path, old)?,
            None => match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(SystemError::io(&path, err)),
            },
        }
        if self.systemd() {
            let _ = self.runner.run(&["daemon-reload"]);
        }
        Ok(())
    }
}

/// Properties one `systemctl show` call answers with.
const PROPERTIES: &str =
    "--property=Id,ActiveState,SubState,MainPID,NRestarts,ExecMainStartTimestamp";

/// The fields of a `systemctl show` block this module needs.
struct UnitShow {
    active_state: String,
    sub_state: String,
    main_pid: Option<u32>,
    restarts: Option<u32>,
    since: Option<String>,
}

/// Parse `systemctl show` output for one unit.
///
/// Unknown keys are ignored so that a newer systemd cannot break the page.
fn parse_unit_show(output: &str) -> Option<UnitShow> {
    let mut show = UnitShow {
        active_state: String::new(),
        sub_state: String::new(),
        main_pid: None,
        restarts: None,
        since: None,
    };
    let mut seen = false;

    for line in output.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        seen = true;
        match key {
            "ActiveState" => show.active_state = value.to_string(),
            "SubState" => show.sub_state = value.to_string(),
            "MainPID" => show.main_pid = value.parse::<u32>().ok().filter(|pid| *pid > 0),
            "NRestarts" => show.restarts = value.parse::<u32>().ok(),
            "ExecMainStartTimestamp" => {
                show.since = Some(value.to_string()).filter(|text| !text.is_empty())
            }
            _ => {}
        }
    }

    seen.then_some(show)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Handle a test keeps to read what the installer asked systemd.
    type Calls = Arc<Mutex<Vec<String>>>;

    /// Records calls and answers with canned `systemctl show` output.
    struct Stub {
        calls: Calls,
        fail: Option<&'static str>,
        show: String,
        journal: String,
    }

    impl Stub {
        fn new() -> Self {
            Self {
                calls: Calls::default(),
                fail: None,
                show: "ActiveState=active\nSubState=running\nMainPID=4711\nNRestarts=2\n\
                       ExecMainStartTimestamp=Mon 2026-01-12 10:00:00 UTC\n"
                    .to_string(),
                journal: String::new(),
            }
        }

        fn failing(verb: &'static str) -> Self {
            Self {
                fail: Some(verb),
                ..Self::new()
            }
        }

        fn handle(&self) -> Calls {
            Arc::clone(&self.calls)
        }
    }

    impl Runner for Stub {
        fn run(&self, args: &[&str]) -> Result<String> {
            self.calls.lock().unwrap().push(args.join(" "));
            if self.fail == Some(args[0]) {
                return Err(SystemError::Command {
                    cmd: args.join(" "),
                    stderr: "stub refuses".into(),
                });
            }
            Ok(self.show.clone())
        }

        fn journal(&self, _unit: &str, _lines: u32) -> Result<String> {
            Ok(self.journal.clone())
        }

        fn available(&self) -> bool {
            true
        }
    }

    fn calls_of(calls: &Calls) -> Vec<String> {
        calls.lock().unwrap().clone()
    }

    fn slug() -> Slug {
        Slug::parse("demo").unwrap()
    }

    fn project() -> AppProject {
        AppProject::new(
            panel_core::Runtime::Node,
            "20",
            "node server.js",
            3000,
            vec![panel_core::EnvVar::new("NODE_ENV", "production")],
        )
    }

    /// A sandbox layout below a temp dir, driven by `profile`.
    ///
    /// Production would write into `/etc/systemd/system`; the layout is a
    /// sandbox one on purpose, so a test never touches the host's units.
    fn installer(root: &Path, profile: ProfileKind, runner: Box<dyn Runner>) -> ProjectInstaller {
        let mut config = Config::for_profile(ProfileKind::Production).unwrap();
        config.profile = profile;
        config.root = root.to_path_buf();
        config.web_user = Some("www-data".into());
        let layout = Layout::new(root.to_path_buf(), ProfileKind::LocalNginx);
        ProjectInstaller {
            config,
            layout,
            runner,
        }
    }

    #[test]
    fn the_unit_is_hardened_and_carries_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path(), ProfileKind::LocalNginx, Box::new(Stub::new()));

        let body = installer.render_unit(&slug(), &project()).unwrap();
        let root = dir.path().display().to_string();

        assert!(body.contains(&format!("WorkingDirectory=\"{root}/www/demo/current\"")));
        assert!(body.contains("User=www-data\nGroup=www-data\n"));
        assert!(body.contains("Environment=\"PORT=3000\""));
        assert!(body.contains("Environment=\"NODE_ENV=production\""));
        assert!(body.contains("ExecStart=node server.js"));
        assert!(body.contains("ProtectSystem=strict"));
        assert!(body.contains("NoNewPrivileges=yes"));
        assert!(body.contains(&format!("ReadWritePaths=\"{root}/www/demo\"")));
        assert!(body.contains("WantedBy=multi-user.target"));
        // The JIT of V8 and PyPy needs writable+executable mappings.
        assert!(!body.contains("MemoryDenyWriteExecute"));
        assert_eq!(port_from_unit(&body), Some(3000));
        assert_eq!(port_from_unit("Environment=\"PORT=abc\""), None);
    }

    #[test]
    fn without_a_site_user_the_unit_gets_a_dynamic_user() {
        let dir = tempfile::tempdir().unwrap();
        let mut installer = installer(dir.path(), ProfileKind::LocalNginx, Box::new(Stub::new()));
        installer.config.web_user = None;

        let body = installer.render_unit(&slug(), &project()).unwrap();
        assert!(body.contains("DynamicUser=yes"));
        assert!(!body.contains("User=www-data"));
    }

    #[test]
    fn a_sandbox_writes_the_file_and_claims_no_reload() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path(), ProfileKind::LocalNginx, Box::new(Stub::new()));

        let status = installer.apply(&slug(), &project()).unwrap();
        assert!(status.exists);
        assert_eq!(status.active_state, "written");
        assert_eq!(status.sub_state, "no-systemd");
        assert_eq!(status.port, Some(3000));
        assert!(!status.reachable);
        assert!(installer.unit_path(&slug()).is_file());
    }

    #[test]
    fn apply_reloads_enables_and_restarts_in_production() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new();
        let calls = stub.handle();
        let installer = installer(dir.path(), ProfileKind::Production, Box::new(stub));

        let status = installer.apply(&slug(), &project()).unwrap();
        assert_eq!(status.active_state, "active");
        assert_eq!(status.main_pid, Some(4711));
        assert_eq!(status.restarts, Some(2));
        assert!(status.running());
        assert_eq!(status.since.as_deref(), Some("Mon 2026-01-12 10:00:00 UTC"));

        assert_eq!(
            calls_of(&calls),
            vec![
                "daemon-reload".to_string(),
                "enable kodimans-demo.service".to_string(),
                "restart kodimans-demo.service".to_string(),
                format!("show --no-pager {PROPERTIES} kodimans-demo.service"),
            ]
        );
    }

    #[test]
    fn a_rejected_restart_restores_the_previous_unit() {
        let dir = tempfile::tempdir().unwrap();
        let sandbox = installer(dir.path(), ProfileKind::LocalNginx, Box::new(Stub::new()));
        sandbox.apply(&slug(), &project()).unwrap();
        let before = std::fs::read_to_string(sandbox.unit_path(&slug())).unwrap();

        // Now a host whose `restart` fails: the previous file must come back.
        let failing = installer(
            dir.path(),
            ProfileKind::Production,
            Box::new(Stub::failing("restart")),
        );
        let mut other = project();
        other.command = "node broken.js".into();
        assert!(failing.apply(&slug(), &other).is_err());

        let after = std::fs::read_to_string(failing.unit_path(&slug())).unwrap();
        assert_eq!(after, before, "the previous unit is back, byte for byte");
    }

    #[test]
    fn remove_stops_disables_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new();
        let calls = stub.handle();
        let installer = installer(dir.path(), ProfileKind::Production, Box::new(stub));
        installer.apply(&slug(), &project()).unwrap();

        assert!(installer.remove(&slug()).unwrap());
        assert!(!installer.unit_path(&slug()).exists());
        let calls = calls_of(&calls);
        assert!(calls.contains(&"stop kodimans-demo.service".to_string()));
        assert!(calls.contains(&"disable kodimans-demo.service".to_string()));
        assert_eq!(calls.last().unwrap(), "daemon-reload");

        // Nothing left to remove.
        assert!(!installer.remove(&slug()).unwrap());
    }

    #[test]
    fn status_without_a_unit_is_a_state_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new();
        let calls = stub.handle();
        let installer = installer(dir.path(), ProfileKind::Production, Box::new(stub));

        let status = installer.status(&slug()).unwrap();
        assert!(!status.exists);
        assert_eq!(status.active_state, "absent");
        assert!(!status.running());
        assert!(calls_of(&calls).is_empty(), "nothing is asked");
    }

    #[test]
    fn act_refuses_a_site_without_a_project() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path(), ProfileKind::Production, Box::new(Stub::new()));
        let err = installer.act(&slug(), Action::Start).unwrap_err();
        assert!(err.to_string().contains("no project unit"), "{err}");
    }

    #[test]
    fn act_asks_systemd_and_answers_with_the_state() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new();
        let calls = stub.handle();
        let installer = installer(dir.path(), ProfileKind::Production, Box::new(stub));
        installer.apply(&slug(), &project()).unwrap();

        let status = installer.act(&slug(), Action::Restart).unwrap();
        assert!(status.running());
        assert_eq!(
            calls_of(&calls).last().unwrap(),
            &format!("show --no-pager {PROPERTIES} kodimans-demo.service")
        );
        assert!(calls_of(&calls).contains(&"restart kodimans-demo.service".to_string()));
    }

    #[test]
    fn the_journal_is_clamped_to_the_requested_lines() {
        let dir = tempfile::tempdir().unwrap();
        let mut stub = Stub::new();
        stub.journal = (0..10)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let installer = installer(dir.path(), ProfileKind::Production, Box::new(stub));

        let lines = installer.logs(&slug(), 3).unwrap();
        assert_eq!(lines, vec!["line 7", "line 8", "line 9"]);

        // A sandbox has no journal to read, and says so with an empty list.
        let sandbox = self::installer(dir.path(), ProfileKind::LocalNginx, Box::new(Stub::new()));
        assert!(sandbox.logs(&slug(), 3).unwrap().is_empty());
    }

    #[test]
    fn a_deploy_restarts_an_existing_unit_only() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new();
        let calls = stub.handle();
        let installer = installer(dir.path(), ProfileKind::Production, Box::new(stub));

        // No unit yet: nothing to restart.
        assert!(!installer.restart_if_present(&slug()));
        assert!(calls_of(&calls).is_empty());

        installer.apply(&slug(), &project()).unwrap();
        assert!(installer.restart_if_present(&slug()));
        assert_eq!(
            calls_of(&calls).last().unwrap(),
            "restart kodimans-demo.service"
        );
    }

    #[test]
    fn a_closed_port_is_not_reachable() {
        // The OS may hand the just-freed port to a parallel test (the sandbox
        // tests start nginx on ephemeral ports), so one round is not proof:
        // retry with a fresh port instead of turning a port race into a red
        // build.
        for _ in 0..5 {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            if !port_open(port) {
                return;
            }
        }
        panic!("every port probed was taken again by another process");
    }

    #[test]
    fn quotes_escape_what_systemd_would_misread() {
        assert_eq!(quote("/srv/www/demo"), "\"/srv/www/demo\"");
        assert_eq!(quote("/srv/my site"), "\"/srv/my site\"");
        assert_eq!(quote("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote("a\\b"), "\"a\\\\b\"");
        assert_eq!(quote("100%"), "\"100%%\"");
    }

    #[test]
    fn unit_names_are_derived_from_the_slug() {
        assert_eq!(unit_name(&slug()), "kodimans-demo.service");
    }
}
