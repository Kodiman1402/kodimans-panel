//! PHP modules of an installed version: what is there, what the panel may add.
//!
//! A module is a Debian package (`php8.3-gd`). The panel never takes a package
//! name from the browser: the module comes from [`MODULES`], a list compiled
//! into the binary, and the version from [`PhpVersion`]. Without that allowlist
//! a form field would be `apt-get install <anything>` as root.
//!
//! Reading goes through `dpkg-query`, so the page shows what the package
//! manager has, not what a `php -m` of some other SAPI claims. Installing runs
//! `apt-get install -y --no-install-recommends` **in a transient systemd unit**
//! and then reloads `php<version>-fpm`: a new extension is only visible to the
//! workers after that reload, and a reload that fails is reported instead of
//! silently leaving the site without the module.
//!
//! The unit is not decoration. `paneld` runs sandboxed (`ProtectSystem=strict`,
//! `RestrictSUIDSGID`, `NoNewPrivileges`), and `apt-get` needs exactly what that
//! sandbox forbids: a writable `/var/lib/dpkg` and `/var/cache/apt`, and the
//! privilege switch to the `_apt` uid. Started in-process, `dpkg` dies on the
//! read-only file system and `setuid` fails; handed to `systemd-run --pipe
//! --wait` the run happens in root's own context while this call still blocks
//! until apt is done — the page keeps its one-click-one-answer shape instead of
//! polling a detached job. Hosts without a running manager (a container, a
//! development box — where the daemon is not sandboxed either) fall back to
//! `apt-get` in-process.
//!
//! Both external calls run through [`crate::exec`]: the pipes are drained while
//! the child runs and a timeout kills its process group, which is the same rule
//! `git` and `wp` follow. `apt-get` starts `dpkg` and `http`, and a helper that
//! outlived a timeout would keep the pipe open.

use std::process::Command;
use std::time::Duration;

use panel_core::PhpVersion;

use crate::error::{Result, SystemError};
use crate::exec::{self, ExecError};

/// Modules the panel installs, alphabetically.
///
/// Only packages that exist as `php<version>-<module>` on Debian/Ubuntu. PECL
/// extensions (`php-redis` is version-independent) are deliberately absent: the
/// version prefix below would produce a package name that does not exist, and a
/// second naming scheme is a second allowlist to get wrong.
pub const MODULES: &[&str] = &[
    "bcmath",
    "bz2",
    "curl",
    "gd",
    "gmp",
    "igbinary",
    "imagick",
    "intl",
    "ldap",
    "mbstring",
    "memcached",
    "mysql",
    "opcache",
    "pgsql",
    "readline",
    "soap",
    "sqlite3",
    "ssh2",
    "tidy",
    "xml",
    "xsl",
    "yaml",
    "zip",
];

/// `apt-get install` may take minutes on a slow mirror; the timeout only exists
/// so a wedged apt cannot hold a daemon thread forever.
pub const INSTALL_TIMEOUT: Duration = Duration::from_secs(300);
/// `dpkg-query` reads a local database.
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);
/// `systemctl reload` waits for the unit's own timeout.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(60);
/// How long `apt-get` waits for the dpkg lock before it gives up.
///
/// `unattended-upgrades` or the panel's own update page can hold it for a while;
/// the value is the one `update` uses, so both pages behave alike.
const LOCK_TIMEOUT: &str = "DPkg::Lock::Timeout=120";

/// Validated module name, or the list of what the panel accepts.
pub fn module_name(raw: &str) -> Result<&'static str> {
    let name = raw.trim().to_ascii_lowercase();
    MODULES
        .iter()
        .copied()
        .find(|known| *known == name)
        .ok_or_else(|| {
            SystemError::Invalid(format!(
                "Unbekannte PHP-Erweiterung `{raw}` — das Panel installiert nur: {}.",
                MODULES.join(", ")
            ))
        })
}

/// `php8.3-gd`
pub fn package(version: &PhpVersion, module: &str) -> String {
    format!("php{}-{module}", version.as_str())
}

/// Name of the transient unit one install runs in: `panel-php-ext-php8.3-gd`.
///
/// Deterministic on purpose. Two installs cannot overlap — the dpkg lock
/// serialises them — and a fixed name is what makes the run findable again
/// afterwards (`journalctl -u panel-php-ext-php8.3-gd`), which a random suffix
/// would take away.
pub fn install_unit(package: &str) -> String {
    format!("panel-php-ext-{package}")
}

/// The argument vector that installs `package` in a unit of its own.
///
/// `--pipe` forwards apt's output to the pipes [`crate::exec`] drains and
/// implies `--wait`, so the exit status reported here is apt's own; `--collect`
/// removes the unit file afterwards, and `--quiet` keeps the "Running as unit"
/// line off stderr — that text is what the page shows on failure.
fn unit_args<'a>(
    unit: &'a str,
    apt: &'a str,
    description: &'a str,
    package: &'a str,
) -> Vec<&'a str> {
    vec![
        "--collect",
        "--pipe",
        "--wait",
        "--quiet",
        "--unit",
        unit,
        "--description",
        description,
        // apt asks before it reconfigures anything and `needrestart` asks per
        // service; both would block a run without a terminal.
        "--setenv",
        "DEBIAN_FRONTEND=noninteractive",
        "--setenv",
        "APT_LISTCHANGES_FRONTEND=none",
        "--setenv",
        "NEEDRESTART_MODE=a",
        "--setenv",
        "LANG=C",
        "--setenv",
        "LC_ALL=C",
        "--",
        apt,
        "install",
        "-y",
        "--no-install-recommends",
        "-o",
        LOCK_TIMEOUT,
        package,
    ]
}

/// One module of one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub name: String,
    pub package: String,
    pub installed: bool,
}

/// The modules of one installed version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionModules {
    pub version: PhpVersion,
    pub modules: Vec<Module>,
}

/// The whole page: every installed version plus what the last install did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// `false` when `apt-get`/`dpkg-query` are missing (a container, a sandbox).
    pub available: bool,
    pub versions: Vec<VersionModules>,
    /// Module installed by the call that produced this report.
    pub installed_now: Option<String>,
    /// `false` after an install means `php-fpm` did not reload.
    pub reloaded: bool,
}

/// The host behind the page. A trait so tests never call apt.
pub trait Host: Send + Sync {
    /// `dpkg-query -W -f=… 'php<version>-*'`, one line per package.
    fn packages(&self, version: &PhpVersion) -> Result<String>;
    /// `apt-get install -y --no-install-recommends <package>`.
    fn install(&self, package: &str) -> Result<()>;
    /// `systemctl reload php<version>-fpm`.
    fn reload(&self, version: &PhpVersion) -> Result<()>;
    /// `false` when apt or dpkg cannot be executed at all.
    fn available(&self) -> bool;
}

/// Real host: `dpkg-query`, `apt-get` and `systemctl`.
#[derive(Debug, Clone, Default)]
pub struct CommandHost;

impl CommandHost {
    pub fn new() -> Self {
        Self
    }
}

/// Why the unit attempt produced no answer.
enum UnitAttempt {
    /// No `systemd-run`, or no manager to talk to — apt gets a direct try.
    NoSystemd,
    /// The unit ran and failed; its output is the error the page shows.
    Failed(SystemError),
}

/// Install `package` in a transient unit and wait for it.
///
/// See the module documentation for why this cannot run in-process. The call
/// stays synchronous through `--pipe --wait`: apt's own exit status becomes the
/// error, and apt's own output becomes the detail the page prints.
fn install_in_unit(package: &str) -> std::result::Result<(), UnitAttempt> {
    if !systemd_run_available() {
        return Err(UnitAttempt::NoSystemd);
    }

    let unit = install_unit(package);
    let description = format!("Kodimans Panel: PHP-Modul {package}");
    let args = unit_args(&unit, "apt-get", &description, package);

    match run("systemd-run", &args, INSTALL_TIMEOUT, &[]) {
        Ok(_) => Ok(()),
        Err(err) if no_systemd_manager(&err) => Err(UnitAttempt::NoSystemd),
        Err(err) => Err(UnitAttempt::Failed(err)),
    }
}

/// `apt-get` in this process: the fallback where no manager is running.
///
/// A container or a development box has no `systemd-run`/manager to hand the run
/// to — and there the daemon keeps its default (unsandboxed) context, so the
/// writes below `/var/lib/dpkg` are allowed.
fn install_direct(package: &str) -> Result<()> {
    run(
        "apt-get",
        &[
            "install",
            "-y",
            "--no-install-recommends",
            "-o",
            LOCK_TIMEOUT,
            package,
        ],
        INSTALL_TIMEOUT,
        &[
            ("DEBIAN_FRONTEND", "noninteractive"),
            ("APT_LISTCHANGES_FRONTEND", "none"),
            ("NEEDRESTART_MODE", "a"),
            ("LANG", "C"),
            ("LC_ALL", "C"),
        ],
    )
    .map(|_| ())
}

/// Whether `systemd-run` exists at all.
///
/// `--version` answers without a manager, so a `true` here only means "try it";
/// the bus error below is the second half of the check.
fn systemd_run_available() -> bool {
    let mut command = Command::new("systemd-run");
    command.arg("--version");
    exec::run_with_timeout(&mut command, QUERY_TIMEOUT)
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// `systemd-run`'s complaint when the binary is there but nothing answers it.
fn no_systemd_manager(err: &SystemError) -> bool {
    let SystemError::Command { stderr, .. } = err else {
        return false;
    };
    [
        "Failed to connect to bus",
        "System has not been booted with systemd",
        "Failed to connect to system scope bus",
    ]
    .iter()
    .any(|marker| stderr.contains(marker))
}

impl Host for CommandHost {
    fn packages(&self, version: &PhpVersion) -> Result<String> {
        let pattern = format!("php{}-*", version.as_str());
        run(
            "dpkg-query",
            &["-W", "-f=${Package} ${Status}\\n", &pattern],
            QUERY_TIMEOUT,
            &[],
        )
    }

    fn install(&self, package: &str) -> Result<()> {
        match install_in_unit(package) {
            Ok(()) => Ok(()),
            Err(UnitAttempt::NoSystemd) => install_direct(package),
            Err(UnitAttempt::Failed(err)) => Err(err),
        }
    }

    fn reload(&self, version: &PhpVersion) -> Result<()> {
        run(
            "systemctl",
            &["reload", &format!("php{}-fpm", version.as_str())],
            RELOAD_TIMEOUT,
            &[],
        )
        .map(|_| ())
    }

    fn available(&self) -> bool {
        // A `--version` call is the cheapest proof that the binary exists and
        // is executable; a missing one is a state, not an error.
        ["apt-get", "dpkg-query"].iter().all(|program| {
            let mut command = Command::new(program);
            command.arg("--version");
            exec::run_with_timeout(&mut command, QUERY_TIMEOUT)
                .map(|output| output.status.success())
                .unwrap_or(false)
        })
    }
}

/// Run one program and turn its exit status into an error the page can show.
fn run(program: &str, args: &[&str], timeout: Duration, env: &[(&str, &str)]) -> Result<String> {
    let mut command = Command::new(program);
    command.args(args);
    for (key, value) in env {
        command.env(key, value);
    }

    let output = exec::run_with_timeout(&mut command, timeout).map_err(|err| match err {
        ExecError::Spawn(err) if err.kind() == std::io::ErrorKind::NotFound => {
            SystemError::Other(format!(
                "`{program}` ist nicht installiert — PHP-Erweiterungen lassen sich hier nicht \
                 verwalten."
            ))
        }
        ExecError::Spawn(err) => SystemError::Other(format!("cannot start {program}: {err}")),
        ExecError::Timeout => SystemError::Other(format!(
            "`{program}` hat nicht innerhalb von {} Sekunden geantwortet.",
            timeout.as_secs()
        )),
        ExecError::Wait(err) => SystemError::Other(format!("cannot wait for {program}: {err}")),
    })?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if output.status.success() {
        return Ok(stdout);
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let detail = if stderr.is_empty() { stdout } else { stderr };
    Err(SystemError::Command {
        cmd: format!("{program} {}", args.join(" ")),
        stderr: explain_lock(program, &detail),
    })
}

/// Turn the package manager's raw complaint into something an operator can act
/// on.
///
/// "Could not get lock /var/lib/dpkg/lock-frontend" is the normal state while
/// the update page or an unattended upgrade runs; it is not a broken host. The
/// other two are the failure modes this module was rewritten for: a sandboxed
/// daemon that still tried apt in-process, and a unit name that a previous run
/// left behind.
fn explain_lock(program: &str, detail: &str) -> String {
    if program == "apt-get" && detail.contains("Could not get lock") {
        return format!(
            "Ein anderer Paketvorgang läuft gerade (Update oder unattended-upgrades). \
             Bitte in einer Minute erneut versuchen.\n{detail}"
        );
    }
    if detail.contains("already exists") {
        return format!(
            "Für dieses Modul läuft bereits eine Installation. Bitte in einer Minute erneut \
             versuchen.\n{detail}"
        );
    }
    if program == "apt-get" && detail.contains("Read-only file system") {
        return format!(
            "Die Installation konnte nicht geschrieben werden (`Read-only file system`) — \
             der Dienst läuft in einer Sandbox und konnte den Vorgang nicht an systemd \
             übergeben (siehe `docs/INSTALL-UBUNTU.md`). Bitte das Paket von Hand \
             installieren:\n  sudo apt-get install <paket>\n{detail}"
        );
    }
    detail.to_string()
}

/// Modules of one version, read from the package manager.
pub fn modules_of(host: &dyn Host, version: &PhpVersion) -> Result<VersionModules> {
    let output = host.packages(version)?;
    let installed = parse_packages(&output, version);

    let modules = MODULES
        .iter()
        .map(|name| Module {
            name: (*name).to_string(),
            package: package(version, name),
            installed: installed.iter().any(|known| known == name),
        })
        .collect();

    Ok(VersionModules {
        version: version.clone(),
        modules,
    })
}

/// Package names of `version` that dpkg reports as installed.
///
/// `dpkg-query -W` prints `php8.3-gd install ok installed` per line, and a
/// package that is known but not installed as `… deinstall ok config-files`.
/// Only the first state installs a `.ini` an FPM master would load.
pub fn parse_packages(output: &str, version: &PhpVersion) -> Vec<String> {
    let prefix = format!("php{}-", version.as_str());
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let package = parts.next()?;
            let status: Vec<&str> = parts.collect();
            if status != ["install", "ok", "installed"] {
                return None;
            }
            package.strip_prefix(&prefix).map(str::to_string)
        })
        .collect()
}

/// Read every installed version. A host without apt answers `available: false`
/// instead of an error: a sandbox or a container is a state the page explains.
pub fn report(host: &dyn Host, versions: &[PhpVersion]) -> Result<Report> {
    if !host.available() {
        return Ok(Report::default());
    }

    let mut report = Report {
        available: true,
        ..Report::default()
    };
    for version in versions {
        report.versions.push(modules_of(host, version)?);
    }
    Ok(report)
}

/// Install one module of `version` and answer with the fresh report.
///
/// A module that is already installed is not handed to apt again (that would
/// reinstall it and run its postinst for no reason); the answer says so by
/// leaving `installed_now` empty. `reloaded` is `false` when `php-fpm` refused
/// the reload — the module is on disk then, but only a restart of the unit makes
/// the workers load it, and the page says that instead of showing a module that
/// silently does nothing.
pub fn install(
    host: &dyn Host,
    versions: &[PhpVersion],
    version: &PhpVersion,
    raw_module: &str,
) -> Result<Report> {
    let module = module_name(raw_module)?;

    if !host.available() {
        return Err(SystemError::Other(
            "`apt-get` ist auf diesem Host nicht verfügbar — Erweiterungen lassen sich hier nicht \
             nachinstallieren."
                .into(),
        ));
    }
    if !versions.contains(version) {
        return Err(SystemError::Invalid(format!(
            "PHP {} ist auf diesem Host nicht installiert — bitte die Version wählen, die die \
             Site benutzt.",
            version.as_str()
        )));
    }

    let current = modules_of(host, version)?;
    let already = current
        .modules
        .iter()
        .any(|entry| entry.name == module && entry.installed);

    let mut report = Report {
        available: true,
        ..Report::default()
    };

    if !already {
        host.install(&package(version, module))?;
        report.installed_now = Some(module.to_string());
        report.reloaded = host.reload(version).is_ok();
    }

    // Read again: the page has to show what the package manager says *now*, not
    // what this function believes it did.
    for version in versions {
        report.versions.push(modules_of(host, version)?);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records every call instead of touching the package manager.
    struct Fake {
        available: bool,
        packages: String,
        reload_fails: bool,
        installs: Mutex<Vec<String>>,
        reloads: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(packages: &str) -> Self {
            Self {
                available: true,
                packages: packages.to_string(),
                reload_fails: false,
                installs: Mutex::new(Vec::new()),
                reloads: Mutex::new(Vec::new()),
            }
        }

        fn unavailable() -> Self {
            Self {
                available: false,
                ..Self::new("")
            }
        }
    }

    impl Host for Fake {
        fn packages(&self, _version: &PhpVersion) -> Result<String> {
            Ok(self.packages.clone())
        }

        fn install(&self, package: &str) -> Result<()> {
            self.installs.lock().unwrap().push(package.to_string());
            Ok(())
        }

        fn reload(&self, version: &PhpVersion) -> Result<()> {
            self.reloads.lock().unwrap().push(version.to_string());
            if self.reload_fails {
                return Err(SystemError::Other("reload failed".into()));
            }
            Ok(())
        }

        fn available(&self) -> bool {
            self.available
        }
    }

    fn version(raw: &str) -> PhpVersion {
        PhpVersion::parse(raw).expect("version")
    }

    #[test]
    fn only_installed_packages_of_the_right_version_count() {
        let output = "\
php8.3-cli install ok installed
php8.3-gd install ok installed
php8.3-intl deinstall ok config-files
php8.2-gd install ok installed
php8.3-common install ok installed
";
        let installed = parse_packages(output, &version("8.3"));
        assert_eq!(installed, vec!["cli", "gd", "common"]);
    }

    #[test]
    fn the_module_name_comes_from_the_allowlist() {
        assert_eq!(module_name(" GD ").unwrap(), "gd");
        for bad in ["sqlite", "gd; rm -rf /", "", "pecl-redis"] {
            assert!(module_name(bad).is_err(), "`{bad}` should be refused");
        }
    }

    #[test]
    fn the_package_name_carries_the_version() {
        assert_eq!(package(&version("8.3"), "gd"), "php8.3-gd");
    }

    #[test]
    fn a_report_marks_the_installed_modules() {
        let host = Fake::new("php8.3-gd install ok installed\n");
        let report = report(&host, &[version("8.3"), version("8.2")]).unwrap();

        assert!(report.available);
        assert_eq!(report.versions.len(), 2);
        let modules = &report.versions[0].modules;
        let gd = modules.iter().find(|module| module.name == "gd").unwrap();
        assert!(gd.installed);
        assert_eq!(gd.package, "php8.3-gd");
        let zip = modules.iter().find(|module| module.name == "zip").unwrap();
        assert!(!zip.installed);
        // The list is the allowlist, in order.
        assert_eq!(modules.len(), MODULES.len());
    }

    #[test]
    fn a_host_without_apt_answers_available_false() {
        let host = Fake::unavailable();
        let report = report(&host, &[version("8.3")]).unwrap();

        assert!(!report.available);
        assert!(report.versions.is_empty());
        assert!(host.installs.lock().unwrap().is_empty());
    }

    #[test]
    fn installing_sends_exactly_one_package_and_reloads() {
        let host = Fake::new("php8.3-gd install ok installed\n");
        let report = install(&host, &[version("8.3")], &version("8.3"), "zip").unwrap();

        assert_eq!(*host.installs.lock().unwrap(), vec!["php8.3-zip"]);
        assert_eq!(*host.reloads.lock().unwrap(), vec!["8.3"]);
        assert_eq!(report.installed_now.as_deref(), Some("zip"));
        assert!(report.reloaded);
    }

    #[test]
    fn an_installed_module_is_not_installed_again() {
        let host = Fake::new("php8.3-gd install ok installed\n");
        let report = install(&host, &[version("8.3")], &version("8.3"), "gd").unwrap();

        assert!(host.installs.lock().unwrap().is_empty());
        assert!(host.reloads.lock().unwrap().is_empty());
        assert_eq!(report.installed_now, None);
    }

    #[test]
    fn a_failed_reload_is_reported_not_hidden() {
        let mut host = Fake::new("");
        host.reload_fails = true;
        let report = install(&host, &[version("8.3")], &version("8.3"), "gd").unwrap();

        assert_eq!(report.installed_now.as_deref(), Some("gd"));
        assert!(!report.reloaded);
    }

    #[test]
    fn installing_for_a_version_that_is_not_there_is_refused() {
        let host = Fake::new("");
        let err = install(&host, &[version("8.3")], &version("8.2"), "gd").unwrap_err();

        assert!(err.to_string().contains("8.2"), "{err}");
        assert!(host.installs.lock().unwrap().is_empty());
    }

    #[test]
    fn an_install_runs_in_a_unit_of_its_own() {
        let unit = install_unit("php8.3-zip");
        let args = unit_args(
            &unit,
            "apt-get",
            "Kodimans Panel: PHP-Modul php8.3-zip",
            "php8.3-zip",
        );

        // `--pipe` gives apt's own output and exit status back to the caller;
        // `--wait` is what keeps the request synchronous.
        assert!(args.contains(&"--pipe"), "{args:?}");
        assert!(args.contains(&"--wait"), "{args:?}");
        assert!(args.contains(&"--collect"), "{args:?}");
        let unit = args
            .iter()
            .position(|arg| *arg == "--unit")
            .expect("kein --unit");
        // The unit name is what an operator looks for in the journal later.
        assert_eq!(args[unit + 1], "panel-php-ext-php8.3-zip");

        // Everything after `--` is apt's own argument vector, and the package is
        // its last word: nothing from the request may become an extra argument.
        let separator = args.iter().position(|arg| *arg == "--").expect("kein --");
        assert_eq!(args[separator + 1], "apt-get");
        assert!(args[separator..].contains(&"install"), "{args:?}");
        assert_eq!(args.last(), Some(&"php8.3-zip"));
    }

    #[test]
    fn apt_never_asks_and_never_waits_forever_for_the_lock() {
        let unit = install_unit("php8.3-gd");
        let args = unit_args(&unit, "apt-get", "d", "php8.3-gd");

        assert!(args.contains(&"DEBIAN_FRONTEND=noninteractive"), "{args:?}");
        assert!(args.contains(&"NEEDRESTART_MODE=a"), "{args:?}");
        assert!(args.contains(&LOCK_TIMEOUT), "{args:?}");
        assert!(args.contains(&"-y"), "{args:?}");
        // A question would block the request that waits for the unit.
        assert!(
            !args.iter().any(|arg| arg.contains("force-conf")),
            "{args:?}"
        );
    }

    #[test]
    fn a_sandbox_that_could_not_write_is_explained() {
        let detail = explain_lock(
            "apt-get",
            "dpkg: error: unable to create new file '/var/lib/dpkg/info/x.list': \
             Read-only file system",
        );

        assert!(detail.contains("Sandbox"), "{detail}");
        assert!(detail.contains("sudo apt-get install"), "{detail}");
        // The raw text stays: it is the only proof of what happened.
        assert!(detail.contains("Read-only file system"), "{detail}");
    }

    #[test]
    fn a_unit_left_behind_is_explained() {
        let detail = explain_lock(
            "systemd-run",
            "Failed to start transient service unit: Unit panel-php-ext-php8.3-zip.service \
             already exists.",
        );

        assert!(detail.contains("bereits eine Installation"), "{detail}");
    }

    #[test]
    fn a_missing_manager_is_recognised() {
        assert!(no_systemd_manager(&SystemError::Command {
            cmd: "systemd-run …".into(),
            stderr: "Failed to connect to bus: No such file or directory".into(),
        }));
        assert!(no_systemd_manager(&SystemError::Command {
            cmd: "systemd-run …".into(),
            stderr: "System has not been booted with systemd as init system (PID 1).".into(),
        }));
        // A real apt failure is not a reason to try apt a second time.
        assert!(!no_systemd_manager(&SystemError::Command {
            cmd: "systemd-run …".into(),
            stderr: "E: Unable to locate package php8.3-nope".into(),
        }));
        assert!(!no_systemd_manager(&SystemError::Invalid("nope".into())));
    }
}
