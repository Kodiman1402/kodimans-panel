//! PHP modules of an installed version: what is there, what the panel may add.
//!
//! A module is a Debian package (`php8.3-gd`). The panel never takes a package
//! name from the browser: the module comes from [`MODULES`], a list compiled
//! into the binary, and the version from [`PhpVersion`]. Without that allowlist
//! a form field would be `apt-get install <anything>` as root.
//!
//! Reading goes through `dpkg-query`, so the page shows what the package
//! manager has, not what a `php -m` of some other SAPI claims. Installing runs
//! `apt-get install -y --no-install-recommends` with a hard timeout and then
//! reloads `php<version>-fpm`: a new extension is only visible to the workers
//! after that reload, and a reload that fails is reported instead of silently
//! leaving the site without the module.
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
        run(
            "apt-get",
            &["install", "-y", "--no-install-recommends", package],
            INSTALL_TIMEOUT,
            // apt asks before it reconfigures anything and `needrestart` asks
            // per service; both would block a request without a terminal.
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

/// Turn apt's lock message into something an operator can act on.
///
/// "Could not get lock /var/lib/dpkg/lock-frontend" is the normal state while
/// the update page or an unattended upgrade runs; it is not a broken host.
fn explain_lock(program: &str, detail: &str) -> String {
    if program == "apt-get" && detail.contains("Could not get lock") {
        return format!(
            "Ein anderer Paketvorgang läuft gerade (Update oder unattended-upgrades). \
             Bitte in einer Minute erneut versuchen.\n{detail}"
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
}
