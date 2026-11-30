//! PHP-FPM: one pool per site.
//!
//! Every site that enables PHP gets its own pool file
//! `<php_etc>/<version>/fpm/pool.d/<slug>.conf` and its own Unix socket
//! `<php_run>/<slug>.sock`. That keeps sites apart: a bug or a `while(true)` in
//! one site exhausts *its* workers, `open_basedir` confines its code to
//! `<www>/<slug>`, and `disable_functions` removes the shell helpers a
//! compromised plugin would reach for.
//!
//! Invariants, mirroring the nginx adapter:
//! * A pool file is only kept when `php-fpm` accepted it; a failed reload
//!   restores the previous file byte for byte.
//! * Nothing is written for a PHP version that is not installed — otherwise
//!   nginx would `fastcgi_pass` to a socket that never appears (a silent 502).
//! * Paths interpolated into the pool come from validated types (`Slug`,
//!   `PhpVersion`) or from the layout and pass through [`conf_path`].

use std::path::{Path, PathBuf};
use std::process::Command;

use panel_core::{PhpVersion, SiteKind, SiteSpec, Slug};

use crate::config::{Config, ProfileKind};
use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::nginx::{conf_path, write_atomic};

/// Functions a typical site never needs but an injected shell does.
const DISABLED_FUNCTIONS: &str = "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec";

/// Result of [`PhpInstaller::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolReport {
    pub pool_path: PathBuf,
    pub socket: PathBuf,
    pub version: PhpVersion,
    pub reloaded: bool,
}

pub struct PhpInstaller {
    config: Config,
    layout: Layout,
}

impl PhpInstaller {
    pub fn new(config: Config) -> Self {
        let layout = config.layout();
        Self { config, layout }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Directory the version's pool files live in.
    ///
    /// Debian uses `<php_etc>/<version>/fpm/pool.d`, Homebrew
    /// `<prefix>/etc/php/<version>/php-fpm.d`. Both are tried, Debian first, so
    /// `php_etc` stays the single path an operator has to know.
    pub fn pool_dir(&self, version: &PhpVersion) -> PathBuf {
        let base = self.config.php_etc.join(version.as_str());

        let debian = base.join("fpm").join("pool.d");
        if debian.is_dir() {
            return debian;
        }

        let homebrew = base.join("php-fpm.d");
        if homebrew.is_dir() {
            return homebrew;
        }

        debian
    }

    /// `<php_etc>/<version>/fpm/pool.d/<slug>.conf`
    pub fn pool_path(&self, slug: &Slug, version: &PhpVersion) -> PathBuf {
        self.pool_dir(version).join(format!("{slug}.conf"))
    }

    /// `php8.3-fpm`
    pub fn unit(version: &PhpVersion) -> String {
        format!("php{}-fpm", version.as_str())
    }

    /// True when the version's FPM tree exists *and* has a pool directory.
    pub fn is_installed(&self, version: &PhpVersion) -> bool {
        self.pool_dir(version).is_dir()
    }

    /// Versions that are installed on this host, ascending (`8.2`, `8.3`, …).
    ///
    /// Reads `<php_etc>` instead of shelling out to `php -v`: the directory is
    /// what decides whether a pool file will be read by an FPM master.
    pub fn installed_versions(&self) -> Vec<PhpVersion> {
        let Ok(entries) = std::fs::read_dir(&self.config.php_etc) else {
            return Vec::new();
        };

        let mut versions: Vec<PhpVersion> = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().is_dir())
            .filter_map(|entry| entry.file_name().to_str().and_then(|n| n.parse().ok()))
            .filter(|version| self.is_installed(version))
            .collect();
        versions.sort();
        versions
    }
}

impl PhpInstaller {
    /// Render the pool file. Pure function: no filesystem writes.
    pub fn render_pool(&self, spec: &SiteSpec, version: &PhpVersion) -> Result<String> {
        spec.validate()?;
        if !matches!(spec.kind, SiteKind::Static) {
            return Err(SystemError::Other(format!(
                "site `{}` is not static; PHP pools are only rendered for static sites",
                spec.slug
            )));
        }

        let site_root = conf_path(&self.layout.site_root(&spec.slug))?;
        let socket = conf_path(&self.layout.php_socket(&spec.slug))?;
        let error_log = conf_path(&self.layout.php_error_log(&spec.slug))?;
        let slug = spec.slug.as_str();

        let mut out = String::new();
        out.push_str("; managed by kodimans-server-panel - do not edit, changes are overwritten\n");
        out.push_str(&format!("; site {slug}, PHP {version}\n\n"));
        out.push_str(&format!("[{slug}]\n"));

        if let Some(user) = &self.config.web_user {
            out.push_str(&format!("user = {user}\ngroup = {user}\n"));
        }

        out.push_str("listen = ");
        out.push_str(&socket);
        out.push('\n');
        if let Some(user) = &self.config.web_user {
            out.push_str(&format!("listen.owner = {user}\nlisten.group = {user}\n"));
        }
        out.push_str("listen.mode = 0660\n\n");

        // `ondemand` starts a worker on the first request and stops it again
        // after an idle timeout: a panel with fifty sites should not keep fifty
        // idle pools around.
        out.push_str(
            "pm = ondemand\npm.max_children = 5\npm.process_idle_timeout = 10s\n\
             pm.max_requests = 500\n",
        );
        out.push_str("request_terminate_timeout = 60s\ncatch_workers_output = yes\n\n");

        out.push_str(&format!(
            "php_admin_value[open_basedir] = {site_root}:/tmp\n"
        ));
        out.push_str("php_admin_value[disable_functions] = ");
        out.push_str(DISABLED_FUNCTIONS);
        out.push('\n');
        // PHP's default session directory is outside `open_basedir`.
        out.push_str("php_admin_value[session.save_path] = /tmp\n");
        out.push_str(&format!(
            "php_admin_value[error_log] = {error_log}\n\
             php_admin_flag[log_errors] = on\n\
             php_admin_flag[display_errors] = off\n\n"
        ));

        // Without this an uploaded `avatar.jpg` containing `<?php` would be
        // executed via a `.jpg` URL.
        out.push_str("security.limit_extensions = .php\n");

        Ok(out)
    }
}

impl PhpInstaller {
    /// Write (or remove) the pool for `spec` and reload the matching FPM.
    ///
    /// `Ok(None)` means the site has no PHP and any pool file that used to
    /// exist has been removed.
    pub fn apply(&self, spec: &SiteSpec) -> Result<Option<PoolReport>> {
        let Some(version) = &spec.php else {
            let removed = self.remove(&spec.slug)?;
            if !removed.is_empty() {
                tracing::info!(slug = %spec.slug, "removed php pools");
            }
            return Ok(None);
        };

        let pool_dir = self.pool_dir(version);
        if !pool_dir.is_dir() {
            return Err(SystemError::Other(format!(
                "PHP {version} is not installed: `{}` is missing; install {} first",
                pool_dir.display(),
                Self::unit(version)
            )));
        }

        let body = self.render_pool(spec, version)?;
        let pool_path = self.pool_path(&spec.slug, version);

        // Keep the old file so a rejected reload leaves the host as it was.
        let previous = std::fs::read_to_string(&pool_path).ok();
        write_atomic(&pool_path, &body)?;

        match self.reload(version) {
            Ok(reloaded) => Ok(Some(PoolReport {
                pool_path,
                socket: self.layout.php_socket(&spec.slug),
                version: version.clone(),
                reloaded,
            })),
            Err(err) => {
                match &previous {
                    Some(old) => {
                        if let Err(restore) = write_atomic(&pool_path, old) {
                            tracing::error!(
                                path = %pool_path.display(),
                                error = %restore,
                                "could not restore the previous php pool"
                            );
                        }
                    }
                    None => {
                        if let Err(remove) = std::fs::remove_file(&pool_path) {
                            tracing::error!(
                                path = %pool_path.display(),
                                error = %remove,
                                "could not remove a rejected php pool"
                            );
                        }
                    }
                }
                Err(err)
            }
        }
    }

    /// Remove the site's pool file from every installed version.
    pub fn remove(&self, slug: &Slug) -> Result<Vec<PathBuf>> {
        let mut removed = Vec::new();

        for version in self.installed_versions() {
            let pool_path = self.pool_path(slug, &version);
            match std::fs::remove_file(&pool_path) {
                Ok(()) => {
                    removed.push(pool_path);
                    self.reload(&version)?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(SystemError::io(&pool_path, err)),
            }
        }

        Ok(removed)
    }

    /// Ask the host to re-read the pool directory of `version`.
    ///
    /// Only production owns a systemd unit; a sandbox writes the file and
    /// reports `false` instead of pretending a reload happened.
    fn reload(&self, version: &PhpVersion) -> Result<bool> {
        if self.config.profile != ProfileKind::Production {
            tracing::debug!(
                unit = %Self::unit(version),
                "sandbox profile: php pool written without reload"
            );
            return Ok(false);
        }

        let unit = Self::unit(version);
        let output = Command::new("systemctl")
            .arg("reload")
            .arg(&unit)
            .output()
            .map_err(|err| SystemError::io(Path::new("/usr/bin/systemctl"), err))?;

        if output.status.success() {
            Ok(true)
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(SystemError::Command {
                cmd: format!("systemctl reload {unit}"),
                stderr: if stderr.is_empty() {
                    format!("exit status {}", output.status)
                } else {
                    stderr
                },
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_core::RewritePreset;

    fn installer(root: &Path) -> PhpInstaller {
        let mut config = Config::for_profile(ProfileKind::Dev).unwrap();
        config.root = root.to_path_buf();
        config.php_etc = root.join("php");
        PhpInstaller::new(config)
    }

    /// Create `<root>/php/<version>/fpm/pool.d` so the version looks installed.
    fn install_php(installer: &PhpInstaller, version: &str) -> PhpVersion {
        let version = PhpVersion::parse(version).unwrap();
        std::fs::create_dir_all(installer.pool_dir(&version)).unwrap();
        version
    }

    fn spec_with_php(version: Option<&str>) -> SiteSpec {
        let php = version.map(|v| PhpVersion::parse(v).unwrap());
        SiteSpec::new(
            "Demo",
            "example.com",
            Vec::new(),
            SiteKind::Static,
            RewritePreset::Wordpress,
        )
        .unwrap()
        .with_php(php)
    }

    #[test]
    fn pool_carries_socket_isolation_and_the_security_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let version = install_php(&installer, "8.3");

        let pool = installer
            .render_pool(&spec_with_php(Some("8.3")), &version)
            .unwrap();

        assert!(pool.starts_with("; managed by kodimans-server-panel"));
        assert!(pool.contains("[demo]\n"));
        assert!(pool.contains(&format!(
            "listen = {}/run/php/demo.sock\n",
            dir.path().display()
        )));
        assert!(pool.contains("pm = ondemand"));
        assert!(pool.contains(&format!(
            "php_admin_value[open_basedir] = {}/www/demo:/tmp\n",
            dir.path().display()
        )));
        assert!(pool.contains("shell_exec"));
        assert!(pool.contains("security.limit_extensions = .php\n"));
        assert!(pool.contains(&format!(
            "php_admin_value[error_log] = {}/nginx/logs/demo.php-error.log\n",
            dir.path().display()
        )));
        assert!(pool.contains("php_admin_flag[display_errors] = off"));
        // No `user =` without a configured web user: the pool then runs as the
        // user that started the master, which is what a sandbox needs.
        assert!(!pool.contains("user = "));
        // No chdir: `current` may not exist before the first deploy.
        assert!(!pool.contains("chdir"));
    }

    #[test]
    fn pool_runs_as_the_web_user_and_owns_its_socket() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::for_profile(ProfileKind::Production).unwrap();
        config.root = dir.path().to_path_buf();
        config.php_etc = dir.path().join("php");
        let installer = PhpInstaller::new(config);
        let version = install_php(&installer, "8.3");

        let pool = installer
            .render_pool(&spec_with_php(Some("8.3")), &version)
            .unwrap();

        assert!(pool.contains("user = www-data\ngroup = www-data\n"));
        assert!(pool.contains("listen.owner = www-data\nlisten.group = www-data\n"));
        assert!(pool.contains("listen.mode = 0660"));
        assert!(pool.contains("listen = /run/php/demo.sock\n"));
    }

    #[test]
    fn apply_writes_the_pool_and_remove_deletes_it() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let version = install_php(&installer, "8.3");

        let report = installer
            .apply(&spec_with_php(Some("8.3")))
            .unwrap()
            .expect("a pool report");
        assert_eq!(report.version, version);
        assert!(!report.reloaded, "dev profile never reloads systemd");
        assert_eq!(report.socket, dir.path().join("run/php/demo.sock"));

        let slug = Slug::parse("demo").unwrap();
        let pool_path = installer.pool_path(&slug, &version);
        assert_eq!(report.pool_path, pool_path);
        let body = std::fs::read_to_string(&pool_path).unwrap();
        assert!(body.contains("[demo]"));
        assert_eq!(
            body,
            installer
                .render_pool(&spec_with_php(Some("8.3")), &version)
                .unwrap()
        );

        let removed = installer.remove(&slug).unwrap();
        assert_eq!(removed, vec![pool_path.clone()]);
        assert!(!pool_path.exists());
        // Removing twice is a no-op, not an error.
        assert!(installer.remove(&slug).unwrap().is_empty());
    }

    #[test]
    fn switching_php_off_removes_the_old_pool() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let version = install_php(&installer, "8.3");
        installer.apply(&spec_with_php(Some("8.3"))).unwrap();

        let report = installer.apply(&spec_with_php(None)).unwrap();
        assert!(report.is_none());
        assert!(!installer
            .pool_path(&Slug::parse("demo").unwrap(), &version)
            .exists());
    }

    #[test]
    fn apply_refuses_a_version_that_is_not_installed() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        install_php(&installer, "8.3");

        let err = installer
            .apply(&spec_with_php(Some("8.4")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("PHP 8.4 is not installed"), "{err}");
        assert!(err.contains("php8.4-fpm"), "{err}");
        // Nothing was written for the missing version.
        assert!(!dir.path().join("php/8.4").exists());
    }

    #[test]
    fn installed_versions_ignores_incomplete_trees() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        install_php(&installer, "8.3");
        install_php(&installer, "8.2");

        // A half installed tree: `<php_etc>/7.4` exists but has no pool.d.
        std::fs::create_dir_all(dir.path().join("php/7.4/fpm")).unwrap();
        // A stray file must not be mistaken for a version.
        std::fs::write(dir.path().join("php/README"), "x").unwrap();

        let versions: Vec<String> = installer
            .installed_versions()
            .iter()
            .map(|v| v.to_string())
            .collect();
        assert_eq!(versions, vec!["8.2", "8.3"]);
        assert!(installer.is_installed(&PhpVersion::parse("8.2").unwrap()));
        assert!(!installer.is_installed(&PhpVersion::parse("7.4").unwrap()));
    }

    #[test]
    fn remove_cleans_every_installed_version() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let old = install_php(&installer, "8.2");
        let new = install_php(&installer, "8.3");

        let slug = Slug::parse("demo").unwrap();
        std::fs::write(installer.pool_path(&slug, &old), "[demo]\n").unwrap();
        std::fs::write(installer.pool_path(&slug, &new), "[demo]\n").unwrap();

        let removed = installer.remove(&slug).unwrap();
        assert_eq!(removed.len(), 2);
        assert!(!installer.pool_path(&slug, &old).exists());
        assert!(!installer.pool_path(&slug, &new).exists());
    }

    #[test]
    fn render_pool_rejects_a_reverse_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let version = install_php(&installer, "8.3");

        let mut spec = spec_with_php(Some("8.3"));
        spec.kind = SiteKind::ReverseProxy {
            upstream: panel_core::Upstream::parse("127.0.0.1:3000").unwrap(),
        };

        assert!(installer.render_pool(&spec, &version).is_err());
    }

    #[test]
    fn pool_file_stays_inside_the_version_directory() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let version = install_php(&installer, "8.3");
        let slug = Slug::parse("demo").unwrap();

        let path = installer.pool_path(&slug, &version);
        assert!(path.starts_with(installer.pool_dir(&version)));
        assert_eq!(path.file_name().unwrap(), "demo.conf");
        assert_eq!(PhpInstaller::unit(&version), "php8.3-fpm");
    }
}
