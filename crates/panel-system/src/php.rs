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

/// The pool values an operator may change per site.
///
/// Everything else in the pool is isolation, not tuning: `open_basedir`,
/// `disable_functions`, `security.limit_extensions`, the socket path and the
/// user stay exactly as [`PhpInstaller::render_pool`] writes them. Changing
/// those from a web form would turn a convenience into a way out of the jail.
///
/// Sizes are MiB and not strings: the form has one number field per value, and
/// `128` beats `"128M"` both in the UI and in validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhpSettings {
    pub memory_mb: u32,
    /// `upload_max_filesize`.
    pub upload_mb: u32,
    /// `post_max_size`; must be at least `upload_mb`, PHP discards a whole POST
    /// body above it without a useful message.
    pub post_mb: u32,
    pub max_execution_secs: u32,
    /// `pm.max_children`: how many requests run at the same time. Each one may
    /// allocate `memory_mb`, so `children * memory_mb` is the worst case.
    pub max_children: u32,
    /// Off by default; a stack trace in the browser is a gift to an attacker
    /// and only useful while debugging.
    pub display_errors: bool,
}

impl Default for PhpSettings {
    fn default() -> Self {
        Self {
            memory_mb: 128,
            upload_mb: 8,
            post_mb: 8,
            max_execution_secs: 60,
            max_children: 5,
            display_errors: false,
        }
    }
}

impl PhpSettings {
    pub const MEMORY_MIN_MB: u32 = 32;
    pub const MEMORY_MAX_MB: u32 = 2048;
    pub const UPLOAD_MIN_MB: u32 = 1;
    pub const UPLOAD_MAX_MB: u32 = 2048;
    pub const EXECUTION_MIN_SECS: u32 = 5;
    pub const EXECUTION_MAX_SECS: u32 = 300;
    pub const CHILDREN_MIN: u32 = 1;
    pub const CHILDREN_MAX: u32 = 20;

    /// Reject every value a pool file must not carry.
    ///
    /// The messages name the field and its range, because they end up next to
    /// the input the operator just filled in.
    pub fn validate(&self) -> Result<()> {
        Self::range(
            "memory_limit",
            self.memory_mb,
            Self::MEMORY_MIN_MB,
            Self::MEMORY_MAX_MB,
        )?;
        Self::range(
            "upload_max_filesize",
            self.upload_mb,
            Self::UPLOAD_MIN_MB,
            Self::UPLOAD_MAX_MB,
        )?;
        Self::range(
            "post_max_size",
            self.post_mb,
            Self::UPLOAD_MIN_MB,
            Self::UPLOAD_MAX_MB,
        )?;
        Self::range(
            "max_execution_time",
            self.max_execution_secs,
            Self::EXECUTION_MIN_SECS,
            Self::EXECUTION_MAX_SECS,
        )?;
        Self::range(
            "pm.max_children",
            self.max_children,
            Self::CHILDREN_MIN,
            Self::CHILDREN_MAX,
        )?;

        if self.post_mb < self.upload_mb {
            return Err(SystemError::Invalid(format!(
                "post_max_size ({post} MiB) muss mindestens so groß wie upload_max_filesize \
                 ({upload} MiB) sein — sonst verwirft PHP den Upload, bevor das Skript ihn sieht.",
                post = self.post_mb,
                upload = self.upload_mb
            )));
        }

        Ok(())
    }

    fn range(name: &str, value: u32, min: u32, max: u32) -> Result<()> {
        if value < min || value > max {
            return Err(SystemError::Invalid(format!(
                "{name}: {value} liegt außerhalb von {min} bis {max}."
            )));
        }
        Ok(())
    }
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
    /// Render the pool file with the default settings. Pure function: no
    /// filesystem writes.
    pub fn render_pool(&self, spec: &SiteSpec, version: &PhpVersion) -> Result<String> {
        spec.validate()?;
        if !matches!(spec.kind, SiteKind::Static) {
            return Err(SystemError::Other(format!(
                "site `{}` is not static; PHP pools are only rendered for static sites",
                spec.slug
            )));
        }

        self.render_pool_for(&spec.slug, version, &PhpSettings::default())
    }

    /// Render the pool file for `slug` with `settings`.
    ///
    /// Separate from [`Self::render_pool`] because the settings page knows only
    /// the slug and the version — it must not rebuild the whole [`SiteSpec`]
    /// (domains, TLS, upstream) just to raise `memory_limit`.
    pub fn render_pool_for(
        &self,
        slug: &Slug,
        version: &PhpVersion,
        settings: &PhpSettings,
    ) -> Result<String> {
        settings.validate()?;

        let site_root = conf_path(&self.layout.site_root(slug))?;
        let socket = conf_path(&self.layout.php_socket(slug))?;
        let error_log = conf_path(&self.layout.php_error_log(slug))?;
        let slug = slug.as_str();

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
        out.push_str(&format!(
            "pm = ondemand\npm.max_children = {children}\npm.process_idle_timeout = 10s\n\
             pm.max_requests = 500\n",
            children = settings.max_children
        ));
        // FPM kills a request that runs longer than `request_terminate_timeout`
        // and answers with a bare 502. Keeping that limit above
        // `max_execution_time` lets PHP report the timeout to the site instead.
        out.push_str(&format!(
            "request_terminate_timeout = {limit}s\ncatch_workers_output = yes\n\n",
            limit = settings.max_execution_secs + 30
        ));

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
             php_admin_flag[display_errors] = {display}\n\n",
            display = if settings.display_errors { "on" } else { "off" }
        ));

        // The values the settings page owns.
        out.push_str(&format!(
            "php_admin_value[memory_limit] = {memory}M\n\
             php_admin_value[upload_max_filesize] = {upload}M\n\
             php_admin_value[post_max_size] = {post}M\n\
             php_admin_value[max_execution_time] = {timeout}\n\
             php_admin_value[max_input_time] = {timeout}\n\n",
            memory = settings.memory_mb,
            upload = settings.upload_mb,
            post = settings.post_mb,
            timeout = settings.max_execution_secs,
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
        self.write_and_reload(&spec.slug, version, &body).map(Some)
    }

    /// Write a rendered pool and reload the FPM of `version`.
    ///
    /// The previous file is kept until the reload succeeded: a pool that
    /// `php-fpm` rejects leaves the host exactly as it was, byte for byte.
    fn write_and_reload(
        &self,
        slug: &Slug,
        version: &PhpVersion,
        body: &str,
    ) -> Result<PoolReport> {
        let pool_path = self.pool_path(slug, version);
        let previous = std::fs::read_to_string(&pool_path).ok();
        write_atomic(&pool_path, body)?;

        match self.reload(version) {
            Ok(reloaded) => Ok(PoolReport {
                pool_path,
                socket: self.layout.php_socket(slug),
                version: version.clone(),
                reloaded,
            }),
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

impl PhpInstaller {
    /// The settings a site's pool currently carries.
    ///
    /// `Ok(None)` means there is no pool file for `version` — either PHP is off
    /// for the site or the pool was never written. The page shows the defaults
    /// in that case and says so.
    ///
    /// The values are read from the file, not from the database: the pool is
    /// what `php-fpm` uses after the next restart, and the page must not
    /// disagree with it.
    pub fn read_settings(&self, slug: &Slug, version: &PhpVersion) -> Result<Option<PhpSettings>> {
        let path = self.pool_path(slug, version);
        match std::fs::read_to_string(&path) {
            Ok(body) => Ok(Some(parse_settings(&body))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(SystemError::io(&path, err)),
        }
    }

    /// Replace the pool of `slug` with one that carries `settings`.
    ///
    /// Isolation values (`open_basedir`, `disable_functions`, the socket) are
    /// re-rendered from the layout, so a pool that someone edited by hand is
    /// repaired on the way: the file is generated, never patched.
    pub fn save_settings(
        &self,
        slug: &Slug,
        version: &PhpVersion,
        settings: &PhpSettings,
    ) -> Result<PoolReport> {
        settings.validate()?;

        let pool_dir = self.pool_dir(version);
        if !pool_dir.is_dir() {
            return Err(SystemError::Other(format!(
                "PHP {version} is not installed: `{}` is missing; install {} first",
                pool_dir.display(),
                Self::unit(version)
            )));
        }

        let body = self.render_pool_for(slug, version, settings)?;
        let report = self.write_and_reload(slug, version, &body)?;

        tracing::info!(slug = %slug, php = %version, "wrote php pool settings");
        Ok(report)
    }
}

/// Read back the values [`PhpInstaller::render_pool_for`] wrote.
///
/// Only the lines the settings page owns are looked at; everything else in the
/// file is isolation and has no form field. A value that cannot be parsed falls
/// back to the default instead of failing: a hand-edited pool should still open
/// in the page.
fn parse_settings(body: &str) -> PhpSettings {
    let mut settings = PhpSettings::default();

    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('[') {
            continue;
        }

        if let Some(value) = directive_value(line, "php_admin_value[memory_limit]") {
            if let Some(mb) = parse_size_mb(value) {
                settings.memory_mb = mb;
            }
        } else if let Some(value) = directive_value(line, "php_admin_value[upload_max_filesize]") {
            if let Some(mb) = parse_size_mb(value) {
                settings.upload_mb = mb;
            }
        } else if let Some(value) = directive_value(line, "php_admin_value[post_max_size]") {
            if let Some(mb) = parse_size_mb(value) {
                settings.post_mb = mb;
            }
        } else if let Some(value) = directive_value(line, "php_admin_value[max_execution_time]") {
            if let Ok(secs) = value.parse() {
                settings.max_execution_secs = secs;
            }
        } else if let Some(value) = directive_value(line, "pm.max_children") {
            if let Ok(children) = value.parse() {
                settings.max_children = children;
            }
        } else if let Some(value) = directive_value(line, "php_admin_flag[display_errors]") {
            settings.display_errors = value.eq_ignore_ascii_case("on");
        }
    }

    settings
}

/// `key = value` → `Some("value")`, but only when the key matches exactly.
fn directive_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(key)?;
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=')?;
    Some(rest.trim())
}

/// `128M` → `128`, `1G` → `1024`, `512K` → `1`, `134217728` → `128`.
///
/// PHP reads a bare number as bytes; so does this function. Zero and
/// unparsable input answer `None`, and the caller keeps the default.
fn parse_size_mb(raw: &str) -> Option<u32> {
    let raw = raw.trim();
    let (number, unit) = match raw.chars().last() {
        Some(last) if last.is_ascii_alphabetic() => {
            (&raw[..raw.len() - 1], last.to_ascii_uppercase())
        }
        _ => (raw, 'B'),
    };

    let number: u64 = number.trim().parse().ok()?;
    let mib = match unit {
        'B' => number.div_ceil(1024 * 1024),
        'K' => number.div_ceil(1024),
        'M' => number,
        'G' => number * 1024,
        _ => return None,
    };

    if mib == 0 {
        return None;
    }

    Some(mib.min(u64::from(u32::MAX)) as u32)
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

    #[test]
    fn settings_default_roundtrip_through_the_pool_file() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let version = install_php(&installer, "8.3");
        let slug = Slug::parse("demo").unwrap();

        // Before anything was written there is no pool and therefore no setting.
        assert_eq!(installer.read_settings(&slug, &version).unwrap(), None);

        installer.apply(&spec_with_php(Some("8.3"))).unwrap();

        let read = installer.read_settings(&slug, &version).unwrap().unwrap();
        assert_eq!(read, PhpSettings::default());
    }

    #[test]
    fn save_settings_writes_every_value_into_the_pool() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let version = install_php(&installer, "8.3");
        let slug = Slug::parse("demo").unwrap();

        let settings = PhpSettings {
            memory_mb: 256,
            upload_mb: 64,
            post_mb: 96,
            max_execution_secs: 120,
            max_children: 7,
            display_errors: true,
        };

        let report = installer.save_settings(&slug, &version, &settings).unwrap();
        assert!(!report.reloaded, "dev profile never reloads systemd");
        assert_eq!(report.version, version);

        let body = std::fs::read_to_string(&report.pool_path).unwrap();
        assert!(body.contains("php_admin_value[memory_limit] = 256M\n"));
        assert!(body.contains("php_admin_value[upload_max_filesize] = 64M\n"));
        assert!(body.contains("php_admin_value[post_max_size] = 96M\n"));
        assert!(body.contains("php_admin_value[max_execution_time] = 120\n"));
        assert!(body.contains("pm.max_children = 7\n"));
        assert!(
            body.contains("request_terminate_timeout = 150s"),
            "FPM has to outlive the PHP timeout: {body}"
        );
        assert!(body.contains("php_admin_flag[display_errors] = on"));
        // Isolation is not part of the form and must survive a save.
        assert!(body.contains("php_admin_value[disable_functions] = "));
        assert!(body.contains("security.limit_extensions = .php"));

        assert_eq!(
            installer.read_settings(&slug, &version).unwrap(),
            Some(settings)
        );
    }

    #[test]
    fn invalid_settings_are_rejected_before_the_pool_changes() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let version = install_php(&installer, "8.3");
        let slug = Slug::parse("demo").unwrap();

        let report = installer
            .apply(&spec_with_php(Some("8.3")))
            .unwrap()
            .expect("a pool report");
        let before = std::fs::read_to_string(&report.pool_path).unwrap();

        let too_small_post = PhpSettings {
            upload_mb: 32,
            post_mb: 16,
            ..PhpSettings::default()
        };
        let err = installer
            .save_settings(&slug, &version, &too_small_post)
            .unwrap_err()
            .to_string();
        assert!(err.contains("post_max_size"), "{err}");

        let absurd = PhpSettings {
            max_children: PhpSettings::CHILDREN_MAX + 1,
            ..PhpSettings::default()
        };
        let err = installer
            .save_settings(&slug, &version, &absurd)
            .unwrap_err()
            .to_string();
        assert!(err.contains("pm.max_children"), "{err}");

        // Nothing was written, not even a partially rendered file.
        assert_eq!(std::fs::read_to_string(&report.pool_path).unwrap(), before);
    }

    #[test]
    fn save_settings_refuses_a_version_that_is_not_installed() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer(dir.path());
        let slug = Slug::parse("demo").unwrap();

        let err = installer
            .save_settings(
                &slug,
                &PhpVersion::parse("8.4").unwrap(),
                &PhpSettings::default(),
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("PHP 8.4 is not installed"), "{err}");
        assert!(!dir.path().join("php/8.4").exists());
    }

    #[test]
    fn a_hand_edited_pool_can_still_be_read() {
        // Values PHP would accept but the form never writes, plus one line that
        // is simply broken: the defaults have to carry the rest.
        let body = "\
[site]
pm.max_children = 3
php_admin_value[memory_limit] = 1G
php_admin_value[upload_max_filesize] = 134217728
php_admin_value[post_max_size] = 512K
php_admin_value[max_execution_time] = bald
php_admin_flag[display_errors] = On
";

        let settings = parse_settings(body);
        assert_eq!(settings.memory_mb, 1024);
        assert_eq!(settings.upload_mb, 128);
        assert_eq!(settings.post_mb, 1);
        assert_eq!(settings.max_children, 3);
        assert!(settings.display_errors);
        // Unparsable values keep the default instead of failing the page.
        assert_eq!(
            settings.max_execution_secs,
            PhpSettings::default().max_execution_secs
        );
    }

    #[test]
    fn size_suffixes_are_understood_like_php_understands_them() {
        assert_eq!(parse_size_mb("128M"), Some(128));
        assert_eq!(parse_size_mb("1g"), Some(1024));
        assert_eq!(parse_size_mb("512K"), Some(1));
        assert_eq!(parse_size_mb("134217728"), Some(128));
        assert_eq!(parse_size_mb("0"), None);
        assert_eq!(parse_size_mb("viel"), None);
        assert_eq!(parse_size_mb("12T"), None);
    }
}
