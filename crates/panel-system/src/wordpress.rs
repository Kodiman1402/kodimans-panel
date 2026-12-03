//! WordPress light: recognise an installation, read its version, list plugins
//! and themes — and, when `wordpress_wp_bin` is configured, ask wp-cli for
//! updates and a checksum check.
//!
//! Everything read from disk goes through the same jail as the file browser
//! ([`crate::files::root`]): the daemon looks inside the *canonicalised* active
//! release, so a `current` link that points elsewhere is refused instead of
//! followed.
//!
//! wp-cli is **opt-in** and off by default. Running it means executing PHP from
//! the site's own docroot as root; every call therefore passes
//! `--skip-plugins --skip-themes`, so no plugin or theme code is loaded, and a
//! wall-clock timeout kills a hanging run. Without wp-cli the report still says
//! what is installed, which version and which plugins exist — it just cannot
//! know about updates.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use panel_core::Slug;

use crate::config::Config;
use crate::error::{Result, SystemError};
use crate::files;
use crate::layout::Layout;

/// Plugin and theme names one report lists; the count stays complete.
pub const MAX_LISTED: usize = 50;
/// Updates one report lists.
pub const MAX_UPDATES: usize = 50;
/// How long one wp-cli call may run before the daemon kills it.
pub const WP_TIMEOUT: Duration = Duration::from_secs(30);

/// One pending update (core, plugin or theme).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    /// `core`, `plugin` or `theme`.
    pub kind: String,
    pub name: String,
    /// Version the update would install.
    pub version: String,
}

/// What one site's docroot says about WordPress.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WpReport {
    pub slug: String,
    /// Canonical path of the active release; empty when there is none.
    pub root: String,
    /// `wp-includes/version.php` or `wp-config.php` exists.
    pub installed: bool,
    pub version: Option<String>,
    pub config_present: bool,
    /// Plugin directory names, sorted, at most [`MAX_LISTED`].
    pub plugins: Vec<String>,
    pub plugins_total: u32,
    pub themes: Vec<String>,
    pub themes_total: u32,
    /// wp-cli is configured *and* runnable.
    pub wp_cli: bool,
    /// Version a core update would install.
    pub core_update: Option<String>,
    pub updates: Vec<Update>,
    /// `Some(true)` when the checksums matched; `None` when not checked.
    pub checksums_ok: Option<bool>,
    /// What could not be read, and why.
    pub notes: Vec<String>,
}

impl WpReport {
    /// `true` when the docroot holds no WordPress at all.
    pub fn missing(&self) -> bool {
        !self.installed
    }

    /// Pending updates across core, plugins and themes.
    pub fn update_count(&self) -> usize {
        self.updates.len() + usize::from(self.core_update.is_some())
    }
}

/// Runs one `wp` command. The trait keeps the tests off the host's wp-cli.
pub trait Runner: Send + Sync {
    /// Runs `wp <args>` inside `docroot`.
    fn run(&self, docroot: &Path, args: &[&str]) -> Result<WpOutput>;
    /// `false` when wp-cli is not configured or not executable.
    fn available(&self) -> bool;
}

/// Exit status and stdout of one wp-cli call.
///
/// A non-zero exit is not an error: `core verify-checksums` reports a modified
/// installation exactly that way, and the page has to show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WpOutput {
    pub stdout: String,
    pub success: bool,
}

/// The real thing: a `wp` binary, optionally configured in `panel.toml`.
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

impl Runner for CommandRunner {
    fn run(&self, docroot: &Path, args: &[&str]) -> Result<WpOutput> {
        let mut child = Command::new(&self.bin)
            .args(args)
            .current_dir(docroot)
            // A clean environment: no `WP_CLI_*` from the daemon's unit, no
            // proxy settings that would make an update check fail oddly.
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("HOME", "/root")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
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

        // The pipes are read after the process ended; `try_wait` lets the call
        // give up instead of blocking forever on a PHP script that hung.
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        let deadline = Instant::now() + WP_TIMEOUT;

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SystemError::Other(format!(
                        "wp-cli hat nach {} Sekunden nicht geantwortet und wurde beendet.",
                        WP_TIMEOUT.as_secs()
                    )));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(err) => return Err(SystemError::io(&self.bin, err)),
            }
        };

        let mut out = String::new();
        stdout
            .read_to_string(&mut out)
            .map_err(|err| SystemError::io(&self.bin, err))?;
        let mut err_text = String::new();
        stderr
            .read_to_string(&mut err_text)
            .map_err(|err| SystemError::io(&self.bin, err))?;

        if !status.success() && out.trim().is_empty() {
            // An empty failure is worth a message; a failed command that printed
            // something (today's `verify-checksums`) is a result, not an error.
            return Err(SystemError::Command {
                cmd: format!("{} {}", self.bin.display(), args.join(" ")),
                stderr: err_text.trim().to_string(),
            });
        }

        Ok(WpOutput {
            stdout: out,
            success: status.success(),
        })
    }

    fn available(&self) -> bool {
        Command::new(&self.bin)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
}

/// Nothing runs wp-cli: the panel only looks at the files.
struct Disabled;

impl Runner for Disabled {
    fn run(&self, _docroot: &Path, _args: &[&str]) -> Result<WpOutput> {
        Err(SystemError::Invalid(
            "wp-cli ist nicht konfiguriert (`wordpress_wp_bin` in panel.toml).".into(),
        ))
    }

    fn available(&self) -> bool {
        false
    }
}

/// One site's WordPress state.
pub struct WordPress {
    layout: Layout,
    runner: Box<dyn Runner>,
}

impl WordPress {
    /// Build from the daemon's configuration: wp-cli only when
    /// `wordpress_wp_bin` is set.
    pub fn new(config: &Config) -> Self {
        let runner: Box<dyn Runner> = match &config.wordpress_wp_bin {
            Some(bin) => Box::new(CommandRunner::new(bin.clone())),
            None => Box::new(Disabled),
        };
        Self {
            layout: config.layout(),
            runner,
        }
    }

    /// Replace the wp-cli adapter (tests).
    pub fn with_runner(mut self, runner: Box<dyn Runner>) -> Self {
        self.runner = runner;
        self
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Read the installation of `slug`.
    ///
    /// A site without a release or without WordPress is a state, not an error:
    /// the page then says "no WordPress found" instead of failing.
    pub fn probe(&self, slug: &Slug) -> Result<WpReport> {
        let Some(docroot) = files::root(&self.layout, slug)? else {
            return Ok(WpReport {
                slug: slug.as_str().to_string(),
                notes: vec![
                    "Die Site hat noch kein aktives Release — Deploy zuerst eine Installation."
                        .into(),
                ],
                ..WpReport::default()
            });
        };

        let version = read_version(&docroot);
        let config_present = docroot.join("wp-config.php").is_file();
        let (plugins, plugins_total) = list_dir(&docroot.join("wp-content").join("plugins"));
        let (themes, themes_total) = list_dir(&docroot.join("wp-content").join("themes"));

        let mut report = WpReport {
            slug: slug.as_str().to_string(),
            root: docroot.display().to_string(),
            installed: version.is_some() || config_present,
            version,
            config_present,
            plugins,
            plugins_total,
            themes,
            themes_total,
            ..WpReport::default()
        };

        if !report.installed {
            report.notes.push(
                "Kein WordPress gefunden: weder `wp-includes/version.php` noch `wp-config.php`."
                    .into(),
            );
            return Ok(report);
        }

        if !self.runner.available() {
            report.notes.push(
                "wp-cli ist nicht konfiguriert (`wordpress_wp_bin` in panel.toml) — Updates und \
                 Integrität lassen sich ohne wp-cli nicht prüfen."
                    .into(),
            );
            return Ok(report);
        }

        self.ask_wp_cli(&docroot, &mut report);
        Ok(report)
    }
}

impl WordPress {
    /// The four wp-cli questions, each one best effort.
    fn ask_wp_cli(&self, docroot: &Path, report: &mut WpReport) {
        report.wp_cli = true;
        // `--skip-plugins --skip-themes` on every call: no site code runs, only
        // the core that is being checked.
        let common = [
            "--allow-root",
            "--skip-plugins",
            "--skip-themes",
            "--no-color",
        ];

        if let Some(text) = self.call(docroot, &["core", "version"], &common, report) {
            let text = text.trim();
            if is_version(text) {
                // The file is what the code is; wp-cli is what the runtime
                // reports. They agree in a healthy installation, and wp-cli wins
                // when a file was replaced.
                report.version = Some(text.to_string());
            }
        }

        if let Some(json) = self.call(
            docroot,
            &["core", "check-update", "--format=json"],
            &common,
            report,
        ) {
            report.core_update = parse_core_update(&json);
        }

        let mut updates = Vec::new();
        if let Some(json) = self.call(
            docroot,
            &["plugin", "list", "--update=available", "--format=json"],
            &common,
            report,
        ) {
            updates.extend(parse_updates(&json, "plugin"));
        }
        if let Some(json) = self.call(
            docroot,
            &["theme", "list", "--update=available", "--format=json"],
            &common,
            report,
        ) {
            updates.extend(parse_updates(&json, "theme"));
        }
        updates.truncate(MAX_UPDATES);
        report.updates = updates;

        // `verify-checksums` answers with a non-zero exit for a modified
        // installation; that is the result, not a failure of the call.
        match self.run_with(docroot, &["core", "verify-checksums"], &common) {
            Ok(output) => report.checksums_ok = Some(output.success),
            Err(err) => report.notes.push(format!(
                "`wp core verify-checksums` ließ sich nicht ausführen: {err}"
            )),
        }
    }

    /// One `wp <command> <flags>` call; a failure becomes a note.
    fn call(
        &self,
        docroot: &Path,
        command: &[&str],
        common: &[&str],
        report: &mut WpReport,
    ) -> Option<String> {
        match self.run_with(docroot, command, common) {
            Ok(output) if output.success || !output.stdout.trim().is_empty() => Some(output.stdout),
            Ok(_) => {
                report.notes.push(format!(
                    "`wp {}` lieferte keine Ausgabe.",
                    command.join(" ")
                ));
                None
            }
            Err(err) => {
                report
                    .notes
                    .push(format!("`wp {}` schlug fehl: {err}", command.join(" ")));
                None
            }
        }
    }

    fn run_with(&self, docroot: &Path, command: &[&str], common: &[&str]) -> Result<WpOutput> {
        let mut args: Vec<&str> = Vec::with_capacity(command.len() + common.len());
        args.extend_from_slice(command);
        args.extend_from_slice(common);
        self.runner.run(docroot, &args)
    }
}

/// `wp_version` from `wp-includes/version.php`.
///
/// The file is PHP, so this is not a PHP parser: it looks for the assignment
/// and takes the quoted string. Anything else returns `None`, which the report
/// shows as "version unknown" instead of guessing.
fn read_version(docroot: &Path) -> Option<String> {
    let path = docroot.join("wp-includes").join("version.php");
    let text = std::fs::read_to_string(&path).ok()?;
    parse_version(&text)
}

/// Extract `$wp_version = '6.4.3';` from the text of `version.php`.
pub fn parse_version(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("$wp_version") else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let quote = rest.chars().next()?;
        if quote != '\'' && quote != '"' {
            continue;
        }
        let value: String = rest[1..].chars().take_while(|c| *c != quote).collect();
        if is_version(&value) {
            return Some(value);
        }
    }
    None
}

/// `MAJOR.MINOR[.PATCH][-suffix]`, digits and letters only.
pub fn is_version(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 32
        && text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Plugin or theme directories: names and the full count.
///
/// `hello.php`, `index.php` and dotfiles are entries of the directory, not
/// plugins/themes — WordPress ignores them too, so they are filtered here.
fn list_dir(path: &Path) -> (Vec<String>, u32) {
    let Ok(entries) = std::fs::read_dir(path) else {
        return (Vec::new(), 0);
    };

    let mut names: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !name.starts_with('.'))
        .collect();
    names.sort();
    let total = names.len() as u32;
    names.truncate(MAX_LISTED);
    (names, total)
}

/// `6.5` from `wp core check-update --format=json`.
///
/// wp-cli prints an empty array when the core is current.
pub fn parse_core_update(json: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let first = value.as_array()?.first()?;
    let version = first.get("version")?.as_str()?.trim();
    is_version(version).then(|| version.to_string())
}

/// Pending plugin/theme updates.
///
/// wp-cli names the field `update_version`; a row without one is not an update
/// and is skipped instead of showing an empty version.
pub fn parse_updates(json: &str, kind: &str) -> Vec<Update> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let Some(rows) = value.as_array() else {
        return Vec::new();
    };

    rows.iter()
        .filter_map(|row| {
            let name = row.get("name")?.as_str()?.trim();
            let version = row.get("update_version")?.as_str()?.trim();
            if name.is_empty() || !is_version(version) {
                return None;
            }
            Some(Update {
                kind: kind.to_string(),
                name: name.to_string(),
                version: version.to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileKind;

    fn slug() -> Slug {
        Slug::parse("demo").unwrap()
    }

    /// One release with a minimal WordPress tree and `current` pointing at it.
    fn site(root: &Path) -> Layout {
        let layout = Layout::new(root.to_path_buf(), ProfileKind::LocalNginx);
        let release = layout.releases(&slug()).join("0001");
        std::fs::create_dir_all(release.join("wp-includes")).unwrap();
        std::fs::create_dir_all(release.join("wp-content/plugins/akismet")).unwrap();
        std::fs::create_dir_all(release.join("wp-content/plugins/woocommerce")).unwrap();
        std::fs::create_dir_all(release.join("wp-content/themes/twentytwentyfour")).unwrap();
        std::fs::write(release.join("wp-config.php"), "<?php\n").unwrap();
        std::fs::write(
            release.join("wp-includes/version.php"),
            "<?php\n/**\n * The WordPress version string.\n */\n$wp_version = '6.4.3';\n",
        )
        .unwrap();
        // `hello.php` is a plugin *file*, not a plugin directory.
        std::fs::write(release.join("wp-content/plugins/hello.php"), "<?php").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug())).unwrap();
        std::os::unix::fs::symlink(&release, layout.current_link(&slug())).unwrap();
        layout
    }

    /// Answers wp-cli calls by prefix.
    struct Stub {
        answers: Vec<(&'static str, &'static str, bool)>,
        available: bool,
        failing: bool,
    }

    impl Stub {
        fn new() -> Self {
            Self {
                answers: Vec::new(),
                available: true,
                failing: false,
            }
        }

        fn with(mut self, prefix: &'static str, stdout: &'static str, success: bool) -> Self {
            self.answers.push((prefix, stdout, success));
            self
        }

        /// A wp-cli that is configured but cannot run.
        fn unavailable(mut self) -> Self {
            self.available = false;
            self
        }
    }

    impl Runner for Stub {
        fn run(&self, _docroot: &Path, args: &[&str]) -> Result<WpOutput> {
            if self.failing {
                return Err(SystemError::Command {
                    cmd: args.join(" "),
                    stderr: "stub refuses".into(),
                });
            }
            let joined = args.join(" ");
            for (prefix, stdout, success) in &self.answers {
                if joined.starts_with(prefix) {
                    return Ok(WpOutput {
                        stdout: stdout.to_string(),
                        success: *success,
                    });
                }
            }
            Ok(WpOutput {
                stdout: String::new(),
                success: true,
            })
        }

        fn available(&self) -> bool {
            self.available
        }
    }

    #[test]
    fn the_version_is_read_from_version_php() {
        let text = "<?php\n$wp_version = '6.4.3';\n$wp_db_version = 57155;\n";
        assert_eq!(parse_version(text).as_deref(), Some("6.4.3"));

        // Double quotes, extra spaces and a trailing comment.
        let text = "  $wp_version   =   \"6.5-RC1\"; // dev\n";
        assert_eq!(parse_version(text).as_deref(), Some("6.5-RC1"));

        // A file without the assignment, or with a broken one, says nothing.
        assert_eq!(parse_version("<?php\n$wp_db_version = 1;\n"), None);
        assert_eq!(parse_version("$wp_version = ;\n"), None);
        assert_eq!(parse_version("$wp_version = '../../etc';\n"), None);
    }

    #[test]
    fn versions_are_plain_labels() {
        assert!(is_version("6.4.3"));
        assert!(is_version("6.5-RC1"));
        assert!(!is_version(""));
        assert!(!is_version(" 6.4"));
        assert!(!is_version("6.4; rm -rf /"));
        assert!(!is_version(&"1".repeat(64)));
    }

    #[test]
    fn core_updates_and_plugin_updates_are_parsed() {
        assert_eq!(parse_core_update("[]"), None);
        assert_eq!(
            parse_core_update(r#"[{"version":"6.5","response":"upgrade"}]"#).as_deref(),
            Some("6.5")
        );
        assert_eq!(parse_core_update("kaputt"), None);

        let json = r#"[
            {"name":"akismet","update_version":"5.3"},
            {"name":"ohne","update_version":""},
            {"name":"boese","update_version":"../../x"}
        ]"#;
        let updates = parse_updates(json, "plugin");
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].name, "akismet");
        assert_eq!(updates[0].version, "5.3");
        assert_eq!(updates[0].kind, "plugin");
        assert!(parse_updates("kein json", "theme").is_empty());
    }

    #[test]
    fn a_site_without_a_release_is_a_state() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::LocalNginx);
        let probe = WordPress {
            layout,
            runner: Box::new(Stub::new()),
        };

        let report = probe.probe(&slug()).unwrap();
        assert!(!report.installed);
        assert!(report.missing());
        assert!(report.notes[0].contains("Release"), "{:?}", report.notes);
    }

    #[test]
    fn the_probe_reads_version_config_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let layout = site(dir.path());
        let probe = WordPress {
            layout,
            // Configured but not runnable: the file system is all there is.
            runner: Box::new(Stub::new().unavailable()),
        };
        let report = probe.probe(&slug()).unwrap();

        assert!(report.installed);
        assert!(!report.missing());
        assert_eq!(report.version.as_deref(), Some("6.4.3"));
        assert!(report.config_present);
        assert_eq!(report.plugins, vec!["akismet", "woocommerce"]);
        assert_eq!(report.plugins_total, 2, "a plugin file is not a directory");
        assert_eq!(report.themes, vec!["twentytwentyfour"]);
        assert_eq!(report.themes_total, 1);
        assert!(!report.wp_cli);
        assert_eq!(report.update_count(), 0);
        assert!(report.root.ends_with("releases/0001"), "{}", report.root);
        assert!(report.notes.iter().any(|note| note.contains("wp-cli")));
    }

    #[test]
    fn no_wordpress_is_reported_without_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::LocalNginx);
        let release = layout.releases(&slug()).join("0001");
        std::fs::create_dir_all(release.join("assets")).unwrap();
        std::fs::create_dir_all(layout.site_root(&slug())).unwrap();
        std::os::unix::fs::symlink(&release, layout.current_link(&slug())).unwrap();

        let probe = WordPress {
            layout,
            runner: Box::new(Stub::new()),
        };
        let report = probe.probe(&slug()).unwrap();
        assert!(!report.installed);
        assert!(report.version.is_none());
        assert!(report
            .notes
            .iter()
            .any(|note| note.contains("Kein WordPress")));
    }

    #[test]
    fn wp_cli_answers_updates_and_checksums() {
        let dir = tempfile::tempdir().unwrap();
        let layout = site(dir.path());
        let probe = WordPress {
            layout,
            runner: Box::new(
                Stub::new()
                    .with("core version", "6.4.4\n", true)
                    .with("core check-update", r#"[{"version":"6.5"}]"#, true)
                    .with(
                        "plugin list",
                        r#"[{"name":"akismet","update_version":"5.3"}]"#,
                        true,
                    )
                    .with("theme list", "[]", true)
                    .with("core verify-checksums", "Success", true),
            ),
        };

        let report = probe.probe(&slug()).unwrap();
        assert!(report.wp_cli);
        // wp-cli wins over the file: it is what the runtime reports.
        assert_eq!(report.version.as_deref(), Some("6.4.4"));
        assert_eq!(report.core_update.as_deref(), Some("6.5"));
        assert_eq!(report.updates.len(), 1);
        assert_eq!(report.updates[0].kind, "plugin");
        assert_eq!(report.checksums_ok, Some(true));
        assert_eq!(report.update_count(), 2);
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }

    #[test]
    fn a_modified_installation_is_the_result_not_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let layout = site(dir.path());
        let probe = WordPress {
            layout,
            runner: Box::new(Stub::new().with(
                "core verify-checksums",
                "wp-content/themes/x/style.css: modified",
                false,
            )),
        };

        let report = probe.probe(&slug()).unwrap();
        assert_eq!(report.checksums_ok, Some(false));
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }

    #[test]
    fn a_failing_wp_call_becomes_a_note() {
        let dir = tempfile::tempdir().unwrap();
        let layout = site(dir.path());
        let probe = WordPress {
            layout,
            runner: Box::new(Stub {
                failing: true,
                ..Stub::new()
            }),
        };

        let report = probe.probe(&slug()).unwrap();
        assert!(report.wp_cli);
        assert!(report.checksums_ok.is_none());
        assert!(report.version.is_some(), "the file still answers");
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("verify-checksums")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn plugin_lists_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let plugins = dir.path().join("plugins");
        std::fs::create_dir_all(&plugins).unwrap();
        for i in 0..(MAX_LISTED + 5) {
            std::fs::create_dir_all(plugins.join(format!("plugin-{i:03}"))).unwrap();
        }
        std::fs::write(plugins.join("hello.php"), "<?php").unwrap();

        let (names, total) = list_dir(&plugins);
        assert_eq!(total, (MAX_LISTED + 5) as u32);
        assert_eq!(names.len(), MAX_LISTED);
        assert_eq!(names[0], "plugin-000");
        assert!(!names.iter().any(|name| name == "hello.php"));
    }
}
