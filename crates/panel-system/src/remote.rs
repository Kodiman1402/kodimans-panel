//! Remote copies of the backup directory, through `rclone`.
//!
//! A backup that only exists on the machine it protects is not a backup. The
//! panel does not implement S3 or SFTP itself: `rclone` already speaks both (and
//! dozens more), handles retries and is configured by the operator in
//! `rclone.conf`. What the panel owns is the part that needs root and the local
//! directory: picking the newest copy, naming the target, and pruning what is
//! beyond the retention.
//!
//! Invariants:
//! * The target is validated here (`remote:path`, no whitespace, no `..`, no
//!   leading `-`), because it becomes one `rclone` argument.
//! * A file name from a remote listing never becomes a path: it must match
//!   `[A-Za-z0-9._-]`, no leading dot, no slash.
//! * Retention only deletes files the panel itself uploaded (same name pattern
//!   as the local backups), never "everything in that prefix".
//! * Without `remote_backup_target` the feature is off — a state, not an error.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::backup;
use crate::config::Config;
use crate::error::{Result, SystemError};

/// Copies kept on the remote side by default.
pub const DEFAULT_KEEP: u32 = 7;
/// Longest target string.
pub const MAX_TARGET_LEN: usize = 512;
/// Longest file name the panel accepts.
pub const MAX_NAME_LEN: usize = 128;

/// Where the copies go and how many stay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConfig {
    pub bin: PathBuf,
    /// `s3:bucket/path`, `sftp:host:/path` or a plain path.
    pub target: String,
    pub keep: u32,
}

impl RemoteConfig {
    /// Read from `panel.toml`; `None` when no target is configured.
    pub fn from_config(config: &Config) -> Option<Self> {
        let target = config.remote_backup_target.clone()?;
        Some(Self {
            bin: config.remote_backup_rclone_bin.clone(),
            target,
            keep: config.remote_backup_keep,
        })
    }

    /// A target that can be handed to `rclone` as one argument.
    pub fn valid_target(target: &str) -> std::result::Result<(), String> {
        let text = target.trim();
        if text.is_empty() {
            return Err("Das Ziel ist leer.".into());
        }
        if text.len() > MAX_TARGET_LEN {
            return Err(format!("Das Ziel ist länger als {MAX_TARGET_LEN} Zeichen."));
        }
        if text.starts_with('-') {
            return Err("Das Ziel darf nicht mit `-` beginnen (das wäre eine Option).".into());
        }
        if !text.chars().all(|c| (' '..='~').contains(&c))
            || text.chars().any(|c| c.is_whitespace())
        {
            return Err("Das Ziel darf keine Leerzeichen oder Steuerzeichen enthalten.".into());
        }
        // `..` as a path component would climb out of the configured prefix.
        if text.split([':', '/']).any(|part| part == "..") {
            return Err("Das Ziel darf kein `..` enthalten.".into());
        }
        Ok(())
    }

    /// `target/name`, with exactly one slash between them.
    pub fn remote_path(&self, name: &str) -> String {
        format!("{}/{}", self.target.trim_end_matches('/'), name)
    }
}

/// One file on the remote side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFile {
    pub name: String,
    pub bytes: u64,
    /// `modtime` as `rclone` prints it, when the backend reports one.
    pub modified: Option<String>,
}

/// What `/backups/remote` shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteReport {
    /// `remote_backup_target` is set.
    pub configured: bool,
    /// `rclone` is runnable.
    pub available: bool,
    /// The configured target (shown verbatim: it is not a secret, the
    /// credentials live in `rclone.conf`).
    pub target: Option<String>,
    /// Copies that stay after a prune.
    pub keep: u32,
    /// Why something did not work, or what else to know.
    pub note: Option<String>,
    /// Files on the remote side, newest first.
    pub files: Vec<RemoteFile>,
    /// Local copies that are not on the remote side yet.
    pub missing: Vec<String>,
    /// The file the last call uploaded.
    pub uploaded: Option<String>,
    /// The file the last call downloaded into the local directory.
    pub downloaded: Option<String>,
}

impl RemoteReport {
    /// `Some(report)` with a note, when the feature cannot be used.
    fn off(note: impl Into<String>) -> Self {
        Self {
            note: Some(note.into()),
            ..Self::default()
        }
    }
}

/// Runs `rclone`. The trait keeps the tests off the host's rclone.
pub trait Runner: Send + Sync {
    /// `rclone version` — proves the binary is there and usable.
    fn version(&self) -> Result<String>;
    /// `rclone lsf --format "pst" <target>` — one line per file.
    fn list(&self, target: &str) -> Result<String>;
    /// `rclone copyto <local> <remote>`
    fn copy_to(&self, local: &Path, remote: &str) -> Result<()>;
    /// `rclone copyto <remote> <local>`
    fn copy_from(&self, remote: &str, local: &Path) -> Result<()>;
    /// `rclone deletefile <remote>`
    fn delete_file(&self, remote: &str) -> Result<()>;
}

/// The real thing: `rclone` from the host's `PATH` or `panel.toml`.
#[derive(Debug, Clone)]
pub struct CommandRunner {
    bin: PathBuf,
}

impl CommandRunner {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(&self.bin)
            .args(args)
            // `rclone` asks for a config only when a remote is named; a global
            // `--config` would break `rclone version`. `--no-check-certificate`
            // is deliberately absent: TLS is the backend's job.
            .stdin(std::process::Stdio::null())
            .env("RCLONE_PROGRESS", "false")
            .env("RCLONE_ASK_PASSWORD", "false")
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
}

impl Runner for CommandRunner {
    fn version(&self) -> Result<String> {
        self.run(&["version"])
    }

    fn list(&self, target: &str) -> Result<String> {
        // `pst` is the order we need: path, size, modification time.
        self.run(&["lsf", "--format", "pst", target])
    }

    fn copy_to(&self, local: &Path, remote: &str) -> Result<()> {
        let local = crate::nginx::conf_path(local)?;
        self.run(&["copyto", &local, remote]).map(|_| ())
    }

    fn copy_from(&self, remote: &str, local: &Path) -> Result<()> {
        let local = crate::nginx::conf_path(local)?;
        self.run(&["copyto", remote, &local]).map(|_| ())
    }

    fn delete_file(&self, remote: &str) -> Result<()> {
        self.run(&["deletefile", remote]).map(|_| ())
    }
}

/// One row of `rclone lsf --format pst`: `name;size;modtime`.
///
/// A backend without a modification time prints an empty third field; a line
/// that does not have three fields is skipped instead of failing the page.
pub fn parse_lsf(output: &str) -> Vec<RemoteFile> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim_end().splitn(3, ';');
            let name = parts.next()?.to_string();
            if !valid_name(&name) {
                return None;
            }
            let bytes = parts.next()?.trim().parse::<u64>().ok()?;
            let modified = parts
                .next()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(str::to_string);
            Some(RemoteFile {
                name,
                bytes,
                modified,
            })
        })
        .collect()
}

/// A backup file name that may travel as an argument and back into a path.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Looks like a copy the panel produced (`panel-…`, `www-…`, …).
fn is_backup_name(name: &str) -> bool {
    const PREFIXES: [&str; 4] = ["panel-", "paneld-etc-", "nginx-sites-", "www-"];
    valid_name(name) && PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// Remote copies of one host's backup directory.
pub struct Remote {
    /// `None` when `remote_backup_target` is not set.
    config: Option<RemoteConfig>,
    local: PathBuf,
    runner: Box<dyn Runner>,
}

impl Remote {
    /// Build from `panel.toml`; the local directory is [`backup::dir`].
    pub fn new(config: &Config) -> Self {
        let remote = RemoteConfig::from_config(config);
        let runner: Box<dyn Runner> = Box::new(CommandRunner::new(
            remote
                .as_ref()
                .map(|remote| remote.bin.clone())
                .unwrap_or_else(|| PathBuf::from("rclone")),
        ));
        Self {
            config: remote,
            local: backup::dir(),
            runner,
        }
    }

    /// Replace the runner (tests).
    pub fn with_runner(mut self, runner: Box<dyn Runner>) -> Self {
        self.runner = runner;
        self
    }

    /// Replace the local backup directory (tests).
    pub fn with_local(mut self, local: PathBuf) -> Self {
        self.local = local;
        self
    }

    /// The configured target, if any.
    pub fn target(&self) -> Option<&str> {
        self.config.as_ref().map(|config| config.target.as_str())
    }

    /// Read the remote listing. Never fails: an unreachable target is a note.
    pub fn report(&self) -> RemoteReport {
        let Some(config) = self.config.as_ref() else {
            return RemoteReport::off(
                "Kein Ziel konfiguriert (`remote_backup_target` in panel.toml).",
            );
        };
        if let Err(message) = RemoteConfig::valid_target(&config.target) {
            return RemoteReport::off(format!(
                "Das Ziel `{}` ist ungültig: {message}",
                config.target
            ));
        }

        let mut report = RemoteReport {
            configured: true,
            keep: config.keep,
            target: Some(config.target.clone()),
            ..RemoteReport::default()
        };

        if let Err(err) = self.runner.version() {
            report.note = Some(format!("`rclone` ist nicht nutzbar: {err}"));
            return report;
        }
        report.available = true;

        match self.runner.list(&config.target) {
            Ok(output) => {
                let mut files = parse_lsf(&output);
                // Newest first: the modtime is RFC 3339, so a lexical sort is a
                // chronological one; a file without one sorts last.
                files.sort_by(|a, b| b.modified.cmp(&a.modified).then(b.name.cmp(&a.name)));
                report.files = files;
            }
            Err(err) => {
                report.note = Some(format!(
                    "Das Ziel ließ sich nicht lesen (gibt es den rclone-Remote schon?): {err}"
                ));
            }
        }

        // What exists locally but not remotely is what an upload would copy.
        let remote_names: Vec<&str> = report.files.iter().map(|f| f.name.as_str()).collect();
        report.missing = backup::list(&self.local)
            .unwrap_or_default()
            .into_iter()
            .filter(|file| !remote_names.contains(&file.name.as_str()))
            .map(|file| file.name)
            .collect();

        report
    }
}

impl Remote {
    /// Upload the newest local copy and prune what is beyond `keep`.
    pub fn upload_newest(&self) -> Result<RemoteReport> {
        let config = self.required()?;
        let newest = backup::list(&self.local)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                SystemError::Invalid(
                    "Im Backup-Verzeichnis liegt noch keine Kopie — zuerst einen Lauf starten."
                        .into(),
                )
            })?;

        self.runner.copy_to(
            &self.local.join(&newest.name),
            &config.remote_path(&newest.name),
        )?;

        // Prune after the upload: had the copy failed, nothing would have been
        // deleted.
        let mut report = self.prune_inner(config)?;
        report.uploaded = Some(newest.name);
        Ok(report)
    }

    /// Keep the newest `keep` copies on the remote side.
    pub fn prune(&self) -> Result<RemoteReport> {
        let config = self.required()?;
        self.prune_inner(config)
    }

    fn prune_inner(&self, config: &RemoteConfig) -> Result<RemoteReport> {
        let listing = self.runner.list(&config.target)?;
        let mut files = parse_lsf(&listing);
        files.sort_by(|a, b| b.modified.cmp(&a.modified).then(b.name.cmp(&a.name)));

        // Only files the panel wrote are candidates: a shared prefix may hold
        // something else, and deleting it would be an accident.
        let keep = config.keep.max(1) as usize;
        let candidates: Vec<&RemoteFile> = files
            .iter()
            .filter(|file| is_backup_name(&file.name))
            .collect();
        for file in candidates.into_iter().skip(keep) {
            self.runner.delete_file(&config.remote_path(&file.name))?;
        }
        Ok(self.report())
    }

    /// Copy one file from the remote side into the local backup directory.
    ///
    /// From there the regular `SiteRestore` path applies — the panel does not
    /// grow a second restore implementation for this.
    pub fn download(&self, name: &str) -> Result<RemoteReport> {
        let config = self.required()?;
        check_name(name)?;

        std::fs::create_dir_all(&self.local).map_err(|err| SystemError::io(&self.local, err))?;
        let target = self.local.join(name);
        self.runner.copy_from(&config.remote_path(name), &target)?;

        let mut report = self.report();
        report.downloaded = Some(name.to_string());
        Ok(report)
    }

    /// Delete one file on the remote side.
    pub fn delete(&self, name: &str) -> Result<RemoteReport> {
        let config = self.required()?;
        check_name(name)?;
        self.runner.delete_file(&config.remote_path(name))?;
        Ok(self.report())
    }

    fn required(&self) -> Result<&RemoteConfig> {
        let config = self.config.as_ref().ok_or_else(|| {
            SystemError::Invalid(
                "Kein Ziel konfiguriert (`remote_backup_target` in panel.toml).".into(),
            )
        })?;
        RemoteConfig::valid_target(&config.target).map_err(SystemError::Invalid)?;
        Ok(config)
    }
}

/// A name that may travel as an argument and back into a path.
fn check_name(name: &str) -> Result<()> {
    if valid_name(name) && is_backup_name(name) {
        Ok(())
    } else {
        Err(SystemError::Invalid(format!(
            "`{name}` ist kein Name, den das Panel vergeben hat."
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A fake remote: a listing plus the calls it saw.
    struct Stub {
        listing: Mutex<Vec<String>>,
        calls: std::sync::Arc<Mutex<Vec<String>>>,
        version_fails: bool,
    }

    impl Stub {
        fn new(files: &[&str]) -> Self {
            Self {
                listing: Mutex::new(files.iter().map(|f| f.to_string()).collect()),
                calls: std::sync::Arc::default(),
                version_fails: false,
            }
        }

        fn handle(&self) -> std::sync::Arc<Mutex<Vec<String>>> {
            std::sync::Arc::clone(&self.calls)
        }
    }

    impl Runner for Stub {
        fn version(&self) -> Result<String> {
            if self.version_fails {
                return Err(SystemError::Other("rclone fehlt".into()));
            }
            Ok("rclone v1.65.0".into())
        }

        fn list(&self, target: &str) -> Result<String> {
            self.calls.lock().unwrap().push(format!("lsf {target}"));
            Ok(self.listing.lock().unwrap().join("\n"))
        }

        fn copy_to(&self, local: &Path, remote: &str) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("copyto {} {remote}", local.display()));
            Ok(())
        }

        fn copy_from(&self, remote: &str, local: &Path) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("copyfrom {remote} {}", local.display()));
            Ok(())
        }

        fn delete_file(&self, remote: &str) -> Result<()> {
            self.calls.lock().unwrap().push(format!("delete {remote}"));
            Ok(())
        }
    }

    fn config(target: Option<&str>, keep: u32) -> Config {
        let mut config = Config::for_profile(crate::config::ProfileKind::LocalNginx).unwrap();
        config.remote_backup_target = target.map(str::to_string);
        config.remote_backup_keep = keep;
        config
    }

    /// A local backup directory with the given copies, newest last.
    fn local_with(root: &Path, names: &[&str]) -> PathBuf {
        let dir = root.join("backups");
        std::fs::create_dir_all(&dir).unwrap();
        for (index, name) in names.iter().enumerate() {
            let path = dir.join(name);
            std::fs::write(&path, "x").unwrap();
            // `backup::list` sorts by mtime; make the order deterministic.
            let stamp = std::time::SystemTime::now()
                - std::time::Duration::from_secs(60 * (names.len() - index) as u64);
            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            let _ = file.set_modified(stamp);
        }
        dir
    }

    #[test]
    fn targets_are_validated() {
        for good in [
            "s3:bucket/kodimans",
            "sftp:backup.example.com:/srv/kopien",
            "/srv/backups/kodimans",
            "local:/srv/kopien",
        ] {
            assert!(
                RemoteConfig::valid_target(good).is_ok(),
                "`{good}` must be accepted"
            );
        }
        for bad in [
            "",
            "   ",
            "-oops",
            "s3:bucket/../etc",
            "s3:bucket mit leerzeichen",
            "s3:bucket\nx",
        ] {
            assert!(
                RemoteConfig::valid_target(bad).is_err(),
                "`{bad}` must be refused"
            );
        }
        assert_eq!(
            RemoteConfig::valid_target(&"x".repeat(MAX_TARGET_LEN + 1)).unwrap_err(),
            format!("Das Ziel ist länger als {MAX_TARGET_LEN} Zeichen.")
        );
    }

    #[test]
    fn names_and_paths_stay_plain() {
        assert!(valid_name("panel-2026-12-01.db"));
        assert!(valid_name("www-2026-12-01_120000.tgz"));
        for bad in ["", ".hidden", "../x", "a/b", "a b", "x;y"] {
            assert!(!valid_name(bad), "`{bad}` must be refused");
        }
        assert!(is_backup_name("panel-2026-12-01.db"));
        assert!(!is_backup_name("urlaub.jpg"));

        let config = RemoteConfig {
            bin: PathBuf::from("rclone"),
            target: "s3:bucket/kodimans/".into(),
            keep: 7,
        };
        assert_eq!(
            config.remote_path("panel-2026-12-01.db"),
            "s3:bucket/kodimans/panel-2026-12-01.db"
        );
    }

    #[test]
    fn listings_are_parsed_and_unsafe_names_dropped() {
        let output = "panel-2026-12-01.db;4096;2026-12-01T03:00:00Z\n\
                      ../evil;1;2026-12-01T03:00:00Z\n\
                      www-2026-11-01.tgz;2048;\n\
                      kaputt\n";
        let files = parse_lsf(output);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].name, "panel-2026-12-01.db");
        assert_eq!(files[0].bytes, 4096);
        assert_eq!(files[0].modified.as_deref(), Some("2026-12-01T03:00:00Z"));
        // A backend without a modtime is still a file.
        assert_eq!(files[1].name, "www-2026-11-01.tgz");
        assert!(files[1].modified.is_none());
    }

    #[test]
    fn without_a_target_the_feature_is_off() {
        let remote = Remote::new(&config(None, 7));
        let report = remote.report();
        assert!(!report.configured);
        assert!(!report.available);
        assert!(report.note.unwrap().contains("remote_backup_target"));
        assert!(remote.prune().is_err());
    }

    #[test]
    fn the_report_lists_remote_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let local = local_with(dir.path(), &["panel-2026-12-01.db", "www-2026-11-01.tgz"]);
        let remote = Remote::new(&config(Some("s3:bucket/kodimans"), 7))
            .with_runner(Box::new(Stub::new(&[
                "panel-2026-12-01.db;4096;2026-12-01T03:00:00Z",
            ])))
            .with_local(local);

        let report = remote.report();
        assert!(report.configured);
        assert!(report.available);
        assert_eq!(report.keep, 7);
        assert_eq!(report.target.as_deref(), Some("s3:bucket/kodimans"));
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.missing, vec!["www-2026-11-01.tgz"]);
        assert!(report.note.is_none(), "{:?}", report.note);
    }

    #[test]
    fn an_unusable_rclone_is_a_note() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::new(&config(Some("s3:bucket/kodimans"), 7))
            .with_runner(Box::new(Stub {
                version_fails: true,
                ..Stub::new(&[])
            }))
            .with_local(local_with(dir.path(), &[]));

        let report = remote.report();
        assert!(report.configured);
        assert!(!report.available);
        assert!(report.note.unwrap().contains("rclone"));
    }

    #[test]
    fn uploading_copies_the_newest_file() {
        let dir = tempfile::tempdir().unwrap();
        let local = local_with(
            dir.path(),
            &[
                "panel-2026-11-01.db",
                "panel-2026-11-02.db",
                "panel-2026-11-03.db",
            ],
        );
        let stub = Box::new(Stub::new(&[
            "panel-2026-11-01.db;10;2026-11-01T03:00:00Z",
            "panel-2026-11-03.db;10;2026-11-03T03:00:00Z",
        ]));
        let remote = Remote::new(&config(Some("s3:bucket/kodimans"), 7))
            .with_runner(stub)
            .with_local(local.clone());

        let report = remote.upload_newest().unwrap();
        assert_eq!(report.uploaded.as_deref(), Some("panel-2026-11-03.db"));
        assert!(report.files.iter().any(|f| f.name == "panel-2026-11-03.db"));
    }

    #[test]
    fn pruning_deletes_only_what_the_panel_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Box::new(Stub::new(&[
            "panel-2026-11-01.db;10;2026-11-01T03:00:00Z",
            "panel-2026-11-02.db;10;2026-11-02T03:00:00Z",
            "panel-2026-11-03.db;10;2026-11-03T03:00:00Z",
            "urlaub.jpg;10;2026-11-03T03:00:00Z",
        ]));
        let calls = stub.handle();
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 1))
            .with_runner(stub)
            .with_local(local_with(dir.path(), &[]));

        remote.prune().unwrap();
        let calls = calls_of(&calls);
        assert!(
            calls.contains(&"delete s3:bucket/kopien/panel-2026-11-02.db".to_string()),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"delete s3:bucket/kopien/panel-2026-11-01.db".to_string()),
            "{calls:?}"
        );
        assert!(
            !calls.iter().any(|call| call.contains("urlaub.jpg")),
            "a foreign file must never be deleted: {calls:?}"
        );
    }

    #[test]
    fn downloading_and_deleting_need_a_name_the_panel_gave() {
        let dir = tempfile::tempdir().unwrap();
        let local = local_with(dir.path(), &[]);
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 7))
            .with_runner(Box::new(Stub::new(&[])))
            .with_local(local);

        for bad in ["../etc/passwd", "urlaub.jpg", ".hidden", "a b"] {
            assert!(remote.download(bad).is_err(), "`{bad}` must be refused");
            assert!(remote.delete(bad).is_err(), "`{bad}` must be refused");
        }

        let report = remote.download("panel-2026-12-01.db").unwrap();
        assert_eq!(report.downloaded.as_deref(), Some("panel-2026-12-01.db"));
    }

    /// Read the calls of a stub that was moved into the installer.
    fn calls_of(calls: &std::sync::Arc<Mutex<Vec<String>>>) -> Vec<String> {
        calls.lock().unwrap().clone()
    }
}
