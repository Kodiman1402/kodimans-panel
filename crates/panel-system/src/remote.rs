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
use crate::backupage::{self, AgeConfig, CommandTool, Tool};
use crate::config::Config;
use crate::error::{Result, SystemError};

/// Copies kept on the remote side by default.
pub const DEFAULT_KEEP: u32 = 7;
/// Longest target string.
pub const MAX_TARGET_LEN: usize = 512;
/// Longest file name the panel accepts.
pub const MAX_NAME_LEN: usize = 128;

/// Subdirectory of the backup directory where a ciphertext waits for `rclone`.
///
/// A subdirectory and not `/tmp`: `www-*.tgz` can be gigabytes and `/tmp` is a
/// tmpfs on most hosts, while `backup::list` only lists regular files — so the
/// staging area never appears on `/backups`.
const STAGING_DIR: &str = ".upload";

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
    /// `true` when that download is still encrypted: the local directory then
    /// holds `<name>.age`, which no restore path reads.
    pub downloaded_encrypted: bool,
    /// The `age` recipient every upload is encrypted for; `None` uploads
    /// plaintext. Public by nature — the private key is not here.
    pub encrypted: Option<String>,
}

impl RemoteReport {
    /// `Some(report)` with a note, when the feature cannot be used.
    fn off(note: impl Into<String>) -> Self {
        Self {
            note: Some(note.into()),
            ..Self::default()
        }
    }

    /// Add `note` to what the page shows, without dropping an existing one:
    /// `rclone` and `age` can both be broken, and "one of them" would send the
    /// operator to the wrong binary.
    fn add_note(&mut self, note: Option<String>) {
        let Some(note) = note else {
            return;
        };
        self.note = Some(match self.note.take() {
            Some(existing) => format!("{existing} {note}"),
            None => note,
        });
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
    // An encrypted copy keeps the name it had and gains `.age`; the retention
    // has to recognise both, or a second upload would leave the first one on
    // the target forever.
    let plain = backupage::plain_name(name).unwrap_or(name);
    valid_name(name) && PREFIXES.iter().any(|prefix| plain.starts_with(prefix))
}

/// Remote copies of one host's backup directory.
pub struct Remote {
    /// `None` when `remote_backup_target` is not set.
    config: Option<RemoteConfig>,
    local: PathBuf,
    runner: Box<dyn Runner>,
    /// `None` when no `age` recipient is configured: uploads stay plaintext.
    age: Option<AgeConfig>,
    age_tool: Box<dyn Tool>,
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
        let age = AgeConfig::from_config(config);
        let age_tool: Box<dyn Tool> = Box::new(CommandTool::new(
            age.as_ref()
                .map(|age| age.bin.clone())
                .unwrap_or_else(|| PathBuf::from("age")),
        ));
        Self {
            config: remote,
            local: backup::dir(),
            runner,
            age,
            age_tool,
        }
    }

    /// Replace the runner (tests).
    pub fn with_runner(mut self, runner: Box<dyn Runner>) -> Self {
        self.runner = runner;
        self
    }

    /// Replace the `age` settings (tests, and `None` for plaintext).
    pub fn with_age(mut self, age: Option<AgeConfig>) -> Self {
        self.age = age;
        self
    }

    /// Replace the `age` binary wrapper (tests).
    pub fn with_age_tool(mut self, tool: Box<dyn Tool>) -> Self {
        self.age_tool = tool;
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
            encrypted: self.age.as_ref().map(|age| age.recipient.clone()),
            ..RemoteReport::default()
        };

        // A configured `age` that cannot run is the one state where an upload
        // must not fall back to plaintext; it belongs next to the rclone state
        // so the page shows both.
        let age_note = match &self.age {
            Some(_) => self.age_tool.version().err().map(|err| {
                format!(
                    "`age` ist nicht nutzbar: {err} — solange das so bleibt, wird nichts \
                     hochgeladen."
                )
            }),
            None => None,
        };

        if let Err(err) = self.runner.version() {
            report.note = Some(format!("`rclone` ist nicht nutzbar: {err}"));
            report.add_note(age_note);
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
        report.add_note(age_note);

        // What exists locally but not remotely is what an upload would copy.
        // An encrypted copy carries the `.age` suffix of the same name.
        let remote_names: Vec<&str> = report.files.iter().map(|f| f.name.as_str()).collect();
        report.missing = backup::list(&self.local)
            .unwrap_or_default()
            .into_iter()
            .filter(|file| {
                let encrypted = format!("{}{}", file.name, backupage::SUFFIX);
                !remote_names.contains(&file.name.as_str())
                    && !remote_names.contains(&encrypted.as_str())
            })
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

        let uploaded = match &self.age {
            Some(age) => {
                let staged = self.encrypt_for_upload(age, &newest.name)?;
                let name = format!("{}{}", newest.name, backupage::SUFFIX);
                let copied = self.runner.copy_to(&staged, &config.remote_path(&name));
                // The ciphertext is a second copy of the same secrets: it goes
                // whether the upload worked or not.
                let _ = std::fs::remove_file(&staged);
                copied?;
                name
            }
            None => {
                self.runner.copy_to(
                    &self.local.join(&newest.name),
                    &config.remote_path(&newest.name),
                )?;
                newest.name.clone()
            }
        };

        // Prune after the upload: had the copy failed, nothing would have been
        // deleted.
        let mut report = self.prune_inner(config)?;
        report.uploaded = Some(uploaded);
        Ok(report)
    }

    /// Encrypt `name` into the staging directory and return the ciphertext path.
    fn encrypt_for_upload(&self, age: &AgeConfig, name: &str) -> Result<PathBuf> {
        backupage::valid_recipient(&age.recipient).map_err(SystemError::Invalid)?;

        let staging = self.local.join(STAGING_DIR);
        std::fs::create_dir_all(&staging).map_err(|err| SystemError::io(&staging, err))?;
        let staged = staging.join(format!("{name}{}", backupage::SUFFIX));
        // `age` refuses to overwrite; a leftover from an interrupted run must
        // not look like a finished ciphertext either way.
        let _ = std::fs::remove_file(&staged);

        if let Err(err) = self
            .age_tool
            .encrypt(&age.recipient, &self.local.join(name), &staged)
        {
            let _ = std::fs::remove_file(&staged);
            return Err(err);
        }
        Ok(staged)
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
    ///
    /// An encrypted copy (`….age`) is decrypted on the way in when
    /// `backup.age_identity` names a key; without one it stays encrypted and
    /// the report says so, instead of pretending the restore path could use it.
    pub fn download(&self, name: &str) -> Result<RemoteReport> {
        let config = self.required()?;
        check_name(name)?;

        std::fs::create_dir_all(&self.local).map_err(|err| SystemError::io(&self.local, err))?;
        let target = self.local.join(name);
        self.runner.copy_from(&config.remote_path(name), &target)?;

        let mut report = self.report();
        report.downloaded = Some(name.to_string());

        let identity = self.age.as_ref().and_then(|age| age.identity.as_ref());
        match (backupage::plain_name(name), identity) {
            (Some(plain), Some(identity)) => {
                let decrypted = self.local.join(plain);
                let _ = std::fs::remove_file(&decrypted);
                self.age_tool.decrypt(identity, &target, &decrypted)?;
                let _ = std::fs::remove_file(&target);
                report.downloaded = Some(plain.to_string());
            }
            (Some(_), None) => {
                report.downloaded_encrypted = true;
                report.add_note(Some(format!(
                    "`{name}` bleibt verschlüsselt: ohne `backup.age_identity` kann das Panel \
                     sie nicht öffnen. Entschlüsseln mit `age -d -i <schlüssel> {name}`."
                )));
            }
            _ => {}
        }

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

    /// A stand-in for `age`: records the call and writes a marker file, so the
    /// upload path can be checked without the binary installed.
    struct StubAge {
        calls: std::sync::Arc<Mutex<Vec<String>>>,
        /// `version` and every call fail — the "age is missing" case.
        broken: bool,
        /// Only `version` succeeds, `encrypt` fails.
        encrypt_fails: bool,
    }

    impl StubAge {
        fn working() -> Self {
            Self {
                calls: std::sync::Arc::default(),
                broken: false,
                encrypt_fails: false,
            }
        }

        fn handle(&self) -> std::sync::Arc<Mutex<Vec<String>>> {
            std::sync::Arc::clone(&self.calls)
        }
    }

    impl Tool for StubAge {
        fn version(&self) -> Result<String> {
            if self.broken {
                return Err(SystemError::Other("age fehlt".into()));
            }
            Ok("1.1.1".into())
        }

        fn encrypt(&self, recipient: &str, source: &Path, target: &Path) -> Result<()> {
            self.calls.lock().unwrap().push(format!(
                "encrypt {recipient} {} {}",
                source.display(),
                target.display()
            ));
            if self.broken || self.encrypt_fails {
                return Err(SystemError::Other("age: kein Schlüssel".into()));
            }
            std::fs::write(target, b"ciphertext").unwrap();
            Ok(())
        }

        fn decrypt(&self, identity: &Path, source: &Path, target: &Path) -> Result<()> {
            self.calls.lock().unwrap().push(format!(
                "decrypt {} {} {}",
                identity.display(),
                source.display(),
                target.display()
            ));
            std::fs::write(target, b"plaintext").unwrap();
            Ok(())
        }
    }

    /// The shape `panel.toml` produces when `[backup] age_recipient` is set.
    fn age_config(identity: Option<&str>) -> AgeConfig {
        AgeConfig {
            bin: PathBuf::from("age"),
            recipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".into(),
            identity: identity.map(PathBuf::from),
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
        // An encrypted copy carries the same name plus the suffix.
        assert!(is_backup_name("panel-2026-12-01.db.age"));
        assert!(is_backup_name("www-2026-12-01.tgz.age"));
        assert!(!is_backup_name("urlaub.jpg.age"));
        assert!(!is_backup_name(".age"));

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

    #[test]
    fn an_encrypted_upload_lands_with_the_age_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let local = local_with(dir.path(), &["www-2026-12-05.tgz"]);
        let stub = Box::new(Stub::new(&[]));
        let runner_calls = stub.handle();
        let age = Box::new(StubAge::working());
        let age_calls = age.handle();
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 7))
            .with_runner(stub)
            .with_local(local.clone())
            .with_age(Some(age_config(None)))
            .with_age_tool(age);

        let report = remote.upload_newest().unwrap();

        // The ciphertext travelled, not the plaintext.
        let calls = calls_of(&runner_calls);
        assert!(
            calls.contains(&format!(
                "copyto {} s3:bucket/kopien/www-2026-12-05.tgz.age",
                local.join(".upload/www-2026-12-05.tgz.age").display()
            )),
            "{calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|call| call.ends_with("s3:bucket/kopien/www-2026-12-05.tgz")),
            "the plaintext must not be uploaded: {calls:?}"
        );
        assert_eq!(report.uploaded.as_deref(), Some("www-2026-12-05.tgz.age"));
        assert_eq!(
            report.encrypted.as_deref(),
            Some(age_config(None).recipient.as_str())
        );

        let age_calls = calls_of(&age_calls);
        assert_eq!(age_calls.len(), 1, "{age_calls:?}");
        assert!(age_calls[0].contains("www-2026-12-05.tgz"), "{age_calls:?}");
        // The staging copy is a second copy of the secrets: it must not stay.
        assert!(!local.join(".upload/www-2026-12-05.tgz.age").exists());
        assert!(local.join("www-2026-12-05.tgz").is_file());
    }

    #[test]
    fn without_a_recipient_nothing_is_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let local = local_with(dir.path(), &["panel-2026-12-05.db"]);
        let stub = Box::new(Stub::new(&[]));
        let runner_calls = stub.handle();
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 7))
            .with_runner(stub)
            .with_local(local);

        let report = remote.upload_newest().unwrap();
        assert_eq!(report.uploaded.as_deref(), Some("panel-2026-12-05.db"));
        assert!(report.encrypted.is_none());
        let calls = calls_of(&runner_calls);
        assert!(!calls.iter().any(|call| call.contains(".age")), "{calls:?}");
    }

    /// If `age` fails, nothing leaves the host — a plaintext fallback would be
    /// the one mistake nobody notices.
    #[test]
    fn a_failing_age_uploads_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let local = local_with(dir.path(), &["www-2026-12-05.tgz"]);
        let stub = Box::new(Stub::new(&[]));
        let runner_calls = stub.handle();
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 7))
            .with_runner(stub)
            .with_local(local.clone())
            .with_age(Some(age_config(None)))
            .with_age_tool(Box::new(StubAge {
                encrypt_fails: true,
                ..StubAge::working()
            }));

        let err = remote.upload_newest().unwrap_err();
        assert!(err.to_string().contains("kein Schlüssel"), "got: {err}");
        let calls = calls_of(&runner_calls);
        assert!(calls.is_empty(), "no upload, not even a listing: {calls:?}");
        // A half-written ciphertext must not stay behind either.
        assert!(!local.join(".upload/www-2026-12-05.tgz.age").exists());
    }

    #[test]
    fn pruning_counts_encrypted_copies_too() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Box::new(Stub::new(&[
            "www-2026-11-01.tgz.age;10;2026-11-01T03:00:00Z",
            "www-2026-11-02.tgz.age;10;2026-11-02T03:00:00Z",
            "www-2026-11-03.tgz.age;10;2026-11-03T03:00:00Z",
            "urlaub.jpg;10;2026-11-03T03:00:00Z",
        ]));
        let calls = stub.handle();
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 1))
            .with_runner(stub)
            .with_local(local_with(dir.path(), &[]));

        remote.prune().unwrap();
        let calls = calls_of(&calls);
        assert!(
            calls.contains(&"delete s3:bucket/kopien/www-2026-11-01.tgz.age".to_string()),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"delete s3:bucket/kopien/www-2026-11-02.tgz.age".to_string()),
            "{calls:?}"
        );
        assert!(
            !calls.iter().any(|call| call.contains("2026-11-03")),
            "the newest copy stays: {calls:?}"
        );
        assert!(!calls.iter().any(|call| call.contains("urlaub.jpg")));
    }

    #[test]
    fn an_encrypted_copy_is_not_reported_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        let local = local_with(dir.path(), &["www-2026-12-05.tgz"]);
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 7))
            .with_runner(Box::new(Stub::new(&[
                "www-2026-12-05.tgz.age;10;2026-12-05T03:00:00Z",
            ])))
            .with_local(local);

        let report = remote.report();
        assert!(report.missing.is_empty(), "{:?}", report.missing);
        assert_eq!(report.files.len(), 1);
    }

    #[test]
    fn downloading_an_encrypted_copy_decrypts_it_with_the_identity() {
        let dir = tempfile::tempdir().unwrap();
        let local = local_with(dir.path(), &[]);
        let age = Box::new(StubAge::working());
        let age_calls = age.handle();
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 7))
            .with_runner(Box::new(Stub::new(&[])))
            .with_local(local.clone())
            .with_age(Some(age_config(Some("/root/identity.txt"))))
            .with_age_tool(age);

        let report = remote.download("panel-2026-12-05.db.age").unwrap();

        // What the restore path uses is the plain name.
        assert_eq!(report.downloaded.as_deref(), Some("panel-2026-12-05.db"));
        assert!(!report.downloaded_encrypted);
        assert_eq!(
            std::fs::read(local.join("panel-2026-12-05.db")).unwrap(),
            b"plaintext"
        );
        // The ciphertext is gone once it has been opened.
        assert!(!local.join("panel-2026-12-05.db.age").exists());
        let age_calls = calls_of(&age_calls);
        assert!(
            age_calls[0].starts_with("decrypt /root/identity.txt"),
            "{age_calls:?}"
        );
    }

    #[test]
    fn downloading_without_an_identity_keeps_the_ciphertext_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let local = local_with(dir.path(), &[]);
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 7))
            .with_runner(Box::new(Stub::new(&[])))
            .with_local(local.clone())
            .with_age(Some(age_config(None)))
            .with_age_tool(Box::new(StubAge::working()));

        let report = remote.download("panel-2026-12-05.db.age").unwrap();

        assert_eq!(
            report.downloaded.as_deref(),
            Some("panel-2026-12-05.db.age")
        );
        assert!(report.downloaded_encrypted);
        let note = report.note.expect("a note");
        assert!(note.contains("age_identity"), "got: {note}");
        assert!(!local.join("panel-2026-12-05.db").exists());
    }

    #[test]
    fn a_missing_age_is_reported_next_to_rclone() {
        let dir = tempfile::tempdir().unwrap();
        let remote = Remote::new(&config(Some("s3:bucket/kopien"), 7))
            .with_runner(Box::new(Stub::new(&[])))
            .with_local(local_with(dir.path(), &[]))
            .with_age(Some(age_config(None)))
            .with_age_tool(Box::new(StubAge {
                broken: true,
                ..StubAge::working()
            }));

        let report = remote.report();
        let note = report.note.expect("a note");
        assert!(note.contains("age"), "got: {note}");
        assert!(report.encrypted.is_some());
        // `rclone` itself is fine, so the page still shows the target.
        assert!(report.available);
    }

    /// Read the calls of a stub that was moved into the installer.
    fn calls_of(calls: &std::sync::Arc<Mutex<Vec<String>>>) -> Vec<String> {
        calls.lock().unwrap().clone()
    }
}
