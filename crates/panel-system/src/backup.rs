//! Reading, deleting and starting the backup directory.
//!
//! `panel-backup` (see `packaging/bin/panel-backup`) writes the database copy
//! and three archives into `/var/backups/kodimans-panel`, mode `0700 root`. The
//! unprivileged UI can neither list nor read that directory, so the daemon
//! sends facts only: file name, size and modification time. The copies contain
//! the session table and the password hashes; their contents never cross the
//! socket.
//!
//! Deleting one file goes the same way: the UI sends a name, [`remove`] checks
//! it and unlinks it as root. The nightly retention of the helper does the same
//! thing on a schedule, so a wrong copy does not have to wait two weeks.
//!
//! A manual run goes through systemd instead of calling the helper directly:
//! the unit carries the sandbox (`ProtectSystem=strict`, `/etc` read-only,
//! write access only below `/var/backups`), so a click in the panel produces
//! exactly the same copy as the nightly timer.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::error::{Result, SystemError};

/// Where `panel-backup` writes its copies unless `PANEL_BACKUP_DIR` says
/// otherwise. The helper uses the same fallback, so both always agree.
pub const DEFAULT_DIR: &str = "/var/backups/kodimans-panel";

/// Retention of the helper (`PANEL_BACKUP_KEEP_DAYS`).
pub const DEFAULT_KEEP_DAYS: u32 = 14;

/// The systemd unit that runs the helper with its sandbox.
pub const UNIT: &str = "panel-backup.service";

/// Which part of the panel a file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    /// `panel-YYYY-MM-DD[_HHMMSS].db` — consistent SQLite snapshot.
    Database,
    /// `paneld-etc-YYYY-MM-DD[_HHMMSS].tgz` — `/etc/paneld` (certificates) and
    /// `/etc/kodimans` (the daemon configuration).
    PaneldEtc,
    /// `nginx-sites-YYYY-MM-DD[_HHMMSS].tgz` — `/etc/nginx/sites-available`.
    NginxSites,
    /// `www-YYYY-MM-DD[_HHMMSS].tgz` — `/var/www` including the releases.
    Www,
    /// Anything else in the directory: an older layout, a manual copy.
    Other,
}

/// One file in the backup directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFile {
    /// File name only; the directory is known from the report.
    pub name: String,
    pub kind: BackupKind,
    /// The day (`YYYY-MM-DD`) from the file name, `None` for unknown files.
    /// A name with the `_HHMMSS` suffix of a second run that day reports the
    /// day as well; the exact time is [`BackupFile::modified`].
    pub date: Option<String>,
    pub bytes: u64,
    /// Modification time in Unix seconds.
    pub modified: i64,
}

/// Backup directory of this host (`PANEL_BACKUP_DIR` or [`DEFAULT_DIR`]).
pub fn dir() -> PathBuf {
    match std::env::var_os("PANEL_BACKUP_DIR") {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => PathBuf::from(DEFAULT_DIR),
    }
}

/// Retention in days (`PANEL_BACKUP_KEEP_DAYS` or [`DEFAULT_KEEP_DAYS`]).
pub fn keep_days() -> u32 {
    parse_keep_days(std::env::var("PANEL_BACKUP_KEEP_DAYS").ok().as_deref())
}

/// Anything that is not a positive number falls back to the default: a
/// retention of `0` would delete every copy right after writing it.
fn parse_keep_days(raw: Option<&str>) -> u32 {
    raw.and_then(|raw| raw.trim().parse::<u32>().ok())
        .filter(|days| *days > 0)
        .unwrap_or(DEFAULT_KEEP_DAYS)
}

/// List the files below `dir`, newest first.
///
/// A missing directory is an empty list, not an error: the helper creates it
/// on its first run, so a fresh install has no backups yet. Only regular files
/// are listed — a symlink is not a backup, and following one would point the
/// panel at an arbitrary path.
pub fn list(dir: &Path) -> Result<Vec<BackupFile>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(SystemError::io(dir, err)),
    };

    let mut files = Vec::new();
    for entry in entries.flatten() {
        // `file_type()` of a `DirEntry` does not follow symlinks.
        if !entry
            .file_type()
            .map(|kind| kind.is_file())
            .unwrap_or(false)
        {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().to_string();
        let (kind, date) = classify(&name);
        files.push(BackupFile {
            name,
            kind,
            date,
            bytes: meta.len(),
            modified: modified_secs(&meta),
        });
    }

    // Newest first; the name breaks ties so the order is stable.
    files.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| b.name.cmp(&a.name))
    });
    Ok(files)
}

/// Remove one file from the backup directory.
///
/// `name` is a **file name**, never a path: `valid_name` rejects separators
/// and dot-only names, so `dir.join(name)` cannot leave the directory. Only
/// regular files are removed — `remove_file` on a symlink would delete the link
/// while the target stays, which would look like a backup that is gone but is
/// not.
pub fn remove(dir: &Path, name: &str) -> Result<()> {
    if !valid_name(name) {
        return Err(SystemError::Other(format!(
            "`{name}` is not a file name in the backup directory"
        )));
    }

    let path = dir.join(name);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(SystemError::Other(format!(
                "backup `{name}` does not exist"
            )))
        }
        Err(err) => return Err(SystemError::io(&path, err)),
    };
    if !meta.file_type().is_file() {
        return Err(SystemError::Other(format!(
            "`{name}` is not a regular file"
        )));
    }

    std::fs::remove_file(&path).map_err(|err| SystemError::io(&path, err))
}

/// Start one backup run and return immediately.
///
/// `--no-block` keeps the IPC call short: the helper may spend a while on
/// `/var/www`, and the UI only needs to know that the job was accepted. The
/// unit name is fixed, so nothing a client sends can end up in the command
/// line.
pub fn start() -> Result<()> {
    let output = Command::new("systemctl")
        .args(["start", "--no-block", UNIT])
        .env("LC_ALL", "C")
        .output()
        .map_err(|err| SystemError::Other(format!("cannot run `systemctl start {UNIT}`: {err}")))?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(SystemError::Command {
        cmd: format!("systemctl start {UNIT}"),
        stderr: if stderr.is_empty() {
            format!("exit status {}", output.status)
        } else {
            stderr
        },
    })
}

fn modified_secs(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// `true` for a plain file name below the backup directory.
///
/// The listing only shows names like `www-2026-11-29.tgz`, but a manual copy
/// (`handarbeit.zip`) is removable as well: it is the operator's own file in
/// the operator's own directory. What must never pass is a path.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && !name.contains('\0')
}

/// Kind and embedded day of a file name.
///
/// The patterns are the ones the helper writes and nothing else: a name that
/// merely starts similarly must not pass for a database copy. Only the day is
/// returned, not the time: the table shows it in one column, and the exact
/// write time is the file's mtime anyway.
fn classify(name: &str) -> (BackupKind, Option<String>) {
    const PATTERNS: [(&str, &str, BackupKind); 4] = [
        ("paneld-etc-", ".tgz", BackupKind::PaneldEtc),
        ("nginx-sites-", ".tgz", BackupKind::NginxSites),
        ("www-", ".tgz", BackupKind::Www),
        ("panel-", ".db", BackupKind::Database),
    ];

    for (prefix, suffix, kind) in PATTERNS {
        if let Some(rest) = name
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
        {
            if let Some(day) = day_of(rest) {
                return (kind, Some(day.to_string()));
            }
        }
    }

    (BackupKind::Other, None)
}

/// The day of `YYYY-MM-DD` or `YYYY-MM-DD_HHMMSS`.
///
/// Both shapes occur: copies written before the helper learned the time suffix
/// carry the day only, newer ones add `_HHMMSS` so that a second run on the
/// same day cannot overwrite the first one — a manual run at noon must not
/// replace the copy the nightly timer wrote.
fn day_of(value: &str) -> Option<&str> {
    let (day, time) = match value.split_once('_') {
        Some((day, time)) => (day, Some(time)),
        None => (value, None),
    };

    if !is_date(day) {
        return None;
    }

    match time {
        None => Some(day),
        Some(time) if is_time(time) => Some(day),
        Some(_) => None,
    }
}

/// `true` for exactly `YYYY-MM-DD`.
fn is_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit())
}

/// `true` for exactly `HHMMSS`, the suffix [`day_of`] accepts after `_`.
fn is_time(value: &str) -> bool {
    value.len() == 6 && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    /// Write `name` and backdate its mtime by `age` seconds.
    fn touch(dir: &Path, name: &str, bytes: &[u8], age: u64) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        let modified = SystemTime::now() - Duration::from_secs(age);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        path
    }

    #[test]
    fn classifies_the_files_the_helper_writes() {
        for (name, kind, date) in [
            ("panel-2026-11-29.db", BackupKind::Database, "2026-11-29"),
            (
                "paneld-etc-2026-11-29.tgz",
                BackupKind::PaneldEtc,
                "2026-11-29",
            ),
            (
                "nginx-sites-2026-11-29.tgz",
                BackupKind::NginxSites,
                "2026-11-29",
            ),
            ("www-2026-11-29.tgz", BackupKind::Www, "2026-11-29"),
            // A second run on the same day carries the time; only the day is
            // reported, the exact time is the file's mtime.
            (
                "panel-2026-11-29_170020.db",
                BackupKind::Database,
                "2026-11-29",
            ),
            (
                "paneld-etc-2026-11-29_170020.tgz",
                BackupKind::PaneldEtc,
                "2026-11-29",
            ),
            (
                "nginx-sites-2026-11-29_170020.tgz",
                BackupKind::NginxSites,
                "2026-11-29",
            ),
            ("www-2026-11-29_170020.tgz", BackupKind::Www, "2026-11-29"),
        ] {
            let (got, got_date) = classify(name);
            assert_eq!(got, kind, "{name}");
            assert_eq!(got_date.as_deref(), Some(date), "{name}");
        }
    }

    /// Looks similar, is not one of the helper's patterns.
    #[test]
    fn rejects_names_that_only_resemble_a_backup() {
        for name in [
            "panel-2026-1-1.db",       // incomplete date
            "panel-2026-11-29.db-wal", // SQLite side file
            "panel-2026-11-29.sqlite",
            "PANEL-2026-11-29.db",
            "panel-2026-11-29.tar.gz",
            "panel-20261129.db",
            // A suffix that is not exactly `HHMMSS` is not a helper name.
            "panel-2026-11-29_17.db",
            "panel-2026-11-29_1700.db",
            "panel-2026-11-29_1700200.db",
            "panel-2026-11-29_17002a.db",
            "panel-2026-11-29_17-00-20.db",
            "panel-2026-11-29_.db",
            "panel-2026-11-29_170020_1.db",
            "readme.txt",
        ] {
            let (kind, date) = classify(name);
            assert_eq!(kind, BackupKind::Other, "{name}");
            assert_eq!(date, None, "{name}");
        }
    }

    #[test]
    fn lists_regular_files_newest_first_and_skips_everything_else() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), "panel-2026-11-28.db", b"old", 200);
        touch(dir.path(), "panel-2026-11-29.db", b"newer", 100);
        touch(dir.path(), "www-2026-11-29.tgz", b"tar", 50);
        touch(dir.path(), "notiz.txt", b"?", 10);

        // Neither of these is a file: one is a link, the other a directory.
        std::os::unix::fs::symlink(
            dir.path().join("panel-2026-11-29.db"),
            dir.path().join("panel-2026-11-27.db"),
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("www-2026-11-26.tgz")).unwrap();

        let files = list(dir.path()).unwrap();
        let names: Vec<&str> = files.iter().map(|file| file.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "notiz.txt",
                "www-2026-11-29.tgz",
                "panel-2026-11-29.db",
                "panel-2026-11-28.db"
            ]
        );

        assert_eq!(files[2].kind, BackupKind::Database);
        assert_eq!(files[2].date.as_deref(), Some("2026-11-29"));
        assert_eq!(files[2].bytes, 5);
        // The unknown file is shown, but without a date to group it by.
        assert_eq!(files[0].kind, BackupKind::Other);
        assert_eq!(files[0].date, None);
        assert!(files.iter().all(|file| file.modified > 0));
    }

    #[test]
    fn a_missing_directory_is_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(list(&dir.path().join("never-created")).unwrap(), Vec::new());
    }

    #[test]
    fn retention_falls_back_to_the_default() {
        assert_eq!(parse_keep_days(Some("30")), 30);
        assert_eq!(parse_keep_days(Some(" 7 ")), 7);
        assert_eq!(parse_keep_days(Some("0")), DEFAULT_KEEP_DAYS);
        assert_eq!(parse_keep_days(Some("-3")), DEFAULT_KEEP_DAYS);
        assert_eq!(parse_keep_days(Some("vierzehn")), DEFAULT_KEEP_DAYS);
        assert_eq!(parse_keep_days(None), DEFAULT_KEEP_DAYS);
    }

    #[test]
    fn the_date_gate_is_strict() {
        assert!(is_date("2026-11-29"));
        for bad in [
            "2026-11-9",
            "26-11-29",
            "2026_11_29",
            "2026-11-29 ",
            "20261129",
        ] {
            assert!(!is_date(bad), "{bad}");
        }

        assert!(is_time("170020"));
        assert!(is_time("000000"));
        for bad in ["1700200", "17002", "17:00:20", "17002a", ""] {
            assert!(!is_time(bad), "{bad}");
        }
    }

    #[test]
    fn removes_a_regular_file_and_leaves_the_others_alone() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), "www-2026-11-29.tgz", b"tar", 10);
        touch(dir.path(), "www-2026-11-28.tgz", b"tar", 20);

        remove(dir.path(), "www-2026-11-29.tgz").unwrap();
        assert!(!dir.path().join("www-2026-11-29.tgz").exists());
        assert!(dir.path().join("www-2026-11-28.tgz").is_file());
        assert_eq!(list(dir.path()).unwrap().len(), 1);

        // A second click on the same name is a plain error, not a panic.
        let err = remove(dir.path(), "www-2026-11-29.tgz").unwrap_err();
        assert!(err.to_string().contains("does not exist"), "got: {err}");
    }

    #[test]
    fn refuses_paths_symlinks_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), "panel-2026-11-29.db", b"db", 5);
        std::fs::create_dir(dir.path().join("www-2026-11-26.tgz")).unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("panel-2026-11-29.db"),
            dir.path().join("www-2026-11-25.tgz"),
        )
        .unwrap();

        for bad in [
            "",
            ".",
            "..",
            "../panel-2026-11-29.db",
            "/etc/passwd",
            "sub/panel-2026-11-29.db",
            "www-2026-11-26.tgz",
            "www-2026-11-25.tgz",
        ] {
            assert!(remove(dir.path(), bad).is_err(), "{bad} must be refused");
        }

        // Nothing was touched: file, link and directory are still there.
        assert!(dir.path().join("panel-2026-11-29.db").is_file());
        assert!(dir.path().join("www-2026-11-25.tgz").is_symlink());
        assert!(dir.path().join("www-2026-11-26.tgz").is_dir());
    }
}
