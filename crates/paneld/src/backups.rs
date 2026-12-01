//! `Request::BackupList` / `Request::BackupRun` / `Request::BackupRemove`: the
//! backup directory for the UI.
//!
//! `/var/backups/kodimans-panel` is mode `0700` and belongs to root, so
//! `panel-web` can neither list it nor read the copies — and should not: the
//! database snapshot carries the session table and the password hashes. The
//! daemon sends the facts the page needs (name, part, date, size, mtime),
//! starts a run through the sandboxed `panel-backup.service` and deletes a
//! single file on request.

use std::path::{Path, PathBuf};

use panel_core::Slug;
use panel_ipc::{
    BackupEntry, BackupKind, BackupListReport, Response, RpcError, SiteRestoredReport,
};
use panel_system::{backup, restore, BackupKind as SystemBackupKind, Deployer, NginxInstaller};

/// List the files of the configured backup directory.
pub fn list() -> Response {
    report(backup::dir(), backup::keep_days())
}

/// Start one backup run through `panel-backup.service`.
///
/// No argument from the client reaches the command line: the unit name is a
/// constant, and the helper itself is never executed by the daemon.
pub fn run() -> Response {
    match backup::start() {
        Ok(()) => Response::BackupStarted {
            unit: backup::UNIT.to_string(),
        },
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}

/// Remove one file from the backup directory.
///
/// `file` never becomes a path: [`backup::remove`] validates the name, joins it
/// to [`backup::dir`] and refuses everything that is not a regular file. The
/// retention of the helper would delete the file eventually; this is the way to
/// do it now.
pub fn remove(file: &str) -> Response {
    match backup::remove(&backup::dir(), file) {
        Ok(()) => {
            tracing::info!(file, "backup file removed");
            Response::BackupRemoved {
                file: file.to_string(),
            }
        }
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}

/// Restore `slug` from one `www-*.tgz` backup into a new release.
///
/// `file` never becomes a path: [`valid_backup_name`] only accepts the shape
/// `panel-backup` writes, and the name is joined to [`backup::dir`] there.
pub fn restore_site(
    deployer: &Deployer,
    installer: &NginxInstaller,
    staging_root: &Path,
    slug: Slug,
    file: &str,
) -> Response {
    if !valid_backup_name(file) {
        return Response::Error(RpcError::new(
            "validation",
            format!("`{file}` is not a backup file name; expected www-YYYY-MM-DD[_HHMMSS].tgz"),
        ));
    }

    let archive = backup::dir().join(file);
    if !archive.is_file() {
        return Response::Error(RpcError::new(
            "io",
            format!("backup `{}` does not exist", archive.display()),
        ));
    }

    // The running configuration must be valid *before* the restore, so a
    // failure below cannot be blamed on the restored files.
    if let Err(err) = installer.test() {
        return Response::Error(RpcError::new(crate::error_code(&err), err.to_string()));
    }

    let staging_name = match crate::deploy::random_hex(8) {
        Ok(suffix) => format!("restore-{suffix}"),
        Err(err) => {
            return Response::Error(RpcError::new(
                "io",
                format!("cannot read /dev/urandom: {err}"),
            ))
        }
    };
    let staging = staging_root.join(staging_name);
    if let Err(err) = std::fs::create_dir_all(&staging) {
        return Response::Error(RpcError::new(
            "io",
            format!("cannot create {}: {err}", staging.display()),
        ));
    }
    let guard = StagingGuard(staging.clone());

    let extracted = match restore::extract_site(&archive, &slug, &staging) {
        Ok(report) => report,
        Err(err) => {
            return Response::Error(RpcError::new(crate::error_code(&err), err.to_string()))
        }
    };

    // `deploy_tree` copies into a fresh release and swaps `current` — the live
    // release is never written in place. It prunes old releases like any deploy.
    let outcome = match deployer.deploy_tree(&slug, &staging) {
        Ok(outcome) => outcome,
        Err(err) => {
            return Response::Error(RpcError::new(crate::error_code(&err), err.to_string()))
        }
    };

    tracing::info!(
        slug = %slug,
        file = file,
        release = %outcome.release_name(),
        source = %extracted.source_release,
        files = extracted.files,
        "site restored from backup"
    );

    drop(guard);

    Response::SiteRestored(SiteRestoredReport {
        slug: slug.to_string(),
        file: file.to_string(),
        source_release: extracted.source_release,
        release: outcome.release_name(),
        files: outcome.files,
        bytes: outcome.bytes,
        skipped: extracted.skipped as u64,
    })
}

/// Remove the staging directory even when extraction or the deploy fails.
struct StagingGuard(PathBuf);

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_dir_all(&self.0) {
            if err.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    path = %self.0.display(),
                    error = %err,
                    "cannot remove the restore staging directory"
                );
            }
        }
    }
}

/// True for the names `panel-backup` writes: `www-YYYY-MM-DD[_HHMMSS].tgz`.
///
/// The `_HHMMSS` part only appears when a second run happens on the same day;
/// both shapes are accepted, because both are files the helper produced.
/// The only purpose is to keep every other path out of the backup directory;
/// the pattern is tight because the caller is the UI.
fn valid_backup_name(name: &str) -> bool {
    name.starts_with("www-")
        && name.ends_with(".tgz")
        && name.len() <= 64
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Build the report for `dir`; separate from [`list`] so tests can use a
/// temporary directory instead of `/var/backups`.
fn report(dir: PathBuf, keep_days: u32) -> Response {
    let files = match backup::list(&dir) {
        Ok(files) => files,
        Err(err) => return Response::Error(RpcError::new("io", err.to_string())),
    };

    Response::Backups(BackupListReport {
        dir: dir.display().to_string(),
        keep_days,
        // The helper creates the directory on its first run, so a fresh
        // install answers with an empty list and `missing`.
        missing: !dir.is_dir(),
        entries: files
            .into_iter()
            .map(|file| BackupEntry {
                file: file.name,
                kind: kind_of(file.kind),
                date: file.date,
                bytes: file.bytes,
                modified: file.modified,
            })
            .collect(),
    })
}

fn kind_of(kind: SystemBackupKind) -> BackupKind {
    match kind {
        SystemBackupKind::Database => BackupKind::Database,
        SystemBackupKind::PaneldEtc => BackupKind::PaneldEtc,
        SystemBackupKind::NginxSites => BackupKind::NginxSites,
        SystemBackupKind::Www => BackupKind::Www,
        SystemBackupKind::Other => BackupKind::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_www_archives_are_accepted_as_backup_names() {
        assert!(valid_backup_name("www-2026-11-29.tgz"));
        assert!(valid_backup_name("www-2026-11-29_1.tgz"));
        // The shape a second run on the same day writes.
        assert!(valid_backup_name("www-2026-11-30_170020.tgz"));

        for bad in [
            "",
            "panel-2026-11-29.db",
            "paneld-etc-2026-11-29.tgz",
            "nginx-sites-2026-11-29.tgz",
            "www-2026-11-29.tgz.bak",
            "../www-2026-11-29.tgz",
            "www-2026-11-29.tgz/../../etc/passwd",
            "/var/backups/kodimans-panel/www-2026-11-29.tgz",
            "www-2026-11-29.tgz ",
        ] {
            assert!(!valid_backup_name(bad), "name {bad:?} must be rejected");
        }
    }

    #[test]
    fn a_fresh_install_reports_an_empty_and_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("kodimans-panel");

        let Response::Backups(report) = report(empty.clone(), 14) else {
            panic!("expected a backup list");
        };

        assert_eq!(report.dir, empty.display().to_string());
        assert_eq!(report.keep_days, 14);
        assert!(report.missing, "the helper has not run yet");
        assert!(report.entries.is_empty());
    }

    #[test]
    fn the_list_maps_the_helper_files_and_keeps_foreign_ones() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("panel-2026-11-29.db"), b"db").unwrap();
        std::fs::write(dir.path().join("www-2026-11-29.tgz"), b"tar").unwrap();
        std::fs::write(dir.path().join("handarbeit.zip"), b"zip").unwrap();

        let Response::Backups(report) = report(dir.path().to_path_buf(), 30) else {
            panic!("expected a backup list");
        };

        assert!(!report.missing);
        assert_eq!(report.keep_days, 30);
        assert_eq!(report.entries.len(), 3, "got: {:?}", report.entries);

        let by_name = |name: &str| {
            report
                .entries
                .iter()
                .find(|entry| entry.file == name)
                .unwrap_or_else(|| panic!("{name} is missing"))
        };
        assert_eq!(by_name("panel-2026-11-29.db").kind, BackupKind::Database);
        assert_eq!(
            by_name("panel-2026-11-29.db").date.as_deref(),
            Some("2026-11-29")
        );
        assert_eq!(by_name("panel-2026-11-29.db").bytes, 2);
        assert_eq!(by_name("www-2026-11-29.tgz").kind, BackupKind::Www);
        // A file the helper did not write stays visible, without a date.
        assert_eq!(by_name("handarbeit.zip").kind, BackupKind::Other);
        assert_eq!(by_name("handarbeit.zip").date, None);
    }
}
