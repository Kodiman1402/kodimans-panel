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
    BackupEntry, BackupKind, BackupListReport, BackupProbePart, BackupProbeReport,
    BackupProbeStatus, Response, RpcError, SiteRestoredReport,
};
use panel_system::{
    backup, backupprobe, restore, BackupKind as SystemBackupKind, Deployer, Layout, NginxInstaller,
};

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

/// `<root>/backup-probe.lock` — held while a probe runs.
///
/// A lock file next to the report instead of a field in it: the report is
/// replaced by an atomic rename, the lock is an open file handle. Two probes
/// would read the same archive twice for nothing, and a click on the button
/// must not stack on top of the weekly run.
fn probe_lock(root: &Path) -> PathBuf {
    root.join("backup-probe.lock")
}

/// Whether a probe is running right now — the same `flock(2)` the cron wrapper
/// uses, asked without waiting.
fn probe_running(root: &Path) -> bool {
    use std::fs::TryLockError;

    let Ok(file) = std::fs::File::open(probe_lock(root)) else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(_)) => false,
    }
}

/// The last restore probe as the UI sees it (`Request::BackupProbe`).
pub fn probe(layout: &Layout) -> Response {
    Response::BackupProbe(probe_report(layout))
}

/// The report the page gets: the stored verdict plus the live "running" flag.
pub fn probe_report(layout: &Layout) -> BackupProbeReport {
    let mut report = match backupprobe::read_state(&layout.root) {
        Some(report) => BackupProbeReport {
            at: Some(report.at),
            ok: report.ok,
            duration_secs: report.duration_secs,
            dir: report.dir.display().to_string(),
            running: false,
            stale_secs: backupprobe::STALE_SECS,
            parts: report
                .parts
                .into_iter()
                .map(|part| BackupProbePart {
                    kind: kind_of(part.kind),
                    file: part.file,
                    status: probe_status(part.status),
                    detail: part.detail,
                })
                .collect(),
            sites: report.sites,
            releases: report.releases,
            files: report.files,
            bytes: report.bytes,
            skipped: report.skipped,
            problems: report.problems,
        },
        None => BackupProbeReport {
            dir: backup::dir().display().to_string(),
            stale_secs: backupprobe::STALE_SECS,
            ..BackupProbeReport::default()
        },
    };
    report.running = probe_running(&layout.root);
    report
}

fn probe_status(status: backupprobe::ProbeStatus) -> BackupProbeStatus {
    match status {
        backupprobe::ProbeStatus::Ok => BackupProbeStatus::Ok,
        backupprobe::ProbeStatus::Failed => BackupProbeStatus::Failed,
        backupprobe::ProbeStatus::Missing => BackupProbeStatus::Missing,
    }
}

/// Start one probe in the background (`Request::BackupProbeRun`).
///
/// The lock is taken **before** the task starts, so a "busy" answer is already
/// true when it is sent. The task holds the handle until it has written the
/// report; a crash leaves a stale lock *file* behind but not a held lock, which
/// is why this is `flock` on an open handle and not a pid file.
pub fn probe_start(layout: &Layout) -> Response {
    use std::os::unix::fs::OpenOptionsExt;

    let path = probe_lock(&layout.root);
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
    {
        Ok(file) => file,
        Err(err) => {
            return Response::Error(RpcError::new(
                "io",
                format!("cannot open {}: {err}", path.display()),
            ))
        }
    };
    if let Err(std::fs::TryLockError::WouldBlock) = file.try_lock() {
        return Response::Error(RpcError::new("busy", "eine Restore-Probe läuft bereits"));
    }

    // The report only says how it ended. The start line is what tells an admin
    // with a slow archive in `journalctl` why the panel is quiet right now, so
    // every start logs it — the weekly loop, the button and the CLI alike.
    tracing::info!(dir = %backup::dir().display(), "restore probe started");

    let layout = layout.clone();
    tokio::task::spawn_blocking(move || {
        let report = backupprobe::run(&backup::dir());
        if report.ok {
            tracing::info!(
                sites = report.sites,
                files = report.files,
                duration_secs = report.duration_secs,
                "restore probe passed"
            );
        } else {
            tracing::warn!(problems = ?report.problems, "restore probe failed");
        }
        if let Err(err) = backupprobe::write_state(&layout.root, &report) {
            tracing::warn!(error = %err, "cannot store the restore probe report");
        }
        let _ = file.unlock();
    });

    Response::BackupProbeStarted
}

/// Periodic probe: weekly, and never on top of a running one.
///
/// A fixed `sleep` of seven days would push the next run further out with every
/// restart of the daemon; this loop compares the clock with the stored report
/// instead, so the schedule survives restarts and a host that was off simply
/// probes after boot.
pub fn spawn(state: std::sync::Arc<crate::DaemonState>) {
    /// How often the loop compares the clock with the last report. Cheap: one
    /// small file, no archive.
    const TICK: std::time::Duration = std::time::Duration::from_secs(60 * 60);

    /// Let the host settle after a restart before reading gigabytes.
    const FIRST_DELAY: std::time::Duration = std::time::Duration::from_secs(5 * 60);

    tokio::spawn(async move {
        tokio::time::sleep(FIRST_DELAY).await;
        loop {
            let layout = state.layout.clone();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs() as i64)
                .unwrap_or(0);
            if due(&layout, now) {
                if let Response::Error(error) = probe_start(&layout) {
                    tracing::warn!(
                        code = %error.code,
                        "cannot start the restore probe: {}",
                        error.message
                    );
                }
            }
            tokio::time::sleep(TICK).await;
        }
    });
}

/// Whether a probe is due: never ran, or the last one is a week old.
fn due(layout: &Layout, now: i64) -> bool {
    match backupprobe::read_state(&layout.root) {
        Some(report) => now.saturating_sub(report.at) >= backupprobe::INTERVAL_SECS,
        None => true,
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

    fn layout(dir: &Path) -> Layout {
        Layout::new(dir.to_path_buf(), panel_system::ProfileKind::Dev)
    }

    /// A stored report with one part, good or bad.
    fn stored(ok: bool, at: i64) -> backupprobe::Report {
        backupprobe::Report {
            at,
            ok,
            parts: vec![backupprobe::PartResult {
                kind: SystemBackupKind::Database,
                file: Some("panel-2026-12-05.db".to_string()),
                status: if ok {
                    backupprobe::ProbeStatus::Ok
                } else {
                    backupprobe::ProbeStatus::Failed
                },
                detail: "geprüft".to_string(),
            }],
            problems: if ok {
                Vec::new()
            } else {
                vec!["Datenbank: abgeschnitten".to_string()]
            },
            ..backupprobe::Report::default()
        }
    }

    #[test]
    fn without_a_report_the_page_sees_an_empty_probe() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());

        let report = probe_report(&layout);
        assert!(report.at.is_none());
        assert!(!report.ok);
        assert!(!report.running);
        assert_eq!(report.stale_secs, backupprobe::STALE_SECS);
        assert!(report.parts.is_empty());
        assert_eq!(report.dir, backup::dir().display().to_string());
    }

    #[test]
    fn a_stored_report_reaches_the_page_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let report = backupprobe::Report {
            sites: 2,
            releases: 1,
            files: 7,
            bytes: 4096,
            skipped: 1,
            dir: PathBuf::from("/var/backups/kodimans-panel"),
            ..stored(true, 1_000)
        };
        backupprobe::write_state(&layout.root, &report).unwrap();

        let page = probe_report(&layout);
        assert_eq!(page.at, Some(1_000));
        assert!(page.ok);
        assert_eq!(page.sites, 2);
        assert_eq!(page.releases, 1);
        assert_eq!(page.files, 7);
        assert_eq!(page.bytes, 4096);
        assert_eq!(page.skipped, 1);
        assert_eq!(page.dir, "/var/backups/kodimans-panel");
        assert_eq!(page.parts.len(), 1);
        assert_eq!(page.parts[0].kind, BackupKind::Database);
        assert_eq!(page.parts[0].status, BackupProbeStatus::Ok);
        assert_eq!(page.parts[0].file.as_deref(), Some("panel-2026-12-05.db"));
    }

    #[test]
    fn a_probe_is_due_when_it_never_ran_or_is_a_week_old() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        assert!(due(&layout, 1_000), "never ran");

        backupprobe::write_state(&layout.root, &stored(true, 1_000)).unwrap();
        assert!(!due(&layout, 1_000 + backupprobe::INTERVAL_SECS - 1));
        assert!(due(&layout, 1_000 + backupprobe::INTERVAL_SECS));
    }

    #[test]
    fn a_held_lock_means_a_probe_is_running() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        assert!(!probe_running(root), "no lock file, nothing running");

        let path = probe_lock(root);
        let file = std::fs::File::create(&path).unwrap();
        if file.try_lock().is_ok() {
            // Only Linux reports a lock held by another handle of the same
            // process; elsewhere the test can only check the missing-file case.
            #[cfg(target_os = "linux")]
            assert!(probe_running(root));
            let _ = file.unlock();
        }
        assert!(!probe_running(root));
    }
}
