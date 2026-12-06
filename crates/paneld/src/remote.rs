//! Remote copies of the backup directory: the daemon side of
//! `Request::RemoteBackup*`.
//!
//! The installer validates the target and the file name; this layer only turns
//! its report into the wire format, so a request cannot smuggle a path.

use panel_ipc::{RemoteBackupFileReport, RemoteBackupReport, Response, RpcError};
use panel_system::Remote;

fn report(remote: &panel_system::RemoteReport) -> RemoteBackupReport {
    RemoteBackupReport {
        configured: remote.configured,
        available: remote.available,
        target: remote.target.clone(),
        keep: remote.keep,
        note: remote.note.clone(),
        files: remote
            .files
            .iter()
            .map(|file| RemoteBackupFileReport {
                name: file.name.clone(),
                bytes: file.bytes,
                modified: file.modified.clone(),
            })
            .collect(),
        missing: remote.missing.clone(),
        uploaded: remote.uploaded.clone(),
        downloaded: remote.downloaded.clone(),
        downloaded_encrypted: remote.downloaded_encrypted,
        encrypted: remote.encrypted.clone(),
    }
}

fn error(err: &panel_system::SystemError) -> RpcError {
    let code = match err {
        panel_system::SystemError::Invalid(_) => "validation",
        panel_system::SystemError::Command { .. } => "rclone",
        _ => "internal",
    };
    RpcError::new(code, err.to_string())
}

/// `Request::RemoteBackupStatus`
pub fn status(remote: &Remote) -> Response {
    Response::RemoteBackup(report(&remote.report()))
}

/// `Request::RemoteBackupUpload`
pub fn upload(remote: &Remote) -> Response {
    match remote.upload_newest() {
        Ok(report) => Response::RemoteBackup(self::report(&report)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::RemoteBackupPrune`
pub fn prune(remote: &Remote) -> Response {
    match remote.prune() {
        Ok(report) => Response::RemoteBackup(self::report(&report)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::RemoteBackupDownload`
pub fn download(remote: &Remote, file: &str) -> Response {
    match remote.download(file) {
        Ok(report) => Response::RemoteBackup(self::report(&report)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::RemoteBackupDelete`
pub fn delete(remote: &Remote, file: &str) -> Response {
    match remote.delete(file) {
        Ok(report) => Response::RemoteBackup(self::report(&report)),
        Err(err) => Response::Error(error(&err)),
    }
}
