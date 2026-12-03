//! SFTP accounts of one site: the daemon side of `Request::Sftp*`.
//!
//! Two strings arrive from the web layer — the account name and the key — and
//! both are parsed here again. A name that is not `[a-z0-9][a-z0-9_-]{0,11}`
//! could otherwise address an existing system user; a key with an options
//! field could turn a login into a shell.

use panel_core::Slug;
use panel_ipc::{Response, RpcError, SftpAccountReport, SftpReport};
use panel_system::{Sftp, SftpAccountName, SftpKey};

/// Map the installer's report onto the wire format.
fn report(slug: &Slug, report: &panel_system::SftpReport) -> SftpReport {
    SftpReport {
        slug: slug.as_str().to_string(),
        available: report.available,
        note: report.note.clone(),
        chroot: report.chroot.display().to_string(),
        config: report.config.display().to_string(),
        accounts: report
            .accounts
            .iter()
            .map(|account| SftpAccountReport {
                name: account.name.clone(),
                user: account.user.clone(),
                home: account.home.display().to_string(),
                keys: account.keys.clone(),
            })
            .collect(),
    }
}

fn error(err: &panel_system::SystemError) -> RpcError {
    let code = match err {
        panel_system::SystemError::Invalid(_) => "validation",
        panel_system::SystemError::Command { .. } => "system",
        _ => "internal",
    };
    RpcError::new(code, err.to_string())
}

/// A slug that cannot be parsed is a validation error, not a 500.
fn slug_of(raw: &str) -> Result<Slug, RpcError> {
    Slug::parse(raw).map_err(|err| RpcError::from_validation(&err))
}

/// `Request::SftpList`
pub fn list(sftp: &Sftp, raw_slug: &str) -> Response {
    let slug = match slug_of(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    match sftp.report(&slug) {
        Ok(report) => Response::Sftp(self::report(&slug, &report)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::SftpAdd`
pub fn add(sftp: &Sftp, raw_slug: &str, raw_name: &str, raw_key: &str) -> Response {
    let slug = match slug_of(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    let name = match SftpAccountName::parse(raw_name) {
        Ok(name) => name,
        Err(message) => return Response::Error(RpcError::new("validation", message)),
    };
    let key = match SftpKey::parse(raw_key) {
        Ok(key) => key,
        Err(message) => return Response::Error(RpcError::new("validation", message)),
    };

    match sftp.add(&slug, &name, &key) {
        Ok(report) => Response::Sftp(self::report(&slug, &report)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::SftpKeyAdd`
pub fn add_key(sftp: &Sftp, raw_slug: &str, raw_name: &str, raw_key: &str) -> Response {
    let slug = match slug_of(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    let name = match SftpAccountName::parse(raw_name) {
        Ok(name) => name,
        Err(message) => return Response::Error(RpcError::new("validation", message)),
    };
    let key = match SftpKey::parse(raw_key) {
        Ok(key) => key,
        Err(message) => return Response::Error(RpcError::new("validation", message)),
    };

    match sftp.add_key(&slug, &name, &key) {
        Ok(report) => Response::Sftp(self::report(&slug, &report)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::SftpKeyRemove`
pub fn remove_key(sftp: &Sftp, raw_slug: &str, raw_name: &str, index: u32) -> Response {
    let slug = match slug_of(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    let name = match SftpAccountName::parse(raw_name) {
        Ok(name) => name,
        Err(message) => return Response::Error(RpcError::new("validation", message)),
    };

    match sftp.remove_key(&slug, &name, index as usize) {
        Ok(report) => Response::Sftp(self::report(&slug, &report)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::SftpRemove`
pub fn remove(sftp: &Sftp, raw_slug: &str, raw_name: &str) -> Response {
    let slug = match slug_of(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    let name = match SftpAccountName::parse(raw_name) {
        Ok(name) => name,
        Err(message) => return Response::Error(RpcError::new("validation", message)),
    };

    match sftp.remove(&slug, &name) {
        Ok(report) => Response::Sftp(self::report(&slug, &report)),
        Err(err) => Response::Error(error(&err)),
    }
}
