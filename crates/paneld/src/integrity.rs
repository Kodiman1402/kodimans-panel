//! `Request::SiteIntegrity` / `IntegrityAccept`: the release compared with its
//! SHA-256 manifest.
//!
//! The hashing, the jail and the limits live in [`panel_system::integrity`]; this
//! module only parses the slug and translates the report to the wire format.

use panel_core::Slug;
use panel_ipc::{IntegrityReport, Response, RpcError};
use panel_system::{integrity, Layout};

fn parse_slug(raw: &str) -> Result<Slug, RpcError> {
    Slug::parse(raw).map_err(|err| RpcError::from_validation(&err))
}

/// Translate one comparison into the shared report.
fn report(slug: &Slug, report: integrity::Report) -> IntegrityReport {
    IntegrityReport {
        slug: slug.to_string(),
        release: report.release,
        available: report.available,
        reason: report.reason,
        manifest_files: report.manifest_files as u64,
        manifest_bytes: report.manifest_bytes,
        manifest_created: report.manifest_created,
        added: report.added,
        modified: report.modified,
        missing: report.missing,
        added_count: report.added_count as u64,
        modified_count: report.modified_count as u64,
        missing_count: report.missing_count as u64,
        truncated: report.truncated,
    }
}

/// `Request::SiteIntegrity`
pub fn status(layout: &Layout, raw_slug: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    match integrity::compare(layout, &slug) {
        Ok(report) => Response::Integrity(self::report(&slug, report)),
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}

/// `Request::IntegrityAccept`
pub fn accept(layout: &Layout, raw_slug: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    match integrity::accept(layout, &slug) {
        Ok(report) => Response::Integrity(self::report(&slug, report)),
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}
