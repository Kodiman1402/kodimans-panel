//! The WordPress installation of one site: the daemon side of
//! `Request::WordPressStatus`.
//!
//! Read-only and thin: the probe in `panel_system::wordpress` does the work,
//! this only parses the slug and turns the report into the wire format.

use panel_core::Slug;
use panel_ipc::{Response, RpcError, WordPressReport, WordPressUpdateReport};
use panel_system::WordPress;

/// `Request::WordPressStatus`
pub fn status(probe: &WordPress, raw_slug: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    match probe.probe(&slug) {
        Ok(report) => Response::WordPress(WordPressReport {
            slug: report.slug,
            root: report.root,
            installed: report.installed,
            version: report.version,
            config_present: report.config_present,
            plugins: report.plugins,
            plugins_total: report.plugins_total,
            themes: report.themes,
            themes_total: report.themes_total,
            wp_cli: report.wp_cli,
            core_update: report.core_update,
            updates: report
                .updates
                .into_iter()
                .map(|update| WordPressUpdateReport {
                    kind: update.kind,
                    name: update.name,
                    version: update.version,
                })
                .collect(),
            checksums_ok: report.checksums_ok,
            notes: report.notes,
        }),
        Err(err) => Response::Error(RpcError::new("wordpress", err.to_string())),
    }
}
