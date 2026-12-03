//! `Request::HostLog`: the daemon's side of the log page.
//!
//! `panel-web` never touches `/var/log` or `journalctl`. It sends the source id
//! and a line count; both are validated again here, because the web layer is
//! not trusted and an unknown source must never fall back to some default file.
//!
//! One exception, and it is not a fallback: an **empty** id is the page asking
//! for its default (the operator opened `/logs` without `?source=`), so the
//! answer is [`Source::default_source`] — the first source the switcher offers.
//! A name the daemon does not know stays an error; otherwise a typo would
//! silently read a different log than the operator clicked.

use panel_ipc::{
    HostLogReport, HostLogSource, Response, DEFAULT_HOST_LOG_LINES, MAX_HOST_LOG_LINES,
};
use panel_system::{HostLogJournal, HostLogSource as Source, Layout};

/// Read one source and turn it into the IPC report.
pub fn read(layout: &Layout, journal: &dyn HostLogJournal, source: &str, lines: u32) -> Response {
    let requested = source.trim();
    let source = if requested.is_empty() {
        Source::default_source()
    } else {
        let Some(source) = Source::parse(requested) else {
            return Response::Error(panel_ipc::RpcError::invalid(format!(
                "unknown log source `{requested}`"
            )));
        };
        source
    };

    let lines = if lines == 0 {
        DEFAULT_HOST_LOG_LINES
    } else {
        lines.min(MAX_HOST_LOG_LINES)
    };

    match panel_system::hostlog::read(source, lines, layout, journal) {
        Ok(log) => Response::HostLog(HostLogReport {
            source: source.as_str().to_string(),
            label: source.label().to_string(),
            origin: log.origin,
            lines: log.lines,
            truncated: log.truncated,
            missing: log.missing,
            lines_applied: lines,
            sources: Source::ALL
                .iter()
                .map(|source| HostLogSource {
                    id: source.as_str().to_string(),
                    label: source.label().to_string(),
                })
                .collect(),
        }),
        Err(err) => Response::Error(panel_ipc::RpcError::internal(err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_system::{ProfileKind, Result as SysResult};

    /// Answers like a host without systemd: no unit, no lines. Keeps the test
    /// independent of the machine it runs on.
    struct NoJournal;

    impl HostLogJournal for NoJournal {
        fn unit_tail(&self, _unit: &str, _lines: usize) -> SysResult<Option<Vec<String>>> {
            Ok(None)
        }
    }

    fn sandbox() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::LocalNginx);
        std::fs::create_dir_all(&layout.logs).unwrap();
        (dir, layout)
    }

    /// The screenshot bug: `/logs` without `?source=` sent an empty id and the
    /// daemon answered "unknown log source ``" — a page with an error and a
    /// link back to the same error. An empty request now means "the first one".
    #[test]
    fn an_empty_source_gets_the_first_source() {
        let (_dir, layout) = sandbox();

        let Response::HostLog(report) = read(&layout, &NoJournal, "", 0) else {
            panic!("an empty source must be read, not refused");
        };

        assert_eq!(report.source, "paneld");
        assert_eq!(report.label, "paneld (Daemon)");
        // Zero lines means "the default count", and the answer says which one.
        assert_eq!(report.lines_applied, DEFAULT_HOST_LOG_LINES);
        // No journald in the sandbox is a state, not an error.
        assert!(report.missing);
        assert_eq!(
            report.sources.first().map(|s| s.id.as_str()),
            Some("paneld")
        );
    }

    /// Whitespace is the same request as nothing at all.
    #[test]
    fn a_blank_source_is_an_empty_one() {
        let (_dir, layout) = sandbox();

        let Response::HostLog(report) = read(&layout, &NoJournal, "   ", 100) else {
            panic!("blank is not a typo");
        };

        assert_eq!(report.source, "paneld");
        assert_eq!(report.lines_applied, 100);
    }

    /// A name nobody offers stays an error — the page names it and links back.
    #[test]
    fn a_typo_is_still_refused() {
        let (_dir, layout) = sandbox();

        let Response::Error(error) = read(&layout, &NoJournal, "dmesg", 100) else {
            panic!("an unknown name must not read another file");
        };

        assert_eq!(error.code, "invalid_request");
        assert!(
            error.message.contains("unknown log source `dmesg`"),
            "{error:?}"
        );
    }

    /// The line count is clamped in the daemon, not in the web layer.
    #[test]
    fn the_line_count_is_clamped() {
        let (_dir, layout) = sandbox();

        let Response::HostLog(report) = read(&layout, &NoJournal, "paneld", 99_999) else {
            panic!("the source is valid");
        };

        assert_eq!(report.lines_applied, MAX_HOST_LOG_LINES);
    }
}
