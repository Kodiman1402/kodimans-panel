//! `Request::SiteLogs`: the tail of one nginx log of a site.
//!
//! `panel-web` runs as `panelweb` and cannot read `/var/log/nginx`, so the
//! daemon reads the file and sends the lines. Everything else about the log —
//! rotation, ownership, mode — stays nginx's business.

use panel_core::Slug;
use panel_ipc::{LogKind, Response, RpcError, SiteLogsReport, MAX_FRAME_LEN, MAX_LOG_LINES};
use panel_system::{logs, Layout};

/// Room for the JSON envelope around the lines (path, slug, flags, framing).
const FRAME_RESERVE: usize = 8 * 1024;

/// Drop lines from the front until the report fits into one IPC frame.
///
/// `MAX_TAIL_BYTES` bounds the raw file, but JSON escapes quotes and control
/// characters, so a window full of long access-log lines can still exceed
/// [`MAX_FRAME_LEN`]. The daemon would then be unable to send the answer at all;
/// showing fewer lines and saying so is the better failure. Lines are dropped
/// oldest first and `truncated` is set, so the page never claims completeness.
fn fit_frame(report: &mut SiteLogsReport) {
    let budget = MAX_FRAME_LEN.saturating_sub(FRAME_RESERVE);
    while serde_json::to_string(report)
        .map(|frame| frame.len())
        .unwrap_or(usize::MAX)
        > budget
    {
        if report.lines.is_empty() {
            break;
        }
        report.lines.remove(0);
        report.truncated = true;
    }
}

/// Read up to `lines` lines of `which` for `raw_slug`.
///
/// The slug is re-parsed here even though the web layer validated it: the daemon
/// builds a path from it, and a path is exactly what must not be built from
/// unvalidated input.
pub fn site_logs(layout: &Layout, raw_slug: &str, which: LogKind, lines: u32) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    let lines = lines.clamp(1, MAX_LOG_LINES) as usize;
    let path = match which {
        LogKind::Access => layout.access_log(&slug),
        LogKind::Error => layout.error_log(&slug),
    };

    match logs::tail(&path, lines) {
        Ok(tail) => {
            let mut report = SiteLogsReport {
                slug: slug.to_string(),
                which,
                path: path.display().to_string(),
                lines: tail.lines,
                bytes: tail.bytes,
                truncated: tail.truncated,
                missing: tail.missing,
            };
            fit_frame(&mut report);
            Response::Logs(report)
        }
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_system::ProfileKind;

    fn layout() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::LocalNginx);
        layout.ensure_dirs().unwrap();
        (dir, layout)
    }

    fn write_log(layout: &Layout, slug: &str, which: LogKind, content: &str) {
        let path = match which {
            LogKind::Access => layout.access_log(&Slug::parse(slug).unwrap()),
            LogKind::Error => layout.error_log(&Slug::parse(slug).unwrap()),
        };
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn answers_with_the_tail_and_the_path() {
        let (_dir, layout) = layout();
        write_log(&layout, "demo", LogKind::Access, "eins\nzwei\ndrei\n");

        let Response::Logs(report) = site_logs(&layout, "demo", LogKind::Access, 2) else {
            panic!("expected a log report");
        };

        assert_eq!(report.slug, "demo");
        assert_eq!(report.which, LogKind::Access);
        assert_eq!(report.lines, ["zwei", "drei"]);
        assert!(report.path.ends_with("demo.access.log"), "{}", report.path);
        assert!(report.truncated);
        assert!(!report.missing);
        assert_eq!(report.bytes, 15);
    }

    #[test]
    fn the_error_log_lives_next_to_the_access_log() {
        let (_dir, layout) = layout();
        write_log(
            &layout,
            "demo",
            LogKind::Error,
            "2026/11/29 [warn] 1#1: test\n",
        );

        let Response::Logs(report) = site_logs(&layout, "demo", LogKind::Error, 10) else {
            panic!("expected a log report");
        };

        assert_eq!(report.which, LogKind::Error);
        assert!(report.path.ends_with("demo.error.log"), "{}", report.path);
        assert_eq!(report.lines.len(), 1);
    }

    #[test]
    fn a_site_without_a_log_is_not_an_error() {
        let (_dir, layout) = layout();

        let Response::Logs(report) = site_logs(&layout, "frisch", LogKind::Access, 10) else {
            panic!("expected a log report");
        };

        assert!(report.missing);
        assert!(report.lines.is_empty());
        assert_eq!(report.bytes, 0);
    }

    #[test]
    fn a_zero_or_huge_line_count_is_clamped() {
        let (_dir, layout) = layout();
        let mut content = String::new();
        for i in 0..600 {
            content.push_str(&format!("zeile {i}\n"));
        }
        write_log(&layout, "demo", LogKind::Access, &content);

        let Response::Logs(none) = site_logs(&layout, "demo", LogKind::Access, 0) else {
            panic!("expected a log report");
        };
        assert_eq!(none.lines.len(), 1, "0 lines means the last one");

        let Response::Logs(capped) = site_logs(&layout, "demo", LogKind::Access, 99_999) else {
            panic!("expected a log report");
        };
        assert_eq!(capped.lines.len(), MAX_LOG_LINES as usize);
        assert_eq!(capped.lines[0], "zeile 100");
    }

    #[test]
    fn an_invalid_slug_is_rejected_before_building_a_path() {
        let (_dir, layout) = layout();

        let Response::Error(error) = site_logs(&layout, "../etc/passwd", LogKind::Access, 10)
        else {
            panic!("expected a validation error");
        };

        assert_eq!(error.code, "validation", "{error:?}");
    }

    /// A window of long access-log lines can exceed one IPC frame once JSON has
    /// escaped it. The daemon must answer with fewer lines, not fail to send.
    #[test]
    fn a_report_too_large_for_one_frame_loses_lines_not_the_answer() {
        let mut report = SiteLogsReport {
            slug: "demo".into(),
            which: LogKind::Access,
            path: "/var/log/nginx/demo.access.log".into(),
            lines: (0..60)
                .map(|i| format!("{i} {}", "\u{1}".repeat(4000)))
                .collect(),
            bytes: 1,
            truncated: false,
            missing: false,
        };
        assert!(
            serde_json::to_string(&report).unwrap().len() > MAX_FRAME_LEN,
            "the fixture has to be too large, otherwise the test proves nothing"
        );

        fit_frame(&mut report);

        let frame = serde_json::to_string(&report).unwrap();
        assert!(frame.len() <= MAX_FRAME_LEN, "the frame stays sendable");
        assert!(report.truncated, "the page must not claim completeness");
        assert!(!report.lines.is_empty(), "the newest lines survive");
        assert!(report.lines.last().unwrap().starts_with("59 "));
    }

    /// A short report is never touched: nothing is dropped needlessly.
    #[test]
    fn a_small_report_keeps_every_line_and_its_truncated_flag() {
        let mut report = SiteLogsReport {
            slug: "demo".into(),
            which: LogKind::Error,
            path: "/var/log/nginx/demo.error.log".into(),
            lines: vec!["eine Zeile".into()],
            bytes: 12,
            truncated: false,
            missing: false,
        };

        fit_frame(&mut report);

        assert_eq!(report.lines, ["eine Zeile"]);
        assert!(!report.truncated);
    }
}
