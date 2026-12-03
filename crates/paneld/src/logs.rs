//! `Request::SiteLogs`: the tail of one nginx log of a site.
//!
//! `panel-web` runs as `panelweb` and cannot read `/var/log/nginx`, so the
//! daemon reads the file and sends the lines. Everything else about the log —
//! rotation, ownership, mode — stays nginx's business.

use panel_core::Slug;
use panel_ipc::{
    LogKind, Response, RpcError, SiteAgentStat, SiteDayStat, SiteDayVisitors, SiteLogsReport,
    SitePathStat, SiteSourceStat, SiteStatsReport, MAX_FRAME_LEN, MAX_LOG_LINES,
};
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

/// Access-log statistics for `raw_slug` over the last `days` days.
///
/// The slug is re-parsed here for the same reason as in [`site_logs`]: the
/// daemon builds a path from it.
pub fn site_stats(layout: &Layout, raw_slug: &str, days: u32) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    let path = layout.access_log(&slug);
    // The slug salts the visitor hashes, so two sites never share a visitor.
    match panel_system::sitestats::count_days_for(&path, days, slug.as_str()) {
        Ok(stats) => Response::SiteStats(SiteStatsReport {
            slug: slug.to_string(),
            path: stats.path,
            file_bytes: stats.file_bytes,
            requests: stats.requests,
            bytes: stats.bytes,
            client_errors: stats.client_errors,
            server_errors: stats.server_errors,
            skipped: stats.skipped,
            days: stats
                .days
                .into_iter()
                .map(|day| SiteDayStat {
                    day: day.day.label(),
                    requests: day.requests,
                    client_errors: day.client_errors,
                    server_errors: day.server_errors,
                    bytes: day.bytes,
                })
                .collect(),
            top_paths: stats
                .top_paths
                .into_iter()
                .map(|path| SitePathStat {
                    path: path.path,
                    hits: path.hits,
                })
                .collect(),
            status_classes: stats.status_classes,
            top_referrers: stats
                .top_referrers
                .into_iter()
                .map(|entry| SiteSourceStat {
                    source: entry.source,
                    hits: entry.hits,
                })
                .collect(),
            top_agents: stats
                .top_agents
                .into_iter()
                .map(|agent| SiteAgentStat {
                    label: agent.label,
                    hits: agent.hits,
                    crawler: agent.crawler,
                })
                .collect(),
            crawler_share: stats.crawler_share,
            top_not_found: stats
                .top_not_found
                .into_iter()
                .map(|path| SitePathStat {
                    path: path.path,
                    hits: path.hits,
                })
                .collect(),
            unique_visitors: stats
                .unique_visitors
                .into_iter()
                .map(|day| SiteDayVisitors {
                    day: day.day.label(),
                    visitors: day.visitors,
                })
                .collect(),
            truncated: stats.truncated,
            missing: stats.missing,
            window_days: stats.window_days,
        }),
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

    /// A combined-log line, as nginx writes it with the default format.
    fn access_line(stamp: &str, request: &str, status: u16, bytes: &str) -> String {
        format!("203.0.113.7 - - [{stamp}] \"{request}\" {status} {bytes} \"-\" \"curl/8\"\n")
    }

    #[test]
    fn counts_the_access_log_of_a_site() {
        let (_dir, layout) = layout();
        let content = [
            access_line("10/Oct/2000:13:55:36 -0700", "GET / HTTP/1.1", 200, "100"),
            access_line("10/Oct/2000:13:55:37 -0700", "GET /a HTTP/1.1", 404, "10"),
            access_line("10/Oct/2000:13:55:38 -0700", "GET /b HTTP/1.1", 500, "5"),
        ]
        .concat();
        write_log(&layout, "demo", LogKind::Access, &content);

        let Response::SiteStats(report) = site_stats(&layout, "demo", 30) else {
            panic!("expected a stats report");
        };

        assert_eq!(report.slug, "demo");
        assert!(report.path.ends_with("demo.access.log"), "{}", report.path);
        assert_eq!(report.requests, 3);
        assert_eq!(report.client_errors, 1);
        assert_eq!(report.server_errors, 1);
        assert_eq!(report.bytes, 115);
        assert_eq!(report.window_days, 30);
        assert!(!report.missing);
        assert_eq!(report.days.len(), 1, "all three lines share one day");
        assert_eq!(report.days[0].day, "2000-10-10");
        assert_eq!(report.top_paths[0].path, "/");
    }

    #[test]
    fn a_site_without_an_access_log_has_no_statistics_yet() {
        let (_dir, layout) = layout();

        let Response::SiteStats(report) = site_stats(&layout, "frisch", 7) else {
            panic!("expected a stats report");
        };

        assert!(report.missing);
        assert_eq!(report.requests, 0);
        assert!(report.days.is_empty());
        assert!(report.top_paths.is_empty());
    }

    #[test]
    fn an_invalid_slug_is_rejected_before_counting() {
        let (_dir, layout) = layout();

        let Response::Error(error) = site_stats(&layout, "../etc/passwd", 30) else {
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
