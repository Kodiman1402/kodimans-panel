//! CSV export of the audit log (RFC 4180).
//!
//! The page is for reading; the export is for the spreadsheet and for the
//! question "what happened last month". Three rules matter:
//!
//! * **Quoting** as RFC 4180 asks: a field is wrapped in double quotes when it
//!   contains a comma, a quote, CR or LF, and quotes inside are doubled. A
//!   semicolon is quoted as well — the RFC does not require it, but the
//!   semicolon is the list separator of German Excel, and a quoted cell can
//!   never be split by a reader that guesses.
//! * **CRLF** line endings, as the RFC asks.
//! * **Formula neutralisation**: `target` and `detail` carry user input, so a
//!   value starting with `=`, `+`, `-`, `@`, TAB or CR would be run as a
//!   formula by Excel and LibreOffice on open. Such a field gets a leading
//!   apostrophe — the cell then shows the text, not the result of the formula.
//!
//! The header stays English (`id,at,actor,…`) because it mirrors the columns of
//! `audit_log`: whoever greps the database finds the same names in the export.
//! `at` is ISO-8601 in UTC (`2026-11-29T17:32:57Z`) instead of a Unix stamp,
//! because that is what a spreadsheet can sort and a human can read.

use panel_ipc::{SiteStatsHistoryReport, SiteStatsReport};

use crate::db::AuditRow;
use crate::view;

/// Column names, in the order of [`audit`].
pub const HEADER: &[&str] = &["id", "at", "actor", "action", "target", "detail", "ip"];

/// Characters that make a spreadsheet treat the cell as a formula.
fn starts_formula(value: &str) -> bool {
    value
        .chars()
        .next()
        .is_some_and(|ch| matches!(ch, '=' | '+' | '-' | '@' | '\t' | '\r'))
}

/// One field: neutralised against formula injection and quoted if needed.
pub fn field(value: &str) -> String {
    let neutralised;
    let text = if starts_formula(value) {
        neutralised = format!("'{value}");
        neutralised.as_str()
    } else {
        value
    };

    let needs_quotes = text
        .chars()
        .any(|ch| matches!(ch, ',' | ';' | '"' | '\n' | '\r'));
    if !needs_quotes {
        return text.to_string();
    }

    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// One CSV record, CRLF terminated.
pub fn line(values: &[&str]) -> String {
    let mut out = values
        .iter()
        .map(|value| field(value))
        .collect::<Vec<_>>()
        .join(",");
    out.push_str("\r\n");
    out
}

/// The whole log as CSV: header plus one record per row, newest first (the
/// order the caller passed in).
pub fn audit(rows: &[AuditRow]) -> String {
    let mut out = String::with_capacity(HEADER.join(",").len() + 2 + rows.len() * 96);
    out.push_str(&HEADER.join(","));
    out.push_str("\r\n");
    for row in rows {
        let id = row.id.to_string();
        let at = view::utc_iso(row.at);
        out.push_str(&line(&[
            &id,
            &at,
            &row.actor,
            &row.action,
            row.target.as_deref().unwrap_or_default(),
            row.detail.as_deref().unwrap_or_default(),
            row.ip.as_deref().unwrap_or_default(),
        ]));
    }
    out
}

/// Column names of the statistics export, in the order of [`stats`].
pub const STATS_HEADER: &[&str] = &[
    "day",
    "requests",
    "visitors",
    "client_errors",
    "server_errors",
    "bytes",
];

/// The day table of a site's statistics as CSV.
///
/// Exported is the per-day table only: it has a fixed set of columns, so a
/// spreadsheet can chart it without rearranging anything. The top lists
/// (referrers, clients, 404s) stay on the page — they change length per site and
/// are read, not recalculated.
///
/// A day without a visitor count gets an empty cell instead of a `0`: "not
/// counted" and "nobody there" are different statements, and the page shows the
/// same distinction.
pub fn stats(report: &SiteStatsReport) -> String {
    let mut out = String::with_capacity(STATS_HEADER.join(",").len() + 2 + report.days.len() * 48);
    out.push_str(&STATS_HEADER.join(","));
    out.push_str("\r\n");
    for day in &report.days {
        let requests = day.requests.to_string();
        let visitors = report
            .unique_visitors
            .iter()
            .find(|entry| entry.day == day.day)
            .map(|entry| entry.visitors.to_string())
            .unwrap_or_default();
        let client = day.client_errors.to_string();
        let server = day.server_errors.to_string();
        let bytes = day.bytes.to_string();
        out.push_str(&line(&[
            &day.day, &requests, &visitors, &client, &server, &bytes,
        ]));
    }
    out
}

/// Column names of the history export, in the order of [`history`].
pub const HISTORY_HEADER: &[&str] = &[
    "day",
    "requests",
    "visitors",
    "client_errors",
    "server_errors",
    "crawler_hits",
    "bytes",
];

/// The stored day-by-day table of a site as CSV.
///
/// One row per day that had traffic, oldest first — the same order and the same
/// numbers the history page shows. `visitors` is a count of day-salted hashes,
/// so the export carries no address and can be shared like the page.
pub fn history(report: &SiteStatsHistoryReport) -> String {
    let mut out =
        String::with_capacity(HISTORY_HEADER.join(",").len() + 2 + report.days.len() * 56);
    out.push_str(&HISTORY_HEADER.join(","));
    out.push_str("\r\n");
    for day in &report.days {
        let requests = day.requests.to_string();
        let visitors = day.visitors.to_string();
        let client = day.client_errors.to_string();
        let server = day.server_errors.to_string();
        let crawlers = day.crawler_hits.to_string();
        let bytes = day.bytes.to_string();
        out.push_str(&line(&[
            &day.day, &requests, &visitors, &client, &server, &crawlers, &bytes,
        ]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_ipc::{SiteDayStat, SiteDayVisitors, SiteHistoryDay, SiteStatsHistoryReport};

    #[test]
    fn plain_fields_stay_unquoted() {
        assert_eq!(field("admin"), "admin");
        assert_eq!(field("site_apply"), "site_apply");
        assert_eq!(field(""), "");
    }

    #[test]
    fn separators_and_quotes_are_escaped() {
        assert_eq!(field("a,b"), "\"a,b\"");
        // A semicolon is the list separator of German Excel; quoted, no reader
        // can split the cell on it.
        assert_eq!(field("a;b"), "\"a;b\"");
        assert_eq!(field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(field("line\nbreak"), "\"line\nbreak\"");
        assert_eq!(field("cr\rlf"), "\"cr\rlf\"");
    }

    #[test]
    fn formulas_get_an_apostrophe() {
        assert_eq!(field("=1+1"), "'=1+1");
        assert_eq!(field("+49"), "'+49");
        assert_eq!(field("-5"), "'-5");
        assert_eq!(field("@user"), "'@user");
        // A formula that also needs quoting keeps both.
        assert_eq!(field("=SUM(A1,A2)"), "\"'=SUM(A1,A2)\"");
    }

    #[test]
    fn the_stats_export_leaves_a_day_without_a_count_empty() {
        let report = SiteStatsReport {
            slug: "demo".into(),
            path: "/var/log/nginx/demo.access.log".into(),
            file_bytes: 2048,
            requests: 3,
            bytes: 512,
            client_errors: 1,
            server_errors: 0,
            skipped: 0,
            days: vec![
                SiteDayStat {
                    day: "2026-12-01".into(),
                    requests: 2,
                    client_errors: 1,
                    server_errors: 0,
                    bytes: 256,
                },
                SiteDayStat {
                    day: "2026-12-02".into(),
                    requests: 1,
                    client_errors: 0,
                    server_errors: 0,
                    bytes: 256,
                },
            ],
            top_paths: Vec::new(),
            status_classes: [0, 2, 0, 1, 0],
            top_referrers: Vec::new(),
            top_agents: Vec::new(),
            crawler_share: 0,
            top_not_found: Vec::new(),
            unique_visitors: vec![SiteDayVisitors {
                day: "2026-12-01".into(),
                visitors: 2,
            }],
            truncated: false,
            missing: false,
            window_days: 7,
        };

        let csv = stats(&report);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(
            lines[0],
            "day,requests,visitors,client_errors,server_errors,bytes"
        );
        assert_eq!(lines[1], "2026-12-01,2,2,1,0,256");
        // "Not counted" and "nobody there" are two statements.
        assert_eq!(lines[2], "2026-12-02,1,,0,0,256");
        // Header, two days and the empty piece behind the last CRLF.
        assert_eq!(lines.len(), 4);
    }

    #[test]
    fn the_history_export_writes_one_row_per_stored_day() {
        let report = SiteStatsHistoryReport {
            slug: "demo".into(),
            path: "/var/lib/paneld/stats/demo.log".into(),
            window_days: 30,
            retention_days: 90,
            interval_secs: 600,
            month_bytes: 2560,
            month: "2026-12".into(),
            month_days: 2,
            quota_bytes: Some(1024 * 1024 * 1024),
            days: vec![
                SiteHistoryDay {
                    day: "2026-12-01".into(),
                    requests: 12,
                    bytes: 2048,
                    client_errors: 1,
                    server_errors: 0,
                    visitors: 5,
                    crawler_hits: 2,
                },
                SiteHistoryDay {
                    day: "2026-12-03".into(),
                    requests: 7,
                    bytes: 512,
                    client_errors: 0,
                    server_errors: 1,
                    visitors: 3,
                    crawler_hits: 0,
                },
            ],
            stored_days: 2,
            missing: false,
        };

        let csv = history(&report);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(
            lines[0],
            "day,requests,visitors,client_errors,server_errors,crawler_hits,bytes"
        );
        assert_eq!(lines[1], "2026-12-01,12,5,1,0,2,2048");
        assert_eq!(lines[2], "2026-12-03,7,3,0,1,0,512");
        // Header, two days and the empty piece behind the last CRLF.
        assert_eq!(lines.len(), 4);
        // No address, no hash — only counts.
        assert!(!csv.contains("203.0.113"), "{csv}");
    }

    #[test]
    fn a_record_ends_with_crlf() {
        assert_eq!(line(&["1", "admin"]), "1,admin\r\n");
    }

    #[test]
    fn export_writes_header_and_one_row_per_entry() {
        let rows = vec![
            AuditRow {
                id: 7,
                at: 1_796_000_000,
                actor: "admin".into(),
                action: "login".into(),
                target: None,
                detail: Some("ok".into()),
                ip: Some("10.0.0.1".into()),
            },
            AuditRow {
                id: 6,
                at: 1_796_000_000,
                actor: "ops".into(),
                action: "site_deploy".into(),
                target: Some("demo".into()),
                detail: Some("4 KiB, \"zip\"".into()),
                ip: None,
            },
        ];
        let csv = audit(&rows);
        let mut lines = csv.split("\r\n");
        assert_eq!(lines.next(), Some("id,at,actor,action,target,detail,ip"));
        assert_eq!(
            lines.next(),
            Some("7,2026-11-30T00:53:20Z,admin,login,,ok,10.0.0.1")
        );
        assert_eq!(
            lines.next(),
            Some("6,2026-11-30T00:53:20Z,ops,site_deploy,demo,\"4 KiB, \"\"zip\"\"\",")
        );
        // Trailing CRLF yields one empty piece, then nothing.
        assert_eq!(lines.next(), Some(""));
        assert_eq!(lines.next(), None);
    }
}
