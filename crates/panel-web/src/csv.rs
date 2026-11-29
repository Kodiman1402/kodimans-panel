//! CSV export of the audit log (RFC 4180).
//!
//! The page is for reading; the export is for the spreadsheet and for the
//! question "what happened last month". Three rules matter:
//!
//! * **Quoting** as RFC 4180 asks: a field is wrapped in double quotes when it
//!   contains a comma, a quote, CR or LF, and quotes inside are doubled.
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

    let needs_quotes = text.chars().any(|ch| matches!(ch, ',' | '"' | '\n' | '\r'));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_fields_stay_unquoted() {
        assert_eq!(field("admin"), "admin");
        assert_eq!(field("site_apply"), "site_apply");
        assert_eq!(field(""), "");
    }

    #[test]
    fn separators_and_quotes_are_escaped() {
        assert_eq!(field("a,b"), "\"a,b\"");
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
