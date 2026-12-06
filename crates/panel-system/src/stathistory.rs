//! The stored per-day access statistics behind `Request::SiteStatsHistory`.
//!
//! [`crate::sitestats`] counts a *window* of the live access log. That window is
//! gone as soon as logrotate rotates the file, so a graph over ninety days
//! cannot be built from the logs alone. This module keeps one line per day in
//! `<root>/stats/<slug>.log` — the only counter the panel owns, and the only
//! place where a number survives a rotation.
//!
//! Three properties matter:
//!
//! * **Idempotent.** The sampler recounts the last [`WINDOW_DAYS`] days and
//!   merges the result: a day is *replaced*, never added twice. A crash between
//!   two rounds, a restart or a manual recount therefore cannot double a count,
//!   and no offset has to be remembered.
//! * **IP-free.** A record carries counts only. The visitor column is the number
//!   [`crate::sitestats`] computed from day-salted hashes; neither an address
//!   nor a hash is written, so the file could be published without revealing
//!   who visited.
//! * **Small and bounded.** Only days with requests are stored, at most
//!   [`RETENTION_DAYS`] of them. A rewrite goes through `<file>.tmp` and a
//!   rename, so a reader — the page during a merge — never sees half a file.
//!
//! Log lines are tab-separated because the file is the panel's own: no foreign
//! tool parses it, and a `#` header keeps it readable for a human with `less`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::sitestats::Day;

/// How many days a site keeps. An accident with a huge window is still bounded.
pub const RETENTION_DAYS: i64 = 90;

/// How many days the sampler recounts on every round.
///
/// Eight days cover the 8 MiB window of a busy log and leave room for a missed
/// round (a daemon restart, a host that was off) without a gap in the history.
pub const WINDOW_DAYS: u32 = 8;

/// How often the sampler runs: every ten minutes. The recount is idempotent and
/// reads up to [`crate::sitestats::STATS_WINDOW_BYTES`] per site, so a minute —
/// the interval of the host sampler — would be work without a better number.
pub const INTERVAL_SECS: u64 = 600;

/// Upper bound on the lines [`History::read`] returns. A hand-grown file is
/// truncated to the newest days instead of being sent over the socket whole.
pub const MAX_RECORDS: usize = 512;

/// The column names, as the file's first line.
pub const HEADER: &str =
    "# day\trequests\tbytes\tclient_errors\tserver_errors\tvisitors\tcrawler_hits";

/// One day of one site, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DayRecord {
    pub day: Day,
    pub requests: u64,
    pub bytes: u64,
    pub client_errors: u64,
    pub server_errors: u64,
    /// Distinct visitors of the day (a count, never an address).
    pub visitors: u64,
    /// Requests of the day made by a recognised crawler.
    pub crawler_hits: u64,
}

impl DayRecord {
    /// The line as it is written: day first, so a text sort is a time sort.
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.day.label(),
            self.requests,
            self.bytes,
            self.client_errors,
            self.server_errors,
            self.visitors,
            self.crawler_hits
        )
    }

    /// Parse one line; `None` for the header, an empty line or foreign text.
    ///
    /// Every field is required and numeric: a half-written line is skipped by
    /// the reader, not guessed at.
    pub fn parse(line: &str) -> Option<Self> {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            return None;
        }
        let mut fields = line.split('\t');
        let day = Day::parse_iso(fields.next()?)?;
        let mut number = || fields.next()?.trim().parse::<u64>().ok();
        let record = Self {
            day,
            requests: number()?,
            bytes: number()?,
            client_errors: number()?,
            server_errors: number()?,
            visitors: number()?,
            crawler_hits: number()?,
        };
        // Anything after the last column is a format this version does not
        // know; refusing it is safer than dropping a field silently.
        if fields.next().is_some() {
            return None;
        }
        Some(record)
    }

    /// Share of the day's requests made by a crawler, in percent.
    pub fn crawler_share(&self) -> u8 {
        let share = self
            .crawler_hits
            .saturating_mul(100)
            .checked_div(self.requests)
            .unwrap_or(0);
        u8::try_from(share).unwrap_or(100)
    }

    /// 4xx and 5xx as a share of all requests of the day, in percent.
    pub fn error_ratio(&self) -> f64 {
        if self.requests == 0 {
            return 0.0;
        }
        (self.client_errors + self.server_errors) as f64 / self.requests as f64 * 100.0
    }
}

/// The history file of one site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History {
    path: PathBuf,
}

impl History {
    /// A history at an explicit path (`<root>/stats/<slug>.log`).
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Every stored day, oldest first.
    ///
    /// A missing file is an empty history (first start); a line this version
    /// cannot read is skipped instead of failing the page. Duplicate days — the
    /// result of an interrupted merge — keep the last line, which is the
    /// newest count.
    pub fn read(&self) -> std::io::Result<Vec<DayRecord>> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let mut days: BTreeMap<Day, DayRecord> = BTreeMap::new();
        for line in raw.lines() {
            if let Some(record) = DayRecord::parse(line) {
                days.insert(record.day, record);
            }
        }
        let mut records: Vec<DayRecord> = days.into_values().collect();
        if records.len() > MAX_RECORDS {
            records = records.split_off(records.len() - MAX_RECORDS);
        }
        Ok(records)
    }

    /// Merge a recount into the stored history; returns whether the file
    /// changed.
    ///
    /// `fresh` are the days the caller just counted (the newest count wins),
    /// the rest of the file is kept. Days older than `retention_days` before
    /// the **newest** stored day are dropped — relative to the newest day, not
    /// to the wall clock, so a site without traffic keeps its last ninety
    /// active days instead of losing them all at once.
    ///
    /// Writing only when something changed keeps the file out of the page's
    /// way: after a quiet hour there is nothing to rewrite.
    pub fn merge(&self, fresh: &[DayRecord], retention_days: i64) -> std::io::Result<bool> {
        let existing = self.read()?;
        let mut merged: BTreeMap<Day, DayRecord> = existing
            .iter()
            .map(|record| (record.day, record.clone()))
            .collect();
        for record in fresh {
            merged.insert(record.day, record.clone());
        }

        if let Some(newest) = merged.keys().next_back().copied() {
            let cutoff = newest.epoch_day() - retention_days.max(1) + 1;
            merged.retain(|day, _| day.epoch_day() >= cutoff);
        }

        let mut after: Vec<DayRecord> = merged.into_values().collect();
        if after.len() > MAX_RECORDS {
            after = after.split_off(after.len() - MAX_RECORDS);
        }
        if after == existing {
            return Ok(false);
        }

        self.write(&after)?;
        Ok(true)
    }

    /// Replace the file atomically.
    fn write(&self, records: &[DayRecord]) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut body = String::with_capacity(HEADER.len() + 2 + records.len() * 48);
        body.push_str(HEADER);
        body.push('\n');
        for record in records {
            body.push_str(&record.line());
            body.push('\n');
        }

        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, body.as_bytes())?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &self.path)
    }
}

/// One calendar month of a site's stored traffic.
///
/// The reference is the *asked-for* month (usually today), not the newest
/// stored day: a monthly allowance starts at zero on the first of the month,
/// while the statistics window deliberately hangs off the newest day. Both
/// are wanted, and confusing them would make a quiet site look like it used
/// last month's traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Month {
    pub year: u16,
    pub month: u8,
    /// Response bodies of the month, in bytes.
    pub bytes: u64,
    /// Requests of the month (shown next to the bytes).
    pub requests: u64,
    /// Stored days of the month. A month that started two days ago has two,
    /// and the page says so instead of implying a full month.
    pub days: u32,
}

impl Month {
    /// `2026-12`
    pub fn label(&self) -> String {
        format!("{:04}-{:02}", self.year, self.month)
    }

    /// Bytes of the month as a share of `quota`, in percent.
    ///
    /// More than 100 is possible and stays visible: a site that overshot by
    /// 40 % is a different conversation than one at 101 %. A quota of zero is
    /// the caller's bug — it has no share and is answered with 0 instead of a
    /// division by zero.
    pub fn share(&self, quota: u64) -> u32 {
        if quota == 0 {
            return 0;
        }
        u32::try_from(self.bytes.saturating_mul(100) / quota).unwrap_or(u32::MAX)
    }

    /// Whether the month has seen any traffic at all.
    pub fn is_empty(&self) -> bool {
        self.bytes == 0 && self.requests == 0
    }
}

/// Sum the stored days that fall into the calendar month of `today`.
pub fn month(records: &[DayRecord], today: Day) -> Month {
    let mut sum = Month {
        year: today.year,
        month: today.month,
        ..Month::default()
    };

    for record in records
        .iter()
        .filter(|record| record.day.year == today.year && record.day.month == today.month)
    {
        sum.bytes = sum.bytes.saturating_add(record.bytes);
        sum.requests = sum.requests.saturating_add(record.requests);
        sum.days += 1;
    }

    sum
}

/// The monthly allowance stored in `<stats>/<slug>.quota`, if any.
///
/// A missing file, a hand-edited line and a stored `0` all mean "unlimited".
/// The daemon must not turn a damaged copy into a limit of zero that alarms
/// forever; the page shows the database row, which stays the truth.
pub fn read_quota(path: &Path) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    let bytes: u64 = raw.trim().parse().ok()?;
    (bytes > 0).then_some(bytes)
}

/// Write (or with `None`/`0`, remove) the monthly allowance file.
///
/// One number and a newline, `0600` and atomic like the history writer: the
/// alert scan may read the file while a save is running, and half a number is
/// a wrong limit. Removing a file that is not there is not an error — clearing
/// an allowance twice is not a failure.
pub fn write_quota(path: &Path, bytes: Option<u64>) -> std::io::Result<()> {
    match bytes.filter(|bytes| *bytes > 0) {
        Some(bytes) => {
            use std::os::unix::fs::PermissionsExt;

            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = path.with_extension("quota.tmp");
            fs::write(&tmp, format!("{bytes}\n"))?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
            fs::rename(&tmp, path)
        }
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        },
    }
}

/// The last `days` calendar days of `records`, relative to its newest day.
///
/// The reference is the newest *stored* day for the same reason the statistics
/// page uses the newest day of the log: after a quiet week the page still shows
/// the week that had traffic instead of an empty table.
pub fn window(records: &[DayRecord], days: u32) -> Vec<DayRecord> {
    let Some(newest) = records.iter().map(|record| record.day).max() else {
        return Vec::new();
    };
    let cutoff = newest.epoch_day() - i64::from(days.max(1)) + 1;
    records
        .iter()
        .filter(|record| record.day.epoch_day() >= cutoff)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(label: &str) -> Day {
        Day::parse_iso(label).unwrap()
    }

    fn record(label: &str, requests: u64, visitors: u64) -> DayRecord {
        DayRecord {
            day: day(label),
            requests,
            bytes: requests * 100,
            client_errors: 0,
            server_errors: 0,
            visitors,
            crawler_hits: requests / 10,
        }
    }

    fn history(name: &str) -> (tempfile::TempDir, History) {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path().join(name));
        (dir, history)
    }

    #[test]
    fn a_line_round_trips_and_the_header_is_not_a_record() {
        let record = record("2026-12-01", 7, 3);
        assert_eq!(record.line(), "2026-12-01\t7\t700\t0\t0\t3\t0");
        assert_eq!(DayRecord::parse(&record.line()), Some(record));
        assert_eq!(DayRecord::parse(HEADER), None);
        assert_eq!(DayRecord::parse(""), None);
        assert_eq!(DayRecord::parse("2026-12-01\t7"), None);
        assert_eq!(DayRecord::parse("2026-12-01\t7\t700\t0\t0\t3\t0\t9"), None);
        assert_eq!(DayRecord::parse("2026-12-01\tx\t700\t0\t0\t3\t0"), None);
        assert_eq!(DayRecord::parse("01.12.2026\t7\t700\t0\t0\t3\t0"), None);
        // A line that CRLF ends still parses: an editor may have saved it.
        assert!(DayRecord::parse("2026-12-01\t7\t700\t0\t0\t3\t0\r").is_some());
    }

    #[test]
    fn shares_are_percent_and_a_day_without_requests_has_none() {
        assert_eq!(record("2026-12-01", 10, 4).crawler_share(), 10);
        assert_eq!(record("2026-12-01", 0, 0).crawler_share(), 0);
        assert_eq!(record("2026-12-01", 0, 0).error_ratio(), 0.0);
        let mut broken = record("2026-12-01", 4, 1);
        broken.server_errors = 1;
        assert_eq!(broken.error_ratio(), 25.0);
    }

    #[test]
    fn a_missing_file_is_an_empty_history() {
        let (_dir, history) = history("demo.log");
        assert!(history.read().unwrap().is_empty());
    }

    #[test]
    fn a_merge_replaces_a_day_instead_of_adding_it_again() {
        let (_dir, history) = history("demo.log");

        assert!(history
            .merge(&[record("2026-12-01", 5, 2)], RETENTION_DAYS)
            .unwrap());
        // The same day, recounted after more traffic: one row, the new numbers.
        assert!(history
            .merge(&[record("2026-12-01", 9, 3)], RETENTION_DAYS)
            .unwrap());
        let stored = history.read().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].requests, 9);
        assert_eq!(stored[0].visitors, 3);

        // Nothing new: no rewrite, and `false` tells the caller so.
        assert!(!history
            .merge(&[record("2026-12-01", 9, 3)], RETENTION_DAYS)
            .unwrap());
    }

    #[test]
    fn a_merge_keeps_days_outside_the_recount() {
        let (_dir, history) = history("demo.log");
        history
            .merge(
                &[record("2026-11-01", 4, 2), record("2026-11-02", 6, 3)],
                RETENTION_DAYS,
            )
            .unwrap();

        // The next round only sees the newest day (the log was rotated).
        history
            .merge(&[record("2026-11-02", 8, 4)], RETENTION_DAYS)
            .unwrap();

        let stored = history.read().unwrap();
        assert_eq!(stored.len(), 2, "the older day survives a rotation");
        assert_eq!(stored[0].requests, 4);
        assert_eq!(stored[1].requests, 8);
    }

    #[test]
    fn retention_counts_from_the_newest_day() {
        let (_dir, history) = history("demo.log");
        history
            .merge(
                &[record("2026-09-01", 1, 1), record("2026-12-01", 2, 2)],
                90,
            )
            .unwrap();

        let stored = history.read().unwrap();
        assert_eq!(stored.len(), 1, "September is more than ninety days back");
        assert_eq!(stored[0].day, day("2026-12-01"));

        // Exactly ninety days before the newest day is still inside.
        history
            .merge(
                &[record("2026-09-03", 3, 3), record("2026-12-01", 2, 2)],
                90,
            )
            .unwrap();
        assert_eq!(history.read().unwrap().len(), 2);
    }

    #[test]
    fn a_hand_grown_file_is_read_sorted_and_deduplicated() {
        let (_dir, history) = history("demo.log");
        let mut body = String::new();
        body.push_str(HEADER);
        body.push('\n');
        // Out of order, one duplicate and one broken line.
        body.push_str(&record("2026-12-02", 2, 1).line());
        body.push('\n');
        body.push_str(&record("2026-12-01", 1, 1).line());
        body.push('\n');
        body.push_str(&record("2026-12-02", 5, 2).line());
        body.push('\n');
        body.push_str("kaputt\n");
        std::fs::write(history.path(), body).unwrap();

        let stored = history.read().unwrap();
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].day, day("2026-12-01"));
        // The last line of a day wins: it is the newest count.
        assert_eq!(stored[1].requests, 5);
    }

    #[test]
    fn the_window_is_measured_from_the_newest_stored_day() {
        let records = [
            record("2026-11-01", 1, 1),
            record("2026-11-28", 2, 2),
            record("2026-11-30", 3, 3),
            record("2026-12-01", 4, 4),
        ];

        let week = window(&records, 7);
        assert_eq!(week.len(), 3, "26.11. is the cutoff");
        assert_eq!(week[0].day, day("2026-11-28"));
        assert_eq!(week[2].day, day("2026-12-01"));

        assert_eq!(window(&records, 1).len(), 1);
        assert_eq!(window(&records, 90).len(), 4);
        assert!(window(&[], 30).is_empty());
        // 0 would be an empty window; one day is the smallest useful answer.
        assert_eq!(window(&records, 0).len(), 1);
    }

    #[test]
    fn the_month_sums_only_the_calendar_month_of_the_asked_day() {
        let records = [
            record("2026-11-30", 5, 2),
            record("2026-12-01", 2, 1),
            record("2026-12-02", 3, 2),
        ];

        let december = month(&records, day("2026-12-31"));
        assert_eq!(december.label(), "2026-12");
        assert_eq!(december.days, 2);
        assert_eq!(december.requests, 5);
        // `record` stores `requests * 100` bytes.
        assert_eq!(december.bytes, 500);
        assert_eq!(december.share(1000), 50);
        assert_eq!(december.share(0), 0, "a quota of zero has no share");
        assert!(!december.is_empty());

        // The 30th of November is one day back and still November.
        let november = month(&records, day("2026-11-15"));
        assert_eq!(november.label(), "2026-11");
        assert_eq!(november.days, 1);
        assert_eq!(november.requests, 5);

        // The same month one year later has no stored days — exactly what the
        // first day of a month looks like.
        let next_year = month(&records, day("2027-12-01"));
        assert_eq!(next_year.days, 0);
        assert!(next_year.is_empty());

        // Overshooting stays visible instead of being capped at 100.
        let december = month(&records, day("2026-12-01"));
        assert_eq!(december.bytes, 500);
        assert_eq!(december.share(500), 100);
        assert_eq!(december.share(250), 200);
    }

    #[test]
    fn a_window_and_a_month_are_different_questions() {
        // The window hangs off the newest stored day, the month off the day
        // that was asked for. A site that went quiet in November must not look
        // like it used that traffic in December.
        let records = [record("2026-11-28", 4, 1)];

        assert_eq!(window(&records, 7).len(), 1);
        assert_eq!(month(&records, day("2026-12-01")).days, 0);
        assert_eq!(month(&records, day("2026-11-30")).days, 1);
    }

    #[test]
    fn the_quota_file_survives_a_damaged_line_and_clears_by_removal() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/demo.quota");
        assert_eq!(read_quota(&path), None, "a missing file is unlimited");

        write_quota(&path, Some(5 * 1024 * 1024 * 1024)).unwrap();
        assert_eq!(read_quota(&path), Some(5 * 1024 * 1024 * 1024));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "5368709120\n");

        // A hand-edited or truncated copy is "unlimited", never a limit of 0
        // that would alarm on every scan.
        std::fs::write(&path, "kaputt\n").unwrap();
        assert_eq!(read_quota(&path), None);
        std::fs::write(&path, "0\n").unwrap();
        assert_eq!(read_quota(&path), None);

        // Clearing removes the file; clearing twice is not an error, and a
        // stored zero is not a quota either.
        write_quota(&path, None).unwrap();
        assert!(!path.exists());
        write_quota(&path, None).unwrap();
        write_quota(&path, Some(0)).unwrap();
        assert!(!path.exists(), "zero is not a quota");
    }

    #[test]
    fn a_directory_instead_of_a_file_is_an_error_not_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path().to_path_buf());
        assert!(history.read().is_err());
    }

    #[test]
    fn the_file_is_created_with_a_header_and_owner_only_mode() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, history) = history("nested/demo.log");
        history
            .merge(&[record("2026-12-01", 1, 1)], RETENTION_DAYS)
            .unwrap();

        let raw = std::fs::read_to_string(history.path()).unwrap();
        assert!(raw.starts_with(HEADER), "{raw}");
        assert_eq!(raw.lines().count(), 2);
        let mode = std::fs::metadata(history.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
