//! Host metrics with a history.
//!
//! The dashboard answers "how is the host *now*" — one [`crate::sysinfo`] call
//! per page view. This module is the other half: the daemon writes one sample
//! per minute, so a spike at 03:12 is still visible at breakfast.
//!
//! Three decisions shape it:
//! * **A file, not a database.** One line per minute is 1 440 lines a day and
//!   43 200 for the retention window — about 2 MiB. A read is a linear scan of
//!   2 MiB, which is less than the socket round trip the answer travels
//!   through. SQLite would add a C build to `paneld` and a schema to migrate,
//!   for a query that is a line filter.
//! * **Append-only, pruned by rewrite.** While the daemon runs, samples are
//!   appended; once an hour the file is rewritten without the expired lines
//!   into a temporary file that is renamed over the old one, so a reader never
//!   sees a half file.
//! * **Alarms need three minutes, not one.** A single busy minute (a backup, a
//!   deploy, a cron job) is not a problem, and one quiet minute does not clear a
//!   saturated host. A condition therefore has to hold for [`SUSTAIN`] samples
//!   and is only cleared below a hysteresis band — the same reasoning as
//!   `notify`'s "one message per topic".
//!
//! Every value is optional: a macOS sandbox has no `/proc`, and a missing value
//! is a state ("nicht verfügbar"), not an error.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::notify::{Level, Notice};
use crate::sysinfo::{self, CpuSample};

/// File name of the history inside the daemon root.
pub const FILE_NAME: &str = "metrics.log";

/// One sample per minute: fine enough to see a spike, coarse enough to keep a
/// month in two megabytes.
pub const SAMPLE_INTERVAL_SECS: u64 = 60;

/// How long a sample is kept.
pub const RETENTION_DAYS: u32 = 30;

/// Upper bound of points per graph. The page draws inline SVG; 360 points are a
/// smooth line and still small enough to send on every view.
pub const MAX_POINTS: usize = 360;

/// How many consecutive samples a condition has to hold before it counts.
pub const SUSTAIN: usize = 3;

/// Everything has to fall this far below the threshold before an alarm is
/// reported as cleared. Without the band, a host at exactly the limit would
/// open and clear an alarm on every other sample.
pub const HYSTERESIS_PERCENT: u8 = 5;

const GIB: u64 = 1024 * 1024 * 1024;

/// One measurement. Values are the integers the report carries: hundredths for
/// the load (two decimal places, `Eq`-friendly) and whole percent elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sample {
    /// Unix seconds, the start of the minute.
    pub at: i64,
    pub load1_hundredths: Option<u16>,
    pub cpu_percent: Option<u8>,
    pub memory_used: Option<u64>,
    pub memory_total: Option<u64>,
    pub disk_used: Option<u64>,
    pub disk_total: Option<u64>,
}

impl Sample {
    /// The line written to the history file: `-` stands for an unknown value.
    ///
    /// A fixed field order and no header keep the parser independent of the
    /// string representation of numbers, and a corrupt line can be skipped
    /// without guessing what the rest of the file meant.
    pub fn line(&self) -> String {
        fn opt<T: std::fmt::Display>(value: Option<T>) -> String {
            match value {
                Some(value) => value.to_string(),
                None => "-".to_string(),
            }
        }

        format!(
            "{} {} {} {} {} {} {}",
            self.at,
            opt(self.load1_hundredths),
            opt(self.cpu_percent),
            opt(self.memory_used),
            opt(self.memory_total),
            opt(self.disk_used),
            opt(self.disk_total)
        )
    }

    /// Parse one line; `None` for comments, blanks and anything malformed.
    pub fn parse(line: &str) -> Option<Self> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 7 {
            return None;
        }

        fn number<T: std::str::FromStr>(raw: &str) -> Option<T> {
            (raw != "-").then(|| raw.parse().ok()).flatten()
        }

        let at = number::<i64>(fields[0])?;
        // A timestamp before the epoch is a damaged line: skip it.
        if at < 0 {
            return None;
        }

        Some(Self {
            at,
            load1_hundredths: number(fields[1]),
            cpu_percent: number(fields[2]),
            memory_used: number(fields[3]),
            memory_total: number(fields[4]),
            disk_used: number(fields[5]),
            disk_total: number(fields[6]),
        })
    }

    /// Memory in use as a percentage of the total.
    pub fn memory_percent(&self) -> Option<u8> {
        percent(self.memory_used?, self.memory_total?)
    }

    /// Disk in use as a percentage of the total.
    pub fn disk_percent(&self) -> Option<u8> {
        percent(self.disk_used?, self.disk_total?)
    }
}

/// `used` of `total` as a rounded percentage; `None` when `total` is zero.
pub fn percent(used: u64, total: u64) -> Option<u8> {
    if total == 0 {
        return None;
    }
    let percent = (used.min(total) as f64) * 100.0 / (total as f64);
    Some(percent.round().clamp(0.0, 100.0) as u8)
}

/// Read the host and turn it into a sample.
///
/// `previous` is the caller's last [`CpuSample`]: CPU usage is a delta between
/// two readings of `/proc/stat`. Returns the fresh reading — plus the core count
/// the caller should remember, because the load alarm is per core — so the next
/// call can report the interval instead of the average since boot.
pub fn collect(
    now: i64,
    disk_path: &Path,
    previous: Option<CpuSample>,
) -> (Sample, Option<CpuSample>, Option<u32>) {
    let (stats, cpu_sample) = sysinfo::read(disk_path, previous);

    let memory_used = match (stats.memory_total, stats.memory_available) {
        (Some(total), Some(available)) => Some(total.saturating_sub(available)),
        _ => None,
    };
    let disk_used = match (stats.disk_total, stats.disk_available) {
        (Some(total), Some(available)) => Some(total.saturating_sub(available)),
        _ => None,
    };

    let sample = Sample {
        at: now,
        load1_hundredths: stats
            .load
            .map(|(one, _, _)| (one * 100.0).round().clamp(0.0, f64::from(u16::MAX)) as u16),
        cpu_percent: stats
            .cpu_percent
            .map(|percent| percent.round().clamp(0.0, 100.0) as u8),
        memory_used,
        memory_total: stats.memory_total,
        disk_used,
        disk_total: stats.disk_total,
    };

    (sample, cpu_sample, stats.cores)
}

/// The history file below the daemon root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History {
    path: PathBuf,
}

impl History {
    /// `<root>/metrics.log`.
    pub fn new(root: &Path) -> Self {
        Self {
            path: root.join(FILE_NAME),
        }
    }

    /// A history at an explicit path (tests, alternate roots).
    pub fn with_path(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Add one sample.
    pub fn append(&self, sample: &Sample) -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(sample.line().as_bytes())?;
        file.write_all(b"\n")
    }

    /// Every sample at or after `since`, oldest first.
    ///
    /// A missing file is an empty history (first start), and a line this
    /// version cannot read is skipped instead of failing the whole page.
    pub fn read_since(&self, since: i64) -> std::io::Result<Vec<Sample>> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        Ok(raw
            .lines()
            .filter_map(Sample::parse)
            .filter(|sample| sample.at >= since)
            .collect())
    }

    /// Drop every sample older than `before`; returns how many lines went away.
    ///
    /// The rewrite goes through `<file>.tmp` and a rename, so a concurrent
    /// reader sees either the old or the new file.
    pub fn prune(&self, before: i64) -> std::io::Result<usize> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(err),
        };

        let mut kept = String::with_capacity(raw.len());
        let mut removed = 0;
        for line in raw.lines() {
            match Sample::parse(line) {
                Some(sample) if sample.at < before => removed += 1,
                // A line that does not parse is dropped as well: it is either
                // from an older format or damaged, and it only costs space.
                None => removed += 1,
                Some(_) => {
                    kept.push_str(line);
                    kept.push('\n');
                }
            }
        }

        if removed == 0 {
            return Ok(0);
        }

        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, kept.as_bytes())?;
        fs::rename(&tmp, &self.path)?;
        Ok(removed)
    }
}

/// One point of a graph: the average of everything in its time slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bucket {
    /// Start of the slice (Unix seconds).
    pub at: i64,
    pub cpu_percent: Option<u8>,
    pub load1_hundredths: Option<u16>,
    pub memory_percent: Option<u8>,
    pub disk_percent: Option<u8>,
}

/// Width of one graph slice: the window divided into at most [`MAX_POINTS`],
/// never finer than one sample.
pub fn bucket_secs(window_secs: i64) -> i64 {
    (window_secs / MAX_POINTS as i64).max(SAMPLE_INTERVAL_SECS as i64)
}

/// Average `samples` into slices of [`bucket_secs`].
///
/// Slices without a sample are omitted, so an outage stays visible as a gap
/// between two points instead of being drawn as a value of zero.
pub fn buckets(samples: &[Sample], since: i64, until: i64) -> Vec<Bucket> {
    let step = bucket_secs((until - since).max(1));

    // Averages are accumulated as (sum, count) per value; the finished
    // averages are written back into `buckets` at the end.
    #[derive(Default, Clone, Copy)]
    struct Sum {
        cpu: (u64, u64),
        load: (u64, u64),
        mem: (u64, u64),
        disk: (u64, u64),
    }

    let mut buckets: Vec<Bucket> = Vec::new();
    let mut sums: Vec<Sum> = Vec::new();

    for sample in samples
        .iter()
        .filter(|sample| sample.at >= since && sample.at <= until)
    {
        let at = since + (sample.at - since) / step * step;
        let index = match buckets.iter().position(|bucket| bucket.at == at) {
            Some(index) => index,
            None => {
                buckets.push(Bucket {
                    at,
                    cpu_percent: None,
                    load1_hundredths: None,
                    memory_percent: None,
                    disk_percent: None,
                });
                sums.push(Sum::default());
                buckets.len() - 1
            }
        };

        let sum = &mut sums[index];
        if let Some(value) = sample.cpu_percent {
            sum.cpu = (sum.cpu.0 + u64::from(value), sum.cpu.1 + 1);
        }
        if let Some(value) = sample.load1_hundredths {
            sum.load = (sum.load.0 + u64::from(value), sum.load.1 + 1);
        }
        if let Some(value) = sample.memory_percent() {
            sum.mem = (sum.mem.0 + u64::from(value), sum.mem.1 + 1);
        }
        if let Some(value) = sample.disk_percent() {
            sum.disk = (sum.disk.0 + u64::from(value), sum.disk.1 + 1);
        }
    }

    for (bucket, sum) in buckets.iter_mut().zip(&sums) {
        bucket.cpu_percent = average(sum.cpu).map(|value| value as u8);
        bucket.load1_hundredths = average(sum.load).map(|value| value as u16);
        bucket.memory_percent = average(sum.mem).map(|value| value as u8);
        bucket.disk_percent = average(sum.disk).map(|value| value as u8);
    }

    buckets
}

fn average((sum, count): (u64, u64)) -> Option<u64> {
    (count > 0).then(|| (sum as f64 / count as f64).round() as u64)
}

/// The limits that turn a measurement into an alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    pub cpu_percent: u8,
    pub memory_percent: u8,
    /// Load average 1 m per core, in hundredths (`200` = `2.00`).
    pub load_per_core_hundredths: u16,
}

impl Default for Thresholds {
    fn default() -> Self {
        // A busy web host lives at 50 % CPU and 1.0 load per core without
        // anyone noticing; 90 % and 2.0 are the point where a page slows down.
        Self {
            cpu_percent: 90,
            memory_percent: 92,
            load_per_core_hundredths: 200,
        }
    }
}

impl Thresholds {
    /// Read the limits from `panel.toml`, clamped to a range where an alarm
    /// still means something.
    pub fn from_config(config: &crate::Config) -> Self {
        Self {
            cpu_percent: config.monitor_cpu_percent.clamp(1, 100),
            memory_percent: config.monitor_memory_percent.clamp(1, 100),
            load_per_core_hundredths: config.monitor_load_per_core_hundredths.clamp(1, 10_000),
        }
    }

    /// The load limit for a host with `cores` cores.
    pub fn load_limit(&self, cores: Option<u32>) -> u32 {
        u32::from(self.load_per_core_hundredths).saturating_mul(cores.unwrap_or(1).max(1))
    }
}

/// Alarm topics. Fixed strings, so the state file and the page agree.
pub const TOPIC_CPU: &str = "cpu-high";
pub const TOPIC_MEMORY: &str = "memory-high";
pub const TOPIC_LOAD: &str = "load-high";

/// Conditions that hold for the last [`SUSTAIN`] samples.
///
/// `samples` is the tail of the history (oldest first). An unknown value never
/// opens an alarm: "nicht verfügbar" is not "ausgelastet".
pub fn open_notices(
    samples: &[Sample],
    cores: Option<u32>,
    thresholds: &Thresholds,
) -> Vec<Notice> {
    let mut notices = Vec::new();
    let tail = tail(samples);
    if tail.len() < SUSTAIN {
        return notices;
    }

    let cpu: Vec<u8> = tail
        .iter()
        .filter_map(|sample| sample.cpu_percent)
        .collect();
    if cpu.len() == SUSTAIN && cpu.iter().all(|value| *value >= thresholds.cpu_percent) {
        notices.push(Notice::new(
            Level::Warning,
            TOPIC_CPU,
            format!(
                "Die CPU-Auslastung liegt seit {SUSTAIN} Minuten über {} % (zuletzt {} %).",
                thresholds.cpu_percent,
                cpu[cpu.len() - 1]
            ),
        ));
    }

    let memory: Vec<u8> = tail
        .iter()
        .filter_map(|sample| sample.memory_percent())
        .collect();
    if memory.len() == SUSTAIN
        && memory
            .iter()
            .all(|value| *value >= thresholds.memory_percent)
    {
        let (used, total) = tail
            .iter()
            .rev()
            .find_map(|sample| Some((sample.memory_used?, sample.memory_total?)))
            .unwrap_or((0, 0));
        notices.push(Notice::new(
            Level::Warning,
            TOPIC_MEMORY,
            format!(
                "Der Arbeitsspeicher ist seit {SUSTAIN} Minuten zu mindestens {} % belegt \
                 ({} von {} GiB).",
                thresholds.memory_percent,
                used / GIB,
                total / GIB
            ),
        ));
    }

    let limit = thresholds.load_limit(cores);
    let load: Vec<u16> = tail
        .iter()
        .filter_map(|sample| sample.load1_hundredths)
        .collect();
    if load.len() == SUSTAIN && load.iter().all(|value| u32::from(*value) >= limit) {
        let last = load[load.len() - 1];
        notices.push(Notice::new(
            Level::Warning,
            TOPIC_LOAD,
            format!(
                "Die Systemlast liegt seit {SUSTAIN} Minuten über {:.2} pro Kern \
                 (zuletzt {:.2} bei {} Kernen).",
                f64::from(thresholds.load_per_core_hundredths) / 100.0,
                f64::from(last) / 100.0,
                cores.unwrap_or(1).max(1)
            ),
        ));
    }

    notices
}

/// Topics whose condition is over: below the threshold *and* below the
/// hysteresis band, for [`SUSTAIN`] samples.
pub fn cleared_topics(
    samples: &[Sample],
    cores: Option<u32>,
    thresholds: &Thresholds,
) -> Vec<&'static str> {
    let mut cleared = Vec::new();
    let tail = tail(samples);
    if tail.len() < SUSTAIN {
        return cleared;
    }

    let cpu_limit = u64::from(
        thresholds
            .cpu_percent
            .saturating_sub(HYSTERESIS_PERCENT)
            .max(1),
    );
    let memory_limit = u64::from(
        thresholds
            .memory_percent
            .saturating_sub(HYSTERESIS_PERCENT)
            .max(1),
    );
    let load_limit = thresholds.load_limit(cores);
    // Ten percent below the limit, so a load alarm does not need a different
    // band than the percentage alarms.
    let load_clear = u64::from(load_limit.saturating_sub((load_limit / 10).max(1)));

    /// Unknown is not "over": a host that stopped reporting must not keep an
    /// alarm open forever.
    fn under(mut values: impl Iterator<Item = Option<u64>>, limit: u64) -> bool {
        values.all(|value| value.is_none_or(|value| value < limit))
    }

    if under(
        tail.iter().map(|sample| sample.cpu_percent.map(u64::from)),
        cpu_limit,
    ) {
        cleared.push(TOPIC_CPU);
    }
    if under(
        tail.iter()
            .map(|sample| sample.memory_percent().map(u64::from)),
        memory_limit,
    ) {
        cleared.push(TOPIC_MEMORY);
    }
    if under(
        tail.iter()
            .map(|sample| sample.load1_hundredths.map(u64::from)),
        load_clear,
    ) {
        cleared.push(TOPIC_LOAD);
    }

    cleared
}

/// The last [`SUSTAIN`] samples, or fewer when the history is shorter.
fn tail(samples: &[Sample]) -> &[Sample] {
    let start = samples.len().saturating_sub(SUSTAIN);
    &samples[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(at: i64) -> Sample {
        Sample {
            at,
            load1_hundredths: Some(50),
            cpu_percent: Some(10),
            memory_used: Some(4 * GIB),
            memory_total: Some(16 * GIB),
            disk_used: Some(20 * GIB),
            disk_total: Some(100 * GIB),
        }
    }

    fn busy(at: i64) -> Sample {
        Sample {
            at,
            load1_hundredths: Some(450),
            cpu_percent: Some(97),
            memory_used: Some(15 * GIB),
            memory_total: Some(16 * GIB),
            disk_used: Some(20 * GIB),
            disk_total: Some(100 * GIB),
        }
    }

    #[test]
    fn a_line_round_trips_through_the_parser() {
        let original = sample(1_700_000_000);
        assert_eq!(Sample::parse(&original.line()), Some(original));
    }

    #[test]
    fn unknown_values_are_a_dash() {
        let line = Sample {
            at: 42,
            ..Sample::default()
        }
        .line();
        assert_eq!(line, "42 - - - - - -");
        assert_eq!(
            Sample::parse(&line),
            Some(Sample {
                at: 42,
                ..Sample::default()
            })
        );
    }

    #[test]
    fn the_parser_rejects_damaged_lines() {
        assert_eq!(Sample::parse(""), None);
        assert_eq!(Sample::parse("   "), None);
        assert_eq!(Sample::parse("# at load cpu"), None);
        assert_eq!(Sample::parse("1 2 3"), None, "too few fields");
        assert_eq!(Sample::parse("1 2 3 4 5 6 7 8"), None, "too many fields");
        assert_eq!(Sample::parse("kein 2 3 4 5 6 7"), None);
        assert_eq!(Sample::parse("-1 2 3 4 5 6 7"), None, "negative time");
        // A malformed value is simply unknown, not a reason to drop the line.
        let parsed = Sample::parse("100 - kaputt 4 5 6 7").expect("line");
        assert_eq!(parsed.cpu_percent, None);
        assert_eq!(parsed.memory_used, Some(4));
    }

    #[test]
    fn percentages_never_divide_by_zero() {
        assert_eq!(percent(5, 10), Some(50));
        assert_eq!(percent(0, 10), Some(0));
        assert_eq!(percent(10, 10), Some(100));
        // More used than total (a rounding artefact of `/proc`) stays at 100.
        assert_eq!(percent(11, 10), Some(100));
        assert_eq!(percent(1, 0), None);
    }

    #[test]
    fn collect_reads_the_host_without_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let (entry, cpu_sample, cores) = collect(1_700_000_000, dir.path(), None);
        assert_eq!(entry.at, 1_700_000_000);
        // Disk usage exists on every Unix; CPU needs two readings.
        assert!(entry.disk_total.is_some());
        assert_eq!(entry.cpu_percent, None);
        assert_eq!(cpu_sample.is_some(), cores.is_some());
    }

    #[test]
    fn the_history_keeps_what_was_appended() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path());
        assert_eq!(history.path(), dir.path().join(FILE_NAME));

        // A missing file is an empty history, not an error.
        assert!(history.read_since(0).unwrap().is_empty());

        history.append(&sample(100)).unwrap();
        history.append(&sample(200)).unwrap();
        history.append(&busy(300)).unwrap();

        let all = history.read_since(0).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[2], busy(300));

        // A window drops what is older.
        let recent = history.read_since(200).unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].at, 200);
    }

    #[test]
    fn pruning_rewrites_the_file_and_reports_the_count() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path());
        history.append(&sample(100)).unwrap();
        history.append(&sample(200)).unwrap();
        history.append(&sample(300)).unwrap();

        assert_eq!(history.prune(250).unwrap(), 2);
        let left = history.read_since(0).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].at, 300);

        // Nothing to do: the file is not touched.
        assert_eq!(history.prune(0).unwrap(), 0);
        // And a missing file is not an error either.
        std::fs::remove_file(history.path()).unwrap();
        assert_eq!(history.prune(0).unwrap(), 0);
    }

    #[test]
    fn pruning_drops_damaged_lines_instead_of_failing() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path());
        std::fs::write(history.path(), "kaputt\n100 50 10 4 16 20 100\n").unwrap();

        // The damaged line counts as removed, the good one stays.
        assert_eq!(history.prune(i64::MIN).unwrap(), 1);
        assert_eq!(history.read_since(0).unwrap().len(), 1);
    }

    #[test]
    fn slices_never_get_finer_than_one_sample() {
        assert_eq!(bucket_secs(60), 60);
        assert_eq!(bucket_secs(3_600), 60);
        assert_eq!(bucket_secs(24 * 3_600), 240);
        assert_eq!(bucket_secs(7 * 24 * 3_600), 1_680);
    }

    #[test]
    fn samples_in_one_slice_are_averaged() {
        let since = 1_000;
        let until = since + MAX_POINTS as i64 * 600;
        let mut samples = Vec::new();
        for (offset, cpu) in [(0i64, 10u8), (1, 20), (2, 30)] {
            let mut entry = sample(since + offset);
            entry.cpu_percent = Some(cpu);
            samples.push(entry);
        }

        let buckets = buckets(&samples, since, until);
        assert_eq!(bucket_secs(until - since), 600);
        assert_eq!(buckets.len(), 1, "all three fall into the first slice");
        assert_eq!(buckets[0].cpu_percent, Some(20));
        // 4 of 16 GiB and 20 of 100 GiB are percentages, not bytes.
        assert_eq!(buckets[0].memory_percent, Some(25));
        assert_eq!(buckets[0].disk_percent, Some(20));
        assert_eq!(buckets[0].load1_hundredths, Some(50));
    }

    #[test]
    fn a_gap_stays_a_gap() {
        let since = 1_000;
        let until = since + 10 * 60;
        let samples = [sample(since), sample(since + 7 * 60)];

        let buckets = buckets(&samples, since, until);
        assert_eq!(
            buckets.len(),
            2,
            "no slice is invented for the minutes between"
        );
        assert_eq!(buckets[0].at, since);
        assert_eq!(buckets[1].at, since + 7 * 60);
    }

    #[test]
    fn a_window_without_samples_has_no_points() {
        assert!(buckets(&[], 0, 3_600).is_empty());
        assert!(buckets(&[sample(10)], 1_000, 2_000).is_empty());
    }

    #[test]
    fn thresholds_come_from_the_configuration_and_are_clamped() {
        let mut config = crate::Config::for_profile(crate::ProfileKind::Dev).unwrap();
        assert_eq!(Thresholds::from_config(&config), Thresholds::default());

        config.monitor_cpu_percent = 0;
        config.monitor_memory_percent = 0;
        config.monitor_load_per_core_hundredths = 0;
        let clamped = Thresholds::from_config(&config);
        assert_eq!(clamped.cpu_percent, 1);
        assert_eq!(clamped.memory_percent, 1);
        assert_eq!(clamped.load_per_core_hundredths, 1);
    }

    #[test]
    fn one_busy_minute_is_not_an_alarm() {
        let samples = [busy(100), sample(160), busy(220)];
        assert!(open_notices(&samples, Some(2), &Thresholds::default()).is_empty());
    }

    #[test]
    fn three_busy_minutes_open_every_alarm() {
        let samples = [sample(0), busy(60), busy(120), busy(180)];
        let notices = open_notices(&samples, Some(2), &Thresholds::default());

        let topics: Vec<&str> = notices.iter().map(|notice| notice.topic.as_str()).collect();
        assert_eq!(topics, vec![TOPIC_CPU, TOPIC_MEMORY, TOPIC_LOAD]);
        assert!(notices.iter().all(|notice| notice.level == Level::Warning));
        // The text carries the measured value, not just the limit.
        assert!(notices[0].text.contains("97 %"), "{}", notices[0].text);
        assert!(
            notices[1].text.contains("15 von 16 GiB"),
            "{}",
            notices[1].text
        );
        assert!(notices[2].text.contains("4.50"), "{}", notices[2].text);
        assert!(notices[2].text.contains("2 Kernen"), "{}", notices[2].text);
    }

    #[test]
    fn load_is_measured_per_core() {
        let samples = [busy(0), busy(60), busy(120)];
        let has_load = |cores| {
            open_notices(&samples, cores, &Thresholds::default())
                .iter()
                .any(|notice| notice.topic == TOPIC_LOAD)
        };
        // 4.50 load on an 8-core host is 0.56 per core: no load alarm.
        assert!(!has_load(Some(8)));
        // On two cores it is 2.25 per core, and without a core count the report
        // falls back to a single core.
        assert!(has_load(Some(2)));
        assert!(has_load(None));
    }

    #[test]
    fn an_unknown_value_never_opens_an_alarm() {
        let mut unknown = busy(0);
        unknown.cpu_percent = None;
        unknown.memory_used = None;
        unknown.memory_total = None;
        unknown.load1_hundredths = None;
        let samples = [unknown, unknown, unknown];
        assert!(open_notices(&samples, Some(1), &Thresholds::default()).is_empty());
    }

    #[test]
    fn clearing_needs_the_hysteresis_band() {
        let thresholds = Thresholds::default();

        // At exactly the threshold the alarm stays open.
        let mut at_limit = sample(0);
        at_limit.cpu_percent = Some(thresholds.cpu_percent);
        let samples = [at_limit, at_limit, at_limit];
        assert!(
            !cleared_topics(&samples, None, &thresholds).contains(&TOPIC_CPU),
            "clearing at the limit would flap"
        );

        // Just inside the band: still open.
        let mut inside = sample(0);
        inside.cpu_percent = Some(thresholds.cpu_percent - HYSTERESIS_PERCENT);
        let samples = [inside, inside, inside];
        assert!(!cleared_topics(&samples, None, &thresholds).contains(&TOPIC_CPU));

        // Below the band for three samples: cleared.
        let mut quiet = sample(0);
        quiet.cpu_percent = Some(10);
        let samples = [quiet, quiet, quiet];
        let cleared = cleared_topics(&samples, None, &thresholds);
        assert!(cleared.contains(&TOPIC_CPU));
        assert!(cleared.contains(&TOPIC_MEMORY));
        assert!(cleared.contains(&TOPIC_LOAD));
    }

    #[test]
    fn a_short_history_neither_opens_nor_clears() {
        let samples = [busy(0), busy(60)];
        assert!(open_notices(&samples, Some(2), &Thresholds::default()).is_empty());
        assert!(cleared_topics(&samples, Some(2), &Thresholds::default()).is_empty());
    }
}
