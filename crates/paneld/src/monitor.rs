//! The minute-by-minute host history behind `Request::MetricsHistory`.
//!
//! `sysinfo` answers "now"; this module is what turns that into a series: one
//! sample per minute into `<root>/metrics.log`, pruned to thirty days, and the
//! aggregated report the monitoring page draws.
//!
//! The sampler also feeds the notifier: a condition that holds for three
//! consecutive samples becomes a topic in [`DaemonState::events`], which the
//! ten-minute alert scan then sends exactly once — loud when it appears, loud
//! when it clears, silent in between. No second delivery path, no second state
//! file.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use panel_ipc::{
    MetricsBucket, MetricsPoint, MetricsReport, MetricsThresholds, Response, RpcError,
    RECENT_POINTS,
};
use panel_system::monitor::{self, History, Sample, Thresholds};
use panel_system::CpuSample;

use crate::DaemonState;

/// Delay before the first sample: the socket must answer before anything else
/// happens, and `/proc` is cheap but the CPU delta needs a second reading.
const FIRST_SAMPLE_DELAY: Duration = Duration::from_secs(5);

/// Prune every sixty samples, i.e. once an hour. A rewrite of at most two
/// megabytes is not something to do every minute.
const PRUNE_EVERY: u32 = 60;

/// Narrowest and widest window the page can ask for: an hour is the smallest
/// useful graph, the retention window the largest.
pub const MIN_HOURS: u32 = 1;
pub const MAX_HOURS: u32 = monitor::RETENTION_DAYS * 24;

/// Start the sampler. Unlike [`crate::alerts`] this runs whether or not a
/// notification channel is configured: the history is the page's data, not a
/// message.
pub fn spawn(state: Arc<DaemonState>) {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_SAMPLE_DELAY).await;

        let mut previous: Option<CpuSample> = None;
        let mut rounds: u32 = 0;

        loop {
            let inner = Arc::clone(&state);
            match tokio::task::spawn_blocking(move || sample_once(&inner, previous)).await {
                Ok(Ok(next)) => previous = next,
                // A failed write must not throw the CPU delta away silently: the
                // next reading simply starts a new interval.
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "cannot record the host metrics");
                    previous = None;
                }
                Err(err) => tracing::error!(error = %err, "metrics task panicked"),
            }

            rounds = rounds.wrapping_add(1);
            if rounds.is_multiple_of(PRUNE_EVERY) {
                if let Err(err) = state.metrics.prune(retention_cutoff(unix_now())) {
                    tracing::warn!(error = %err, "cannot prune the metrics history");
                }
            }

            tokio::time::sleep(Duration::from_secs(monitor::SAMPLE_INTERVAL_SECS)).await;
        }
    });
}

/// Everything older than this is dropped.
fn retention_cutoff(now: i64) -> i64 {
    now - i64::from(monitor::RETENTION_DAYS) * 24 * 3_600
}

/// One round: read, append, decide about alarms. Returns the CPU reading for
/// the next round.
fn sample_once(
    state: &DaemonState,
    previous: Option<CpuSample>,
) -> panel_system::Result<Option<CpuSample>> {
    let now = unix_now();
    let (sample, cpu_sample, cores) = monitor::collect(now, &state.layout.root, previous);

    state
        .metrics
        .append(&sample)
        .map_err(|err| panel_system::SystemError::io(state.metrics.path().to_path_buf(), err))?;

    if let Some(cores) = cores {
        *state
            .metrics_cores
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(cores);
    }

    let thresholds = Thresholds::from_config(&state.config);
    // The tail of the history, not just this sample: "three minutes in a row"
    // has to survive a daemon restart in the middle.
    let recent = state
        .metrics
        .read_since(now - monitor::SUSTAIN as i64 * 60)
        .unwrap_or_default();

    for notice in monitor::open_notices(&recent, cores, &thresholds) {
        crate::alerts::record_event(state, notice);
    }
    for topic in monitor::cleared_topics(&recent, cores, &thresholds) {
        crate::alerts::clear_event(state, topic);
    }

    Ok(cpu_sample)
}

/// Answer `Request::MetricsHistory`.
pub fn report(state: &DaemonState, hours: u32) -> Response {
    let cores = *state
        .metrics_cores
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    match build_report(
        &state.metrics,
        Thresholds::from_config(&state.config),
        cores,
        open_topics(state),
        hours,
        unix_now(),
    ) {
        Ok(report) => Response::Metrics(report),
        Err(err) => Response::Error(RpcError::internal(format!("Messreihe nicht lesbar: {err}"))),
    }
}

/// Alarm topics of the metrics that are currently open.
///
/// Read from [`DaemonState::events`] — the sampler put them there — so the page
/// shows the same state the notifier will send, without a second bookkeeping.
fn open_topics(state: &DaemonState) -> Vec<String> {
    let events = state
        .events
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut topics: Vec<String> = events
        .keys()
        .filter(|topic| {
            matches!(
                topic.as_str(),
                monitor::TOPIC_CPU | monitor::TOPIC_MEMORY | monitor::TOPIC_LOAD
            )
        })
        .cloned()
        .collect();
    topics.sort();
    topics
}

/// Build the report from a history file. Split from [`report`] so the
/// aggregation is testable without a daemon.
pub fn build_report(
    history: &History,
    thresholds: Thresholds,
    cores: Option<u32>,
    active: Vec<String>,
    hours: u32,
    now: i64,
) -> std::io::Result<MetricsReport> {
    let hours = hours.clamp(MIN_HOURS, MAX_HOURS);
    let since = now - i64::from(hours) * 3_600;
    let samples = history.read_since(since)?;

    let buckets: Vec<MetricsBucket> = monitor::buckets(&samples, since, now)
        .into_iter()
        .map(|bucket| MetricsBucket {
            at: bucket.at,
            cpu_percent: bucket.cpu_percent,
            load1_hundredths: bucket.load1_hundredths,
            memory_percent: bucket.memory_percent,
            disk_percent: bucket.disk_percent,
        })
        .collect();

    // Newest first: the table reads top-down like a log.
    let recent: Vec<MetricsPoint> = samples
        .iter()
        .rev()
        .take(RECENT_POINTS)
        .map(point)
        .collect();

    Ok(MetricsReport {
        now,
        hours,
        retention_days: monitor::RETENTION_DAYS,
        bucket_secs: monitor::bucket_secs((now - since).max(1)),
        samples: samples.len() as u32,
        buckets,
        latest: samples.last().map(point),
        recent,
        cores,
        thresholds: MetricsThresholds {
            cpu_percent: thresholds.cpu_percent,
            memory_percent: thresholds.memory_percent,
            load_per_core_hundredths: thresholds.load_per_core_hundredths,
        },
        active,
    })
}

fn point(sample: &Sample) -> MetricsPoint {
    MetricsPoint {
        at: sample.at,
        cpu_percent: sample.cpu_percent,
        load1_hundredths: sample.load1_hundredths,
        memory_percent: sample.memory_percent(),
        memory_used: sample.memory_used,
        memory_total: sample.memory_total,
        disk_percent: sample.disk_percent(),
        disk_used: sample.disk_used,
        disk_total: sample.disk_total,
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;
    const NOW: i64 = 1_796_150_400;

    fn sample(at: i64) -> Sample {
        Sample {
            at,
            load1_hundredths: Some(52),
            cpu_percent: Some(12),
            memory_used: Some(4 * GIB),
            memory_total: Some(16 * GIB),
            disk_used: Some(20 * GIB),
            disk_total: Some(100 * GIB),
        }
    }

    fn history(samples: &[Sample]) -> (tempfile::TempDir, History) {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path());
        for sample in samples {
            history.append(sample).unwrap();
        }
        (dir, history)
    }

    #[test]
    fn an_empty_history_is_an_empty_report() {
        let (_dir, history) = history(&[]);
        let report = build_report(
            &history,
            Thresholds::default(),
            Some(4),
            Vec::new(),
            24,
            NOW,
        )
        .unwrap();

        assert_eq!(report.samples, 0);
        assert!(report.buckets.is_empty());
        assert!(report.recent.is_empty());
        assert_eq!(report.latest, None);
        assert_eq!(report.hours, 24);
        assert_eq!(report.retention_days, monitor::RETENTION_DAYS);
        assert_eq!(report.cores, Some(4));
    }

    #[test]
    fn the_report_carries_points_buckets_and_the_newest_sample() {
        let (_dir, history) = history(&[sample(NOW - 120), sample(NOW - 60), sample(NOW)]);
        let report = build_report(
            &history,
            Thresholds::default(),
            Some(2),
            vec!["cpu-high".to_string()],
            1,
            NOW,
        )
        .unwrap();

        assert_eq!(report.samples, 3);
        // One minute per bucket for an hour window.
        assert_eq!(report.bucket_secs, 60);
        assert_eq!(report.buckets.len(), 3);
        assert_eq!(report.buckets[2].cpu_percent, Some(12));

        // Newest first, so the table reads like a log.
        assert_eq!(report.recent.len(), 3);
        assert_eq!(report.recent[0].at, NOW);
        assert_eq!(report.recent[2].at, NOW - 120);

        let latest = report.latest.expect("latest");
        assert_eq!(latest.at, NOW);
        assert_eq!(latest.memory_percent, Some(25));
        assert_eq!(latest.disk_percent, Some(20));
        assert_eq!(latest.memory_used, Some(4 * GIB));

        assert_eq!(report.active, vec!["cpu-high".to_string()]);
        assert_eq!(report.thresholds, MetricsThresholds::default());
    }

    #[test]
    fn samples_older_than_the_window_stay_out() {
        let (_dir, history) = history(&[sample(NOW - 5 * 3_600), sample(NOW - 60), sample(NOW)]);
        let report =
            build_report(&history, Thresholds::default(), None, Vec::new(), 1, NOW).unwrap();
        assert_eq!(
            report.samples, 2,
            "the five hour old sample is outside the hour window"
        );
    }

    #[test]
    fn the_window_is_clamped_to_what_the_history_holds() {
        let (_dir, history) = history(&[]);
        let too_small =
            build_report(&history, Thresholds::default(), None, Vec::new(), 0, NOW).unwrap();
        assert_eq!(too_small.hours, MIN_HOURS);

        let too_large = build_report(
            &history,
            Thresholds::default(),
            None,
            Vec::new(),
            99_999,
            NOW,
        )
        .unwrap();
        assert_eq!(too_large.hours, MAX_HOURS);
    }

    #[test]
    fn a_broken_history_is_an_error_not_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file should be: reading fails.
        let history = History::with_path(dir.path().to_path_buf());
        assert!(build_report(&history, Thresholds::default(), None, Vec::new(), 24, NOW).is_err());
    }

    #[test]
    fn retention_drops_everything_older_than_thirty_days() {
        let cutoff = retention_cutoff(NOW);
        assert_eq!(cutoff, NOW - 30 * 24 * 3_600);
    }
}
