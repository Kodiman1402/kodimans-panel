//! The sampler behind `Request::SiteStatsHistory`.
//!
//! Once per [`stathistory::INTERVAL_SECS`] the daemon recounts the last few
//! days of every site's access log and merges the result into
//! `<root>/stats/<slug>.log`. The merge is idempotent — see
//! [`panel_system::stathistory`] — so a missed round, a restart or a manual
//! request needs no bookkeeping.
//!
//! Two deliberate limits:
//!
//! * **Counts only.** The visitor column is the number
//!   [`panel_system::sitestats`] computed from day-salted hashes; no address and
//!   no hash is written. The history is therefore publishable data.
//! * **Bounded.** [`stathistory::WINDOW_DAYS`] days are recounted (the sampler
//!   reads at most the same 8 MiB window the statistics page uses) and only
//!   [`stathistory::RETENTION_DAYS`] days are kept.

use std::sync::Arc;
use std::time::Duration;

use panel_core::Slug;
use panel_ipc::{
    Response, RpcError, SiteHistoryDay, SiteStatsHistoryReport, MAX_SITE_HISTORY_DAYS,
};
use panel_system::sitestats::{self, Day};
use panel_system::stathistory::{self, DayRecord, History};
use panel_system::{Layout, SystemError};

use crate::DaemonState;

/// Delay before the first round: the socket must answer, and the log of a site
/// created seconds ago is not interesting yet.
const FIRST_ROUND_DELAY: Duration = Duration::from_secs(120);

/// What one round did, for the log line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Round {
    /// Sites that were counted.
    pub sites: usize,
    /// Sites whose file changed.
    pub updated: usize,
    /// Sites that could not be counted (unreadable log, unreadable file).
    pub failed: usize,
}

/// Start the sampler.
pub fn spawn(state: Arc<DaemonState>) {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_ROUND_DELAY).await;

        loop {
            let inner = Arc::clone(&state);
            match tokio::task::spawn_blocking(move || round(&inner.layout)).await {
                Ok(result) => {
                    if result.failed > 0 {
                        tracing::warn!(
                            sites = result.sites,
                            updated = result.updated,
                            failed = result.failed,
                            "the statistics history round was incomplete"
                        );
                    }
                }
                Err(err) => tracing::error!(error = %err, "statistics history task panicked"),
            }

            tokio::time::sleep(Duration::from_secs(stathistory::INTERVAL_SECS)).await;
        }
    });
}

/// Count every site and merge the result into its history.
pub fn round(layout: &Layout) -> Round {
    let mut round = Round::default();

    for slug in crate::uptime::slugs(layout) {
        round.sites += 1;
        let fresh = match collect(layout, &slug) {
            Ok(fresh) => fresh,
            Err(err) => {
                round.failed += 1;
                tracing::warn!(site = slug.as_str(), error = %err, "cannot count a site's log");
                continue;
            }
        };

        let history = History::new(layout.stats_log(&slug));
        match history.merge(&fresh, stathistory::RETENTION_DAYS) {
            Ok(true) => round.updated += 1,
            Ok(false) => {}
            Err(err) => {
                round.failed += 1;
                tracing::warn!(
                    site = slug.as_str(),
                    path = %history.path().display(),
                    error = %err,
                    "cannot write a site's statistics history"
                );
            }
        }
    }

    round
}

/// The days of one site as a history record.
///
/// The same numbers the statistics page shows for the same window: one parse of
/// the access log, one visitor map, one crawler count per day. A site without
/// an access log yields an empty list — there is nothing to store yet.
pub fn collect(layout: &Layout, slug: &Slug) -> panel_system::Result<Vec<DayRecord>> {
    let stats = sitestats::count_days_for(
        &layout.access_log(slug),
        stathistory::WINDOW_DAYS,
        slug.as_str(),
    )?;

    let visitors: std::collections::BTreeMap<sitestats::Day, u64> = stats
        .unique_visitors
        .iter()
        .map(|entry| (entry.day, entry.visitors))
        .collect();

    Ok(stats
        .days
        .iter()
        .map(|day| DayRecord {
            day: day.day,
            requests: day.requests,
            bytes: day.bytes,
            client_errors: day.client_errors,
            server_errors: day.server_errors,
            visitors: visitors.get(&day.day).copied().unwrap_or(0),
            crawler_hits: day.crawlers,
        })
        .collect())
}

/// Answer `Request::SiteStatsHistory`.
pub fn report(layout: &Layout, raw_slug: &str, days: u32) -> Response {
    report_at(layout, raw_slug, days, today())
}

/// The calendar day the panel counts in: UTC, like the stored history.
///
/// The history keeps the day *as written in the log*; the month a quota is
/// measured in is the one the daemon is in. Both are plain dates, so a host
/// with a local time zone a few hours ahead reports the new month a few hours
/// early — honest and identical for every site on the host.
fn today() -> Day {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default();
    Day::from_epoch_day(secs / 86_400)
}

/// [`report`] with an explicit "today", so the month sums are testable.
pub fn report_at(layout: &Layout, raw_slug: &str, days: u32, today: Day) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    let days = days.clamp(1, MAX_SITE_HISTORY_DAYS);
    let path = layout.stats_log(&slug);
    let missing = !path.exists();
    let history = History::new(path.clone());
    let quota = stathistory::read_quota(&layout.quota_file(&slug));

    match history.read() {
        Ok(records) => {
            let stored_days = records.len();
            let month = stathistory::month(&records, today);
            Response::SiteStatsHistory(SiteStatsHistoryReport {
                slug: slug.to_string(),
                path: path.display().to_string(),
                window_days: days,
                retention_days: u32::try_from(stathistory::RETENTION_DAYS).unwrap_or(90),
                interval_secs: stathistory::INTERVAL_SECS,
                days: stathistory::window(&records, days)
                    .into_iter()
                    .map(|record| SiteHistoryDay {
                        day: record.day.label(),
                        requests: record.requests,
                        bytes: record.bytes,
                        client_errors: record.client_errors,
                        server_errors: record.server_errors,
                        visitors: record.visitors,
                        crawler_hits: record.crawler_hits,
                    })
                    .collect(),
                stored_days,
                missing,
                month_bytes: month.bytes,
                month: month.label(),
                month_days: month.days,
                quota_bytes: quota,
            })
        }
        Err(err) => {
            let error = SystemError::io(path, err);
            Response::Error(RpcError::new(crate::error_code(&error), error.to_string()))
        }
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

    /// A site with a `releases/` child (so it counts as a site) and an access log.
    fn site(layout: &Layout, slug: &str, log: &str) {
        let slug = Slug::parse(slug).unwrap();
        std::fs::create_dir_all(layout.releases(&slug)).unwrap();
        std::fs::write(layout.access_log(&slug), log).unwrap();
    }

    fn access_line(ip: &str, stamp: &str, path: &str, status: u16, agent: &str) -> String {
        format!("{ip} - - [{stamp}] \"GET {path} HTTP/1.1\" {status} 100 \"-\" \"{agent}\"\n")
    }

    #[test]
    fn a_round_stores_one_row_per_day_and_is_idempotent() {
        let (_dir, layout) = layout();
        site(
            &layout,
            "demo",
            &[
                access_line(
                    "203.0.113.7",
                    "01/Dec/2026:10:00:00 +0000",
                    "/",
                    200,
                    "curl/8",
                ),
                access_line(
                    "203.0.113.7",
                    "01/Dec/2026:10:00:01 +0000",
                    "/a",
                    404,
                    "Mozilla/5.0 (compatible; Googlebot/2.1)",
                ),
                access_line(
                    "198.51.100.9",
                    "02/Dec/2026:09:00:00 +0000",
                    "/b",
                    500,
                    "curl/8",
                ),
            ]
            .concat(),
        );

        let first = round(&layout);
        assert_eq!(
            first,
            Round {
                sites: 1,
                updated: 1,
                failed: 0
            }
        );

        let history = History::new(layout.stats_log(&Slug::parse("demo").unwrap()));
        let stored = history.read().unwrap();
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].day.label(), "2026-12-01");
        assert_eq!(stored[0].requests, 2);
        // Same address twice on one day: one visitor. The salt is the slug.
        assert_eq!(stored[0].visitors, 1);
        assert_eq!(stored[0].client_errors, 1);
        assert_eq!(stored[0].crawler_hits, 1);
        assert_eq!(stored[0].crawler_share(), 50);
        assert_eq!(stored[1].day.label(), "2026-12-02");
        assert_eq!(stored[1].server_errors, 1);

        // A second round with the same log changes nothing.
        let second = round(&layout);
        assert_eq!(
            second,
            Round {
                sites: 1,
                updated: 0,
                failed: 0
            }
        );
    }

    #[test]
    fn a_site_without_an_access_log_stores_nothing_but_does_not_fail() {
        let (_dir, layout) = layout();
        let slug = Slug::parse("frisch").unwrap();
        std::fs::create_dir_all(layout.releases(&slug)).unwrap();

        let result = round(&layout);
        assert_eq!(result.failed, 0);
        assert_eq!(result.updated, 0);
        assert!(!layout.stats_log(&slug).exists());
    }

    #[test]
    fn the_report_answers_with_the_window_and_the_file_path() {
        let (_dir, layout) = layout();
        site(
            &layout,
            "demo",
            &[
                access_line(
                    "203.0.113.7",
                    "28/Nov/2026:10:00:00 +0000",
                    "/alt",
                    200,
                    "curl/8",
                ),
                access_line(
                    "203.0.113.7",
                    "01/Dec/2026:10:00:00 +0000",
                    "/neu",
                    200,
                    "curl/8",
                ),
            ]
            .concat(),
        );
        round(&layout);

        let Response::SiteStatsHistory(found) = report(&layout, "demo", 1) else {
            panic!("expected a history report");
        };
        assert_eq!(found.slug, "demo");
        assert_eq!(found.window_days, 1);
        assert_eq!(found.days.len(), 1, "only the newest day");
        assert_eq!(found.days[0].day, "2026-12-01");
        assert_eq!(found.days[0].requests, 1);
        assert_eq!(found.stored_days, 2);
        assert!(!found.missing);
        assert!(found.path.ends_with("stats/demo.log"), "{}", found.path);
        assert_eq!(found.retention_days, 90);
        assert_eq!(found.interval_secs, stathistory::INTERVAL_SECS);

        // The widest window is clamped, not honoured.
        let Response::SiteStatsHistory(wide) = report(&layout, "demo", 99_999) else {
            panic!("expected a history report");
        };
        assert_eq!(wide.window_days, MAX_SITE_HISTORY_DAYS);
        assert_eq!(wide.days.len(), 2);
    }

    #[test]
    fn the_report_carries_the_month_of_the_asked_day_and_the_allowance() {
        let (_dir, layout) = layout();
        site(
            &layout,
            "demo",
            &[
                access_line(
                    "203.0.113.7",
                    "30/Nov/2026:23:00:00 +0000",
                    "/alt",
                    200,
                    "curl/8",
                ),
                access_line(
                    "203.0.113.7",
                    "01/Dec/2026:10:00:00 +0000",
                    "/neu",
                    200,
                    "curl/8",
                ),
            ]
            .concat(),
        );
        round(&layout);

        let slug = Slug::parse("demo").unwrap();
        panel_system::stathistory::write_quota(&layout.quota_file(&slug), Some(10_000_000))
            .unwrap();

        let today = Day::parse_iso("2026-12-05").unwrap();
        let Response::SiteStatsHistory(found) = report_at(&layout, "demo", 2, today) else {
            panic!("expected a history report");
        };
        assert_eq!(found.month, "2026-12", "the asked day, not the newest one");
        assert_eq!(found.month_days, 1, "only the 1st of December is stored");
        assert_eq!(found.month_bytes, found.days[1].bytes);
        assert_eq!(found.days.len(), 2, "the window still shows November");
        assert_eq!(found.quota_bytes, Some(10_000_000));

        // November is a different month with a different sum.
        let november = Day::parse_iso("2026-11-30").unwrap();
        let Response::SiteStatsHistory(found) = report_at(&layout, "demo", 2, november) else {
            panic!("expected a history report");
        };
        assert_eq!(found.month, "2026-11");
        assert_eq!(found.month_days, 1);
        assert_eq!(found.month_bytes, found.days[0].bytes);

        // Without a quota file the answer is "unlimited", not 0.
        let Response::SiteStatsHistory(found) =
            report_at(&layout, "frisch", 30, Day::parse_iso("2026-12-05").unwrap())
        else {
            panic!("expected a history report");
        };
        assert_eq!(found.quota_bytes, None);
        assert_eq!(found.month_days, 0);
        assert_eq!(found.month_bytes, 0);
    }

    #[test]
    fn a_site_without_a_history_answers_empty_instead_of_failing() {
        let (_dir, layout) = layout();

        let Response::SiteStatsHistory(empty) = report(&layout, "frisch", 30) else {
            panic!("expected a history report");
        };
        assert!(empty.missing);
        assert!(empty.days.is_empty());
        assert_eq!(empty.stored_days, 0);
    }

    #[test]
    fn an_invalid_slug_is_rejected_before_building_a_path() {
        let (_dir, layout) = layout();

        let Response::Error(error) = report(&layout, "../etc/passwd", 30) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation", "{error:?}");
    }
}
