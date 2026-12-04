//! The background scan that feeds the notifier.
//!
//! `panel-web` computes the same warnings for the dashboard (`routes/status.rs`),
//! but only when someone opens the page. This module runs in `paneld`, whether
//! or not anyone looks, and answers one question per condition: is this still
//! true?
//!
//! Each check is a small pure function over a report the daemon already knows
//! how to build, so the thresholds are tested without a host, a disk or a
//! certificate.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use panel_core::Slug;
use panel_ipc::{BackupListReport, CertificateListReport, FirewallReport, Response, UptimeState};
use panel_system::notify::{Level, Notice, Plan};
use panel_system::ProfileKind;

use crate::uptime;
use crate::DaemonState;

/// How often the scan runs. Ten minutes finds a failed backup the same evening
/// and stays invisible otherwise.
pub const ALERT_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// How often the releases are hashed and compared with their manifests.
///
/// Hashing is the most expensive check here (up to 20 000 files and 512 MiB per
/// site), so it runs far less often than the ten-minute scan. A change that
/// matters — a new file, an edited page — is still noticed the same day.
pub const INTEGRITY_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// Delay before the first integrity pass: a deploy right after a restart must
/// not be hashed twice in the first minute.
const INTEGRITY_FIRST_DELAY: Duration = Duration::from_secs(5 * 60);

/// Delay before the first scan: the daemon must answer IPC requests first, and
/// `ufw status` on a cold host can take a second.
const FIRST_SCAN_DELAY: Duration = Duration::from_secs(60);

/// Free space below this is a warning; below [`DISK_CRITICAL_PERCENT`] nginx
/// cannot write logs and MariaDB refuses writes.
const DISK_WARNING_PERCENT: u64 = 15;
const DISK_CRITICAL_PERCENT: u64 = 5;

/// The nightly timer writes the backup; two missed nights are a problem.
const BACKUP_STALE_SECS: i64 = 48 * 60 * 60;

/// Match the dashboard and the ACME renewal window: 14 days leave two renewal
/// attempts before the certificate expires.
const CERT_WARNING_DAYS: i64 = 14;

/// One gibibyte, so the disk message talks in units an operator recognizes.
const GIB: u64 = 1024 * 1024 * 1024;

/// Start the scan loop. Does nothing when no channel is configured: a scan
/// that cannot tell anyone is just noise in the journal.
pub fn spawn(state: Arc<DaemonState>) {
    let enabled = state
        .notifier
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_some();
    if !enabled {
        return;
    }

    let integrity_state = Arc::clone(&state);

    tokio::spawn(async move {
        tokio::time::sleep(FIRST_SCAN_DELAY).await;

        loop {
            let state = Arc::clone(&state);
            match tokio::task::spawn_blocking(move || scan_once(&state)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(count)) => tracing::info!(count, "notifications delivered"),
                Ok(Err(err)) => tracing::warn!(error = %err, "notification scan failed"),
                Err(err) => tracing::error!(error = %err, "notification task panicked"),
            }
            tokio::time::sleep(ALERT_INTERVAL).await;
        }
    });

    // The releases are hashed in their own loop: see `INTEGRITY_INTERVAL`.
    tokio::spawn(async move {
        tokio::time::sleep(INTEGRITY_FIRST_DELAY).await;

        loop {
            let state = Arc::clone(&integrity_state);
            match tokio::task::spawn_blocking(move || integrity_pass(&state)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(count)) => tracing::info!(count, "releases deviate from their manifests"),
                Ok(Err(err)) => tracing::warn!(error = %err, "integrity scan failed"),
                Err(err) => tracing::error!(error = %err, "integrity task panicked"),
            }
            tokio::time::sleep(INTEGRITY_INTERVAL).await;
        }
    });
}

/// One scan: collect, diff against the state file, send, remember what was
/// sent. Returns the number of channels that accepted a message.
///
/// The notifier lock is held only for bookkeeping and for one `send` at a time;
/// a `curl` that waits ten seconds must not block `NotifyStatus`.
fn scan_once(state: &DaemonState) -> panel_system::Result<usize> {
    let notices = notices(state);
    let plan = {
        let notifier = state
            .notifier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match notifier.as_ref() {
            Some(notifier) => notifier.plan(&notices),
            None => return Ok(0),
        }
    };

    let mut delivered = 0;
    let mut failures = Vec::new();
    // Only what was actually accepted may be remembered; a failed topic has to
    // be offered again on the next scan.
    let mut committed = Plan::default();

    for notice in &plan.opened {
        match send(state, notice, false) {
            Ok(report) => {
                delivered += report.delivered;
                failures.extend(report.failures);
                committed.opened.push(notice.clone());
            }
            Err(err) => failures.push(format!("{}: {err}", notice.topic)),
        }
    }
    for notice in &plan.cleared {
        match send(state, notice, true) {
            Ok(report) => {
                delivered += report.delivered;
                failures.extend(report.failures);
                committed.cleared.push(notice.clone());
            }
            Err(err) => failures.push(format!("{}: {err}", notice.topic)),
        }
    }

    if let Some(notifier) = state
        .notifier
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_mut()
    {
        notifier.commit(&committed)?;
    }

    for failure in &failures {
        tracing::warn!(error = %failure, "notification delivery failed");
    }
    *state
        .notify_error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
        (!failures.is_empty()).then(|| failures.join("; "));

    Ok(delivered)
}

fn send(
    state: &DaemonState,
    notice: &Notice,
    resolved: bool,
) -> panel_system::Result<panel_system::notify::SendReport> {
    let notifier = state
        .notifier
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match notifier.as_ref() {
        Some(notifier) => notifier.send(notice, resolved),
        None => Ok(panel_system::notify::SendReport {
            delivered: 0,
            failures: Vec::new(),
        }),
    }
}

/// Everything that is currently wrong, as far as the daemon can tell.
fn notices(state: &DaemonState) -> Vec<Notice> {
    let mut notices = Vec::new();

    let (stats, _) = panel_system::sysinfo::read(&state.layout.root, None);
    notices.extend(disk_notice(&stats));

    if let Response::Backups(report) = crate::backups::list() {
        notices.extend(backup_notice(&report, unix_now()));
    }
    if let Response::Certificates(report) =
        crate::certificates::list(&state.layout, crate::acme_now(state).as_deref())
    {
        notices.extend(certificate_notices(&report));
    }
    if let Response::Firewall(report) = crate::firewall::status(
        state.firewall.as_ref(),
        state.ufw_files.as_ref(),
        &state.ufw_paths,
        state.config.ssh_port,
    ) {
        notices.extend(firewall_notice(&report));
    }

    if state.config.profile == ProfileKind::Production && !state.layout.nginx_conf().exists() {
        notices.push(Notice::new(
            Level::Critical,
            "nginx-missing",
            format!(
                "`{}` fehlt: nginx ist nicht installiert oder die Hauptkonfiguration \
                 wurde verschoben.",
                state.layout.nginx_conf().display()
            ),
        ));
    }

    // Conditions that cannot be recomputed from a file: a failed ACME order or
    // a failed reload is remembered until the next successful attempt.
    let events = state
        .events
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    notices.extend(events.values().cloned());
    drop(events);

    // The probe cache: a site that stopped answering and a unit in `failed`.
    // Read, never triggered here — the sampler in [`crate::uptime`] owns both.
    let health = state
        .health
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    notices.extend(health_notices(&health, unix_now()));

    notices
}

/// Sites that stopped answering and units in `failed`.
///
/// One topic per site (`site-down:<slug>`) and per unit
/// (`unit-failed:<unit>`), so a recovery clears exactly one message while every
/// other condition keeps its own state. Pure over the cache — the probe itself
/// runs once a minute, this only reads the verdict.
fn health_notices(health: &uptime::Health, now: i64) -> Vec<Notice> {
    let mut notices = Vec::new();

    for site in &health.sites {
        if site.state() != UptimeState::Down {
            continue;
        }
        let seen = match site.last_ok {
            Some(at) => format!("letzte Antwort vor {} Minuten", now.saturating_sub(at) / 60),
            None => "noch nie geantwortet".to_string(),
        };
        notices.push(Notice::new(
            Level::Critical,
            format!("site-down:{}", site.slug),
            format!(
                "`{}` ({}) antwortet seit {} Messungen in Folge nicht — {seen}.",
                site.slug, site.domain, site.failures
            ),
        ));
    }

    for unit in health.units.iter().filter(|unit| unit.failed) {
        // The panel's own units and the database break the sites; a failed
        // `docker` or `fail2ban` is worth knowing but not an outage.
        let level = if unit.critical {
            Level::Critical
        } else {
            Level::Warning
        };
        notices.push(Notice::new(
            level,
            format!("unit-failed:{}", unit.unit),
            format!(
                "`{}` ({}) ist im Zustand `failed`. `systemctl status {}` nennt den Grund.",
                unit.unit, unit.description, unit.unit
            ),
        ));
    }

    notices
}

/// Remember a condition the scan cannot see by itself (failed renewal, failed
/// reload) until [`clear_event`] removes it.
pub(crate) fn record_event(state: &DaemonState, notice: Notice) {
    state
        .events
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(notice.topic.clone(), notice);
}

/// The condition is gone; the next scan sends the "erledigt" message.
pub(crate) fn clear_event(state: &DaemonState, topic: &str) {
    state
        .events
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(topic);
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default()
}

/// Free space on the filesystem of the panel root.
fn disk_notice(stats: &panel_system::Stats) -> Option<Notice> {
    let total = stats.disk_total?;
    let available = stats.disk_available?;
    if total == 0 {
        return None;
    }

    // Integer percent: the message is about "under 15", not about a float.
    let percent = available.saturating_mul(100) / total;
    let text = format!(
        "Nur {} GiB von {} GiB sind frei ({} %).",
        available / GIB,
        total / GIB,
        percent
    );

    if percent < DISK_CRITICAL_PERCENT {
        Some(Notice::new(Level::Critical, "disk", text))
    } else if percent < DISK_WARNING_PERCENT {
        Some(Notice::new(Level::Warning, "disk", text))
    } else {
        None
    }
}

/// Age of the newest backup in the backup directory.
fn backup_notice(report: &BackupListReport, now: i64) -> Option<Notice> {
    if report.missing {
        // No backup directory at all is a setup state (a sandbox, a fresh
        // checkout), not a failure: the package creates it on install.
        return None;
    }

    match report.entries.iter().map(|entry| entry.modified).max() {
        None => Some(Notice::new(
            Level::Warning,
            "backup-missing",
            format!(
                "Im Backup-Verzeichnis `{}` liegt kein Archiv. Läuft \
                 panel-backup.timer?",
                report.dir
            ),
        )),
        Some(modified) if now.saturating_sub(modified) > BACKUP_STALE_SECS => {
            let hours = now.saturating_sub(modified) / 3600;
            Some(Notice::new(
                Level::Warning,
                "backup-stale",
                format!(
                    "Das jüngste Backup in `{}` ist {hours} Stunden alt \
                     (Grenze: {} Stunden).",
                    report.dir,
                    BACKUP_STALE_SECS / 3600
                ),
            ))
        }
        Some(_) => None,
    }
}

/// Certificates that expire within the renewal window or already have.
fn certificate_notices(report: &CertificateListReport) -> Vec<Notice> {
    report
        .certs
        .iter()
        .filter_map(|cert| {
            let days = cert.days_left?;
            // A dns-01 pair is not renewed by the daemon, so the message has to
            // say what to do instead of implying that it will fix itself.
            let manual = if cert.dns01 {
                " Die Ausstellung lief über DNS: bitte im Panel unter „Zertifikat“ neu ausstellen."
            } else {
                ""
            };
            let (level, text) = if days < 0 {
                (
                    Level::Critical,
                    format!(
                        "Das Zertifikat für `{}` ist seit {} Tagen abgelaufen.{manual}",
                        cert.slug,
                        days.unsigned_abs()
                    ),
                )
            } else if days <= CERT_WARNING_DAYS {
                (
                    Level::Warning,
                    format!(
                        "Das Zertifikat für `{}` läuft in {days} Tagen ab.{manual}",
                        cert.slug
                    ),
                )
            } else {
                return None;
            };
            Some(Notice::new(level, format!("cert:{}", cert.slug), text))
        })
        .collect()
}

/// An inactive firewall is worth a hint, not an alarm: some hosts are behind a
/// hardware firewall on purpose.
fn firewall_notice(report: &FirewallReport) -> Option<Notice> {
    (report.available && !report.enabled).then(|| {
        Notice::new(
            Level::Info,
            "firewall-off",
            "Die Host-Firewall (ufw) ist inaktiv; alle Ports sind offen.",
        )
    })
}

/// One integrity pass over every site that has a manifest.
///
/// Returns the number of deviating releases. Sites without a manifest directory
/// are skipped: nothing was ever recorded, so nothing can deviate — that state
/// is a hint on the site's page, not an alarm.
fn integrity_pass(state: &DaemonState) -> panel_system::Result<usize> {
    let mut deviating = 0;

    for slug in sites_with_manifest(&state.layout) {
        let topic = format!("integrity:{slug}");
        match panel_system::integrity::compare(&state.layout, &slug) {
            Ok(report) => match integrity_notice(&slug, &report) {
                Some(notice) => {
                    deviating += 1;
                    record_event(state, notice);
                }
                // Clean, or nothing to compare (no release yet): the condition
                // is gone, so the next scan sends the "erledigt" message.
                None => clear_event(state, &topic),
            },
            // A hash that could not be computed is not evidence of a change.
            Err(err) => {
                tracing::debug!(slug = %slug, error = %err, "integrity comparison skipped");
                clear_event(state, &topic);
            }
        }
    }

    Ok(deviating)
}

/// Sites below `<www>` that have a `manifests/` directory, sorted by slug.
///
/// Deliberately cheaper than [`crate::scan::scan`]: this runs in the background
/// and needs no vhost, no certificate and no release count.
fn sites_with_manifest(layout: &panel_system::Layout) -> Vec<Slug> {
    let Ok(entries) = std::fs::read_dir(&layout.www) else {
        return Vec::new();
    };

    let mut slugs: Vec<Slug> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let slug = Slug::parse(name.to_str()?).ok()?;
            layout.manifests(&slug).is_dir().then_some(slug)
        })
        .collect();
    slugs.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    slugs
}

/// `integrity:<slug>` when a manifest exists and the release deviates.
///
/// Pure over the report, so the thresholds are testable without a site.
fn integrity_notice(slug: &Slug, report: &panel_system::integrity::Report) -> Option<Notice> {
    if !report.deviates() {
        return None;
    }

    Some(Notice::new(
        Level::Warning,
        format!("integrity:{slug}"),
        format!(
            "Release `{}` von `{slug}` weicht vom Manifest ab: {} neu, {} geändert, {} fehlt. \
             `/sites/{slug}/integrity` zeigt die Dateien; „Manifest neu aufnehmen“ macht den \
             aktuellen Stand zur neuen Referenz.",
            report.release, report.added_count, report.modified_count, report.missing_count
        ),
    ))
}

#[cfg(test)]
mod tests {
    use panel_ipc::{
        BackupEntry, BackupKind, CertState, CertificateReport, SiteUptime, UnitHealth,
    };

    use crate::uptime::Health;

    use super::*;

    const NOW: i64 = 1_796_150_400;

    fn stats(total_gib: u64, free_gib: u64) -> panel_system::Stats {
        panel_system::Stats {
            load: None,
            cores: None,
            cpu_percent: None,
            memory_total: None,
            memory_available: None,
            uptime_secs: None,
            disk_total: Some(total_gib * GIB),
            disk_available: Some(free_gib * GIB),
        }
    }

    #[test]
    fn disk_warns_below_fifteen_and_alarms_below_five_percent() {
        assert!(disk_notice(&stats(100, 50)).is_none());

        let warning = disk_notice(&stats(100, 10)).expect("warning");
        assert_eq!(warning.level, Level::Warning);
        assert_eq!(warning.topic, "disk");
        assert!(warning.text.contains("10 %"), "{}", warning.text);

        let critical = disk_notice(&stats(100, 2)).expect("critical");
        assert_eq!(critical.level, Level::Critical);

        // Unknown or empty filesystems are not a full disk.
        assert!(disk_notice(&stats(0, 0)).is_none());
        let mut missing = stats(100, 50);
        missing.disk_available = None;
        assert!(disk_notice(&missing).is_none());
    }

    fn backup(file: &str, modified: i64) -> BackupEntry {
        BackupEntry {
            file: file.to_string(),
            kind: BackupKind::Www,
            date: None,
            bytes: 1024,
            modified,
        }
    }

    fn backup_report(entries: Vec<BackupEntry>) -> BackupListReport {
        BackupListReport {
            dir: "/var/backups".into(),
            keep_days: 14,
            missing: false,
            entries,
        }
    }

    #[test]
    fn a_missing_backup_archive_or_a_stale_one_is_reported() {
        let empty = backup_notice(&backup_report(Vec::new()), NOW).expect("warning");
        assert_eq!(empty.topic, "backup-missing");
        assert!(empty.text.contains("/var/backups"), "{}", empty.text);

        let fresh = backup_notice(&backup_report(vec![backup("www-1.tgz", NOW - 3_600)]), NOW);
        assert!(fresh.is_none());

        let stale = backup_notice(
            &backup_report(vec![
                backup("www-1.tgz", NOW - 3 * 86_400),
                backup("panel-1.db", NOW - 4 * 86_400),
            ]),
            NOW,
        )
        .expect("warning");
        assert_eq!(stale.topic, "backup-stale");
        assert!(stale.text.contains("72 Stunden"), "{}", stale.text);

        // A directory that does not exist yet is a setup state, not a failure.
        let mut missing = backup_report(Vec::new());
        missing.missing = true;
        assert!(backup_notice(&missing, NOW).is_none());
    }

    fn certificate(slug: &str, days_left: Option<i64>) -> CertificateReport {
        CertificateReport {
            slug: slug.to_string(),
            dir: format!("/var/lib/paneld/ssl/{slug}"),
            fullchain: format!("/var/lib/paneld/ssl/{slug}/fullchain.pem"),
            state: CertState::Valid,
            not_before: None,
            not_after: None,
            days_left,
            names: vec![format!("{slug}.example.com")],
            subject: None,
            issuer: None,
            self_signed: false,
            managed: true,
            error: None,
            dns01: false,
            pending_dns: Vec::new(),
        }
    }

    #[test]
    fn certificates_warn_two_weeks_ahead_and_alarm_when_expired() {
        let report = CertificateListReport {
            certs: vec![
                certificate("soon", Some(9)),
                certificate("gone", Some(-3)),
                certificate("later", Some(60)),
                certificate("unreadable", None),
            ],
        };

        let notices = certificate_notices(&report);
        assert_eq!(notices.len(), 2, "{notices:?}");

        assert_eq!(notices[0].topic, "cert:soon");
        assert_eq!(notices[0].level, Level::Warning);
        assert!(notices[0].text.contains("9 Tagen"), "{}", notices[0].text);

        assert_eq!(notices[1].topic, "cert:gone");
        assert_eq!(notices[1].level, Level::Critical);
        assert!(
            notices[1].text.contains("seit 3 Tagen"),
            "{}",
            notices[1].text
        );
        // An http-01 pair is renewed in the background: no instruction needed.
        assert!(
            !notices[1].text.contains("neu ausstellen"),
            "{}",
            notices[1].text
        );
    }

    #[test]
    fn a_dns_01_certificate_points_at_the_manual_renewal() {
        let mut manual = certificate("shop", Some(5));
        manual.dns01 = true;
        let report = CertificateListReport {
            certs: vec![manual],
        };

        let notices = certificate_notices(&report);
        assert_eq!(notices.len(), 1, "{notices:?}");
        // The daemon will not renew it, so telling the operator *that* is the
        // whole point of the notice.
        assert!(
            notices[0].text.contains("neu ausstellen"),
            "{}",
            notices[0].text
        );
        assert!(notices[0].text.contains("5 Tagen"), "{}", notices[0].text);
    }

    fn firewall(available: bool, enabled: bool) -> FirewallReport {
        FirewallReport {
            available,
            enabled,
            default_incoming: "deny".into(),
            default_outgoing: "allow".into(),
            ssh_port: 22,
            rules: Vec::new(),
            unmanaged: Vec::new(),
            icmp_echo_request: true,
            before_rules: true,
            forwards: Vec::new(),
        }
    }

    #[test]
    fn an_inactive_firewall_is_a_hint_not_an_alarm() {
        let notice = firewall_notice(&firewall(true, false)).expect("hint");
        assert_eq!(notice.level, Level::Info);
        assert_eq!(notice.topic, "firewall-off");

        assert!(firewall_notice(&firewall(true, true)).is_none());
        // Without ufw there is nothing to report: every sandbox looks like this.
        assert!(firewall_notice(&firewall(false, false)).is_none());
    }

    /// A site with a failure streak and three units, one of them healthy.
    fn health_report() -> Health {
        Health {
            checked_at: Some(NOW),
            sites: vec![
                SiteUptime {
                    slug: "demo".into(),
                    domain: "demo.example.com".into(),
                    failures: 3,
                    last_ok: Some(NOW - 600),
                    last_ms: Some(20),
                    checked_at: Some(NOW),
                },
                // Never answered, but also never failed three times.
                SiteUptime {
                    slug: "leer".into(),
                    domain: String::new(),
                    failures: 0,
                    last_ok: None,
                    last_ms: None,
                    checked_at: None,
                },
            ],
            units: vec![
                UnitHealth {
                    unit: "nginx.service".into(),
                    description: "A high performance web server".into(),
                    failed: true,
                    critical: true,
                },
                UnitHealth {
                    unit: "docker.service".into(),
                    description: "Docker Application Container Engine".into(),
                    failed: true,
                    critical: false,
                },
                UnitHealth {
                    unit: "cron.service".into(),
                    description: "Regular background program processing daemon".into(),
                    failed: false,
                    critical: false,
                },
            ],
            cursor: 0,
        }
    }

    #[test]
    fn a_dead_site_and_a_failed_unit_become_one_topic_each() {
        let notices = health_notices(&health_report(), NOW);
        let topics: Vec<&str> = notices.iter().map(|notice| notice.topic.as_str()).collect();
        assert_eq!(
            topics,
            vec![
                "site-down:demo",
                "unit-failed:nginx.service",
                "unit-failed:docker.service"
            ]
        );

        // A site is an outage, a missing optional unit is not.
        assert_eq!(notices[0].level, Level::Critical);
        assert_eq!(notices[1].level, Level::Critical);
        assert_eq!(notices[2].level, Level::Warning);

        assert!(
            notices[0].text.contains("seit 3 Messungen"),
            "{}",
            notices[0].text
        );
        assert!(
            notices[0].text.contains("vor 10 Minuten"),
            "{}",
            notices[0].text
        );
    }

    #[test]
    fn a_site_that_never_answered_is_reported_without_a_timestamp() {
        let mut health = health_report();
        health.sites.retain(|site| site.slug == "leer");
        health.sites[0].failures = 3;
        health.units.clear();

        let notices = health_notices(&health, NOW);
        assert_eq!(notices.len(), 1);
        assert!(
            notices[0].text.contains("noch nie geantwortet"),
            "{}",
            notices[0].text
        );
    }

    #[test]
    fn a_healthy_host_raises_nothing() {
        let mut health = health_report();
        health.sites.clear();
        health.units.retain(|unit| !unit.failed);
        assert!(health_notices(&health, NOW).is_empty());
    }

    fn integrity(slug: &str) -> Slug {
        Slug::parse(slug).unwrap()
    }

    #[test]
    fn a_deviation_is_one_alarm_per_site_and_a_clean_release_is_none() {
        let slug = integrity("demo");
        let mut report = panel_system::integrity::Report {
            release: "0000000001-000000000".into(),
            available: true,
            ..Default::default()
        };
        assert!(integrity_notice(&slug, &report).is_none());

        report.added = vec!["upload/shell.php".into(), "neu.txt".into()];
        report.added_count = 2;
        report.modified_count = 1;
        report.missing_count = 3;

        let notice = integrity_notice(&slug, &report).expect("a notice");
        assert_eq!(notice.topic, "integrity:demo");
        assert_eq!(notice.level, Level::Warning);
        assert!(
            notice.text.contains("2 neu, 1 geändert, 3 fehlt"),
            "{}",
            notice.text
        );
        assert!(
            notice.text.contains("/sites/demo/integrity"),
            "{}",
            notice.text
        );

        // A site without a manifest is a hint on its page, never an alarm: the
        // difference is "not recorded yet", not "changed".
        let missing = panel_system::integrity::Report {
            release: "0000000001-000000000".into(),
            available: false,
            reason: Some("kein Manifest".into()),
            ..Default::default()
        };
        assert!(integrity_notice(&slug, &missing).is_none());

        // Another site gets its own topic, so one recovery clears one message.
        assert_eq!(
            integrity_notice(&integrity("shop"), &report).unwrap().topic,
            "integrity:shop"
        );
    }

    #[test]
    fn only_sites_with_a_manifest_directory_are_scanned() {
        let dir = tempfile::tempdir().unwrap();
        let layout = panel_system::Layout::new(dir.path().to_path_buf(), ProfileKind::Dev);
        layout.ensure_dirs().unwrap();

        for slug in ["mit", "ohne"] {
            let slug = integrity(slug);
            std::fs::create_dir_all(layout.releases(&slug)).unwrap();
            std::fs::create_dir_all(layout.site_root(&slug)).unwrap();
        }
        std::fs::create_dir_all(layout.manifests(&integrity("mit"))).unwrap();

        let slugs: Vec<String> = sites_with_manifest(&layout)
            .into_iter()
            .map(|slug| slug.to_string())
            .collect();
        assert_eq!(slugs, vec!["mit"]);
    }
}
