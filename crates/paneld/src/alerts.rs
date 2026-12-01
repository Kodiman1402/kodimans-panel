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

use panel_ipc::{BackupListReport, CertificateListReport, FirewallReport, Response};
use panel_system::notify::{Level, Notice, Plan};
use panel_system::ProfileKind;

use crate::DaemonState;

/// How often the scan runs. Ten minutes finds a failed backup the same evening
/// and stays invisible otherwise.
pub const ALERT_INTERVAL: Duration = Duration::from_secs(10 * 60);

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
    if let Response::Certificates(report) = crate::certificates::list(&state.layout) {
        notices.extend(certificate_notices(&report));
    }
    if let Response::Firewall(report) =
        crate::firewall::status(state.firewall.as_ref(), state.config.ssh_port)
    {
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
            let (level, text) = if days < 0 {
                (
                    Level::Critical,
                    format!(
                        "Das Zertifikat für `{}` ist seit {} Tagen abgelaufen.",
                        cert.slug,
                        days.unsigned_abs()
                    ),
                )
            } else if days <= CERT_WARNING_DAYS {
                (
                    Level::Warning,
                    format!(
                        "Das Zertifikat für `{}` läuft in {days} Tagen ab.",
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

#[cfg(test)]
mod tests {
    use panel_ipc::{BackupEntry, BackupKind, CertState, CertificateReport};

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
}
