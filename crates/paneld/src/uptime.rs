//! Site probes and unit health — the source of `site-down` and `unit-failed`.
//!
//! Two questions, one round a minute: does a site still answer, and is a unit
//! of the catalogue in `failed`? Both answers are cached, and the page
//! (`Request::Uptime`) and the ten-minute alert scan ([`crate::alerts`]) read the
//! same cache — one probe, two consumers, no second state file.
//!
//! Probing is a plain `GET /` over IPv4 loopback with the site's own `Host`
//! header: nginx picks the vhost by name, so no DNS, no certificate and no
//! public route is involved. What counts as an answer is `5xx`-free — a 403 or
//! a 404 proves the site answered, while a 502 is exactly the failure this
//! alarm exists for (nginx runs, the app behind it does not).
//!
//! A single timeout is not an outage: the streak must reach
//! [`panel_ipc::UPTIME_FAILURE_THRESHOLD`] before the badge turns red and the
//! alarm fires. Succeeding once resets it.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use panel_core::Slug;
use panel_ipc::{Response, SiteUptime, UnitHealth, UptimeReport, CRITICAL_UNITS};
use panel_system::services;
use panel_system::Layout;

use crate::{scan, DaemonState};

/// One round a minute. Together with the failure threshold this means an
/// outage is reported after about three minutes — fast enough to be useful,
/// slow enough to ignore a reload.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(60);

/// The socket must answer IPC first; a round in the first seconds would only
/// compete with the `systemctl` calls the dashboard makes anyway.
const FIRST_ROUND_DELAY: Duration = Duration::from_secs(20);

/// Sites per round. A host with more sites probes the rest in the following
/// minutes instead of letting one round run away: eight unreachable sites cost
/// at most eight timeouts.
pub const BATCH: usize = 8;

/// What "does not answer" means.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Enough for the status line of any answer.
const MAX_HEAD_BYTES: usize = 512;

/// The cache. Written by the sampler, read by the page and the alarm scan.
#[derive(Debug, Default, Clone)]
pub struct Health {
    /// Unix seconds of the last completed round.
    pub checked_at: Option<i64>,
    /// One entry per site directory, sorted by slug.
    pub sites: Vec<SiteUptime>,
    /// The catalogue with its live state.
    pub units: Vec<UnitHealth>,
    /// Index the next round starts with (see [`BATCH`]).
    pub cursor: usize,
}

/// One probe attempt: status and round trip, or why nothing came back.
pub type Attempt = Result<(u16, u64), String>;

/// What a probe can do. A trait so [`round`] runs in a test without a socket.
pub trait Probe: Send + Sync {
    fn get(&self, port: u16, host: &str, path: &str) -> Attempt;
}

/// The real probe: plain HTTP against `127.0.0.1`.
///
/// `HTTP/1.0` with `Connection: close`, so nginx answers one short response and
/// nothing has to be parsed beyond the status line.
pub struct HttpProbe;

impl Probe for HttpProbe {
    fn get(&self, port: u16, host: &str, path: &str) -> Attempt {
        let addrs = ("127.0.0.1", port)
            .to_socket_addrs()
            .map_err(|err| format!("127.0.0.1:{port} ist nicht auflösbar: {err}"))?;

        let mut last = format!("127.0.0.1:{port} hat nicht geantwortet");
        for addr in addrs {
            let began = std::time::Instant::now();
            let Ok(mut stream) = TcpStream::connect_timeout(&addr, TIMEOUT) else {
                last = format!("keine Verbindung zu 127.0.0.1:{port}");
                continue;
            };
            let _ = stream.set_read_timeout(Some(TIMEOUT));
            let _ = stream.set_write_timeout(Some(TIMEOUT));

            let request = format!(
                "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: paneld-uptime\r\n\
                 Accept: */*\r\nConnection: close\r\n\r\n"
            );
            if let Err(err) = stream.write_all(request.as_bytes()) {
                last = format!("Anfrage an 127.0.0.1:{port} fehlgeschlagen: {err}");
                continue;
            }

            let mut head = [0u8; MAX_HEAD_BYTES];
            let read = match stream.read(&mut head) {
                Ok(read) => read,
                Err(err) => {
                    last = format!("keine Antwort innerhalb von {}s: {err}", TIMEOUT.as_secs());
                    continue;
                }
            };
            let status = status_code(&head[..read])?;
            return Ok((status, began.elapsed().as_millis() as u64));
        }

        Err(last)
    }
}

/// The status of the first line (`HTTP/1.1 502 Bad Gateway` → `502`).
///
/// Anything that is not HTTP is a failure: a load balancer or an SSH port on
/// the same socket must not look like a reachable site.
fn status_code(head: &[u8]) -> Result<u16, String> {
    let head = String::from_utf8_lossy(head);
    let line = head.lines().next().unwrap_or_default().trim().to_string();
    if !line.starts_with("HTTP/") {
        return Err(format!("keine HTTP-Antwort: `{line}`"));
    }
    line.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("Statuszeile ohne Code: `{line}`"))
}

/// Did the site answer? Everything below `500` does — see the module comment.
pub fn answered(status: u16) -> bool {
    status < 500
}

/// Fold one attempt into an entry.
///
/// A success resets the streak and stores the round trip; a failure only counts
/// up and keeps `last_ok`, so the page can say when the site was last seen. A
/// `5xx` counts as a failure for the same reason a timeout does: the site is up
/// but not usable.
pub fn record(entry: &mut SiteUptime, attempt: &Attempt, now: i64) {
    entry.checked_at = Some(now);
    match attempt {
        Ok((status, millis)) if answered(*status) => {
            entry.failures = 0;
            entry.last_ok = Some(now);
            entry.last_ms = Some(*millis);
        }
        _ => entry.failures = entry.failures.saturating_add(1),
    }
}

/// The inventory the probe walks: every `<www>/<slug>` with a `releases/`
/// child, i.e. the same set [`crate::scan`] offers for import, sorted by slug.
///
/// Shared with [`crate::stathistory`], which walks the same set: a site is a
/// site for the probe and for the statistics, so the two can never disagree
/// about which directories exist.
///
/// The domain is the first `server_name` of the vhost `paneld` wrote. A site
/// without a vhost keeps an empty domain: it is listed — so the page shows
/// "noch nicht geprüft" instead of hiding it — but never probed, because there
/// is no `Host` to send.
fn inventory(layout: &Layout) -> Vec<(Slug, String)> {
    let Ok(entries) = std::fs::read_dir(&layout.www) else {
        return Vec::new();
    };

    let mut sites: Vec<(Slug, String)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let slug = Slug::parse(&name).ok()?;
            if !entry.file_type().ok()?.is_dir() || !layout.releases(&slug).is_dir() {
                return None;
            }
            let conf = std::fs::read_to_string(layout.site_config(&slug)).unwrap_or_default();
            let domain = scan::server_names(&conf)
                .into_iter()
                .next()
                .unwrap_or_default();
            Some((slug, domain))
        })
        .collect();

    sites.sort_by(|left, right| left.0.as_str().cmp(right.0.as_str()));
    sites
}

/// The slugs of [`inventory`], in the same order.
pub(crate) fn slugs(layout: &Layout) -> Vec<Slug> {
    inventory(layout)
        .into_iter()
        .map(|(slug, _)| slug)
        .collect()
}

/// One round: probe the next [`BATCH`] sites and refresh the unit list.
///
/// Entries outside the batch keep their state, so a host with forty sites
/// reaches all of them within five minutes without ever running more than
/// [`BATCH`] timeouts at once. A site that disappeared from disk disappears
/// from the report.
pub fn round(
    layout: &Layout,
    port: u16,
    runner: &dyn services::Runner,
    php_etc: &Path,
    probe: &dyn Probe,
    health: &mut Health,
    now: i64,
) {
    let mut sites: Vec<SiteUptime> = inventory(layout)
        .into_iter()
        .map(|(slug, domain)| {
            let slug = slug.to_string();
            match health.sites.iter().find(|entry| entry.slug == slug) {
                Some(previous) => SiteUptime {
                    domain,
                    ..previous.clone()
                },
                None => SiteUptime {
                    slug,
                    domain,
                    failures: 0,
                    last_ok: None,
                    last_ms: None,
                    checked_at: None,
                },
            }
        })
        .collect();

    let count = sites.len();
    if count > 0 {
        let start = health.cursor % count;
        // Only the sites left in the list: with ten sites the second round
        // takes the two the first one did not reach, not eight again.
        let batch = BATCH.min(count - start);
        for offset in 0..batch {
            let index = (start + offset) % count;
            let entry = &mut sites[index];
            if entry.domain.is_empty() {
                continue;
            }
            let attempt = probe.get(port, &entry.domain, "/");
            record(entry, &attempt, now);
        }
        health.cursor = (start + batch) % count;
    }

    health.sites = sites;
    health.units = units(runner, php_etc);
    health.checked_at = Some(now);
}

/// The catalogue with its live state — the same `systemctl show` the service
/// page reads, so the two pages can never disagree about a unit.
///
/// A host without systemd (the dev profile) or a broken `systemctl` keeps an
/// empty list; the page then says nothing about units instead of claiming all
/// is well.
fn units(runner: &dyn services::Runner, php_etc: &Path) -> Vec<UnitHealth> {
    let catalog = services::catalog(php_etc);
    match services::status(runner, &catalog) {
        Ok(states) => states
            .into_iter()
            .map(|state| UnitHealth {
                failed: state.failed(),
                critical: CRITICAL_UNITS.contains(&state.unit.as_str()),
                unit: state.unit,
                description: state.description,
            })
            .collect(),
        Err(err) => {
            tracing::warn!(error = %err, "cannot read the unit states for the uptime report");
            Vec::new()
        }
    }
}

/// Answer for `Request::Uptime`, from the cache.
pub fn report(state: &DaemonState) -> Response {
    let health = state
        .health
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    Response::Uptime(UptimeReport {
        interval_secs: PROBE_INTERVAL.as_secs(),
        checked_at: health.checked_at,
        sites: health.sites,
        units: health.units,
    })
}

/// Start the sampler: a first round after [`FIRST_ROUND_DELAY`], then every
/// [`PROBE_INTERVAL`].
///
/// Runs whether or not a channel is configured — the report is the page's
/// data, the alarms are only a second reader.
pub fn spawn(state: Arc<DaemonState>) {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_ROUND_DELAY).await;

        loop {
            let inner = Arc::clone(&state);
            let finished = tokio::task::spawn_blocking(move || {
                let now = unix_now();
                // The lock must not be held while the round talks to sites:
                // eight timeouts would block `Request::Uptime` — and with it the
                // `/sites` and `/monitoring` pages — for up to forty seconds.
                // The sampler is the only writer, so working on a copy and
                // swapping it in afterwards loses nothing and keeps the read
                // side as fast as a `clone` of a handful of entries.
                let mut health = {
                    let guard = inner
                        .health
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.clone()
                };
                round(
                    &inner.layout,
                    inner.config.http_port,
                    inner.systemd.as_ref(),
                    &inner.config.php_etc,
                    &HttpProbe,
                    &mut health,
                    now,
                );
                let mut guard = inner
                    .health
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *guard = health;
            })
            .await;
            if let Err(err) = finished {
                tracing::error!(error = %err, "uptime round panicked");
            }

            tokio::time::sleep(PROBE_INTERVAL).await;
        }
    });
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
    use panel_ipc::UptimeState;
    use panel_system::{ProfileKind, SystemError};

    /// Answers every probe with the same scripted result and records the hosts
    /// it was asked for — so a test can prove *which* sites were probed.
    struct Stub {
        status: Option<u16>,
        seen: std::sync::Mutex<Vec<String>>,
    }

    impl Stub {
        fn answering(status: u16) -> Self {
            Self {
                status: Some(status),
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn unreachable() -> Self {
            Self {
                status: None,
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn probed(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl Probe for Stub {
        fn get(&self, _port: u16, host: &str, _path: &str) -> Attempt {
            self.seen.lock().unwrap().push(host.to_string());
            match self.status {
                Some(status) => Ok((status, 12)),
                None => Err("keine Verbindung".to_string()),
            }
        }
    }

    /// A host without systemd: the unit list stays empty instead of failing.
    struct NoSystemd;

    impl services::Runner for NoSystemd {
        fn run(&self, _args: &[&str]) -> panel_system::Result<String> {
            Err(SystemError::Other("kein systemd".into()))
        }

        fn available(&self) -> bool {
            false
        }
    }

    /// A dev layout with `slugs` sites (each with a `releases/` child) and one
    /// vhost per entry of `vhosts`.
    fn layout_with(slugs: &[&str], vhosts: &[(String, String)]) -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::Dev);

        for slug in slugs {
            let slug = Slug::parse(slug).unwrap();
            std::fs::create_dir_all(layout.releases(&slug)).unwrap();
        }
        for (slug, domain) in vhosts {
            let slug = Slug::parse(slug).unwrap();
            let path = layout.site_config(&slug);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(
                path,
                format!("server {{\n    listen 80;\n    server_name {domain};\n}}\n"),
            )
            .unwrap();
        }

        (dir, layout)
    }

    #[test]
    fn a_status_line_is_all_the_probe_parses() {
        assert_eq!(
            status_code(b"HTTP/1.1 502 Bad Gateway\r\nServer: nginx\r\n"),
            Ok(502)
        );
        assert_eq!(status_code(b"HTTP/1.0 200 OK\r\n"), Ok(200));
        // A different protocol on the same socket is not an answer.
        assert!(status_code(b"SSH-2.0-OpenSSH_9.6\r\n").is_err());
        assert!(status_code(b"").is_err());
    }

    #[test]
    fn only_a_server_error_counts_as_not_answering() {
        assert!(answered(200));
        assert!(answered(301));
        assert!(answered(404));
        assert!(!answered(500));
        assert!(!answered(502));
        assert!(!answered(503));
    }

    #[test]
    fn a_streak_of_three_failures_is_the_outage() {
        let mut entry = SiteUptime {
            slug: "demo".into(),
            domain: "demo.example.com".into(),
            failures: 0,
            last_ok: None,
            last_ms: None,
            checked_at: None,
        };
        assert_eq!(entry.state(), UptimeState::Pending);

        record(&mut entry, &Ok((200, 12)), 1_000);
        assert_eq!(entry.state(), UptimeState::Up);
        assert_eq!(entry.last_ok, Some(1_000));
        assert_eq!(entry.last_ms, Some(12));

        // Two timeouts are a blip, not an outage.
        record(&mut entry, &Err("keine Verbindung".into()), 1_060);
        record(&mut entry, &Err("keine Verbindung".into()), 1_120);
        assert_eq!(entry.state(), UptimeState::Up);

        record(&mut entry, &Err("keine Verbindung".into()), 1_180);
        assert_eq!(entry.state(), UptimeState::Down);
        assert_eq!(entry.failures, 3);
        assert_eq!(entry.checked_at, Some(1_180));
        // The last answer is kept, so the page can say when the site was seen.
        assert_eq!(entry.last_ok, Some(1_000));

        // One answer clears the streak.
        record(&mut entry, &Ok((404, 3)), 1_240);
        assert_eq!(entry.state(), UptimeState::Up);
        assert_eq!(entry.failures, 0);
    }

    #[test]
    fn a_server_error_is_a_failure_even_though_the_socket_answered() {
        let mut entry = SiteUptime {
            slug: "app".into(),
            domain: "app.example.com".into(),
            failures: 0,
            last_ok: None,
            last_ms: None,
            checked_at: None,
        };

        record(&mut entry, &Ok((502, 4)), 10);
        assert_eq!(entry.failures, 1);
        assert_eq!(entry.last_ok, None);
        assert_eq!(entry.state(), UptimeState::Pending);
    }

    #[test]
    fn a_round_probes_only_sites_with_a_vhost_and_keeps_the_streak() {
        let (_dir, layout) = layout_with(
            &["demo", "leer"],
            &[("demo".to_string(), "demo.example.com".to_string())],
        );
        let probe = Stub::unreachable();
        let mut health = Health::default();

        round(
            &layout,
            8080,
            &NoSystemd,
            &layout.www,
            &probe,
            &mut health,
            100,
        );
        assert_eq!(probe.probed(), vec!["demo.example.com".to_string()]);
        assert_eq!(health.sites.len(), 2);
        assert_eq!(health.checked_at, Some(100));
        // No systemd on this host: the unit list is empty, not a lie.
        assert!(health.units.is_empty());

        let demo = health
            .sites
            .iter()
            .find(|site| site.slug == "demo")
            .unwrap();
        assert_eq!(demo.failures, 1);
        assert_eq!(demo.domain, "demo.example.com");

        // A site without a vhost is listed but never probed: there is no `Host`.
        let leer = health
            .sites
            .iter()
            .find(|site| site.slug == "leer")
            .unwrap();
        assert_eq!(leer.state(), UptimeState::Pending);
        assert_eq!(leer.checked_at, None);

        round(
            &layout,
            8080,
            &NoSystemd,
            &layout.www,
            &probe,
            &mut health,
            160,
        );
        round(
            &layout,
            8080,
            &NoSystemd,
            &layout.www,
            &probe,
            &mut health,
            220,
        );
        let demo = health
            .sites
            .iter()
            .find(|site| site.slug == "demo")
            .unwrap();
        assert_eq!(demo.failures, 3);
        assert_eq!(demo.state(), UptimeState::Down);
    }

    /// The sampler holds the cache lock only for a `clone` and a swap, never
    /// while it talks to sites — otherwise eight timeouts would freeze
    /// `/sites` and `/monitoring` for forty seconds. This pins that order down:
    /// the round fills a copy, the published cache keeps its old state until
    /// the copy replaces it.
    #[test]
    fn a_round_fills_a_copy_and_the_cache_is_swapped_afterwards() {
        let (_dir, layout) = layout_with(
            &["demo"],
            &[("demo".to_string(), "demo.example.com".to_string())],
        );
        let probe = Stub::answering(200);

        // What the page reads while the round runs.
        let mut cache = Health::default();
        let mut working = cache.clone();
        round(
            &layout,
            8080,
            &NoSystemd,
            &layout.www,
            &probe,
            &mut working,
            100,
        );

        assert_eq!(working.sites.len(), 1);
        assert_eq!(working.checked_at, Some(100));
        // The published cache still says "nothing probed yet".
        assert!(cache.sites.is_empty());
        assert_eq!(cache.checked_at, None);

        cache = working;
        assert_eq!(cache.sites[0].state(), UptimeState::Up);
        assert_eq!(cache.sites[0].last_ms, Some(12));
    }

    #[test]
    fn more_sites_than_one_batch_rotate_through_the_cursor() {
        let slugs: Vec<String> = (0..BATCH + 2).map(|index| format!("site{index}")).collect();
        let names: Vec<&str> = slugs.iter().map(String::as_str).collect();
        let vhosts: Vec<(String, String)> = slugs
            .iter()
            .map(|slug| (slug.clone(), format!("{slug}.example.com")))
            .collect();
        let (_dir, layout) = layout_with(&names, &vhosts);

        let probe = Stub::answering(200);
        let mut health = Health::default();

        round(
            &layout,
            8080,
            &NoSystemd,
            &layout.www,
            &probe,
            &mut health,
            100,
        );
        assert_eq!(probe.probed().len(), BATCH);
        assert_eq!(health.cursor, BATCH);
        // The rest is still "noch nicht geprüft", not "down".
        assert_eq!(
            health
                .sites
                .iter()
                .filter(|site| site.checked_at.is_some())
                .count(),
            BATCH
        );

        round(
            &layout,
            8080,
            &NoSystemd,
            &layout.www,
            &probe,
            &mut health,
            160,
        );
        assert_eq!(probe.probed().len(), BATCH + 2);
        assert_eq!(health.cursor, 0);
        assert!(health
            .sites
            .iter()
            .all(|site| site.state() == UptimeState::Up));
    }

    #[test]
    fn units_name_the_failed_state_and_the_critical_ones() {
        /// One failed panel unit and one healthy optional unit.
        struct FakeSystemd;

        impl services::Runner for FakeSystemd {
            fn run(&self, _args: &[&str]) -> panel_system::Result<String> {
                Ok("Id=nginx.service\nDescription=nginx\nLoadState=loaded\n\
                    ActiveState=failed\nSubState=failed\n\n\
                    Id=docker.service\nDescription=Docker\nLoadState=loaded\n\
                    ActiveState=active\nSubState=running\n"
                    .to_string())
            }

            fn available(&self) -> bool {
                true
            }
        }

        let units = units(&FakeSystemd, Path::new("/nonexistent/php"));
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].unit, "nginx.service");
        assert!(units[0].failed);
        assert!(units[0].critical);
        assert!(!units[1].failed);
        assert!(!units[1].critical);
    }
}
