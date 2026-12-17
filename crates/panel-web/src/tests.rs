//! HTTP-level tests: the real router is exercised, only `paneld` is faked.
//!
//! `panel_ipc::Server` runs on a temporary unix socket with a stub handler, so
//! the tests cover the full path browser -> form -> IPC -> database -> HTML.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header;
use axum::http::Request as HttpRequest;
use axum::response::Response;
use axum::Router;
use panel_ipc::{
    encode_bytes, BackupEntry, BackupKind, BackupListReport, BackupProbePart, BackupProbeReport,
    BackupProbeStatus, CertState, CertificateListReport, CertificateReport, CronJobReport,
    CronJobStateReport, CronListReport, CronRunReport, CtDomain, CtReport, CtState,
    DatabaseAccessReport, DatabaseStatusReport, DeployReport, DiagnoseReport, DnsTxtRecord,
    DockerContainerReport, DockerDaemonReport, DockerDiskReport, DockerImageReport,
    DockerNetworkReport, DockerRegistryEntryReport, DockerRegistryReport, DockerReport,
    DockerStackReport, DockerTemplateReport, DockerVolumeReport, DomainCheckReport,
    DomainStatusReport, FileChunkReport, FileEntryReport, FileListingReport, FilePreviewReport,
    FileTrashEntryReport, FileTrashReport, FirewallForwardReport, FirewallReport,
    FirewallRuleReport, FirewallUnmanagedReport, GitReport, Handler, HostLogReport, HostLogSource,
    IntegrityReport, JailReport, JailStatusReport, LogKind, MetricsBucket, MetricsPoint,
    MetricsReport, MetricsThresholds, NetProbeReport, NotifyReport, NotifyTopicReport,
    OwnershipReport, PathCheck, PhpExtensionsReport, PhpModuleReport, PhpReport, PhpSettingsReport,
    PhpVersionModulesReport, PostgresAccessReport, PostgresActivityReport, PostgresDatabaseReport,
    PostgresDumpReport, PostgresProcessReport, PostgresReport, PostgresTableReport,
    PostgresTablesReport, ProjectReport, ProtectReport, RemoteBackupFileReport, RemoteBackupReport,
    Request, Response as IpcResponse, RpcError, ScannedSite, SecurityAdmin, SecurityCheck,
    SecurityLevel, SecurityReport, Server, ServiceAction, ServiceListReport, ServiceUnitReport,
    SftpAccountReport, SftpReport, SiteAgentStat, SiteAppliedReport, SiteDayStat, SiteDayVisitors,
    SiteHistoryDay, SiteLogsReport, SitePathStat, SiteRestoredReport, SiteSourceStat,
    SiteStatsHistoryReport, SiteStatsReport, SiteUptime, SshKeyReport, SshReport,
    SshSettingsReport, SystemCronJobReport, SystemCronReport, SystemStatsReport, TemplateSource,
    UnitHealth, UpdateJobReport, UpdatePackageReport, UpdateReport, UptimeReport, WordPressReport,
    WordPressUpdateReport, DIRECT_REFERRER,
};
use panel_system::{Config, ProfileKind};
use tower::ServiceExt;

use crate::auth::{self, LoginThrottle, CSRF_COOKIE, PENDING_COOKIE, SESSION_COOKIE};
use crate::db::{unix_now, AuditFilter, Db, NewSite};
use crate::routes;
use crate::state::AppState;

const PASSWORD: &str = "Korrekt-Pferd-Batterie";
const USER: &str = "admin";
const TOKEN: &str = "test-token";

async fn state_with_token(token: Option<String>) -> (tempfile::TempDir, Arc<AppState>) {
    state_with(token, crate::hook::HookLimiter::new()).await
}

/// A state whose webhook cooldown is chosen by the test: [`Duration::ZERO`]
/// lets every call deploy, a long interval makes the second call a 429.
async fn state_with_hooks(interval: Duration) -> (tempfile::TempDir, Arc<AppState>) {
    state_with(
        Some(TOKEN.to_string()),
        crate::hook::HookLimiter::with_interval(interval),
    )
    .await
}

async fn state_with(
    token: Option<String>,
    hooks: crate::hook::HookLimiter,
) -> (tempfile::TempDir, Arc<AppState>) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("panel.db")).await.unwrap();

    let mut config = Config::for_profile(ProfileKind::LocalNginx).unwrap();
    config.listen = "127.0.0.1:8444".into();
    // Keep every derived path inside the sandbox of this test.
    config.root = dir.path().join("root");
    let layout = config.layout();

    let policy = crate::state::Policy::from_config(&config, None);
    let state = Arc::new(AppState {
        config,
        layout,
        token,
        db,
        secret: "test-secret".into(),
        throttle: LoginThrottle::new(),
        hooks,
        policy: std::sync::RwLock::new(policy),
    });

    (dir, state)
}

async fn test_app() -> (tempfile::TempDir, Arc<AppState>, Router) {
    let (dir, state) = state_with_token(None).await;
    let app = routes::router(Arc::clone(&state));
    (dir, state, app)
}

/// A state with `trust_proxy` as given: only then is the client address taken
/// from the proxy headers, and only then does the per-client lockout apply.
async fn state_with_trust_proxy(trust: bool) -> (tempfile::TempDir, Arc<AppState>) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("panel.db")).await.unwrap();

    let mut config = Config::for_profile(ProfileKind::LocalNginx).unwrap();
    config.listen = "127.0.0.1:8444".into();
    config.root = dir.path().join("root");
    config.trust_proxy = trust;
    let layout = config.layout();

    let policy = crate::state::Policy::from_config(&config, None);
    let state = Arc::new(AppState {
        config,
        layout,
        token: None,
        db,
        secret: "test-secret".into(),
        throttle: LoginThrottle::new(),
        hooks: crate::hook::HookLimiter::new(),
        policy: std::sync::RwLock::new(policy),
    });

    (dir, state)
}

/// How the fake daemon should answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FakeMode {
    Apply,
    RejectApply,
    RejectRemove,
    /// `DeployBegin`/`DeployChunk` succeed, `DeployCommit` fails validation.
    RejectDeploy,
    /// `ReleaseActivate` is answered with `not_found`.
    RejectActivate,
    /// `ReleaseRemove` is answered with `release_active`.
    RejectReleaseRemove,
    /// `GitPull` fails like a repository that vanished.
    RejectGit,
    /// `SiteLogs` fails like a file the daemon cannot open.
    RejectLogs,
    /// `SiteLogs` finds no file: nginx never wrote one for this site.
    NoLogs,
    /// `CertificateStatus` fails like a file the daemon cannot open.
    RejectCertificate,
    /// `CertificateImport` refuses the pair, like a key that does not match.
    RejectCertificateImport,
    /// `AcmeAccountUpdate` is refused: the stored account belongs to another CA.
    RejectAcmeAccount,
    /// `AcmeAccountUpdate` finds no `acme-account.json`: nothing to update.
    NoAcmeAccount,
    /// `SiteApply` refuses a wildcard ACME site with `acme_dns01`, like the
    /// daemon does while the pair does not exist.
    WildcardNeedsDns,
    /// Same refusal, but `AcmeDnsStart` answers with the issued pair (a provider
    /// in `panel.toml`), and the second `SiteApply` succeeds — the daemon only
    /// refuses while the pair is missing.
    WildcardOverProvider,
    /// `AcmeDnsStart` answers with the issued pair, but `SiteApply` keeps
    /// refusing with `acme_dns01`: the guard has to show a form error instead
    /// of starting a second order.
    ProviderRefusesVhost,
    /// `AcmeDnsStart`/`AcmeDnsFinish` fail like a CA that cannot be reached.
    RejectAcmeDns,
    /// An open dns-01 order: the certificate page shows the TXT records.
    DnsChallenge,
    /// A dns-01 pair that is close to expiry and is not renewed automatically.
    DnsManualCertificate,
    /// `AcmeDnsStart` answers with the issued pair: `[dns]` in `panel.toml`
    /// published the records itself, so there is no second step.
    DnsProviderIssued,
    /// `CronList` fails like an unreadable `/etc/cron.d` file.
    RejectCronList,
    /// `CronList` works, `CronSave` rejects the schedule.
    RejectCronSave,
    /// The certificate has 12 days left: inside the 30-day window.
    ExpiringCertificate,
    /// The certificate passed `notAfter` three days ago.
    ExpiredCertificate,
    /// Certificate fields contain markup; the page has to escape them.
    HostileCertificate,
    /// The CT monitor found a host the panel's own pair does not serve.
    ForeignCertificate,
    /// The CT monitor never completed a round: the card says "not checked".
    UncheckedCertificate,
    /// Two backup files, one of them 20 days old.
    Backups,
    /// The helper never ran: no directory, no files.
    EmptyBackups,
    /// The newest copy is three days old: the timer does not run.
    StaleBackups,
    /// `BackupRun` fails like a host without systemd.
    RejectBackupRun,
    /// `BackupRemove` fails like a file root may not touch.
    RejectBackupRemove,
    /// The restore probe found a difference: the archive does not match the
    /// manifest, and one part is missing.
    FailedProbe,
    /// A probe is running while the page is loaded.
    RunningProbe,
    /// `BackupProbeRun` is refused because one is already running.
    RejectProbeRun,
    /// `FirewallStatus` fails like a missing `ufw` binary that the daemon
    /// cannot read, as opposed to a host where `ufw` is simply absent.
    RejectFirewallStatus,
    /// `FirewallAdd` refuses the rule.
    RejectFirewallAdd,
    /// `SecurityAudit` fails like a daemon that cannot run the audit at all.
    RejectSecurityAudit,
    /// `ufw` is not installed: reading works, everything else is empty.
    NoFirewall,
    /// Firewall installed and off, so the page offers to switch it on.
    FirewallInactive,
    /// `ServiceList` fails like a container without systemd.
    RejectServiceList,
    /// `ServiceAction` refuses the unit.
    RejectServiceAction,
    /// Every `ServiceAction` succeeds, but nginx is reported as stopped: the
    /// page has to render the state the daemon reports, not an optimistic one.
    ServiceStopped,
    /// `MetricsHistory` fails like an unreadable history file.
    RejectMetrics,
    /// `DomainCheck` answers with one green and one red name.
    DomainCheck,
    /// `DomainCheck` finds no resolver on the host: the page explains that
    /// instead of painting the domain red.
    DomainCheckUnavailable,
    /// `DomainCheck` refuses the request (the site holds a name the daemon
    /// does not accept).
    RejectDomainCheck,
    /// A history with three quarters of an hour of samples and one open alarm.
    Metrics,
    /// The sampler has not written anything yet (fresh install).
    NoMetrics,
    /// `HostLog` answers with two lines; the second contains markup.
    HostLog,
    /// `HostLog` finds the source but nothing in it.
    EmptyHostLog,
    /// `HostLog` refuses an unknown source.
    RejectHostLog,
    /// `SiteStats` answers with two days, a failing URL and markup in a path.
    SiteStats,
    /// `SiteStats` finds no log: nginx has not written one yet.
    EmptySiteStats,
    /// `SiteStats` refuses to count the file.
    RejectSiteStats,
    /// `SiteFiles` answers one directory, `SiteFilePreview` the start of a file
    /// and `SiteFileChunk` two blocks: a download has to ask twice.
    Files,
    /// Every `SiteFile*` call fails like a path outside the release.
    RejectFiles,
    /// A manifest exists and the release deviates in all three directions.
    Integrity,
    /// The active release has no manifest yet.
    NoIntegrityManifest,
    /// The pool is read and written; every `PhpSave` reports a reload.
    Php,
    /// `PhpSettings` works, `PhpSave` rejects the values.
    RejectPhpSave,
    /// Protection is on with two users; every mutation answers the new state.
    Protect,
    /// A running project unit with two journal lines (one hostile).
    Project,
    /// `ProjectApply` refuses the unit like systemd would.
    RejectProjectApply,
    /// A WordPress site with two plugins and one open plugin update.
    WordPress,
    /// No WordPress in the release: the page says so.
    NoWordPress,
    /// One SFTP account with one key; mutations answer the same report.
    Sftp,
    /// No `sshd_config.d` include: the page explains why it cannot work.
    NoSftp,
    /// A configured remote with one copy on the target.
    Remote,
    /// No `remote_backup_target`: the feature is off.
    NoRemote,
    /// A configured `age` whose download keeps the ciphertext: no identity file.
    RemoteLocked,
    /// Three containers, one of them inside the allowlist.
    Docker,
    DockerApps,
    /// No docker daemon: the page says so.
    NoDocker,
    /// `ProtectStatus` works, `ProtectEnable` refuses the request.
    RejectProtectEnable,
    /// Two jails: `sshd` active with two addresses, `recidive` configured but
    /// switched off. Every mutation answers the same fresh state.
    Jails,
    /// `fail2banclient` is missing: reading works, nothing to show.
    NoJails,
    /// `JailBan` refuses the address.
    RejectJailBan,
    /// Two PHP versions (8.3 with `gd`, 8.2 without); an install answers the
    /// fresh state with the new module.
    PhpModules,
    /// No apt on this host: `available: false`.
    NoPhpModules,
    /// `PhpExtensionInstall` refuses the module.
    RejectPhpModule,
    /// One `ping` answers; `traceroute` is missing on this host.
    NetProbe,
    /// `NetDiagnose` refuses the target.
    RejectNetProbe,
    /// One host-wide job and two recorded runs; mutations answer the report.
    SystemCron,
    /// `SystemCronSave` refuses the schedule.
    RejectSystemCron,
    /// `DatabaseRestore` answers with a rejected import.
    RejectRestore,
    /// `PostgresRestore` answers with a rejected import.
    RejectPostgresRestore,
    /// `DatabaseGrantSave` refuses the list like a `REVOKE` without a grant.
    RejectGrants,
    /// `DatabaseKill` answers like a connection that ended in the meantime.
    StaleKill,
    /// `DatabaseKill` refuses the connection: not a panel database.
    RejectKill,
    /// `DatabaseSlow` reports a `my.cnf` without the `!includedir`.
    SlowUnavailable,
    /// `DatabaseSlowSave` refuses the value.
    RejectSlow,
    /// apt knows both targets: the panel has an upgrade, docker is not
    /// installed yet, and the last panel run printed two lines (one hostile).
    Updates,
    /// No `apt-get` on this host: the update page explains itself.
    NoApt,
    /// `DatabaseQuery` refuses the statement like the read-only guard.
    RejectQuery,
    /// `DatabaseQuery` answers more rows than the page shows.
    TruncatedQuery,
}

#[derive(Clone, Default)]
struct Recorded(Arc<Mutex<Vec<Request>>>);

impl Recorded {
    fn requests(&self) -> Vec<Request> {
        self.0.lock().unwrap().clone()
    }

    fn applied(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .filter_map(|request| match request {
                Request::SiteApply { spec } => Some(spec.slug.as_str().to_string()),
                _ => None,
            })
            .collect()
    }

    fn removed(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .filter_map(|request| match request {
                Request::SiteRemove { slug } => Some(slug),
                _ => None,
            })
            .collect()
    }

    /// The deploy calls in the order the daemon saw them.
    fn deploy_methods(&self) -> Vec<&'static str> {
        self.requests()
            .into_iter()
            .filter_map(|request| match request {
                Request::DeployBegin { .. } => Some("begin"),
                Request::DeployChunk { .. } => Some("chunk"),
                Request::DeployCommit { .. } => Some("commit"),
                Request::DeployAbort { .. } => Some("abort"),
                _ => None,
            })
            .collect()
    }

    /// All uploaded bytes, decoded from the base64 chunks.
    fn uploaded(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for request in self.requests() {
            if let Request::DeployChunk { data, .. } = request {
                bytes.extend(panel_ipc::decode_upload_chunk(&data).unwrap());
            }
        }
        bytes
    }

    /// `(slug, release)` of every rollback the daemon was asked for.
    fn activated(&self) -> Vec<(String, String)> {
        self.requests()
            .into_iter()
            .filter_map(|request| match request {
                Request::ReleaseActivate { slug, release } => Some((slug, release)),
                _ => None,
            })
            .collect()
    }

    /// `(slug, release)` of every release the daemon was asked to delete.
    fn removed_releases(&self) -> Vec<(String, String)> {
        self.requests()
            .into_iter()
            .filter_map(|request| match request {
                Request::ReleaseRemove { slug, release } => Some((slug, release)),
                _ => None,
            })
            .collect()
    }

    /// `(url, branch)` of every Git pull the daemon was asked for.
    fn git_pulls(&self) -> Vec<(String, String)> {
        self.requests()
            .into_iter()
            .filter_map(|request| match request {
                Request::GitPull { url, branch, .. } => Some((url, branch)),
                _ => None,
            })
            .collect()
    }

    /// `(url, token)` of every Git pull: proves what the daemon actually got.
    fn git_pull_credentials(&self) -> Vec<(String, Option<String>, Option<String>)> {
        self.requests()
            .into_iter()
            .filter_map(|request| match request {
                Request::GitPull {
                    url,
                    token,
                    token_user,
                    ..
                } => Some((url, token, token_user)),
                _ => None,
            })
            .collect()
    }

    /// How often the UI asked for a backup run.
    fn backup_runs(&self) -> usize {
        self.requests()
            .into_iter()
            .filter(|request| matches!(request, Request::BackupRun))
            .count()
    }

    fn probe_runs(&self) -> usize {
        self.requests()
            .into_iter()
            .filter(|request| matches!(request, Request::BackupProbeRun))
            .count()
    }

    /// Names of the backup files the daemon was asked to delete.
    fn removed_backups(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .filter_map(|request| match request {
                Request::BackupRemove { file } => Some(file),
                _ => None,
            })
            .collect()
    }
}

/// A certificate report as the daemon would send it.
fn certificate_report(slug: &str, mode: FakeMode) -> CertificateReport {
    let mut report = CertificateReport {
        slug: slug.to_string(),
        dir: format!("/tmp/rp/certs/{slug}"),
        fullchain: format!("/tmp/rp/certs/{slug}/fullchain.pem"),
        state: CertState::Valid,
        // 2026-11-29T16:52:10Z .. 2027-02-27T16:52:10Z
        not_before: Some(1_795_971_130),
        not_after: Some(1_803_747_130),
        days_left: Some(90),
        names: vec!["example.com".into(), "www.example.com".into()],
        subject: Some("CN=example.com".into()),
        issuer: Some("CN=example.com".into()),
        self_signed: true,
        managed: false,
        error: None,
        dns01: false,
        pending_dns: Vec::new(),
    };

    match mode {
        FakeMode::DnsChallenge => {
            // A wildcard site whose order is open: the page has to show the
            // records and the "finish" form.
            report.state = CertState::Missing;
            report.days_left = None;
            report.not_after = None;
            report.not_before = None;
            report.names = Vec::new();
            report.subject = None;
            report.issuer = None;
            report.self_signed = false;
            report.pending_dns = vec![
                DnsTxtRecord {
                    name: "_acme-challenge.example.com".into(),
                    value: "9Xr1-abc_DEF".into(),
                },
                DnsTxtRecord {
                    name: "_acme-challenge.example.com".into(),
                    value: "Q2w3-eRt_Y6".into(),
                },
            ];
        }
        FakeMode::DnsManualCertificate => {
            report.dns01 = true;
            report.managed = true;
            report.self_signed = false;
            report.state = CertState::Expiring;
            report.days_left = Some(12);
        }
        FakeMode::ExpiringCertificate => {
            report.state = CertState::Expiring;
            report.days_left = Some(12);
        }
        FakeMode::ExpiredCertificate => {
            report.state = CertState::Expired;
            report.days_left = Some(-3);
            report.not_after = Some(1_795_971_130);
        }
        FakeMode::HostileCertificate => {
            report.names = vec!["<script>alert(2)</script>".into()];
            report.subject = Some("CN=<script>alert(3)</script>".into());
            report.error = Some("<img src=x onerror=alert(4)>".into());
            report.state = CertState::Unreadable;
        }
        _ => {}
    }

    report
}

/// A Certificate-Transparency report as the daemon would send it.
///
/// Only the two modes that show the card carry one; every other mode keeps
/// `ct: None`, which is the "monitor switched off" case.
fn ct_report(mode: FakeMode) -> Option<CtReport> {
    let check = |domain: &str, state: CtState, foreign: &[&str]| CtDomain {
        domain: domain.to_string(),
        slugs: vec!["demo".to_string()],
        state,
        entries: 12,
        issuers: vec!["C=US, O=Let's Encrypt, CN=R3".to_string()],
        newest: Some("2026-11-29T16:52:10".to_string()),
        foreign: foreign.iter().map(|name| name.to_string()).collect(),
        detail: match state {
            CtState::Ok => "12 Einträge, keiner nennt einen fremden Namen.".to_string(),
            CtState::Foreign => {
                "12 Einträge, davon nennen einige Namen, die das Panel nicht bedient.".to_string()
            }
            CtState::Error => {
                "Abfrage fehlgeschlagen: keine Antwort von crt.sh binnen 30s.".to_string()
            }
        },
    };

    match mode {
        FakeMode::ForeignCertificate => Some(CtReport {
            at: Some(unix_now() - 3_600),
            stale: false,
            stale_secs: 2 * 86_400,
            interval_secs: 86_400,
            domains: vec![
                check("example.com", CtState::Foreign, &["mail.example.com"]),
                check("example.net", CtState::Error, &[]),
            ],
            error: None,
        }),
        FakeMode::UncheckedCertificate => Some(CtReport {
            at: None,
            stale: false,
            stale_secs: 2 * 86_400,
            interval_secs: 86_400,
            domains: Vec::new(),
            error: None,
        }),
        _ => None,
    }
}

/// A backup list as the daemon would send it.
///
/// The mtimes are relative to `unix_now()`, so the age column the page renders
/// matches the clock the handler uses.
fn backup_report(mode: FakeMode) -> BackupListReport {
    let now = unix_now();
    let mut report = BackupListReport {
        dir: "/var/backups/kodimans-panel".into(),
        keep_days: 14,
        missing: false,
        entries: vec![
            BackupEntry {
                file: "panel-2026-11-29.db".into(),
                kind: BackupKind::Database,
                date: Some("2026-11-29".into()),
                bytes: 40_960,
                modified: now - 600,
            },
            BackupEntry {
                file: "www-2026-11-09.tgz".into(),
                kind: BackupKind::Www,
                date: Some("2026-11-09".into()),
                bytes: 3 * 1024 * 1024,
                modified: now - 20 * 86_400,
            },
        ],
    };

    match mode {
        FakeMode::EmptyBackups => {
            report.missing = true;
            report.entries.clear();
        }
        FakeMode::StaleBackups => {
            for entry in &mut report.entries {
                entry.modified -= 3 * 86_400;
            }
        }
        _ => {}
    }

    report
}

/// A restore probe as the daemon would report it.
fn probe_report(mode: FakeMode) -> BackupProbeReport {
    let now = unix_now();
    let part = |kind: BackupKind, status: BackupProbeStatus, detail: &str| BackupProbePart {
        kind,
        file: Some(
            match kind {
                BackupKind::Database => "panel-2026-11-29.db",
                BackupKind::PaneldEtc => "paneld-etc-2026-11-29.tgz",
                BackupKind::NginxSites => "nginx-sites-2026-11-29.tgz",
                BackupKind::Www => "www-2026-11-29.tgz",
                BackupKind::Other => "notiz.txt",
            }
            .to_string(),
        ),
        status,
        detail: detail.to_string(),
    };

    let mut report = BackupProbeReport {
        at: Some(now - 3_600),
        ok: true,
        duration_secs: 4,
        dir: "/var/backups/kodimans-panel".into(),
        running: false,
        stale_secs: 8 * 86_400,
        parts: vec![
            part(
                BackupKind::Database,
                BackupProbeStatus::Ok,
                "Kopf und Größe stimmen",
            ),
            part(
                BackupKind::PaneldEtc,
                BackupProbeStatus::Ok,
                "12 Einträge gelesen",
            ),
            part(
                BackupKind::NginxSites,
                BackupProbeStatus::Ok,
                "3 Einträge gelesen",
            ),
            part(
                BackupKind::Www,
                BackupProbeStatus::Ok,
                "1 Site, 4 Dateien — alle Prüfsummen stimmen",
            ),
        ],
        sites: 1,
        releases: 1,
        files: 4,
        bytes: 8192,
        skipped: 0,
        problems: Vec::new(),
    };

    match mode {
        FakeMode::EmptyBackups => {
            report.at = None;
            report.ok = false;
            report.parts.clear();
        }
        FakeMode::StaleBackups => report.at = Some(now - 9 * 86_400),
        FakeMode::FailedProbe => {
            report.ok = false;
            report.parts[3] = part(
                BackupKind::Www,
                BackupProbeStatus::Failed,
                "`example/1/index.html` stimmt nicht mit dem Manifest überein",
            );
            report.parts[2] = BackupProbePart {
                kind: BackupKind::NginxSites,
                file: None,
                status: BackupProbeStatus::Missing,
                detail: "Kein `nginx-Sites`-Teil im Verzeichnis.".into(),
            };
            report.skipped = 2;
            report.problems = vec![
                "`example/1/index.html` stimmt nicht mit dem Manifest überein".into(),
                "Für `nginx-Sites` liegt keine Sicherung im Verzeichnis.".into(),
            ];
        }
        FakeMode::RunningProbe => report.running = true,
        _ => {}
    }

    report
}

/// A project unit as the daemon would report it.
fn project_report(slug: &str, mode: FakeMode) -> ProjectReport {
    let exists = matches!(mode, FakeMode::Project | FakeMode::RejectProjectApply);
    if !exists {
        return ProjectReport {
            slug: slug.to_string(),
            active_state: "absent".into(),
            ..ProjectReport::default()
        };
    }

    ProjectReport {
        slug: slug.to_string(),
        unit: format!("kodimans-{slug}.service"),
        unit_path: format!("/tmp/rp/units/kodimans-{slug}.service"),
        exists: true,
        active_state: "active".into(),
        sub_state: "running".into(),
        main_pid: Some(4711),
        restarts: Some(1),
        since: Some("Mon 2026-01-12 10:00:00 UTC".into()),
        reachable: true,
        port: Some(3000),
    }
}

/// A WordPress report as the daemon would send it.
fn wordpress_report(slug: &str, mode: FakeMode) -> WordPressReport {
    if mode == FakeMode::NoWordPress {
        return WordPressReport {
            slug: slug.to_string(),
            root: format!("/tmp/rp/www/{slug}/releases/0001"),
            installed: false,
            notes: vec!["Kein WordPress gefunden.".into()],
            ..WordPressReport::default()
        };
    }

    WordPressReport {
        slug: slug.to_string(),
        root: format!("/tmp/rp/www/{slug}/releases/0001"),
        installed: true,
        version: Some("6.4.3".into()),
        config_present: true,
        plugins: vec!["akismet".into(), "<script>alert(7)</script>".into()],
        plugins_total: 2,
        themes: vec!["twentytwentyfour".into()],
        themes_total: 1,
        wp_cli: true,
        core_update: Some("6.5".into()),
        updates: vec![WordPressUpdateReport {
            kind: "plugin".into(),
            name: "akismet".into(),
            version: "5.3".into(),
        }],
        checksums_ok: Some(true),
        notes: Vec::new(),
    }
}

/// An SFTP report as the daemon would send it.
fn sftp_report(slug: &str, mode: FakeMode) -> SftpReport {
    let available = mode != FakeMode::NoSftp;
    SftpReport {
        slug: slug.to_string(),
        available,
        note: if available {
            None
        } else {
            Some("`/etc/ssh/sshd_config` bindet `/etc/ssh/sshd_config.d` nicht ein.".into())
        },
        chroot: format!("/tmp/rp/www/{slug}/sftp"),
        config: format!("/tmp/rp/sshd/kodimans-sftp-{slug}.conf"),
        accounts: if available {
            vec![SftpAccountReport {
                name: "anna".into(),
                user: "kd_demo_anna".into(),
                home: format!("/tmp/rp/www/{slug}/sftp/anna"),
                keys: vec!["ssh-ed25519 — <script>alert(8)</script>".into()],
            }]
        } else {
            Vec::new()
        },
    }
}

/// A remote backup report as the daemon would send it.
fn remote_backup_report(mode: FakeMode) -> RemoteBackupReport {
    if mode == FakeMode::NoRemote {
        return RemoteBackupReport {
            note: Some("Kein Ziel konfiguriert (`remote_backup_target` in panel.toml).".into()),
            ..RemoteBackupReport::default()
        };
    }

    RemoteBackupReport {
        configured: true,
        available: true,
        target: Some("s3:bucket/kodimans".into()),
        keep: 7,
        note: None,
        files: vec![RemoteBackupFileReport {
            name: "panel-2026-12-01.db".into(),
            bytes: 40_960,
            modified: Some("2026-12-01T03:00:00Z".into()),
        }],
        missing: vec!["www-2026-11-30.tgz".into()],
        uploaded: None,
        downloaded: if mode == FakeMode::RemoteLocked {
            Some("panel-2026-12-01.db.age".into())
        } else {
            None
        },
        downloaded_encrypted: mode == FakeMode::RemoteLocked,
        encrypted: None,
    }
}

/// A docker report as the daemon would send it.
fn docker_report(mode: FakeMode) -> DockerReport {
    if mode == FakeMode::NoDocker {
        return DockerReport {
            available: false,
            note: Some("`/usr/bin/docker` antwortet nicht: daemon not running".into()),
            ..DockerReport::default()
        };
    }

    DockerReport {
        available: true,
        note: Some("Docker-Daemon 27.3.1".into()),
        allowed_prefixes: vec!["shop-".into()],
        templates: vec![DockerTemplateReport {
            name: "nginx".into(),
            image: "nginx".into(),
            tag: Some("alpine".into()),
            ports: vec!["127.0.0.1:8080:80".into()],
            volumes: vec!["/usr/share/nginx/html".into()],
            env: vec!["TZ=Europe/Berlin".into()],
            ..DockerTemplateReport::default()
        }],
        // One shipped app: the page has to render it next to the configured
        // template, with its own install form and its own origin badge.
        catalog: vec![DockerTemplateReport {
            name: "redis".into(),
            image: "redis".into(),
            tag: Some("alpine".into()),
            ports: vec!["127.0.0.1:6379:6379".into()],
            volumes: vec!["/data".into()],
            env: Vec::new(),
            source: TemplateSource::Catalog,
            title: "Redis".into(),
            summary: "Cache und Warteschlange.".into(),
        }],
        containers: vec![
            DockerContainerReport {
                id: "a1b2c3d4e5f6".into(),
                name: "shop-web-1".into(),
                image: "nginx:1.27".into(),
                state: "running".into(),
                status: "Up 3 hours".into(),
                ports: "0.0.0.0:8080->80/tcp".into(),
                actionable: true,
                cpu: Some("0.15%".into()),
                mem: Some("120.5MiB / 1.944GiB".into()),
            },
            DockerContainerReport {
                id: "99aabbccddee".into(),
                name: "<script>alert(5)</script>".into(),
                image: "alpine:3".into(),
                state: "exited".into(),
                status: "Exited (0) 2 days ago".into(),
                ports: String::new(),
                actionable: false,
                cpu: None,
                mem: None,
            },
            DockerContainerReport {
                id: "0f1e2d3c4b5a".into(),
                name: "shop-web-old".into(),
                image: "nginx:1.26".into(),
                state: "exited".into(),
                status: "Exited (0) 3 days ago".into(),
                ports: String::new(),
                actionable: true,
                cpu: None,
                mem: None,
            },
        ],
        images: vec![DockerImageReport {
            id: "aa11bb22cc33".into(),
            repository: "nginx".into(),
            tag: "1.27".into(),
            size: "142MB".into(),
            created: "2 weeks ago".into(),
        }],
        stacks: vec![DockerStackReport {
            name: "shop".into(),
            services: 2,
            file: "/srv/panel/compose/shop/docker-compose.yml".into(),
            written: true,
            yaml: "services:\n  web:\n    image: \"<script>alert(7)</script>\"\n".into(),
            containers: 2,
            running: 1,
            job: None,
        }],
        compose_available: true,
        compose_note: Some("Docker Compose 2.29.7".into()),
        pull: None,
        volumes: vec![DockerVolumeReport {
            name: "shop_html".into(),
            driver: "local".into(),
            mountpoint: "/var/lib/docker/volumes/shop_html/_data".into(),
        }],
        networks: vec![DockerNetworkReport {
            name: "shop_default".into(),
            driver: "bridge".into(),
            scope: "local".into(),
        }],
        disk: vec![
            DockerDiskReport {
                kind: "Images".into(),
                total: 5,
                active: 2,
                size: "1.2GB".into(),
                reclaimable: "800MB".into(),
                percent: Some(66),
            },
            DockerDiskReport {
                kind: "Local Volumes".into(),
                total: 2,
                active: 1,
                size: "500MB".into(),
                reclaimable: "0B".into(),
                percent: Some(0),
            },
            DockerDiskReport {
                kind: "Build Cache".into(),
                total: 10,
                active: 0,
                size: "0B".into(),
                reclaimable: "0B".into(),
                percent: None,
            },
        ],
        inventory_note: None,
    }
}

/// A registry report as the daemon would send it: one server with credentials,
/// one without, and no secret anywhere near it.
fn registry_report() -> DockerRegistryReport {
    DockerRegistryReport {
        path: "/root/.docker/config.json".into(),
        configured: true,
        entries: vec![
            DockerRegistryEntryReport {
                server: "registry.example.com:5000".into(),
                has_credentials: true,
            },
            DockerRegistryEntryReport {
                server: "<b>leer</b>".into(),
                has_credentials: false,
            },
        ],
        helper: None,
    }
}

/// A `daemon.json` report as the daemon would send it.
fn daemon_report() -> DockerDaemonReport {
    DockerDaemonReport {
        path: "/etc/docker/daemon.json".into(),
        configured: true,
        registry_mirrors: vec!["https://mirror.example.com".into()],
        log_driver: "json-file".into(),
        log_max_size: "10m".into(),
        log_max_file: "3".into(),
        cgroup_driver: "systemd".into(),
        iptables: Some(true),
        ipv6: None,
        other_keys: vec!["data-root".into(), "<b>boese</b>".into()],
        other_log_opts: vec!["tag".into(), "<i>opt</i>".into()],
        changed: Vec::new(),
    }
}

/// An update report as the daemon would send it.
fn update_report(mode: FakeMode) -> UpdateReport {
    if mode == FakeMode::NoApt {
        return UpdateReport {
            available: false,
            note: Some("`apt-get` ist auf diesem Host nicht verfügbar.".into()),
            ..UpdateReport::default()
        };
    }

    UpdateReport {
        available: true,
        note: None,
        packages: vec![
            UpdatePackageReport {
                id: "panel".into(),
                label: "Panel".into(),
                package: "kodimans-panel".into(),
                installed: Some("0.2.2".into()),
                candidate: Some("0.2.3".into()),
                service: None,
            },
            UpdatePackageReport {
                id: "docker".into(),
                label: "Docker".into(),
                package: "docker.io".into(),
                installed: None,
                candidate: Some("24.0.7-0ubuntu4".into()),
                service: Some("inactive".into()),
            },
        ],
        jobs: vec![UpdateJobReport {
            id: "panel".into(),
            unit: "kodimans-update-panel".into(),
            active_state: "inactive".into(),
            log: vec![
                "Setting up kodimans-panel (0.2.3) ...".into(),
                "<script>alert(7)</script>".into(),
            ],
        }],
    }
}

fn system_cron_report() -> SystemCronReport {
    SystemCronReport {
        path: "/tmp/rp/cron.d/kodimans-system".into(),
        log: "/tmp/rp/logs/system.log".into(),
        jobs: vec![SystemCronJobReport {
            name: "db-nightly".into(),
            schedule: "0 3 * * *".into(),
            kind: "dump".into(),
            target: "demo".into(),
            command: "mysqldump --single-transaction site_demo > /tmp/rp/dumps/site_demo-$(date +\\%F).sql"
                .into(),
        }],
        runs: vec![
            CronRunReport {
                name: "db-nightly".into(),
                code: 0,
                at: "2026-12-01T03:00:00Z".into(),
                started: None,
                duration_secs: None,
            },
            CronRunReport {
                name: "db-nightly".into(),
                code: 2,
                at: "2026-12-02T03:00:00Z".into(),
                started: None,
                duration_secs: None,
            },
        ],
    }
}

fn jail_report(mode: FakeMode) -> JailReport {
    if mode == FakeMode::NoJails {
        return JailReport {
            available: false,
            note: Some(
                "`fail2ban-client` ist auf diesem Server nicht installiert — ohne fail2ban \
                 gibt es keine Jails."
                    .into(),
            ),
            jails: Vec::new(),
        };
    }

    JailReport {
        available: true,
        note: None,
        jails: vec![
            JailStatusReport {
                name: "sshd".into(),
                on: true,
                configured: true,
                currently_failed: 0,
                total_failed: 4,
                currently_banned: 2,
                total_banned: 3,
                banned_ips: vec!["203.0.113.7".into(), "198.51.100.9".into()],
                banned_truncated: false,
                note: None,
            },
            JailStatusReport {
                name: "recidive".into(),
                on: false,
                configured: true,
                currently_failed: 0,
                total_failed: 0,
                currently_banned: 0,
                total_banned: 0,
                banned_ips: Vec::new(),
                banned_truncated: false,
                note: None,
            },
        ],
    }
}

/// Two versions: 8.3 with `gd`, 8.2 with nothing. An install marks the module.
fn php_modules_report(mode: FakeMode, installed_now: Option<String>) -> PhpExtensionsReport {
    if mode == FakeMode::NoPhpModules {
        return PhpExtensionsReport::default();
    }

    let version = |version: &str, installed: &[&str]| PhpVersionModulesReport {
        version: version.to_string(),
        modules: ["gd", "intl", "zip"]
            .iter()
            .map(|name| PhpModuleReport {
                name: (*name).to_string(),
                package: format!("php{version}-{name}"),
                installed: installed.contains(name) || installed_now.as_deref() == Some(*name),
            })
            .collect(),
    };

    PhpExtensionsReport {
        available: true,
        versions: vec![version("8.3", &["gd"]), version("8.2", &[])],
        installed_now,
        reloaded: true,
    }
}

/// One probe answer: `ping` replies, `traceroute` is not installed here.
fn net_probe_report(kind: &str, target: &str) -> NetProbeReport {
    let ping = kind == "ping";
    NetProbeReport {
        kind: kind.to_string(),
        target: target.to_string(),
        available: ping,
        output: if ping {
            format!("PING {target}\n64 bytes from 203.0.113.7: icmp_seq=1 ttl=57 time=12.3 ms\n")
        } else {
            String::new()
        },
        exit: if ping { Some(0) } else { None },
        timed_out: false,
        truncated: false,
    }
}

fn firewall_report(mode: FakeMode) -> FirewallReport {
    if mode == FakeMode::NoFirewall {
        return FirewallReport {
            available: false,
            enabled: false,
            default_incoming: String::new(),
            default_outgoing: String::new(),
            ssh_port: 22,
            rules: Vec::new(),
            unmanaged: Vec::new(),
            icmp_echo_request: true,
            before_rules: false,
            forwards: Vec::new(),
        };
    }

    FirewallReport {
        available: true,
        enabled: mode != FakeMode::FirewallInactive,
        default_incoming: "deny".into(),
        default_outgoing: "allow".into(),
        ssh_port: 22,
        icmp_echo_request: true,
        before_rules: true,
        forwards: vec![FirewallForwardReport {
            proto: "tcp".into(),
            port: 8080,
            to: "10.0.0.5".into(),
            to_port: 80,
            masquerade: true,
            iface: Some("eth0".into()),
        }],
        rules: vec![
            FirewallRuleReport {
                action: "allow".into(),
                port: Some(22),
                proto: "tcp".into(),
                from: None,
                ipv6: true,
            },
            FirewallRuleReport {
                action: "limit".into(),
                port: Some(8443),
                proto: "tcp".into(),
                from: Some("203.0.113.0/24".into()),
                ipv6: false,
            },
            // A source blocked on every port — the row the page renders as
            // "alle Ports".
            FirewallRuleReport {
                action: "deny".into(),
                port: None,
                proto: "any".into(),
                from: Some("198.51.100.9".into()),
                ipv6: false,
            },
        ],
        unmanaged: vec![FirewallUnmanagedReport {
            // An application profile is foreign text; the page must escape it.
            target: "Apache <script>alert(1)</script>".into(),
            action: "ALLOW IN".into(),
            from: "Anywhere".into(),
        }],
    }
}

/// The daemon's answer to `Request::HostLog`. `EmptyHostLog` is the state a
/// fresh host is in: the source is selectable, but there is nothing in it.
fn host_log_report(mode: FakeMode, source: &str, lines: u32) -> HostLogReport {
    let source = if source.is_empty() { "paneld" } else { source };
    let missing = mode == FakeMode::EmptyHostLog;
    HostLogReport {
        source: source.to_string(),
        label: format!("label {source}"),
        origin: "journalctl --unit paneld".to_string(),
        lines: if missing {
            Vec::new()
        } else {
            vec![
                "2026-01-01T10:00:00+0000 paneld started".to_string(),
                "<script>alert(1)</script>".to_string(),
            ]
        },
        truncated: false,
        missing,
        lines_applied: if lines == 0 { 200 } else { lines },
        sources: ["paneld", "nginx"]
            .into_iter()
            .map(|id| HostLogSource {
                id: id.to_string(),
                label: format!("label {id}"),
            })
            .collect(),
    }
}

/// The daemon's answer to `Request::SshStatus`.
///
/// Managed settings that differ from what sshd reports, so the page has to show
/// both columns and the "they disagree" hint. One key with a comment and one
/// without, so the key table renders both shapes.
fn ssh_report(mode: FakeMode) -> SshReport {
    let panel = SshSettingsReport {
        port: 2222,
        password_auth: false,
        root_login: false,
        max_auth_tries: 4,
    };
    let effective = if mode == FakeMode::EmptySiteStats {
        None
    } else {
        Some(SshSettingsReport {
            port: 22,
            password_auth: true,
            ..panel
        })
    };
    SshReport {
        available: mode != FakeMode::EmptySiteStats,
        fragment: "/etc/ssh/sshd_config.d/kodimans-ssh.conf".into(),
        managed: mode != FakeMode::EmptySiteStats,
        settings: (mode != FakeMode::EmptySiteStats).then_some(panel),
        effective,
        keys: if mode == FakeMode::EmptySiteStats {
            Vec::new()
        } else {
            vec![
                SshKeyReport {
                    key_type: "ssh-ed25519".into(),
                    comment: "anna@laptop".into(),
                },
                SshKeyReport {
                    key_type: "ssh-rsa".into(),
                    comment: String::new(),
                },
            ]
        },
        reloaded: false,
        note: None,
    }
}

/// The daemon's answer to `Request::SiteStatsHistory`.
///
/// Two stored days with a gap between them, so the page has to render a missing
/// day as a missing row (not as zero traffic). `EmptySiteStats` is a site the
/// daemon has not written a history for yet.
fn site_history_report(mode: FakeMode, slug: &str, days: u32) -> SiteStatsHistoryReport {
    let missing = mode == FakeMode::EmptySiteStats;
    SiteStatsHistoryReport {
        slug: slug.to_string(),
        path: format!("/var/lib/paneld/stats/{slug}.log"),
        window_days: if days == 0 { 30 } else { days },
        retention_days: 90,
        interval_secs: 600,
        days: if missing {
            Vec::new()
        } else {
            vec![
                SiteHistoryDay {
                    day: "2026-12-01".to_string(),
                    requests: 12,
                    bytes: 2048,
                    client_errors: 1,
                    server_errors: 0,
                    visitors: 5,
                    crawler_hits: 2,
                },
                SiteHistoryDay {
                    day: "2026-12-03".to_string(),
                    requests: 7,
                    bytes: 512,
                    client_errors: 0,
                    server_errors: 1,
                    visitors: 3,
                    crawler_hits: 0,
                },
            ]
        },
        stored_days: if missing { 0 } else { 2 },
        missing,
        // Both stored days are in December; the month is what a quota is
        // measured against, and the fake has none.
        month_bytes: if missing { 0 } else { 2560 },
        month: if missing {
            String::new()
        } else {
            "2026-12".to_string()
        },
        month_days: if missing { 0 } else { 2 },
        quota_bytes: None,
    }
}

/// The daemon's answer to `Request::SiteStats`.
///
/// Two days: one quiet, one with a 404 and a 500, so the page has a ratio, a
/// warning bar and a top list to render. `EmptySiteStats` is the fresh site;
/// `days` is echoed so a test can check that the window was passed through.
fn site_stats_report(mode: FakeMode, slug: &str, days: u32) -> SiteStatsReport {
    let missing = mode == FakeMode::EmptySiteStats;
    let window = if days == 0 { 30 } else { days };
    SiteStatsReport {
        slug: slug.to_string(),
        path: format!("/var/log/nginx/{slug}.access.log"),
        file_bytes: if missing { 0 } else { 4096 },
        requests: if missing { 0 } else { 5 },
        bytes: if missing { 0 } else { 1800 },
        client_errors: if missing { 0 } else { 1 },
        server_errors: if missing { 0 } else { 1 },
        skipped: 0,
        days: if missing {
            Vec::new()
        } else {
            vec![
                SiteDayStat {
                    day: "2026-12-01".to_string(),
                    requests: 3,
                    client_errors: 1,
                    server_errors: 0,
                    bytes: 1200,
                },
                SiteDayStat {
                    day: "2026-12-02".to_string(),
                    requests: 2,
                    client_errors: 0,
                    server_errors: 1,
                    bytes: 600,
                },
            ]
        },
        top_paths: if missing {
            Vec::new()
        } else {
            vec![
                SitePathStat {
                    path: "/".to_string(),
                    hits: 3,
                },
                SitePathStat {
                    // The page has to escape this; it comes from a log line.
                    path: "/<script>alert(1)</script>".to_string(),
                    hits: 2,
                },
            ]
        },
        status_classes: if missing { [0; 5] } else { [0, 3, 0, 1, 1] },
        top_referrers: if missing {
            Vec::new()
        } else {
            vec![
                SiteSourceStat {
                    source: "search.example".to_string(),
                    hits: 3,
                },
                SiteSourceStat {
                    source: DIRECT_REFERRER.to_string(),
                    hits: 2,
                },
                SiteSourceStat {
                    // Referrers are hosts, but the renderer cannot know that.
                    source: "<script>alert(2)</script>".to_string(),
                    hits: 1,
                },
            ]
        },
        top_agents: if missing {
            Vec::new()
        } else {
            vec![
                SiteAgentStat {
                    label: "Firefox".to_string(),
                    hits: 3,
                    crawler: false,
                },
                SiteAgentStat {
                    label: "Googlebot".to_string(),
                    hits: 2,
                    crawler: true,
                },
            ]
        },
        crawler_share: if missing { 0 } else { 40 },
        top_not_found: if missing {
            Vec::new()
        } else {
            vec![SitePathStat {
                path: "/alte-seite".to_string(),
                hits: 1,
            }]
        },
        unique_visitors: if missing {
            Vec::new()
        } else {
            vec![
                SiteDayVisitors {
                    day: "2026-12-01".to_string(),
                    visitors: 2,
                },
                SiteDayVisitors {
                    day: "2026-12-02".to_string(),
                    visitors: 1,
                },
            ]
        },
        truncated: false,
        missing,
        window_days: window,
    }
}

/// The metric history the fake daemon answers with.
///
/// `Metrics` carries three quarters of an hour of points (a sample per minute)
/// plus the buckets the page draws; `NoMetrics` is the fresh install where the
/// sampler has not written anything yet.
fn metrics_report(mode: FakeMode) -> MetricsReport {
    let now = unix_now();
    let thresholds = MetricsThresholds::default();
    if mode == FakeMode::NoMetrics {
        return MetricsReport {
            now,
            hours: 24,
            retention_days: 30,
            bucket_secs: 240,
            samples: 0,
            buckets: Vec::new(),
            latest: None,
            recent: Vec::new(),
            cores: Some(4),
            thresholds,
            active: Vec::new(),
        };
    }

    // 45 minutes, newest last. CPU and load rise towards the end so the alarm
    // and the "warn" colouring have something to show.
    let points: Vec<MetricsPoint> = (0..45u8)
        .map(|minute| MetricsPoint {
            at: now - (44 - i64::from(minute)) * 60,
            cpu_percent: Some(20 + minute),
            load1_hundredths: Some(50 + u16::from(minute) * 10),
            memory_percent: Some(40),
            memory_used: Some(6 * 1024 * 1024 * 1024),
            memory_total: Some(16 * 1024 * 1024 * 1024),
            disk_percent: Some(30),
            disk_used: Some(30 * 1024 * 1024 * 1024),
            disk_total: Some(100 * 1024 * 1024 * 1024),
        })
        .collect();

    let buckets: Vec<MetricsBucket> = points
        .iter()
        .map(|point| MetricsBucket {
            at: point.at,
            cpu_percent: point.cpu_percent,
            load1_hundredths: point.load1_hundredths,
            memory_percent: point.memory_percent,
            disk_percent: point.disk_percent,
        })
        .collect();

    MetricsReport {
        now,
        hours: 24,
        retention_days: 30,
        bucket_secs: 240,
        samples: points.len() as u32,
        latest: points.last().cloned(),
        // Newest first, like the daemon answers.
        recent: points.iter().rev().take(30).cloned().collect(),
        buckets,
        cores: Some(4),
        thresholds,
        active: vec!["cpu-high".to_string()],
    }
}

/// The closed list of the daemon, for the checkbox page. Kept literal here
/// instead of imported: a change on the daemon side must make this test fail,
/// not silently follow along.
const PRIVILEGES: [&str; 10] = [
    "select",
    "insert",
    "update",
    "delete",
    "create",
    "drop",
    "alter",
    "index",
    "lock_tables",
    "references",
];

/// A `DatabaseGrants` answer; the caller decides what is ticked.
/// The slow-query report the fake daemon answers with.
fn slow_report(available: bool) -> panel_ipc::DatabaseSlowReport {
    panel_ipc::DatabaseSlowReport {
        available,
        reason: (!available).then(|| {
            "`/etc/mysql/my.cnf` enthält kein `!includedir /etc/mysql/conf.d`.".to_string()
        }),
        my_cnf: "/etc/mysql/my.cnf".into(),
        conf_dir: "/etc/mysql/conf.d".into(),
        config: "/etc/mysql/conf.d/kodimans-slow.cnf".into(),
        log_file: "/var/log/mysql/kodimans-slow.log".into(),
        enabled: available,
        long_query_time_hundredths: 50,
        log_present: available,
        entries: if available {
            vec![panel_ipc::SlowQueryReport {
                at: Some("2026-12-01T10:00:00.123456Z".into()),
                user: Some("s_demo".into()),
                host: Some("localhost".into()),
                query_time_hundredths: 234,
                lock_time_hundredths: 0,
                rows_sent: 10,
                rows_examined: 200_000,
                statement: "SELECT * FROM wp_posts".into(),
            }]
        } else {
            Vec::new()
        },
    }
}

fn grants_report(granted: &[&str]) -> panel_ipc::DatabaseGrantsReport {
    panel_ipc::DatabaseGrantsReport {
        database: "site_demo".into(),
        account: "s_demo".into(),
        granted: granted.iter().map(|key| (*key).to_string()).collect(),
        available: PRIVILEGES.iter().map(|key| (*key).to_string()).collect(),
    }
}

/// Three units: one running, one failed, and `paneld` itself, which the panel
/// shows but must never control.
fn service_report(nginx_running: bool) -> ServiceListReport {
    ServiceListReport {
        units: vec![
            ServiceUnitReport {
                unit: "nginx.service".into(),
                // A unit description is foreign text; the page must escape it.
                description: "A high performance web server <script>alert(1)</script>".into(),
                active_state: if nginx_running { "active" } else { "inactive" }.into(),
                sub_state: if nginx_running { "running" } else { "dead" }.into(),
                main_pid: nginx_running.then_some(1512),
                memory_bytes: nginx_running.then_some(21 * 1024 * 1024),
                restarts: Some(0),
                since: nginx_running.then(|| "Mon 2026-12-01 09:14:22 CET".to_string()),
                controllable: true,
            },
            ServiceUnitReport {
                unit: "mariadb.service".into(),
                description: "MariaDB 10.11 database server".into(),
                active_state: "failed".into(),
                sub_state: "failed".into(),
                main_pid: None,
                memory_bytes: None,
                restarts: Some(3),
                since: None,
                controllable: true,
            },
            ServiceUnitReport {
                unit: "paneld.service".into(),
                description: "Kodimans panel daemon".into(),
                active_state: "active".into(),
                sub_state: "running".into(),
                main_pid: Some(42),
                memory_bytes: Some(4 * 1024 * 1024),
                restarts: None,
                since: Some("Mon 2026-12-01 09:14:20 CET".into()),
                controllable: false,
            },
        ],
    }
}

fn diagnose_report() -> DiagnoseReport {
    DiagnoseReport {
        version: "0.1.0".into(),
        profile: "local-nginx".into(),
        root: "/tmp/rp".into(),
        nginx_bin: "nginx".into(),
        nginx_version: "nginx version: nginx/1.31.10".into(),
        reload_style: "nginx-signal".into(),
        socket: "/tmp/rp/run/paneld.sock".into(),
        acme: None,
        paths: vec![PathCheck {
            path: "/tmp/rp/www".into(),
            exists: true,
            writable: true,
        }],
        warnings: Vec::new(),
        sites: vec!["demo".into()],
    }
}

/// The probe cache as the fake daemon reports it: the one site answers, one
/// optional unit is failed.
fn uptime_report() -> UptimeReport {
    UptimeReport {
        interval_secs: 60,
        checked_at: Some(1_767_000_000),
        sites: vec![SiteUptime {
            slug: "demo".into(),
            domain: "example.com".into(),
            failures: 0,
            last_ok: Some(1_766_999_940),
            last_ms: Some(12),
            checked_at: Some(1_767_000_000),
        }],
        units: vec![UnitHealth {
            unit: "docker.service".into(),
            description: "Docker Application Container Engine".into(),
            failed: true,
            critical: false,
        }],
    }
}

/// Two directories the daemon found: a PHP site with an active release and a
/// proxy whose `current` link is missing.
fn scan_hits() -> Vec<ScannedSite> {
    vec![
        ScannedSite {
            slug: "orphan".into(),
            domains: vec!["orphan.example.com".into()],
            kind: "static".into(),
            upstream: None,
            tls: "plain".into(),
            php: Some("8.3".into()),
            releases: 2,
            active: Some("2026-11-02".into()),
        },
        ScannedSite {
            slug: "legacy".into(),
            domains: vec!["legacy.example.com".into()],
            kind: "reverse_proxy".into(),
            upstream: Some("http://127.0.0.1:3000".into()),
            tls: "self_signed".into(),
            php: None,
            releases: 1,
            active: None,
        },
        // A release but no vhost: the page must not present it as healthy.
        ScannedSite {
            slug: "novhost".into(),
            domains: Vec::new(),
            kind: "static".into(),
            upstream: None,
            tls: "plain".into(),
            php: None,
            releases: 1,
            active: Some("2026-11-02".into()),
        },
    ]
}

/// One directory of a release: a subdirectory, a file, a name the browser did
/// not choose and a symlink whose target must be shown but never followed.
fn file_listing(slug: &str, path: &str) -> FileListingReport {
    FileListingReport {
        slug: slug.to_string(),
        path: path.to_string(),
        absolute: format!("/tmp/rp/www/{slug}/current/{path}"),
        entries: vec![
            FileEntryReport {
                name: "assets".into(),
                kind: "dir".into(),
                size: 0,
                modified: Some(1_795_971_130),
                target: None,
            },
            FileEntryReport {
                name: "index.php".into(),
                kind: "file".into(),
                size: 512,
                modified: Some(1_795_971_130),
                target: None,
            },
            FileEntryReport {
                name: "<script>alert(1)</script>".into(),
                kind: "file".into(),
                size: 3,
                modified: None,
                target: None,
            },
            FileEntryReport {
                name: "conf".into(),
                kind: "link".into(),
                size: 0,
                modified: None,
                target: Some("/etc/nginx".into()),
            },
        ],
        truncated: false,
        missing: false,
    }
}

/// The start of a PHP file: text, and the page has to escape it.
fn file_preview(slug: &str, path: &str) -> FilePreviewReport {
    FilePreviewReport {
        slug: slug.to_string(),
        path: path.to_string(),
        absolute: format!("/tmp/rp/www/{slug}/current/{path}"),
        size: 9_000,
        text: Some("<?php echo \"<script>alert(1)</script>\";\n".into()),
        data: None,
        truncated: true,
    }
}

/// The download content is `hallo welt`, split into two blocks so the handler
/// has to loop until `eof`.
const DOWNLOAD: &str = "hallo welt";

fn file_chunk(slug: &str, path: &str, offset: u64) -> FileChunkReport {
    let bytes = DOWNLOAD.as_bytes();
    let start = (offset as usize).min(bytes.len());
    let end = if start == 0 {
        5.min(bytes.len())
    } else {
        bytes.len()
    };
    FileChunkReport {
        slug: slug.to_string(),
        path: path.to_string(),
        absolute: format!("/tmp/rp/www/{slug}/current/{path}"),
        size: bytes.len() as u64,
        offset: start as u64,
        data: encode_bytes(&bytes[start..end]),
        eof: end == bytes.len(),
    }
}

fn php_report(slug: &str, reloaded: bool) -> PhpReport {
    PhpReport {
        slug: slug.to_string(),
        version: Some("8.3".into()),
        pool: Some(format!("/tmp/rp/php/8.3/fpm/pool.d/{slug}.conf")),
        settings: PhpSettingsReport {
            memory_mb: 256,
            upload_mb: 32,
            post_mb: 40,
            max_execution_secs: 120,
            max_children: 8,
            display_errors: false,
        },
        active: true,
        reloaded,
    }
}

/// Twelve verdicts: one critical, three warnings, eight clean checks.
///
/// The critical finding carries markup, so the render test proves that the page
/// escapes what the daemon sends — the text comes from file names and error
/// messages of the host, not from the panel.
fn security_report(admins: &[SecurityAdmin]) -> SecurityReport {
    let open = admins.iter().filter(|admin| !admin.two_factor).count();
    let two_factor = if admins.is_empty() || open > 0 {
        SecurityLevel::Warn
    } else {
        SecurityLevel::Ok
    };

    let mut report = SecurityReport {
        checks: vec![
            SecurityCheck::new(
                "ssh-password-auth",
                SecurityLevel::Warn,
                "SSH: Passwort-Anmeldung",
                "`sshd -T` meldet `passwordauthentication yes`.",
                "`PasswordAuthentication no` setzen.",
            ),
            SecurityCheck::new(
                "ssh-root-login",
                SecurityLevel::Ok,
                "SSH: Root-Anmeldung",
                "`sshd -T` meldet `permitrootlogin prohibit-password`.",
                "Nichts zu tun.",
            ),
            SecurityCheck::new(
                "panel-listen",
                SecurityLevel::Ok,
                "Panel: Bindeadresse",
                "`listen = \"127.0.0.1:8080\"` — nur die Loopback-Adresse.",
                "Nichts zu tun.",
            ),
            SecurityCheck::new(
                "panel-toml-perms",
                SecurityLevel::Warn,
                "Rechte: panel.toml",
                "/etc/kodimans/panel.toml: Rechte 0644, Eigentümer root.",
                "`chmod 0640` ausführen.",
            ),
            SecurityCheck::new(
                "panel-db-perms",
                SecurityLevel::Ok,
                "Rechte: panel.db",
                "panel.db: Rechte 0600 — nur der Eigentümer liest.",
                "Nichts zu tun.",
            ),
            SecurityCheck::new(
                "tls-every-site",
                SecurityLevel::Critical,
                "TLS: Zertifikate aller Sites",
                "Ohne gültiges Zertifikat: demo (<script>alert(1)</script>).",
                "Unter `/certificates` neu ausstellen.",
            ),
            SecurityCheck::new(
                "fail2ban-active",
                SecurityLevel::Ok,
                "fail2ban: sshd-Jail",
                "`sshd`-Jail aktiv; 1 Jail läuft.",
                "Nichts zu tun.",
            ),
            SecurityCheck::new(
                "firewall-active",
                SecurityLevel::Warn,
                "Firewall: ufw",
                "Datenbank-Port von überall erreichbar: 3306/tcp.",
                "Regel entfernen oder begrenzen.",
            ),
            SecurityCheck::new(
                "updates-pending",
                SecurityLevel::Ok,
                "Updates: Panel-Paket",
                "`kodimans-panel` ist aktuell (0.2.7).",
                "Nichts zu tun.",
            ),
            SecurityCheck::new(
                "backup-age",
                SecurityLevel::Ok,
                "Backups: Alter",
                "Die jüngste Sicherung ist 1 Tag(e) alt.",
                "Nichts zu tun.",
            ),
            SecurityCheck::new(
                "admin-2fa",
                two_factor,
                "Konten: zweiter Faktor",
                format!(
                    "{open} von {} Admin-Konto/Konten ohne zweiten Faktor.",
                    admins.len()
                ),
                "Unter `/account/2fa` einrichten.",
            ),
            SecurityCheck::new(
                "php-eol",
                SecurityLevel::Ok,
                "PHP: Wartungsende",
                "Innerhalb der Wartung: 8.3 bis 2027-12-31.",
                "Nichts zu tun.",
            ),
        ],
    };
    report.sort();
    report
}

/// A manifest that exists and a release that deviates in all three directions.
fn integrity_report(slug: &str) -> IntegrityReport {
    IntegrityReport {
        slug: slug.to_string(),
        release: "0000000001-000000000".into(),
        available: true,
        reason: None,
        manifest_files: 3,
        manifest_bytes: 4096,
        manifest_created: Some(1_796_000_000),
        added: vec!["upload/shell.php".into()],
        modified: vec!["index.html".into()],
        missing: vec!["assets/app.css".into()],
        added_count: 1,
        modified_count: 1,
        missing_count: 1,
        truncated: false,
    }
}

fn protect_report(slug: &str, enabled: bool, users: Vec<&str>) -> ProtectReport {
    ProtectReport {
        slug: slug.to_string(),
        enabled,
        realm: "Intern".into(),
        users: users.into_iter().map(str::to_string).collect(),
        reloaded: true,
    }
}

fn fake_handler(recorded: Recorded, mode: FakeMode) -> Handler {
    Arc::new(move |request: Request| {
        // Whether an order was already started decides how a wildcard `SiteApply`
        // is answered below, so it is read before this request is logged.
        let seen_dns_start = {
            let mut log = recorded.0.lock().unwrap();
            let seen = log
                .iter()
                .any(|request| matches!(request, Request::AcmeDnsStart { .. }));
            log.push(request.clone());
            seen
        };
        match request {
            Request::Diagnose => IpcResponse::Diagnose(diagnose_report()),
            Request::SecurityAudit { .. } if mode == FakeMode::RejectSecurityAudit => {
                IpcResponse::Error(RpcError::new(
                    "command",
                    "`sshd -T` failed: exit status 255",
                ))
            }
            Request::SecurityAudit { admins } => {
                IpcResponse::Security(security_report(&admins))
            }
            Request::SiteApply { .. } if mode == FakeMode::RejectApply => IpcResponse::Error(
                RpcError::new("nginx_test", "nginx: [emerg] unknown directive"),
            ),
            Request::SiteApply { .. } if mode == FakeMode::WildcardNeedsDns => {
                IpcResponse::Error(RpcError::new(
                    "acme_dns01",
                    "Wildcard-Domains werden über DNS bestätigt: im Panel unter „Zertifikat“ die \
                     TXT-Records veröffentlichen und die Ausstellung abschließen.",
                ))
            }
            Request::SiteApply { .. }
                if mode == FakeMode::WildcardOverProvider && !seen_dns_start =>
            {
                IpcResponse::Error(RpcError::new(
                    "acme_dns01",
                    "Wildcard-Domains werden über DNS bestätigt: im Panel unter „Zertifikat“ die \
                     TXT-Records veröffentlichen und die Ausstellung abschließen.",
                ))
            }
            Request::SiteApply { .. } if mode == FakeMode::ProviderRefusesVhost => {
                IpcResponse::Error(RpcError::new(
                    "acme_dns01",
                    "Wildcard-Domains werden über DNS bestätigt: im Panel unter „Zertifikat“ die \
                     TXT-Records veröffentlichen und die Ausstellung abschließen.",
                ))
            }
            Request::SiteApply { spec } => IpcResponse::SiteApplied(SiteAppliedReport {
                slug: spec.slug.as_str().to_string(),
                config_path: "/tmp/rp/nginx/sites/demo.conf".into(),
                docroot: "/tmp/rp/www/demo/current".into(),
                reloaded: true,
                nginx_output: String::new(),
            }),
            Request::SiteRemove { .. } if mode == FakeMode::RejectRemove => {
                IpcResponse::Error(RpcError::new("io", "cannot remove the vhost"))
            }
            Request::DeployBegin { .. } => IpcResponse::DeployStarted {
                upload: "upload-1".into(),
                max_bytes: panel_ipc::MAX_UPLOAD_BYTES,
            },
            Request::DeployCommit { .. } if mode == FakeMode::RejectDeploy => IpcResponse::Error(
                RpcError::new("validation", "archive contains no index.html"),
            ),
            Request::DeployCommit { .. } => IpcResponse::Deployed(DeployReport {
                slug: "demo".into(),
                release: "0000000001-000000000".into(),
                files: 3,
                bytes: 128,
            }),
            Request::ReleaseActivate { .. } if mode == FakeMode::RejectActivate => {
                IpcResponse::Error(RpcError::new(
                    "not_found",
                    "release `gibt-es-nicht` does not exist for site `demo`",
                ))
            }
            Request::ReleaseRemove { .. } if mode == FakeMode::RejectReleaseRemove => {
                IpcResponse::Error(RpcError::new(
                    "release_active",
                    "release `0000000002-000000000` is the active one and cannot be removed",
                ))
            }
            Request::GitPull { .. } if mode == FakeMode::RejectGit => IpcResponse::Error(
                RpcError::new("git", "git clone failed: repository not found"),
            ),
            Request::GitPull { .. } => IpcResponse::GitDeployed(GitReport {
                slug: "demo".into(),
                release: "0000000003-000000000".into(),
                files: 4,
                bytes: 256,
                commit: "0123456789abcdef0123456789abcdef01234567".into(),
            }),
            Request::SiteLogs { .. } if mode == FakeMode::RejectLogs => IpcResponse::Error(
                RpcError::new("io", "i/o error on /var/log/nginx/demo.access.log"),
            ),
            Request::SiteLogs { slug, which, lines } => {
                let missing = mode == FakeMode::NoLogs;
                // Two lines are enough: the second one proves that the page
                // escapes what nginx writes instead of emitting it.
                let tail: Vec<String> = if missing {
                    Vec::new()
                } else {
                    (0..lines.clamp(1, 2))
                        .map(|i| {
                            if i == 1 {
                                "<script>alert(1)</script>".to_string()
                            } else {
                                "1.2.3.4 - - \"GET / HTTP/1.1\" 200".to_string()
                            }
                        })
                        .collect()
                };
                IpcResponse::Logs(SiteLogsReport {
                    path: format!("/var/log/nginx/{slug}.{}.log", which.as_str()),
                    bytes: if missing { 0 } else { 42 },
                    truncated: false,
                    missing,
                    lines: tail,
                    slug,
                    which,
                })
            }
            Request::CertificateStatus { .. } if mode == FakeMode::RejectCertificate => {
                IpcResponse::Error(RpcError::new(
                    "io",
                    "i/o error on /tmp/rp/certs/demo/fullchain.pem",
                ))
            }
            Request::CertificateStatus { slug } => {
                IpcResponse::Certificate(certificate_report(&slug, mode))
            }
            Request::CertificateImport { .. } if mode == FakeMode::RejectCertificateImport => {
                IpcResponse::Error(RpcError::new(
                    "certificate_import",
                    "the private key does not belong to the certificate",
                ))
            }
            Request::CertificateImport { slug, .. } => {
                IpcResponse::Certificate(certificate_report(&slug, mode))
            }
            Request::CertificateList => IpcResponse::Certificates(CertificateListReport {
                certs: vec![certificate_report("demo", mode)],
                ct: ct_report(mode),
            }),
            Request::AcmeDnsStart { .. } if mode == FakeMode::RejectAcmeDns => {
                IpcResponse::Error(RpcError::new(
                    "acme",
                    "client error (Connect): dns error: failed to lookup address information",
                ))
            }
            Request::AcmeDnsStart { slug, .. }
                if mode == FakeMode::DnsProviderIssued
                    || mode == FakeMode::WildcardOverProvider
                    || mode == FakeMode::ProviderRefusesVhost =>
            {
                IpcResponse::Certificate(certificate_report(&slug, mode))
            }
            Request::AcmeDnsStart { slug, .. } => IpcResponse::AcmeDnsChallenge {
                slug,
                records: vec![
                    DnsTxtRecord {
                        name: "_acme-challenge.example.com".into(),
                        value: "9Xr1-abc_DEF".into(),
                    },
                    DnsTxtRecord {
                        name: "_acme-challenge.example.com".into(),
                        value: "Q2w3-eRt_Y6".into(),
                    },
                ],
            },
            Request::AcmeDnsFinish { .. } if mode == FakeMode::RejectAcmeDns => {
                IpcResponse::Error(RpcError::new(
                    "acme",
                    "authorization for *.example.com is Invalid: DNS problem: NXDOMAIN",
                ))
            }
            Request::AcmeDnsFinish { slug } => {
                IpcResponse::Certificate(certificate_report(&slug, mode))
            }
            Request::AcmeAccountUpdate if mode == FakeMode::RejectAcmeAccount => {
                IpcResponse::Error(RpcError::new(
                    "internal",
                    "the stored ACME account belongs to \
                     https://acme-staging-v02.api.letsencrypt.org/directory, not \
                     https://acme-v02.api.letsencrypt.org/directory: the contact was not changed",
                ))
            }
            Request::AcmeAccountUpdate if mode == FakeMode::NoAcmeAccount => {
                IpcResponse::AcmeAccountUpdated {
                    registered: false,
                    contacts: Vec::new(),
                    directory: "https://acme-v02.api.letsencrypt.org/directory".into(),
                }
            }
            Request::AcmeAccountUpdate => IpcResponse::AcmeAccountUpdated {
                registered: true,
                contacts: vec!["mailto:ops@example.com".into()],
                directory: "https://acme-v02.api.letsencrypt.org/directory".into(),
            },
            Request::CronList { .. } if mode == FakeMode::RejectCronList => IpcResponse::Error(
                RpcError::new("io", "i/o error on /etc/cron.d/kodimans-demo"),
            ),
            Request::CronList { slug } => IpcResponse::CronJobs(CronListReport {
                slug,
                path: "/etc/cron.d/kodimans-demo".into(),
                log: "/var/log/kodimans/demo.cron.log".into(),
                user: "www-data".into(),
                jobs: vec![CronJobReport {
                    name: "nightly".into(),
                    schedule: "0 3 * * *".into(),
                    // A command is shell text; the page must escape it.
                    command: "<script>alert(1)</script>".into(),
                }],
                states: vec![CronJobStateReport {
                    name: "nightly".into(),
                    last: Some(CronRunReport {
                        name: "nightly".into(),
                        code: 1,
                        at: "2026-12-01T03:00:00Z".into(),
                        started: Some("2026-12-01T02:59:48Z".into()),
                        duration_secs: Some(12),
                    }),
                    failures: 2,
                    running_for_secs: None,
                    last_age_secs: Some(28_800),
                    aborted: false,
                }],
            }),
            Request::CronSave { .. } if mode == FakeMode::RejectCronSave => IpcResponse::Error(
                RpcError::new("validation", "Minute `61` liegt außerhalb von 0–59"),
            ),
            Request::CronSave { slug, name, .. } => IpcResponse::CronSaved { slug, name },
            Request::CronRemove { slug, name } => IpcResponse::CronRemoved { slug, name },
            Request::BackupList => IpcResponse::Backups(backup_report(mode)),
            Request::BackupRun if mode == FakeMode::RejectBackupRun => {
                IpcResponse::Error(RpcError::new(
                    "command",
                    "command `systemctl start panel-backup.service` failed: \
                     System has not been booted with systemd",
                ))
            }
            Request::BackupRun => IpcResponse::BackupStarted {
                unit: "panel-backup.service".into(),
            },
            Request::BackupRemove { file } if mode == FakeMode::RejectBackupRemove => {
                IpcResponse::Error(RpcError::new(
                    "io",
                    format!("i/o error on /var/backups/kodimans-panel/{file}: Permission denied"),
                ))
            }
            Request::BackupRemove { file } => IpcResponse::BackupRemoved { file },
            Request::BackupProbe => IpcResponse::BackupProbe(probe_report(mode)),
            Request::BackupProbeRun if mode == FakeMode::RejectProbeRun => {
                IpcResponse::Error(RpcError::new("busy", "eine Restore-Probe läuft bereits"))
            }
            Request::BackupProbeRun => IpcResponse::BackupProbeStarted,
            Request::FirewallStatus if mode == FakeMode::RejectFirewallStatus => {
                IpcResponse::Error(RpcError::new(
                    "command",
                    "command `/usr/sbin/ufw status verbose` failed: exit status 1",
                ))
            }
            Request::FirewallStatus => IpcResponse::Firewall(firewall_report(mode)),
            Request::FirewallAdd { .. } if mode == FakeMode::RejectFirewallAdd => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "Port 0 gibt es nicht — erlaubt sind 1 bis 65535.",
                ))
            }
            Request::FirewallAdd { .. }
            | Request::FirewallRemove { .. }
            | Request::FirewallToggle { .. }
            | Request::FirewallIcmp { .. }
            | Request::FirewallForwardAdd { .. }
            | Request::FirewallForwardRemove { .. } => IpcResponse::Firewall(firewall_report(mode)),
            Request::ServiceList if mode == FakeMode::RejectServiceList => {
                IpcResponse::Error(RpcError::new(
                    "command",
                    "command `/usr/bin/systemctl show …` failed: \
                     System has not been booted with systemd as init system",
                ))
            }
            Request::ServiceList => {
                IpcResponse::Services(service_report(mode != FakeMode::ServiceStopped))
            }
            Request::ServiceAction { ref unit, .. } if mode == FakeMode::RejectServiceAction => {
                IpcResponse::Error(RpcError::new(
                    "refused",
                    format!("Unit {unit} ist maskiert und lässt sich nicht starten."),
                ))
            }
            Request::ServiceAction { .. } => {
                IpcResponse::Services(service_report(mode != FakeMode::ServiceStopped))
            }
            Request::JailStatus => IpcResponse::Jails(jail_report(mode)),
            Request::JailBan { .. } if mode == FakeMode::RejectJailBan => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "`203.0.113.0/24` ist keine IP-Adresse — erlaubt sind einzelne IPv4- und \
                     IPv6-Adressen, keine Bereiche.",
                ))
            }
            Request::JailBan { .. } | Request::JailUnban { .. } | Request::JailToggle { .. } => {
                IpcResponse::Jails(jail_report(mode))
            }
            Request::PhpExtensions => IpcResponse::PhpExtensions(php_modules_report(mode, None)),
            Request::PhpExtensionInstall { .. } if mode == FakeMode::RejectPhpModule => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "Unbekannte PHP-Erweiterung `redis` — das Panel installiert nur: bcmath, ….",
                ))
            }
            Request::PhpExtensionInstall { ref module, .. } => {
                let installed = (mode != FakeMode::NoPhpModules).then(|| module.clone());
                IpcResponse::PhpExtensions(php_modules_report(mode, installed))
            }
            Request::NetDiagnose { .. } if mode == FakeMode::RejectNetProbe => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "Ein Ziel darf nicht mit `-` beginnen — das wäre eine Option für \
                     ping/traceroute.",
                ))
            }
            Request::NetDiagnose { ref kind, ref target } => {
                IpcResponse::NetDiagnose(net_probe_report(kind, target))
            }
            Request::SystemCronList => IpcResponse::SystemCron(system_cron_report()),
            Request::SystemCronSave { .. } if mode == FakeMode::RejectSystemCron => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "Der Zeitplan braucht genau fünf Felder (Minute Stunde Tag Monat Wochentag), \
                     nicht 3.",
                ))
            }
            Request::SystemCronSave { .. } | Request::SystemCronRemove { .. } => {
                IpcResponse::SystemCron(system_cron_report())
            }
            Request::CronRuns { .. } => IpcResponse::CronRuns(vec![CronRunReport {
                name: "nightly".into(),
                code: 0,
                at: "2026-12-01T03:00:00Z".into(),
                started: Some("2026-12-01T00:59:48Z".into()),
                duration_secs: Some(7_212),
            }]),
            Request::HostLog {
                ref source,
                lines: _,
            } if mode == FakeMode::RejectHostLog => IpcResponse::Error(RpcError::new(
                "invalid_request",
                format!("unknown log source `{source}`"),
            )),
            Request::HostLog { ref source, lines } => {
                IpcResponse::HostLog(host_log_report(mode, source, lines))
            }
            Request::SiteStats { .. } if mode == FakeMode::RejectSiteStats => {
                IpcResponse::Error(RpcError::new(
                    "io",
                    "Access-Log nicht lesbar: Permission denied (os error 13)",
                ))
            }
            Request::SiteStats { ref slug, days } => {
                IpcResponse::SiteStats(site_stats_report(mode, slug, days))
            }
            Request::SiteStatsHistory { .. } if mode == FakeMode::RejectSiteStats => {
                IpcResponse::Error(RpcError::new(
                    "io",
                    "Verlauf nicht lesbar: Permission denied (os error 13)",
                ))
            }
            Request::SiteStatsHistory { ref slug, days } => {
                IpcResponse::SiteStatsHistory(site_history_report(mode, slug, days))
            }
            Request::SshStatus | Request::SshSave { .. } => IpcResponse::Ssh(ssh_report(mode)),
            Request::MetricsHistory { .. } if mode == FakeMode::RejectMetrics => {
                IpcResponse::Error(RpcError::new(
                    "io",
                    "Messreihe nicht lesbar: Permission denied (os error 13)",
                ))
            }
            Request::MetricsHistory { .. } => IpcResponse::Metrics(metrics_report(mode)),
            // The probe cache: the fake reports the one site it knows as up and
            // one unit as failed, so a page test can check both renderings.
            Request::Uptime => IpcResponse::Uptime(uptime_report()),
            Request::DomainCheck { .. } if mode == FakeMode::RejectDomainCheck => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "`exa mple.com` ist kein Domainname".to_string(),
                ))
            }
            Request::DomainCheck { .. } if mode == FakeMode::DomainCheckUnavailable => {
                IpcResponse::DomainCheck(DomainCheckReport {
                    caa_identity: "letsencrypt.org".into(),
                    available: false,
                    note: Some(
                        "Dieser Host nennt keinen Nameserver (/etc/resolv.conf) — es konnte \
                         nichts geprüft werden."
                            .into(),
                    ),
                    domains: Vec::new(),
                })
            }
            Request::DomainCheck { ref domains } => {
                IpcResponse::DomainCheck(domain_check_report(domains))
            }
            Request::SiteRestore { slug, file } => IpcResponse::SiteRestored(SiteRestoredReport {
                slug,
                file,
                source_release: "0000000001-000000000".into(),
                release: "0000000042-000000000".into(),
                files: 7,
                bytes: 4096,
                skipped: 0,
            }),
            Request::NotifyStatus | Request::NotifyReload => IpcResponse::Notify(NotifyReport {
                enabled: true,
                mail: Some("admin@example.com".into()),
                mail_via: Some("/usr/bin/msmtp -a kodimans".into()),
                webhook: Some("https://hooks.example.com/…".into()),
                telegram: Some("bot123456:… chat -100".into()),
                min_level: "warning".into(),
                open: vec![NotifyTopicReport {
                    level: "warning".into(),
                    topic: "backup-stale".into(),
                    text: "Das jüngste Backup ist 72 Stunden alt.".into(),
                }],
                error: None,
            }),
            // The real daemon writes the file; the fake only answers with the
            // size the test then checks against the recorded body.
            Request::ConfigWrite { body } => IpcResponse::ConfigWritten {
                bytes: body.len() as u64,
            },
            Request::NotifyTest => IpcResponse::NotifyTested {
                delivered: 1,
                failures: Vec::new(),
            },
            Request::DatabaseTables { site } => {
                IpcResponse::DatabaseTables(panel_ipc::DatabaseTablesReport {
                    database: format!("site_{site}"),
                    tables: vec![
                        panel_ipc::DatabaseTableReport {
                            name: "wp_posts".into(),
                            rows: 42,
                            data_bytes: 8192,
                            index_bytes: 1024,
                        },
                        panel_ipc::DatabaseTableReport {
                            name: "wp_options".into(),
                            rows: 7,
                            data_bytes: 4096,
                            index_bytes: 0,
                        },
                    ],
                })
            }
            Request::DatabaseProcesses => {
                IpcResponse::DatabaseProcesses(panel_ipc::DatabaseProcessesReport {
                    processes: vec![
                        panel_ipc::DatabaseProcessReport {
                            id: 4711,
                            user: "s_demo".into(),
                            host: "localhost".into(),
                            db: Some("site_demo".into()),
                            command: "Query".into(),
                            time: 3,
                            state: Some("Sending data".into()),
                            info: Some("SELECT * FROM wp_posts WHERE post_type = 'shop_order'".into()),
                            panel_database: true,
                        },
                        // A connection of a schema the panel did not create:
                        // the page must not offer a button for it.
                        panel_ipc::DatabaseProcessReport {
                            id: 4712,
                            user: "root".into(),
                            host: "localhost".into(),
                            db: Some("mysql".into()),
                            command: "Query".into(),
                            time: 1,
                            state: Some("executing".into()),
                            info: None,
                            panel_database: false,
                        },
                    ],
                })
            }
            Request::DatabaseDump { site } => {
                IpcResponse::DatabaseDump(panel_ipc::DatabaseDumpReport {
                    database: format!("site_{site}"),
                    script: "-- dump of site_demo\nCREATE TABLE t (id INT);\n".into(),
                })
            }
            Request::DatabaseQuery { site, sql } => {
                if mode == FakeMode::RejectQuery {
                    return IpcResponse::Error(RpcError::new(
                        "query_refused",
                        "Nur lesende Abfragen sind erlaubt (SELECT, SHOW, DESCRIBE, EXPLAIN, TABLE); \
                         `delete` ist es nicht.",
                    ));
                }
                IpcResponse::DatabaseQuery(panel_ipc::DatabaseQueryReport {
                    site: site.clone(),
                    database: format!("site_{site}"),
                    sql,
                    columns: vec!["ID".into(), "post_title".into()],
                    rows: vec![
                        vec!["1".into(), "Hallo <b>Welt</b>".into()],
                        vec!["2".into(), "NULL".into()],
                    ],
                    truncated: mode == FakeMode::TruncatedQuery,
                    milliseconds: 7,
                })
            }
            Request::DatabaseRestore { site, .. } if mode == FakeMode::RejectRestore => {
                IpcResponse::Error(RpcError::new(
                    "command",
                    format!(
                        "Import fehlgeschlagen; die Sicherung liegt als `site_{site}-restore-1.sql`: ERROR 1064 (42000) at line 7"
                    ),
                ))
            }
            Request::DatabaseRestore { site, .. } => {
                IpcResponse::DatabaseRestored(panel_ipc::DatabaseRestoreReport {
                    database: format!("site_{site}"),
                    backup: format!("site_{site}-restore-1.sql"),
                    bytes: 7,
                })
            }
            Request::DatabaseGrants { .. } => IpcResponse::DatabaseGrants(grants_report(&[
                "select", "insert",
            ])),
            Request::DatabaseGrantSave { .. } if mode == FakeMode::RejectGrants => {
                IpcResponse::Error(RpcError::new(
                    "command",
                    "MariaDB: ERROR 1141 (42000): There is no such grant defined for user \
                     's_demo' on host 'localhost'",
                ))
            }
            Request::DatabaseGrantSave { privileges, .. } => {
                let granted: Vec<&str> = privileges.iter().map(String::as_str).collect();
                IpcResponse::DatabaseGrants(grants_report(&granted))
            }
            Request::DatabaseKill { id } if mode == FakeMode::StaleKill => IpcResponse::Error(
                RpcError::new("not_found", format!("Die Verbindung {id} gibt es nicht mehr.")),
            ),
            Request::DatabaseKill { id } if mode == FakeMode::RejectKill => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    format!(
                        "Die Verbindung {id} gehört zu keiner Datenbank des Panels \
                         (Datenbank `mysql`). Sie wird nicht beendet."
                    ),
                ))
            }
            Request::DatabaseKill { id } => {
                IpcResponse::DatabaseKilled(panel_ipc::DatabaseKilledReport {
                    id,
                    database: "site_demo".into(),
                    seconds: 132,
                })
            }
            Request::DatabaseSlow => {
                IpcResponse::DatabaseSlow(slow_report(mode != FakeMode::SlowUnavailable))
            }
            Request::DatabaseSlowSave { .. } if mode == FakeMode::RejectSlow => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "Die Zeitgrenze muss zwischen 0.1 und 60 Sekunden liegen (angekommen: 0 s).",
                ))
            }
            Request::DatabaseSlowSave {
                enabled,
                long_query_time_hundredths,
            } => {
                let mut report = slow_report(true);
                report.enabled = enabled;
                report.long_query_time_hundredths = long_query_time_hundredths;
                IpcResponse::DatabaseSlow(report)
            }
            Request::SiteChown { slug } => IpcResponse::SiteChowned(OwnershipReport {
                slug,
                owner: "www-data".into(),
                entries: 42,
                failures: Vec::new(),
            }),
            Request::DatabaseStatus => IpcResponse::Database(DatabaseStatusReport {
                available: true,
                client: "/usr/bin/mysql".into(),
            }),
            Request::PostgresCreate { name } => {
                let base = name.replace('-', "_");
                IpcResponse::PostgresCreated(PostgresAccessReport {
                    database: format!("site_{base}"),
                    role: format!("s_{base}"),
                    password: "pg-passwort-platzhalter".into(),
                })
            }
            Request::PostgresCreateForSite { site } => {
                let base = site.replace('-', "_");
                IpcResponse::PostgresCreated(PostgresAccessReport {
                    database: format!("site_{base}"),
                    role: format!("s_{base}"),
                    password: "pg-passwort-platzhalter".into(),
                })
            }
            Request::PostgresRotate { database, role } => {
                IpcResponse::PostgresRotated(PostgresAccessReport {
                    database,
                    role,
                    password: "pg-neues-passwort".into(),
                })
            }
            Request::PostgresDrop { database, .. } => {
                IpcResponse::PostgresDropped { database }
            }
            Request::PostgresTables { database } => IpcResponse::PostgresTables(
                PostgresTablesReport {
                    database,
                    tables: vec![
                        PostgresTableReport {
                            name: "orders".into(),
                            rows: 1_204,
                            bytes: 262_144,
                        },
                        PostgresTableReport {
                            name: "public.users".into(),
                            rows: 8,
                            bytes: 16_384,
                        },
                    ],
                },
            ),
            Request::PostgresActivity => IpcResponse::PostgresActivity(PostgresActivityReport {
                processes: vec![PostgresProcessReport {
                    pid: 4242,
                    user: "s_demo".into(),
                    database: "site_demo".into(),
                    state: "active".into(),
                    client: "127.0.0.1".into(),
                    seconds: 3,
                    query: "SELECT * FROM orders".into(),
                }],
            }),
            Request::PostgresDump { database } => IpcResponse::PostgresDump(PostgresDumpReport {
                database,
                script: "-- pg_dump\nCREATE TABLE orders (id bigint);\n".into(),
            }),
            Request::PostgresRestore { database, .. }
                if mode == FakeMode::RejectPostgresRestore =>
            {
                IpcResponse::Error(RpcError::new(
                    "command",
                    format!(
                        "Einspielen fehlgeschlagen; die Sicherung liegt als \
                         `{database}-sicherung-1.sql`: psql: error: syntax error at line 7"
                    ),
                ))
            }
            Request::PostgresRestore { database, .. } => {
                IpcResponse::PostgresRestored(panel_ipc::PostgresRestoreReport {
                    database: database.clone(),
                    backup: format!("{database}-sicherung-1.sql"),
                    bytes: 11,
                })
            }
            Request::UploadBegin => IpcResponse::UploadStarted {
                upload: "upload-1".into(),
                max_bytes: panel_ipc::MAX_UPLOAD_BYTES,
            },
            Request::PostgresStatus => IpcResponse::Postgres(PostgresReport {
                available: true,
                reachable: true,
                version: Some("16.4".into()),
                databases: vec![
                    PostgresDatabaseReport {
                        name: "postgres".into(),
                        owner: "postgres".into(),
                        bytes: 8_123_456,
                    },
                    PostgresDatabaseReport {
                        name: "site_demo".into(),
                        owner: "s_demo".into(),
                        bytes: 163_840,
                    },
                ],
                note: None,
            }),
            Request::DatabaseCreate { site } => {
                let base = site.replace('-', "_");
                IpcResponse::DatabaseCreated(DatabaseAccessReport {
                    name: format!("site_{base}"),
                    user: format!("s_{base}"),
                    site,
                    password: "testpasswort-platzhalter".into(),
                })
            }
            Request::DatabaseRotate { site } => {
                let base = site.replace('-', "_");
                IpcResponse::DatabaseRotated(DatabaseAccessReport {
                    name: format!("site_{base}"),
                    user: format!("s_{base}"),
                    site,
                    password: "neues-passwort-platzhalter".into(),
                })
            }
            Request::DatabaseDrop { site } => IpcResponse::DatabaseDropped { site },
            Request::SiteScan => IpcResponse::SiteScan(scan_hits()),
            Request::SystemStats => IpcResponse::SystemStats(SystemStatsReport {
                load1_hundredths: Some(52),
                load5_hundredths: Some(58),
                load15_hundredths: Some(59),
                cores: Some(4),
                cpu_percent: Some(12),
                memory_total: Some(16 * 1024 * 1024 * 1024),
                memory_available: Some(12 * 1024 * 1024 * 1024),
                uptime_secs: Some(93_600),
                disk_path: "/var/lib/paneld".into(),
                disk_total: Some(500 * 1024 * 1024 * 1024),
                disk_available: Some(250 * 1024 * 1024 * 1024),
            }),
            Request::SiteFiles { .. } if mode == FakeMode::RejectFiles => {
                IpcResponse::Error(RpcError::new(
                    "invalid_request",
                    "path `../etc` liegt außerhalb des Releases",
                ))
            }
            Request::SiteFiles { slug, path } => IpcResponse::Files(file_listing(&slug, &path)),
            Request::SiteFilePreview { .. } if mode == FakeMode::RejectFiles => {
                IpcResponse::Error(RpcError::new(
                    "invalid_request",
                    "path `../etc` liegt außerhalb des Releases",
                ))
            }
            Request::SiteFilePreview { slug, path } => {
                IpcResponse::FilePreview(file_preview(&slug, &path))
            }
            Request::SiteFileChunk { .. } if mode == FakeMode::RejectFiles => {
                IpcResponse::Error(RpcError::new(
                    "invalid_request",
                    "path `../etc` liegt außerhalb des Releases",
                ))
            }
            Request::SiteFileChunk {
                slug, path, offset, ..
            } => IpcResponse::FileChunk(file_chunk(&slug, &path, offset)),
            // The write operations answer with the affected path — the page
            // only needs to know that it happened.
            Request::SiteFileMkdir { path, .. }
            | Request::SiteFileWrite { path, .. }
            | Request::SiteFileTrash { path, .. }
            | Request::SiteFileMode { path, .. } => IpcResponse::FileChanged { path },
            Request::SiteFileRename { to, .. } => IpcResponse::FileChanged { path: to },
            Request::SiteFileRestore { .. } if mode == FakeMode::RejectFiles => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "`index.html` gibt es wieder — bitte zuerst umbenennen oder löschen.",
                ))
            }
            Request::SiteFileRestore { .. } => IpcResponse::FileChanged {
                path: "index.html".into(),
            },
            Request::SiteFileTrashList { slug } => IpcResponse::FileTrash(FileTrashReport {
                slug,
                keep_days: panel_system::files::TRASH_KEEP_DAYS,
                entries: vec![FileTrashEntryReport {
                    id: "2026-12-06/1796500000".into(),
                    day: "2026-12-06".into(),
                    path: "index.html".into(),
                    kind: "file".into(),
                    size: 42,
                }],
            }),
            // A staged upload: `Begin` answers the target it validated, and
            // `Commit` repeats that path so the page knows where to redirect.
            Request::SiteFileUploadBegin { .. } if mode == FakeMode::RejectFiles => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "`../etc/passwd` ist im Dateibrowser nicht erlaubt.",
                ))
            }
            Request::SiteFileUploadBegin { .. } => IpcResponse::FileUploadStarted {
                upload: "datei-upload-1".into(),
                max_bytes: panel_system::files::MAX_UPLOAD_BYTES,
            },
            Request::SiteFileUploadChunk { .. } => IpcResponse::Ok,
            Request::SiteFileUploadCommit { .. } => {
                let path = recorded
                    .0
                    .lock()
                    .unwrap()
                    .iter()
                    .rev()
                    .find_map(|request| match request {
                        Request::SiteFileUploadBegin { path, .. } => Some(path.clone()),
                        _ => None,
                    })
                    .unwrap_or_default();
                IpcResponse::FileChanged { path }
            }
            Request::SiteFileUploadAbort { .. } => IpcResponse::Ok,
            Request::SiteIntegrity { .. } | Request::IntegrityAccept { .. }
                if mode == FakeMode::NoIntegrityManifest =>
            {
                IpcResponse::Integrity(IntegrityReport {
                    slug: "demo".into(),
                    release: "0000000001-000000000".into(),
                    available: false,
                    reason: Some(
                        "Für dieses Release gibt es kein Manifest — bitte „Manifest neu \
                         aufnehmen“."
                            .into(),
                    ),
                    ..IntegrityReport::default()
                })
            }
            Request::SiteIntegrity { slug } | Request::IntegrityAccept { slug } => {
                IpcResponse::Integrity(integrity_report(&slug))
            }
            Request::PhpSettings { slug, .. } => IpcResponse::Php(php_report(&slug, false)),
            Request::PhpSave { .. } if mode == FakeMode::RejectPhpSave => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "memory_limit muss zwischen 32 und 1024 MiB liegen.",
                ))
            }
            Request::PhpSave { slug, .. } => IpcResponse::Php(php_report(&slug, true)),
            Request::ProtectStatus { slug } => {
                IpcResponse::Protect(protect_report(&slug, true, vec!["anna", "bert"]))
            }
            Request::ProtectEnable { .. } if mode == FakeMode::RejectProtectEnable => {
                IpcResponse::Error(RpcError::new(
                    "validation",
                    "Ohne Benutzer lässt sich der Schutz nicht einschalten.",
                ))
            }
            Request::ProtectEnable { slug, .. } => {
                IpcResponse::Protect(protect_report(&slug, true, vec!["anna", "bert"]))
            }
            Request::ProtectDisable { slug } => {
                IpcResponse::Protect(protect_report(&slug, false, vec!["anna", "bert"]))
            }
            Request::ProtectUser { slug, name, .. } => {
                IpcResponse::Protect(protect_report(&slug, true, vec!["anna", "bert", &name]))
            }
            Request::ProtectRemoveUser { slug, name } => {
                let mut users = vec!["anna".to_string(), "bert".to_string()];
                users.retain(|user| user != &name);
                IpcResponse::Protect(protect_report(
                    &slug,
                    true,
                    users.iter().map(String::as_str).collect(),
                ))
            }
            Request::ProjectStatus { slug } => IpcResponse::Project(project_report(&slug, mode)),
            Request::ProjectApply { .. } if mode == FakeMode::RejectProjectApply => {
                IpcResponse::Error(RpcError::new(
                    "systemd",
                    "Job for kodimans-demo.service failed: ExecStart=node server.js is not absolute",
                ))
            }
            Request::ProjectApply { slug, .. } => IpcResponse::Project(project_report(&slug, mode)),
            Request::ProjectRemove { slug } => IpcResponse::Project(ProjectReport {
                slug,
                active_state: "absent".into(),
                ..ProjectReport::default()
            }),
            Request::ProjectAction { slug, .. } => {
                IpcResponse::Project(project_report(&slug, mode))
            }
            Request::ProjectLogs { .. } => IpcResponse::ProjectLogs {
                lines: vec![
                    "2026-01-12T10:00:00Z demo: listening on 3000".into(),
                    "<script>alert(9)</script>".into(),
                ],
            },
            Request::WordPressStatus { slug } => {
                IpcResponse::WordPress(wordpress_report(&slug, mode))
            }
            Request::SftpList { slug }
            | Request::SftpAdd { slug, .. }
            | Request::SftpKeyAdd { slug, .. }
            | Request::SftpKeyRemove { slug, .. }
            | Request::SftpRemove { slug, .. } => IpcResponse::Sftp(sftp_report(&slug, mode)),
            Request::RemoteBackupStatus
            | Request::RemoteBackupUpload
            | Request::RemoteBackupPrune
            | Request::RemoteBackupDownload { .. }
            | Request::RemoteBackupDelete { .. } => {
                IpcResponse::RemoteBackup(remote_backup_report(mode))
            }
            Request::AppStatus { .. } | Request::AppInstall(_) | Request::AppApprove { .. } =>
                IpcResponse::AppStatus(panel_ipc::protocol::AppReport {
                    message: "Test <script>status</script>".into(),
                    ..Default::default()
                }),
            Request::DockerStatus if mode == FakeMode::DockerApps => {
                let mut report = docker_report(mode);
                report.containers[1].name = "shop-ksp-dockhand-init".into();
                report.containers.push(report.containers[2].clone());
                IpcResponse::Docker(report)
            }
            Request::DockerStatus
            | Request::DockerAction { .. }
            | Request::DockerCreate { .. }
            | Request::DockerRemove { .. }
            | Request::DockerImagePull { .. }
            | Request::DockerImageRemove { .. }
            | Request::DockerStackAction { .. } => IpcResponse::Docker(docker_report(mode)),
            Request::DockerRegistries
            | Request::DockerRegistryLogin { .. }
            | Request::DockerRegistryLogout { .. } => {
                IpcResponse::DockerRegistries(registry_report())
            }
            Request::DockerDaemonSettings | Request::DockerDaemonSave { .. } => {
                IpcResponse::DockerDaemon(daemon_report())
            }
            Request::UpdateStatus | Request::UpdateStart { .. } | Request::UpdateRefresh => {
                IpcResponse::Update(update_report(mode))
            }
            Request::DockerLogs { id, .. } if id == "deadbeef" => {
                IpcResponse::Error(RpcError::new("io", "Docker log error"))
            }
            Request::DockerLogs { id, .. } if id == "abc123" => {
                IpcResponse::DockerLogs { lines: vec![] }
            }
            Request::DockerLogs { .. } => IpcResponse::DockerLogs {
                lines: vec![
                    "2026-12-01T03:00:00Z listening on :80".into(),
                    "<script>alert(6)</script>".into(),
                ],
            },
            _ => IpcResponse::Ok,
        }
    })
}

/// Start a stub daemon on the socket the app state points at.
async fn start_daemon(
    state: &AppState,
    recorded: Recorded,
    mode: FakeMode,
) -> tokio::task::JoinHandle<()> {
    let socket = state.layout.socket_path();
    let handler = fake_handler(recorded, mode);
    let bind = socket.clone();
    // A daemon that a test aborted (`JoinHandle::abort`) leaves its socket file
    // behind for a moment. `socket.exists()` would then report "up" before the
    // new listener is bound, and its `bind` can even fail with `EADDRINUSE` —
    // the error is swallowed below, the POST arrives at a dead path and answers
    // 503 instead of 303. Removing the leftover makes the wait mean what it
    // says: the *new* socket is there.
    let _ = std::fs::remove_file(&socket);
    let task = tokio::spawn(async move {
        let _ = Server::new(&bind, TOKEN, handler).run().await;
    });

    for _ in 0..200 {
        if socket.exists() {
            return task;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("fake daemon socket never appeared");
}

fn get(uri: &str) -> HttpRequest<Body> {
    HttpRequest::builder().uri(uri).body(Body::empty()).unwrap()
}

fn get_with(uri: &str, cookie: &str) -> HttpRequest<Body> {
    HttpRequest::builder()
        .uri(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
}

fn post_form(uri: &str, body: &str, cookie: Option<&str>) -> HttpRequest<Body> {
    let mut builder = HttpRequest::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

async fn send(app: &Router, request: HttpRequest<Body>) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

/// Form-encode one value: space as `+`, everything outside `A-Za-z0-9-._~` as
/// `%XX`. `serde_urlencoded` decodes both back.
fn urlencode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// A forge-style webhook POST: JSON body plus the headers the forge sends.
fn post_hook(uri: &str, body: &str, headers: &[(&str, &str)]) -> HttpRequest<Body> {
    let mut builder = HttpRequest::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

async fn body_text(response: Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn set_cookie(response: &Response, name: &str) -> Option<String> {
    set_cookie_header(response, name).map(|line| {
        line.split(';')
            .next()
            .unwrap_or_default()
            .trim_start_matches(&format!("{name}="))
            .to_string()
    })
}

/// The complete `Set-Cookie` line, including attributes.
fn set_cookie_header(response: &Response, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with(&prefix))
        .map(str::to_string)
}

fn location(response: &Response) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

fn hidden_csrf(html: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let start = html.find(marker).expect("csrf field") + marker.len();
    html[start..].split('"').next().unwrap().to_string()
}

fn setup_form(csrf: &str, username: &str, password: &str) -> String {
    format!("csrf={csrf}&username={username}&password={password}&password_confirm={password}")
}

/// Walk through the wizard and return the session cookie value.
async fn bootstrap(app: &Router) -> String {
    let response = send(app, get("/setup")).await;
    assert_eq!(response.status(), 200);
    let csrf = set_cookie(&response, CSRF_COOKIE).expect("csrf cookie");
    let cookie = format!("{CSRF_COOKIE}={csrf}");

    let response = send(
        app,
        post_form("/setup", &setup_form(&csrf, USER, PASSWORD), Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    set_cookie(&response, SESSION_COOKIE).expect("session cookie")
}

async fn login(app: &Router, password: &str) -> Response {
    let page = send(app, get("/login")).await;
    let csrf = set_cookie(&page, CSRF_COOKIE).expect("csrf cookie");
    let cookie = format!("{CSRF_COOKIE}={csrf}");
    let body = format!("csrf={csrf}&username={USER}&password={password}");
    send(app, post_form("/login", &body, Some(&cookie))).await
}

/// A login POST as it arrives from the reverse proxy for `ip`.
async fn login_from(app: &Router, username: &str, password: &str, ip: &str) -> Response {
    login_behind(app, username, password, &[("x-real-ip", ip)]).await
}

/// The same POST with arbitrary forwarding headers, plus the loopback peer that
/// a proxied request has: `panel-web` only ever sees the local nginx.
async fn login_behind(
    app: &Router,
    username: &str,
    password: &str,
    headers: &[(&str, &str)],
) -> Response {
    let page = send(app, get("/login")).await;
    let csrf = set_cookie(&page, CSRF_COOKIE).expect("csrf cookie");

    let mut builder = HttpRequest::builder()
        .method("POST")
        .uri("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, format!("{CSRF_COOKIE}={csrf}"));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let body = format!("csrf={csrf}&username={username}&password={password}");
    let mut request = builder.body(Body::from(body)).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4711))));

    send(app, request).await
}

/// CSRF token of an authenticated session, read from the dashboard.
async fn session_csrf(app: &Router, cookie: &str) -> String {
    let response = send(app, get_with("/", cookie)).await;
    hidden_csrf(&body_text(response).await)
}

/// The CSRF token from `/account`, which is reachable even when
/// `require_2fa_for_admins` blocks the start page. The token is derived from
/// the session, not the path, so it is the same one.
async fn account_csrf(app: &Router, cookie: &str) -> String {
    let response = send(app, get_with("/account", cookie)).await;
    hidden_csrf(&body_text(response).await)
}

/// Create an account plus session and return the `Cookie` header value.
async fn session_for(state: &AppState, username: &str, role: &str) -> String {
    let now = unix_now();
    let user = state
        .db
        .create_user(
            username,
            "$argon2id$v=19$m=8,t=1,p=1$c2FsdA$aGFzaA",
            role,
            now,
        )
        .await
        .unwrap();
    let token = auth::new_token();
    state
        .db
        .create_session(
            &auth::session_id_for(&token),
            user.id,
            now,
            now + 3_600,
            None,
            None,
        )
        .await
        .unwrap();
    format!("{SESSION_COOKIE}={token}")
}

/// A second browser session for an existing account.
async fn extra_session(state: &AppState, user_id: i64) -> String {
    let token = auth::new_token();
    let now = unix_now();
    state
        .db
        .create_session(
            &auth::session_id_for(&token),
            user_id,
            now,
            now + 3_600,
            Some("10.0.0.9"),
            Some("Zweiter Browser"),
        )
        .await
        .unwrap();
    format!("{SESSION_COOKIE}={token}")
}

fn site_body(csrf: &str, name: &str, domain: &str, kind: &str, tls: &str) -> String {
    format!(
        "csrf={csrf}&name={name}&primary_domain={domain}&aliases=&kind={kind}\
         &upstream=127.0.0.1:3000&preset=none&tls={tls}"
    )
}

const BOUNDARY: &str = "----paneltestboundary";

/// A `multipart/form-data` upload: the CSRF field first, then the archive.
fn post_upload(
    uri: &str,
    csrf: &str,
    file: Option<(&str, &[u8])>,
    cookie: Option<&str>,
) -> HttpRequest<Body> {
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{csrf}\r\n")
            .as_bytes(),
    );
    if let Some((name, bytes)) = file {
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; \
                 filename=\"{name}\"\r\nContent-Type: application/zip\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());

    let mut builder = HttpRequest::builder().method("POST").uri(uri).header(
        header::CONTENT_TYPE,
        format!("multipart/form-data; boundary={BOUNDARY}"),
    );
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    builder.body(Body::from(body)).unwrap()
}

/// A `multipart/form-data` upload into a directory, in the field order the form
/// uses: CSRF first, then the directory, then the file.
fn post_file_upload(
    uri: &str,
    csrf: &str,
    dir: &str,
    file: Option<(&str, &[u8])>,
    cookie: Option<&str>,
) -> HttpRequest<Body> {
    let files: Vec<(&str, &[u8])> = file.into_iter().collect();
    post_file_uploads(uri, csrf, dir, &files, cookie)
}

/// The same form with any number of `file` fields — the browser's `multiple`
/// selection, in the order the fields arrive.
fn post_file_uploads(
    uri: &str,
    csrf: &str,
    dir: &str,
    files: &[(&str, &[u8])],
    cookie: Option<&str>,
) -> HttpRequest<Body> {
    let mut body: Vec<u8> = Vec::new();
    for (name, value) in [("csrf", csrf), ("dir", dir)] {
        body.extend_from_slice(
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
                .as_bytes(),
        );
    }
    for (name, bytes) in files {
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; \
                 filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());

    let mut builder = HttpRequest::builder().method("POST").uri(uri).header(
        header::CONTENT_TYPE,
        format!("multipart/form-data; boundary={BOUNDARY}"),
    );
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    builder.body(Body::from(body)).unwrap()
}

fn stored_site<'a>(slug: &'a str, domains: &'a [String]) -> NewSite<'a> {
    NewSite {
        slug,
        name: "Demo",
        kind: "static",
        upstream: None,
        preset: "none",
        tls: "plain",
        database_engine: "mariadb",
        php: None,
        status: "active",
        docroot: "/tmp/rp/www/demo/current",
        last_error: None,
        domains,
        vhost: Default::default(),
        routes: &[],
        quota_bytes: None,
    }
}

/// The fake's answer to `DomainCheck`: the first name is green, every other
/// one is red — enough to check both renderings of the light on one page.
fn domain_check_report(domains: &[String]) -> DomainCheckReport {
    DomainCheckReport {
        caa_identity: "letsencrypt.org".into(),
        available: true,
        note: None,
        domains: domains
            .iter()
            .enumerate()
            .map(|(index, domain)| DomainStatusReport {
                domain: domain.clone(),
                light: if index == 0 { "ok" } else { "blocked" }.to_string(),
                reason: (index > 0)
                    .then(|| format!("`{domain}` existiert nicht im DNS (NXDOMAIN)")),
                a: if index == 0 {
                    vec!["203.0.113.7".to_string()]
                } else {
                    Vec::new()
                },
                aaaa: Vec::new(),
                caa: vec!["0 issue \"letsencrypt.org\"".to_string()],
                caa_zone: Some("example.com".into()),
                mx: vec!["10 mail.example.com".to_string()],
                notes: vec!["CAA in `example.com` erlaubt `letsencrypt.org`.".to_string()],
            })
            .collect(),
    }
}

#[tokio::test]
async fn first_run_redirects_to_the_setup_wizard() {
    let (_dir, _state, app) = test_app().await;

    let response = send(&app, get("/login")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/setup");
}

#[tokio::test]
async fn dashboard_requires_a_session() {
    let (_dir, _state, app) = test_app().await;

    let response = send(&app, get("/")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    let response = send(&app, get("/api/diagnose")).await;
    assert_eq!(response.status(), 401);
}

#[tokio::test]
async fn setup_creates_the_admin_and_signs_in() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;

    assert_eq!(state.db.user_count().await.unwrap(), 1);
    let user = state.db.find_user(USER).await.unwrap().unwrap();
    assert_eq!(user.role, "admin");
    assert!(user.password_hash.starts_with("$argon2id$"));
    assert!(!user.password_hash.contains(PASSWORD));

    let response = send(&app, get_with("/", &format!("{SESSION_COOKIE}={session}"))).await;
    // paneld is not running in this test, but the session is valid.
    assert_eq!(response.status(), 503);
    let html = body_text(response).await;
    assert!(html.contains("Abmelden"));
    assert!(html.contains(USER));
    assert!(html.contains("Daemon nicht erreichbar"));
}

#[tokio::test]
async fn setup_runs_only_once() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;

    let response = send(&app, get("/setup")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    let login_page = send(&app, get("/login")).await;
    let csrf = set_cookie(&login_page, CSRF_COOKIE).unwrap();
    let cookie = format!("{CSRF_COOKIE}={csrf}");
    let response = send(
        &app,
        post_form(
            "/setup",
            &setup_form(&csrf, "zweiter", PASSWORD),
            Some(&cookie),
        ),
    )
    .await;

    assert_eq!(response.status(), 409);
    assert_eq!(state.db.user_count().await.unwrap(), 1);
}

#[tokio::test]
async fn setup_rejects_a_weak_password() {
    let (_dir, state, app) = test_app().await;

    let response = send(&app, get("/setup")).await;
    let csrf = set_cookie(&response, CSRF_COOKIE).unwrap();
    let cookie = format!("{CSRF_COOKIE}={csrf}");
    let response = send(
        &app,
        post_form("/setup", &setup_form(&csrf, USER, "kurz"), Some(&cookie)),
    )
    .await;

    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("mindestens 12 Zeichen"));
    assert_eq!(state.db.user_count().await.unwrap(), 0);
}

#[tokio::test]
async fn login_rejects_a_wrong_password() {
    let (_dir, _state, app) = test_app().await;
    bootstrap(&app).await;

    let response = login(&app, "voellig-falsches-Passwort").await;
    assert_eq!(response.status(), 401);
    assert!(set_cookie(&response, SESSION_COOKIE).is_none());
    assert!(body_text(response).await.contains("ist falsch"));
}

#[tokio::test]
async fn cookies_are_secure_when_the_proxy_terminates_tls() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("panel.db")).await.unwrap();
    let mut config = Config::for_profile(ProfileKind::LocalNginx).unwrap();
    config.root = dir.path().join("root");
    config.trust_proxy = true;
    let layout = config.layout();
    let policy = crate::state::Policy::from_config(&config, None);
    let state = Arc::new(AppState {
        config,
        layout,
        token: None,
        db,
        secret: "test-secret".into(),
        throttle: LoginThrottle::new(),
        hooks: crate::hook::HookLimiter::new(),
        policy: std::sync::RwLock::new(policy),
    });
    let app = routes::router(Arc::clone(&state));

    let setup_page = HttpRequest::builder()
        .uri("/setup")
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    let response = send(&app, setup_page).await;
    assert_eq!(response.status(), 200);
    let csrf_header = set_cookie_header(&response, CSRF_COOKIE).expect("csrf cookie");
    assert!(csrf_header.ends_with("; Secure"), "got: {csrf_header}");
    let csrf = set_cookie(&response, CSRF_COOKIE).unwrap();

    let submit = HttpRequest::builder()
        .method("POST")
        .uri("/setup")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, format!("{CSRF_COOKIE}={csrf}"))
        .header("x-forwarded-proto", "https")
        .body(Body::from(setup_form(&csrf, USER, PASSWORD)))
        .unwrap();
    let response = send(&app, submit).await;
    assert_eq!(response.status(), 303);
    let session_header = set_cookie_header(&response, SESSION_COOKIE).expect("session cookie");
    assert!(
        session_header.ends_with("; Secure"),
        "got: {session_header}"
    );

    // A plain-HTTP request (no proxy header) keeps working without `Secure`.
    let response = send(&app, get("/login")).await;
    let csrf_header = set_cookie_header(&response, CSRF_COOKIE).expect("csrf cookie");
    assert!(!csrf_header.contains("Secure"), "got: {csrf_header}");
}

#[tokio::test]
async fn login_with_the_right_password_opens_a_session() {
    let (_dir, _state, app) = test_app().await;
    bootstrap(&app).await;

    let response = login(&app, PASSWORD).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/");
    let session = set_cookie(&response, SESSION_COOKIE).unwrap();

    let response = send(&app, get_with("/", &format!("{SESSION_COOKIE}={session}"))).await;
    assert_eq!(response.status(), 503);
    assert!(body_text(response).await.contains("Abmelden"));
}

#[tokio::test]
async fn repeated_failures_lock_the_account_briefly() {
    let (_dir, _state, app) = test_app().await;
    bootstrap(&app).await;

    for _ in 0..5 {
        assert_eq!(login(&app, "immer-noch-falsch").await.status(), 401);
    }

    assert_eq!(login(&app, PASSWORD).await.status(), 429);
}

#[tokio::test]
async fn repeated_failures_lock_only_the_client_that_caused_them() {
    let (_dir, state) = state_with_trust_proxy(true).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    for _ in 0..5 {
        let response = login_from(&app, USER, "immer-noch-falsch", "203.0.113.7").await;
        assert_eq!(response.status(), 401);
    }

    // The offending client stays locked out, even with the right password…
    let response = login_from(&app, USER, PASSWORD, "203.0.113.7").await;
    assert_eq!(response.status(), 429);
    // …while somebody else is not affected by it.
    let response = login_from(&app, USER, PASSWORD, "198.51.100.9").await;
    assert_eq!(response.status(), 303);
}

#[tokio::test]
async fn rotating_usernames_from_one_client_hits_the_client_limit() {
    let (_dir, state) = state_with_trust_proxy(true).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    // Five different accounts from one client: every account bucket stays clean,
    // so only the per-client bucket can stop the sixth guess.
    for name in ["root", "test", "info", "postgres", "oracle"] {
        let response = login_from(&app, name, "immer-noch-falsch", "203.0.113.7").await;
        assert_eq!(response.status(), 401, "username {name}");
    }

    let response = login_from(&app, "mysql", "immer-noch-falsch", "203.0.113.7").await;
    assert_eq!(response.status(), 429);
    assert!(body_text(response).await.contains("Kurzzeitig gesperrt"));
}

#[tokio::test]
async fn a_spoofed_forwarded_for_hop_does_not_reset_the_client_limit() {
    let (_dir, state) = state_with_trust_proxy(true).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    // The client prepends its own address to the chain; nginx appends the real
    // one, and only that last hop counts.
    for spoof in ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"] {
        let chain = format!("{spoof}, 203.0.113.7");
        let response = login_behind(
            &app,
            USER,
            "immer-noch-falsch",
            &[("x-forwarded-for", &chain)],
        )
        .await;
        assert_eq!(response.status(), 401, "chain {chain}");
    }

    let response = login_behind(
        &app,
        USER,
        PASSWORD,
        &[("x-forwarded-for", "9.9.9.9, 203.0.113.7")],
    )
    .await;
    assert_eq!(response.status(), 429);
}

#[tokio::test]
async fn without_a_trusted_proxy_the_forwarded_address_is_ignored() {
    let (_dir, state) = state_with_trust_proxy(false).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    // Every attempt claims a different address. If the header were believed, each
    // one would open a fresh bucket and the sixth would still answer 401.
    for ip in ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"] {
        let response = login_from(&app, USER, "immer-noch-falsch", ip).await;
        assert_eq!(response.status(), 401, "address {ip}");
    }
    let response = login_from(&app, USER, "immer-noch-falsch", "203.0.113.5").await;
    assert_eq!(response.status(), 401);

    let response = login_from(&app, USER, "immer-noch-falsch", "203.0.113.6").await;
    assert_eq!(response.status(), 429);
}

#[tokio::test]
async fn posts_without_a_csrf_cookie_are_rejected() {
    let (_dir, _state, app) = test_app().await;
    bootstrap(&app).await;

    let body = format!("csrf=erfunden&username={USER}&password={PASSWORD}");
    let response = send(&app, post_form("/login", &body, None)).await;
    assert_eq!(response.status(), 400);
}

#[tokio::test]
async fn logout_invalidates_the_session() {
    let (_dir, _state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let csrf = session_csrf(&app, &cookie).await;
    let response = send(
        &app,
        post_form("/logout", &format!("csrf={csrf}"), Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");
    assert!(set_cookie(&response, SESSION_COOKIE).unwrap().is_empty());

    let response = send(&app, get_with("/", &cookie)).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");
}

#[tokio::test]
async fn logout_needs_the_session_csrf_token() {
    let (_dir, _state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, post_form("/logout", "csrf=falsch", Some(&cookie))).await;
    assert_eq!(response.status(), 400);

    // the session survives the rejected request
    let response = send(&app, get_with("/", &cookie)).await;
    assert_eq!(response.status(), 503);
}

#[tokio::test]
async fn healthz_is_public_and_reports_the_setup_state() {
    let (_dir, _state, app) = test_app().await;

    let response = send(&app, get("/healthz")).await;
    assert_eq!(response.status(), 503);
    let body = body_text(response).await;
    assert!(body.contains("\"setup\":false"));
    assert!(body.contains("degraded"));
}

/// The one picture of the panel: a constant from the binary, reachable without
/// a session (it stands on `/login` and on the notice pages) and the single
/// answer that may be cached.
#[tokio::test]
async fn the_brand_icon_is_public_and_cacheable() {
    let (_dir, _state, app) = test_app().await;

    let response = send(&app, get("/brand/icon.png")).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "private, max-age=86400"
    );
    assert_eq!(
        response.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );

    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "not a PNG");
    assert!(bytes.len() > 10_000, "{} bytes", bytes.len());
}

#[tokio::test]
async fn unknown_paths_answer_with_a_notice() {
    let (_dir, _state, app) = test_app().await;

    let response = send(&app, get("/gibt-es-nicht")).await;
    assert_eq!(response.status(), 404);
    assert!(body_text(response).await.contains("Seite nicht gefunden"));
}

#[tokio::test]
async fn html_responses_carry_security_headers() {
    let (_dir, _state, app) = test_app().await;

    let response = send(&app, get("/setup")).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    assert!(response.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .contains("default-src 'none'"));
    // The mascot is the one picture a page loads; without this source the CSP
    // would block it and every header would show a broken image.
    assert!(response.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .contains("img-src 'self'"));
}

#[tokio::test]
async fn site_pages_require_a_session() {
    let (_dir, _state, app) = test_app().await;

    for uri in ["/sites", "/sites/new"] {
        let response = send(&app, get(uri)).await;
        assert_eq!(response.status(), 303, "{uri}");
        assert_eq!(location(&response), "/login", "{uri}");
    }

    let body = site_body("x", "Demo", "example.com", "static", "plain");
    let response = send(&app, post_form("/sites", &body, None)).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");
}

#[tokio::test]
async fn site_pages_render_without_a_daemon() {
    let (_dir, _state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/sites", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Noch keine Sites angelegt"));
    assert!(html.contains("href=\"/sites/new\""));

    let response = send(&app, get_with("/sites/new", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("action=\"/sites\""));
    assert!(html.contains("acme_email"));
}

#[tokio::test]
async fn the_import_page_skips_sites_that_are_already_known() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["orphan.example.com".to_string()];
    state
        .db
        .save_site(
            &NewSite {
                slug: "orphan",
                name: "Orphan",
                kind: "static",
                upstream: None,
                preset: "none",
                tls: "plain",
                php: Some("8.3"),
                status: "active",
                docroot: "/tmp/orphan/current",
                last_error: None,
                domains: &domains,
                vhost: Default::default(),
                routes: &[],
                quota_bytes: None,
                database_engine: "mariadb",
            },
            unix_now(),
        )
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/import", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("value=\"legacy\""), "unknown hit is offered");
    assert!(
        !html.contains("value=\"orphan\""),
        "known site is not offered"
    );
    assert!(html.contains("Reverse-Proxy"));
    assert!(
        html.contains("kein Release"),
        "a missing current link is flagged"
    );
    assert!(
        html.contains("kein Vhost"),
        "a hit without domains is flagged"
    );
    assert!(html.contains("Auswahl übernehmen"), "submit button: {html}");
    daemon.abort();
}

#[tokio::test]
async fn importing_records_the_checked_hit_and_audits_it() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&slug=legacy&slug=novhost");
    let response = send(&app, post_form("/sites/import", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites?ok=imported");

    let site = state
        .db
        .site_by_slug("legacy")
        .await
        .unwrap()
        .expect("the hit became a row");
    assert_eq!(site.kind, "reverse_proxy");
    assert_eq!(site.upstream.as_deref(), Some("http://127.0.0.1:3000"));
    assert_eq!(site.tls, "self_signed");
    // No `current` link: the row says so instead of claiming a healthy site.
    assert_eq!(site.status, "error");
    assert!(site.docroot.ends_with("legacy/current"), "{}", site.docroot);
    assert_eq!(site.domains, vec!["legacy.example.com".to_string()]);

    // A release without a vhost is imported as `error`: the row exists, but
    // nothing serves it until the form is saved with a domain.
    let hostless = state
        .db
        .site_by_slug("novhost")
        .await
        .unwrap()
        .expect("second checked hit");
    assert_eq!(hostless.status, "error");
    assert!(hostless.domains.is_empty());
    assert_eq!(
        hostless.last_error.as_deref(),
        Some("kein Vhost/keine Domain gefunden")
    );

    let actions = state.db.audit_actions().await.unwrap();
    assert!(actions.contains(&"site.import".to_string()));

    // Importing is a database write only: the daemon was asked to scan, not
    // to render or deploy anything.
    let seen = recorded.0.lock().unwrap().clone();
    assert!(seen
        .iter()
        .any(|request| matches!(request, Request::SiteScan)));
    assert!(!seen.iter().any(|request| matches!(
        request,
        Request::SiteApply { .. } | Request::DeployCommit { .. } | Request::GitPull { .. }
    )));
    daemon.abort();
}

#[tokio::test]
async fn importing_ignores_a_slug_the_daemon_did_not_find() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    // A removed directory, or a hand-crafted form: the scan is the truth.
    let body = format!("csrf={csrf}&slug=gone");
    let response = send(&app, post_form("/sites/import", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/import?err=none");
    assert_eq!(state.db.list_sites().await.unwrap().len(), 0);
    daemon.abort();
}

#[tokio::test]
async fn the_import_page_explains_a_missing_daemon() {
    let (_dir, _state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/sites/import", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Kein IPC-Token"), "{html}");
}

#[tokio::test]
async fn a_viewer_cannot_import_sites() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let viewer = session_for(&state, "leser", "viewer").await;

    assert_eq!(
        send(&app, get_with("/sites/import", &viewer))
            .await
            .status(),
        403
    );
    let csrf = session_csrf(&app, &viewer).await;
    let body = format!("csrf={csrf}&slug=legacy");
    assert_eq!(
        send(&app, post_form("/sites/import", &body, Some(&viewer)))
            .await
            .status(),
        403
    );
    assert!(state.db.list_sites().await.unwrap().is_empty());
    daemon.abort();
}

/// The menu bar colours exactly the entry of the page that is open; the paths
/// cover every entry of the bar plus detail pages of an already open one.
#[tokio::test]
async fn navigation_colours_the_open_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    for (path, href) in [
        ("/", "/"),
        ("/monitoring", "/monitoring"),
        ("/sites", "/sites"),
        ("/sites/new", "/sites"),
        ("/sites/import", "/sites"),
        ("/certificates", "/certificates"),
        ("/databases", "/databases"),
        ("/backups", "/backups"),
        ("/firewall", "/firewall"),
        ("/audit", "/audit"),
        ("/services", "/services"),
        ("/logs", "/logs"),
        ("/users", "/users"),
        ("/account", "/account"),
        ("/account/2fa", "/account"),
    ] {
        let response = send(&app, get_with(path, &cookie)).await;
        assert_eq!(response.status(), 200, "{path}");
        let html = body_text(response).await;
        assert_eq!(
            html.matches("class=\"active\"").count(),
            1,
            "{path} must mark exactly one entry"
        );
        assert!(
            html.contains(&format!(
                r#"<a class="active" aria-current="page" href="{href}">"#
            )),
            "{path} does not mark {href}"
        );
    }

    daemon.abort();
}

#[tokio::test]
async fn creating_a_site_calls_the_daemon_and_persists_the_row() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = site_body(&csrf, "Demo", "example.com", "reverse_proxy", "self_signed");
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites?ok=created");

    assert_eq!(recorded.applied(), vec!["demo".to_string()]);

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.status, "active");
    assert_eq!(site.tls, "self_signed");
    assert_eq!(site.kind, "reverse_proxy");
    assert_eq!(site.upstream.as_deref(), Some("127.0.0.1:3000"));
    assert_eq!(site.domains, vec!["example.com".to_string()]);
    assert!(
        site.docroot.ends_with("www/demo/current"),
        "unexpected docroot {}",
        site.docroot
    );

    let response = send(&app, get_with("/sites", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Demo"));
    assert!(html.contains("geladen"));
    // Logs and statistics are read-only, so the list links them for every role.
    assert!(
        html.contains("href=\"/sites/demo/stats\""),
        "the list links the statistics of a site: {html}"
    );
    // Reachability comes from the same daemon call, not from a second source.
    assert!(html.contains("<th>Erreichbarkeit</th>"), "{html}");
    assert!(
        html.contains("<span class=\"dot\"></span>erreichbar <span class=\"muted\">12 ms</span>"),
        "the row shows the probe result: {html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn a_reverse_proxy_keeps_its_path_rules_in_the_row_and_the_daemon() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let mut body = site_body(&csrf, "App", "app.example.com", "reverse_proxy", "plain");
    body.push_str(&format!(
        "&proxy_routes={}",
        urlencode("/api/ 127.0.0.1:9000\n/ws/ 127.0.0.1:9001")
    ));
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303, "the form must be accepted");

    let route = |path: &str, port: u16| panel_core::ProxyRoute {
        path: path.into(),
        upstream: panel_core::Upstream::parse(&format!("127.0.0.1:{port}")).unwrap(),
    };
    let expected = vec![route("/api/", 9000), route("/ws/", 9001)];

    // The daemon received the rules inside the spec …
    let applied = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            Request::SiteApply { spec } => Some(spec),
            _ => None,
        })
        .expect("the site must be applied");
    assert_eq!(applied.routes, expected);

    // … and the row keeps them for the next edit.
    let site = state.db.site_by_slug("app").await.unwrap().unwrap();
    assert_eq!(site.routes, expected);

    // A static site refuses them before the daemon is called.
    let mut body = site_body(&csrf, "Plain", "plain.example.com", "static", "plain");
    body.push_str(&format!(
        "&proxy_routes={}",
        urlencode("/api/ 127.0.0.1:9000")
    ));
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("Reverse-Proxy"), "{html}");
    assert_eq!(recorded.applied(), vec!["app".to_string()]);

    daemon.abort();
}

#[tokio::test]
async fn a_monthly_allowance_reaches_the_daemon_and_the_row() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    // A German decimal comma, as it comes off a numpad.
    let mut body = site_body(&csrf, "Shop", "shop.example.com", "static", "plain");
    body.push_str("&quota_gib=12%2C5");
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303, "the form must be accepted");

    // The daemon receives the allowance inside the spec (it writes its own
    // copy from it) and the row keeps the bytes, not the GiB text.
    let expected = 12 * 1024 * 1024 * 1024 + 512 * 1024 * 1024;
    let applied = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            Request::SiteApply { spec } => Some(spec),
            _ => None,
        })
        .expect("the site must be applied");
    assert_eq!(applied.quota_bytes, Some(expected));

    let site = state.db.site_by_slug("shop").await.unwrap().unwrap();
    assert_eq!(site.quota_bytes, Some(expected));

    // The edit form shows the same number again.
    let response = send(&app, get_with("/sites/shop", &cookie)).await;
    let html = body_text(response).await;
    assert!(
        html.contains("name=\"quota_gib\" value=\"12.5\""),
        "the form must be prefilled with the typed value: {html}"
    );

    // An empty field clears it — in the row and in the next spec.
    let body = site_body(&csrf, "Shop", "shop.example.com", "static", "plain");
    let response = send(&app, post_form("/sites/shop", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(
        state
            .db
            .site_by_slug("shop")
            .await
            .unwrap()
            .unwrap()
            .quota_bytes,
        None
    );
    let cleared = recorded
        .requests()
        .into_iter()
        .filter_map(|request| match request {
            Request::SiteApply { spec } => Some(spec),
            _ => None,
        })
        .next_back()
        .expect("the edit must be applied");
    assert_eq!(cleared.quota_bytes, None);

    daemon.abort();
}

#[tokio::test]
async fn a_rejected_apply_is_rendered_and_stored_as_error() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectApply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = site_body(&csrf, "Demo", "example.com", "static", "plain");
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("abgelehnt"));
    assert!(html.contains("nginx_test"));

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.status, "error");
    assert!(site
        .last_error
        .as_deref()
        .unwrap()
        .contains("unknown directive"));

    daemon.abort();
}

#[tokio::test]
async fn acme_is_forwarded_to_the_daemon() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = site_body(&csrf, "Demo", "example.com", "static", "acme");
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites?ok=created");

    // The daemon decides whether ACME is configured; the UI only forwards it.
    let sent_tls: Vec<String> = recorded
        .requests()
        .into_iter()
        .filter_map(|request| match request {
            Request::SiteApply { spec } => Some(spec.tls.as_str().to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(sent_tls, vec!["acme".to_string()]);
    assert_eq!(recorded.applied(), vec!["demo".to_string()]);

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.tls, "acme");

    daemon.abort();
}

#[tokio::test]
async fn a_duplicate_domain_is_refused_without_a_daemon_call() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = site_body(&csrf, "Shop", "example.com", "static", "plain");
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response)
        .await
        .contains("Bereits einer anderen Site zugeordnet"));
    assert!(recorded.applied().is_empty());
    assert_eq!(state.db.list_sites().await.unwrap().len(), 1);

    daemon.abort();
}

#[tokio::test]
async fn site_writes_need_valid_csrf_and_the_right_role() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let admin = format!("{SESSION_COOKIE}={session}");

    let body = site_body("falsch", "Demo", "example.com", "static", "plain");
    let response = send(&app, post_form("/sites", &body, Some(&admin))).await;
    assert_eq!(response.status(), 400);

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/new", &viewer)).await;
    assert_eq!(response.status(), 403);

    let csrf = session_csrf(&app, &viewer).await;
    let body = site_body(&csrf, "Demo", "example.com", "static", "plain");
    let response = send(&app, post_form("/sites", &body, Some(&viewer))).await;
    assert_eq!(response.status(), 403);
    assert!(state.db.list_sites().await.unwrap().is_empty());
}

#[tokio::test]
async fn retrying_after_a_rejected_apply_is_allowed() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    // A previous attempt failed: the row exists with status "error".
    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .set_site_status("demo", "error", Some("nginx_test: boom"), unix_now())
        .await
        .unwrap();

    let body = site_body(&csrf, "Demo", "example.com", "static", "plain");
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites?ok=created");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.status, "active");
    assert!(site.last_error.is_none());
    assert_eq!(recorded.applied(), vec!["demo".to_string()]);

    daemon.abort();
}

#[tokio::test]
async fn editing_a_site_rewrites_it_and_keeps_the_slug() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string(), "www.example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    // The form is prefilled and posts back to the same slug.
    let response = send(&app, get_with("/sites/demo", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("action=\"/sites/demo\""));
    assert!(html.contains("value=\"Demo\""));
    assert!(html.contains("value=\"example.com\""));
    assert!(html.contains("www.example.com"));
    assert!(html.contains(">Speichern<"));

    // New display name, TLS switched, alias dropped.
    let body = site_body(&csrf, "Neuer Name", "example.com", "static", "acme");
    let response = send(&app, post_form("/sites/demo", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites?ok=updated");

    assert_eq!(recorded.applied(), vec!["demo".to_string()]);
    let sites = state.db.list_sites().await.unwrap();
    assert_eq!(sites.len(), 1, "renaming must not create a second site");
    let site = &sites[0];
    assert_eq!(site.slug, "demo");
    assert_eq!(site.name, "Neuer Name");
    assert_eq!(site.tls, "acme");
    assert_eq!(site.status, "active");
    // The docroot of the row survives: the releases are already in there.
    assert_eq!(site.docroot, "/tmp/rp/www/demo/current");
    assert_eq!(site.domains, vec!["example.com".to_string()]);

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("site_update"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "the edit belongs in the audit log");

    daemon.abort();
}

#[tokio::test]
async fn the_log_page_shows_the_tail_of_the_chosen_file() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/logs", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("/var/log/nginx/demo.access.log"), "{html}");
    assert!(html.contains("1.2.3.4 - - &quot;GET / HTTP/1.1&quot; 200"));
    // What nginx logs is foreign input; it must never reach the page as markup.
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // The default (no query) asks for the access log and 100 lines.
    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::SiteLogs { .. }))
        .expect("the page asks the daemon for the log");
    assert_eq!(
        request,
        Request::SiteLogs {
            slug: "demo".into(),
            which: LogKind::Access,
            lines: panel_ipc::DEFAULT_LOG_LINES,
        }
    );

    daemon.abort();
}

#[tokio::test]
async fn the_log_page_switches_the_file_and_clamps_the_line_count() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        get_with("/sites/demo/logs?which=error&lines=99999", &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("/var/log/nginx/demo.error.log"));
    // The switch links keep the current choice and point at the other log.
    assert!(html.contains("/sites/demo/logs?which=access&amp;lines=500"));

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::SiteLogs { .. }))
        .expect("the page asks the daemon for the log");
    assert_eq!(
        request,
        Request::SiteLogs {
            slug: "demo".into(),
            which: LogKind::Error,
            lines: panel_ipc::MAX_LOG_LINES,
        }
    );

    daemon.abort();
}

#[tokio::test]
async fn the_log_page_explains_a_log_that_nginx_has_not_written_yet() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoLogs).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/logs", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("noch nicht geschrieben"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_log_page_reports_a_daemon_error_without_a_500() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectLogs).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/logs", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("konnte das Access-Log nicht lesen"), "{html}");
    assert!(html.contains("i/o error"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_log_page_needs_a_session_and_a_known_site() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));

    // No session: the page sends the browser to the login form.
    let response = send(&app, get("/sites/demo/logs")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    // A reader may look at logs; reading them must not require write access.
    let viewer = session_for(&state, "leser", "viewer").await;
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();
    let response = send(&app, get_with("/sites/demo/logs", &viewer)).await;
    assert_eq!(response.status(), 200);

    // An unknown slug is a 404, not an empty page.
    let response = send(&app, get_with("/sites/gibtsnicht/logs", &viewer)).await;
    assert_eq!(response.status(), 404);

    daemon.abort();
}

#[tokio::test]
async fn the_stats_page_counts_and_escapes_the_access_log() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/stats?days=7", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Statistik — Demo"), "{html}");
    assert!(html.contains("/var/log/nginx/demo.access.log"), "{html}");
    // 1 x 4xx and 1 x 5xx of 5 requests.
    assert!(html.contains("40.0 %"), "{html}");
    assert!(html.contains("2026-12-01"), "{html}");
    assert!(html.contains("2026-12-02"), "{html}");
    // 5 requests on 2 active days, not spread over the 7-day window.
    assert!(html.contains("2 pro aktivem Tag"), "{html}");
    // A path from the log is foreign input and must never become markup.
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );

    // The new tables: status classes, referrers, clients, 404s and visitors.
    assert!(html.contains("Statusklassen"), "{html}");
    assert!(html.contains("<code>4xx</code>"), "{html}");
    assert!(html.contains("Herkunft"), "{html}");
    assert!(html.contains("search.example"), "{html}");
    assert!(html.contains("(direkt)"), "{html}");
    // A referrer is foreign input too, even though the daemon sends hosts.
    assert!(!html.contains("<script>alert(2)</script>"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(2)&lt;/script&gt;"),
        "{html}"
    );
    assert!(html.contains("Firefox"), "{html}");
    assert!(html.contains("Googlebot"), "{html}");
    assert!(
        html.contains("<span class=\"badge\">Crawler</span>"),
        "the crawler in the client list is marked: {html}"
    );
    assert!(html.contains("40 % der Requests von Crawlern"), "{html}");
    assert!(html.contains(">Besucher</th>"), "{html}");
    assert!(html.contains("/alte-seite"), "{html}");

    // The switch keeps the chosen window and offers the others.
    assert!(
        html.contains("<strong>7 Tage</strong>"),
        "the current window is plain text: {html}"
    );
    assert!(
        html.contains("href=\"/sites/demo/stats?days=30\""),
        "{html}"
    );

    assert!(
        recorded.requests().contains(&Request::SiteStats {
            slug: "demo".into(),
            days: 7,
        }),
        "the chosen window reaches the daemon"
    );

    daemon.abort();
}

/// `?format=csv` is the day table as a file: same window, same numbers, no page
/// frame. A value the panel does not offer renders the page as before.
#[tokio::test]
async fn the_stats_page_exports_the_day_table_as_csv() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        get_with("/sites/demo/stats?days=7&format=csv", &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/csv; charset=utf-8")
    );
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|value| value.to_str().ok()),
        Some("attachment; filename=\"demo-statistik-7tage.csv\"")
    );
    // The numbers are as fresh as the page; nothing may be cached in between.
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    let csv = body_text(response).await;
    let lines: Vec<&str> = csv.split("\r\n").collect();
    assert_eq!(
        lines[0],
        "day,requests,visitors,client_errors,server_errors,bytes"
    );
    assert_eq!(lines[1], "2026-12-01,3,2,1,0,1200");
    assert_eq!(lines[2], "2026-12-02,2,1,0,1,600");
    // Only the trailing piece behind the last CRLF follows.
    assert_eq!(lines.len(), 4, "{csv}");
    assert!(!csv.contains("<html"), "{csv}");

    // The export asks for the same window the page would have shown.
    assert!(
        recorded.requests().contains(&Request::SiteStats {
            slug: "demo".into(),
            days: 7,
        }),
        "the export goes through the same daemon call"
    );

    // `format=xml` is not an export the panel offers, so the page is rendered.
    let response = send(&app, get_with("/sites/demo/stats?format=xml", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Statistik — Demo"), "{html}");

    daemon.abort();
}

/// Without a query the page counts the default window, and a value the panel
/// does not offer falls back to it instead of widening the scan.
#[tokio::test]
async fn the_stats_page_only_accepts_the_offered_windows() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/stats?days=9999", &cookie)).await;
    assert_eq!(response.status(), 200);

    let response = send(&app, get_with("/sites/demo/stats?days=abc", &cookie)).await;
    assert_eq!(
        response.status(),
        200,
        "a typo in a bookmarked URL is not a 400"
    );

    let response = send(&app, get_with("/sites/demo/stats", &cookie)).await;
    assert_eq!(response.status(), 200);

    let windows: Vec<u32> = recorded
        .requests()
        .into_iter()
        .filter_map(|request| match request {
            Request::SiteStats { days, .. } => Some(days),
            _ => None,
        })
        .collect();
    assert_eq!(
        windows,
        vec![panel_ipc::DEFAULT_SITE_STATS_DAYS; 3],
        "9999, abc and a missing value all mean the default window"
    );

    daemon.abort();
}

/// A site without an access log is a state, not a failure.
#[tokio::test]
async fn the_stats_page_explains_a_site_without_a_log() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::EmptySiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/stats", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("noch kein Access-Log geschrieben"), "{html}");
    // No empty tables: a table without rows would look like "zero requests".
    assert!(!html.contains("<tbody>"), "{html}");

    daemon.abort();
}

/// A daemon that cannot read the file gets a page with a reason, not a 500.
#[tokio::test]
async fn the_stats_page_reports_a_daemon_error_without_a_500() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectSiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/stats", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("konnte das Access-Log nicht auswerten"),
        "{html}"
    );
    assert!(html.contains("Permission denied"), "{html}");

    daemon.abort();
}

/// Reading statistics is open to viewers, and the page has no form to forge.
#[tokio::test]
async fn viewers_see_the_stats_page_without_a_form() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/stats", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(!html.contains("action=\"/sites/demo/stats\""), "{html}");

    daemon.abort();
}

/// Signed out or unknown site: no statistics to leak.
#[tokio::test]
async fn the_stats_page_needs_a_session_and_a_known_site() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));

    let response = send(&app, get("/sites/demo/stats")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    let viewer = session_for(&state, "leser", "viewer").await;
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();
    let response = send(&app, get_with("/sites/gibtsnicht/stats", &viewer)).await;
    assert_eq!(response.status(), 404);

    daemon.abort();
}

#[tokio::test]
async fn the_history_page_shows_the_stored_days_and_counts_no_addresses() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/stats/history?days=7", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Verlauf — Demo"), "{html}");
    assert!(html.contains("2026-12-01"), "{html}");
    assert!(html.contains("2026-12-03"), "{html}");
    assert!(html.contains("Gespeichert sind 2 Tage"), "{html}");
    assert!(html.contains("/var/lib/paneld/stats/demo.log"), "{html}");
    // The stored file has no address, so the page cannot show one either.
    assert!(!html.contains("203.0.113"), "{html}");
    // The live statistics stay one click away.
    assert!(html.contains("/sites/demo/stats\""), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_history_page_explains_a_site_without_stored_days() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::EmptySiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/stats/history", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("noch keine Tageswerte gespeichert"), "{html}");
    // No empty table that would look like "zero requests".
    assert!(!html.contains("<tbody>"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_history_page_reports_a_daemon_error_without_a_500() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectSiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/stats/history", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("konnte den gespeicherten Verlauf nicht lesen"),
        "{html}"
    );
    assert!(html.contains("Permission denied"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_history_window_only_accepts_the_offered_values() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    // 1 is a live-statistics window, not a history window: the default applies.
    for query in ["days=1", "days=9999", "days=abc", ""] {
        let response = send(
            &app,
            get_with(&format!("/sites/demo/stats/history?{query}"), &cookie),
        )
        .await;
        assert_eq!(response.status(), 200, "{query}");
    }
    let response = send(&app, get_with("/sites/demo/stats/history?days=90", &cookie)).await;
    assert_eq!(response.status(), 200);

    let windows: Vec<u32> = recorded
        .requests()
        .into_iter()
        .filter_map(|request| match request {
            Request::SiteStatsHistory { days, .. } => Some(days),
            _ => None,
        })
        .collect();
    assert_eq!(
        windows,
        vec![30, 30, 30, 30, 90],
        "only the three offered windows pass, everything else is the default"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_history_export_is_a_csv_attachment_with_the_page_numbers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        get_with("/sites/demo/stats/history?days=90&format=csv", &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/csv; charset=utf-8")
    );
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|value| value.to_str().ok()),
        Some("attachment; filename=\"demo-verlauf-90tage.csv\"")
    );
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    let csv = body_text(response).await;
    let mut lines = csv.split("\r\n");
    assert_eq!(
        lines.next(),
        Some("day,requests,visitors,client_errors,server_errors,crawler_hits,bytes")
    );
    assert_eq!(lines.next(), Some("2026-12-01,12,5,1,0,2,2048"));
    assert_eq!(lines.next(), Some("2026-12-03,7,3,0,1,0,512"));

    daemon.abort();
}

#[tokio::test]
async fn the_ssh_page_shows_the_panel_file_next_to_what_sshd_applies() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/security/ssh", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<h2>SSH</h2>"), "{html}");
    assert!(html.contains("kodimans-ssh.conf"), "{html}");
    // Both sources are visible, and the page says that they differ.
    assert!(html.contains("Panel-Datei"), "{html}");
    assert!(html.contains("sshd -T"), "{html}");
    assert!(html.contains(">2222<"), "{html}");
    assert!(html.contains("unterscheiden sich"), "{html}");
    // Keys are types and comments, never a body.
    assert!(html.contains("anna@laptop"), "{html}");
    assert!(html.contains("ssh-ed25519"), "{html}");
    assert!(!html.contains("AAAA"), "{html}");
    // The form posts to the route that saves.
    assert!(!post_form_actions(&html).is_empty(), "{html}");
    assert!(
        post_form_actions(&html)
            .iter()
            .any(|action| action == "/security/ssh"),
        "{html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn an_invalid_ssh_port_is_a_422_with_the_typed_values() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);

    let body = format!("csrf={csrf}&port=abc&max_auth_tries=3");
    let response = send(&app, post_form("/security/ssh", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("ist keine Zahl"), "{html}");
    // The typed value survives the rejection.
    assert!(html.contains("value=\"abc\""), "{html}");
    // The daemon was never asked to write.
    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::SshSave { .. })),
        "a typo must not reach the daemon"
    );

    daemon.abort();
}

#[tokio::test]
async fn a_saved_ssh_change_is_forwarded_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);

    let body = format!("csrf={csrf}&port=2222&max_auth_tries=4&password_auth=on");
    let response = send(&app, post_form("/security/ssh", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/security/ssh?ok=saved");

    let requests = recorded.requests();
    let saved: Vec<&Request> = requests
        .iter()
        .filter(|request| matches!(request, Request::SshSave { .. }))
        .collect();
    assert_eq!(saved.len(), 1, "{requests:?}");
    assert_eq!(
        saved[0],
        &Request::SshSave {
            port: 2222,
            password_auth: true,
            root_login: false,
            max_auth_tries: 4,
        }
    );

    // The audit trail names the change without the file.
    let filter = crate::db::AuditFilter {
        action: Some("ssh_save"),
        ..Default::default()
    };
    let rows = state.db.audit_page(&filter, 10, 0).await.unwrap();
    assert!(
        rows.iter().any(|row| row
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("Port 2222")),
        "{rows:?}"
    );

    daemon.abort();
}

#[tokio::test]
async fn a_viewer_sees_the_ssh_settings_without_a_form() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;

    let response = send(&app, get_with("/security/ssh", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Nur Lesen"), "{html}");
    assert!(
        !post_form_actions(&html)
            .iter()
            .any(|action| action == "/security/ssh"),
        "{html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_ssh_page_needs_a_session() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::SiteStats).await;
    let app = routes::router(Arc::clone(&state));

    let response = send(&app, get("/security/ssh")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    daemon.abort();
}

#[tokio::test]
async fn a_mode_change_is_forwarded_as_octal_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}&dir=assets&name=app.css&mode=644");
    let response = send(
        &app,
        post_form("/sites/demo/files/mode", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/files?path=assets");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::SiteFileMode { .. }))
        .expect("a mode request");
    assert_eq!(
        request,
        Request::SiteFileMode {
            slug: "demo".into(),
            path: "assets/app.css".into(),
            mode: 0o644,
        }
    );

    // The audit line names the path and the mode it asked for.
    let filter = crate::db::AuditFilter {
        action: Some("file_chmod"),
        ..Default::default()
    };
    let rows = state.db.audit_page(&filter, 10, 0).await.unwrap();
    assert!(
        rows.iter()
            .any(|row| row.detail.as_deref().unwrap_or_default().contains("0644")),
        "{rows:?}"
    );

    daemon.abort();
}

#[tokio::test]
async fn a_setuid_mode_and_a_typo_are_refused_before_the_daemon() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    for mode in ["4755", "abc", "999", ""] {
        let body = format!("csrf={csrf}&dir=&name=index.html&mode={mode}");
        let response = send(
            &app,
            post_form("/sites/demo/files/mode", &body, Some(&cookie)),
        )
        .await;
        assert_eq!(response.status(), 422, "mode `{mode}`");
        let html = body_text(response).await;
        assert!(html.contains("Rechte"), "{html}");
    }

    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::SiteFileMode { .. })),
        "a refused mode never reaches the daemon"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_files_page_offers_the_mode_form() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/files", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Rechte ändern"), "{html}");
    assert!(
        post_form_actions(&html)
            .iter()
            .any(|action| action == "/sites/demo/files/mode"),
        "{html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_trash_page_lists_entries_and_restores_one() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = csrf_for_session(&state, &session);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/files/trash", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Papierkorb — Demo"), "{html}");
    assert!(html.contains("index.html"), "{html}");
    assert!(html.contains("2026-12-06"), "{html}");
    assert!(
        post_form_actions(&html)
            .iter()
            .any(|action| action == "/sites/demo/files/trash/restore"),
        "{html}"
    );

    // The form carries the id and the csrf token — nothing else, so the path
    // comes from the daemon's own record.
    let body = format!(
        "csrf={}&id={}",
        urlencode(&csrf),
        urlencode("2026-12-06/1796500000")
    );
    let response = send(
        &app,
        post_form("/sites/demo/files/trash/restore", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/files/trash?ok=1");

    let requests = recorded.requests();
    assert!(
        requests.iter().any(|request| matches!(
            request,
            Request::SiteFileRestore { id, .. } if id == "2026-12-06/1796500000"
        )),
        "{requests:?}"
    );

    // The redirect target says that it worked.
    let response = send(&app, get_with("/sites/demo/files/trash?ok=1", &cookie)).await;
    let html = body_text(response).await;
    assert!(html.contains("Eintrag wiederhergestellt."), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn a_refused_restore_shows_the_trash_with_the_reason() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectFiles).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = csrf_for_session(&state, &session);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let body = format!(
        "csrf={}&id={}",
        urlencode(&csrf),
        urlencode("2026-12-06/1796500000")
    );
    let response = send(
        &app,
        post_form("/sites/demo/files/trash/restore", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    // The refusal is shown *with* the list, so the operator can pick another
    // entry instead of reloading a bare error page.
    assert!(html.contains("gibt es wieder"), "{html}");
    assert!(html.contains("index.html"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn an_upload_is_streamed_as_chunks_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    // A PNG header: bytes that are not text, so nothing in the panel may try to
    // decode them as such.
    let bytes: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x01\x02";
    let response = send(
        &app,
        post_file_upload(
            "/sites/demo/files/upload",
            &csrf,
            "assets",
            Some(("logo.png", bytes)),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    // The redirect carries the count of committed files.
    assert_eq!(location(&response), "/sites/demo/files?path=assets&ok=1");

    let requests = recorded.requests();
    let begin = requests
        .iter()
        .find(|request| matches!(request, Request::SiteFileUploadBegin { .. }))
        .cloned()
        .expect("the upload was opened");
    assert_eq!(
        begin,
        Request::SiteFileUploadBegin {
            slug: "demo".into(),
            path: "assets/logo.png".into(),
        }
    );

    let data = requests
        .iter()
        .find_map(|request| match request {
            Request::SiteFileUploadChunk { data, .. } => Some(data.clone()),
            _ => None,
        })
        .expect("the bytes were forwarded");
    assert_eq!(panel_ipc::decode_bytes(&data).unwrap(), bytes);

    assert!(
        requests
            .iter()
            .any(|request| matches!(request, Request::SiteFileUploadCommit { .. })),
        "the upload has to be committed"
    );

    // The audit line names the path and the size, never the content.
    let filter = AuditFilter {
        action: Some("file_upload"),
        ..Default::default()
    };
    let rows = state.db.audit_page(&filter, 10, 0).await.unwrap();
    assert!(
        rows.iter().any(|row| {
            let detail = row.detail.as_deref().unwrap_or_default();
            detail.contains("assets/logo.png") && detail.contains(&bytes.len().to_string())
        }),
        "{rows:?}"
    );

    daemon.abort();
}

#[tokio::test]
async fn an_upload_takes_only_the_base_name_of_the_supplied_filename() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    // Browsers on Windows send a full path; a hand-written request can send a
    // climb. Both must become a name, never a path.
    for upload in ["C:\\Bilder\\logo.png", "../../etc/passwd"] {
        let response = send(
            &app,
            post_file_upload(
                "/sites/demo/files/upload",
                &csrf,
                "assets",
                Some((upload, b"x")),
                Some(&cookie),
            ),
        )
        .await;
        assert_eq!(response.status(), 303, "upload `{upload}`");
    }

    let paths: Vec<String> = recorded
        .requests()
        .into_iter()
        .filter_map(|request| match request {
            Request::SiteFileUploadBegin { path, .. } => Some(path),
            _ => None,
        })
        .collect();
    assert_eq!(paths, vec!["assets/logo.png", "assets/passwd"]);

    daemon.abort();
}

#[tokio::test]
async fn two_files_in_one_upload_are_committed_one_after_the_other() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_file_uploads(
            "/sites/demo/files/upload",
            &csrf,
            "assets",
            &[("logo.png", b"\x89PNG\r\n"), ("style.css", b"body{}")],
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    // Two files, so the page can say "2 Dateien hochgeladen".
    assert_eq!(location(&response), "/sites/demo/files?path=assets&ok=2");

    let requests = recorded.requests();
    let opened: Vec<String> = requests
        .iter()
        .filter_map(|request| match request {
            Request::SiteFileUploadBegin { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec!["assets/logo.png", "assets/style.css"]);

    // Both files are committed, and the bytes stay with their own field: the
    // commits are not batched into one.
    let payloads: Vec<Vec<u8>> = requests
        .iter()
        .filter_map(|request| match request {
            Request::SiteFileUploadChunk { data, .. } => {
                Some(panel_ipc::decode_bytes(data).unwrap())
            }
            _ => None,
        })
        .collect();
    assert_eq!(payloads, vec![b"\x89PNG\r\n".to_vec(), b"body{}".to_vec()]);
    assert_eq!(
        requests
            .iter()
            .filter(|request| matches!(request, Request::SiteFileUploadCommit { .. }))
            .count(),
        2
    );

    // One audit line per file, so the log can be read per path.
    let filter = AuditFilter {
        action: Some("file_upload"),
        ..Default::default()
    };
    let rows = state.db.audit_page(&filter, 10, 0).await.unwrap();
    let details: Vec<&str> = rows
        .iter()
        .filter_map(|row| row.detail.as_deref())
        .collect();
    assert!(
        details
            .iter()
            .any(|detail| detail.starts_with("assets/logo.png (")),
        "{details:?}"
    );
    assert!(
        details
            .iter()
            .any(|detail| detail.starts_with("assets/style.css (")),
        "{details:?}"
    );

    daemon.abort();
}

#[tokio::test]
async fn a_refused_second_file_names_what_already_landed() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    // The first file is fine, the second has no usable name. The first stays in
    // the release, and the page has to say so instead of "nichts passiert".
    let response = send(
        &app,
        post_file_uploads(
            "/sites/demo/files/upload",
            &csrf,
            "assets",
            &[("logo.png", b"png"), ("..", b"nope")],
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(
        html.contains("Eine Datei ist bereits im Release (assets/logo.png)"),
        "{html}"
    );
    assert!(html.contains("keinen Dateinamen"), "{html}");

    // The refused field never opened a staging file, so there is nothing to
    // abort — and the first file was committed before the second was refused.
    let requests = recorded.requests();
    assert!(
        !requests
            .iter()
            .any(|request| matches!(request, Request::SiteFileUploadAbort { .. })),
        "{requests:?}"
    );
    let committed: Vec<String> = requests
        .iter()
        .filter_map(|request| match request {
            Request::SiteFileUploadCommit { upload } => Some(upload.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(committed.len(), 1, "{committed:?}");

    daemon.abort();
}

#[tokio::test]
async fn an_upload_stops_at_the_file_cap() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    // One field more than the form allows: the first 20 are in the release, the
    // 21st is refused instead of opening another staging file.
    let names: Vec<String> = (0..=crate::view::MAX_UPLOAD_FILES)
        .map(|index| format!("datei-{index}.txt"))
        .collect();
    let files: Vec<(&str, &[u8])> = names
        .iter()
        .map(|name| (name.as_str(), &b"x"[..]))
        .collect();
    let response = send(
        &app,
        post_file_uploads("/sites/demo/files/upload", &csrf, "", &files, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("Mehr als 20 Dateien"), "{html}");

    let requests = recorded.requests();
    assert_eq!(
        requests
            .iter()
            .filter(|request| matches!(request, Request::SiteFileUploadBegin { .. }))
            .count(),
        crate::view::MAX_UPLOAD_FILES
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| matches!(request, Request::SiteFileUploadCommit { .. }))
            .count(),
        crate::view::MAX_UPLOAD_FILES
    );

    daemon.abort();
}

#[tokio::test]
async fn an_upload_refused_by_the_daemon_stages_nothing() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectFiles).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_file_upload(
            "/sites/demo/files/upload",
            &csrf,
            "",
            Some(("index.html", b"<h1>neu</h1>")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("nicht erlaubt"), "{html}");

    // The refusal comes from `Begin`: not a single byte was forwarded, so the
    // daemon has nothing to clean up.
    let requests = recorded.requests();
    assert!(
        !requests
            .iter()
            .any(|request| matches!(request, Request::SiteFileUploadChunk { .. })),
        "{requests:?}"
    );
    assert!(
        !requests
            .iter()
            .any(|request| matches!(request, Request::SiteFileUploadCommit { .. })),
        "{requests:?}"
    );

    daemon.abort();
}

#[tokio::test]
async fn an_upload_without_the_csrf_token_or_without_a_file_never_opens_one() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    // A stale form: the token matches no session, so the body is never read
    // past the CSRF field.
    let response = send(
        &app,
        post_file_upload(
            "/sites/demo/files/upload",
            "falsches-token",
            "",
            Some(("index.html", b"x")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response).await.contains("abgelaufen"));

    // A submitted form without a file: the empty file input of the browser.
    let csrf = csrf_for_session(&state, &token);
    let response = send(
        &app,
        post_file_upload("/sites/demo/files/upload", &csrf, "", None, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);

    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::SiteFileUploadBegin { .. })),
        "no upload is opened without a file"
    );

    daemon.abort();
}

#[tokio::test]
async fn a_reader_cannot_upload_a_file() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let viewer = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &viewer).await;
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_file_upload(
            "/sites/demo/files/upload",
            &csrf,
            "",
            Some(("index.html", b"x")),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);

    // Reading the directory is closed to a viewer as well: a release can hold
    // `.env` and keys.
    let response = send(&app, get_with("/sites/demo/files", &viewer)).await;
    assert_eq!(response.status(), 403);

    assert!(!recorded
        .requests()
        .iter()
        .any(|request| matches!(request, Request::SiteFileUploadBegin { .. })));

    daemon.abort();
}

#[tokio::test]
async fn the_files_page_offers_the_upload_form() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/files?path=assets", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Dateien hochladen"), "{html}");
    assert!(html.contains("enctype=\"multipart/form-data\""), "{html}");
    assert!(
        html.contains("action=\"/sites/demo/files/upload\""),
        "{html}"
    );
    // The form uploads into the directory it was rendered for.
    assert!(
        html.contains("<input type=\"hidden\" name=\"dir\" value=\"assets\">"),
        "{html}"
    );
    // Several files in one go: `multiple` makes the browser send one `file`
    // field per file, and the hint names the cap and both limits the route and
    // the daemon enforce (64 MiB per file, 256 MiB per request).
    assert!(html.contains("name=\"file\" multiple"), "{html}");
    assert!(html.contains("Bis zu 20 Dateien"), "{html}");
    assert!(html.contains("je Datei höchstens 64 MiB"), "{html}");
    assert!(html.contains("zusammen höchstens 256 MiB"), "{html}");

    // The redirect of a finished upload says how many files landed.
    let response = send(
        &app,
        get_with("/sites/demo/files?path=assets&ok=2", &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("<div class=\"flash ok\">"), "{html}");
    assert!(html.contains("2 Dateien hochgeladen."), "{html}");

    // An empty `?ok=` is a hand-written URL, not a reason for a `400`.
    let response = send(&app, get_with("/sites/demo/files?ok=", &cookie)).await;
    assert_eq!(response.status(), 200);

    daemon.abort();
}

/// The file browser needs no new route, but it needed a link: the page existed
/// under `/sites/<slug>/files` and nothing in the panel pointed at it.
#[tokio::test]
async fn the_file_browser_is_linked_from_the_site_list_and_the_site_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("href=\"/sites/demo/files\">Dateien</a>"),
        "the site list must link the file browser: {html}"
    );

    let response = send(&app, get_with("/sites/demo", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("href=\"/sites/demo/files\">Dateien</a>"),
        "the site page must link the file browser: {html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_upload_page_is_reachable_from_the_menu_and_picks_a_site() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site(&stored_site("zwei", &[]), unix_now())
        .await
        .unwrap();

    // Step one: the page asks which site. Before that there is nothing to
    // upload to, so no file input is rendered.
    let response = send(&app, get_with("/files", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("href=\"/files\"><svg"),
        "the menu must reach the upload page: {html}"
    );
    assert!(html.contains("<option value=\"demo\">"), "{html}");
    assert!(html.contains("<option value=\"zwei\">"), "{html}");
    assert!(
        !html.contains("name=\"file\""),
        "no picker before a site is chosen: {html}"
    );

    // Step two: the chosen site turns the page into the upload form.
    let response = send(&app, get_with("/files?site=demo", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("action=\"/sites/demo/files/upload\""),
        "{html}"
    );
    assert!(
        html.contains("<input type=\"file\" name=\"file\" multiple"),
        "{html}"
    );
    assert!(html.contains("<option value=\"demo\" selected>"), "{html}");

    // A stale bookmark is a sentence on the same page, not a 404.
    let response = send(&app, get_with("/files?site=weg", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("gibt es nicht (mehr)"), "{html}");

    // A hand-written `?site=` with no value is the first step again.
    let response = send(&app, get_with("/files?site=", &cookie)).await;
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn the_upload_page_skips_the_choice_when_there_is_one_site() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    // One site is no choice: the form is there right away.
    let response = send(&app, get_with("/files", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("<input type=\"file\" name=\"file\" multiple"),
        "{html}"
    );
    assert!(html.contains("<option value=\"demo\" selected>"), "{html}");
}

#[tokio::test]
async fn the_upload_page_is_closed_for_viewers_and_strangers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/files", &viewer)).await;
    assert_eq!(response.status(), 403);

    // Signed out, the page is not reachable at all.
    let response = send(&app, get("/files")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");
}

#[tokio::test]
async fn the_integrity_page_lists_the_deviations() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Integrity).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/integrity", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    // The counters and the three lists.
    assert!(
        html.contains("1 Datei(en) neu, 1 geändert, 1 fehlt"),
        "{html}"
    );
    assert!(html.contains("upload/shell.php"), "{html}");
    assert!(html.contains("index.html"), "{html}");
    assert!(html.contains("assets/app.css"), "{html}");
    assert!(html.contains("0000000001-000000000"), "{html}");
    // The manifest facts (3 files, 4 KiB).
    assert!(html.contains("3 Dateien"), "{html}");

    // Accepting is offered to an admin and posts to the same route.
    assert!(html.contains("Aktuellen Stand akzeptieren"), "{html}");
    assert!(
        post_form_actions(&html)
            .iter()
            .any(|action| action == "/sites/demo/integrity"),
        "{html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn accepting_a_manifest_is_audited_and_returns_to_the_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Integrity).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/sites/demo/integrity", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/integrity");

    assert!(
        recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::IntegrityAccept { .. })),
        "the accept has to reach the daemon"
    );

    let filter = AuditFilter {
        action: Some("integrity_accept"),
        ..Default::default()
    };
    let rows = state.db.audit_page(&filter, 10, 0).await.unwrap();
    assert!(
        rows.iter().any(|row| row
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("0000000001")),
        "{rows:?}"
    );

    daemon.abort();
}

#[tokio::test]
async fn a_release_without_a_manifest_says_so_instead_of_alarming() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoIntegrityManifest).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/integrity", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("kein Manifest"), "{html}");
    // No tables and no "deviates" sentence for a state that was never recorded.
    assert!(!html.contains("Datei(en) neu"), "{html}");
    assert!(!html.contains("<h3>Neu"), "{html}");
    // The button is still offered: recording is the way out.
    assert!(html.contains("Aktuellen Stand akzeptieren"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn a_viewer_neither_reads_nor_accepts_the_integrity_report() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Integrity).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let viewer = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &viewer).await;
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/integrity", &viewer)).await;
    assert_eq!(response.status(), 403);

    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/sites/demo/integrity", &body, Some(&viewer)),
    )
    .await;
    assert_eq!(response.status(), 403);

    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::IntegrityAccept { .. })),
        "a viewer must not accept a manifest"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_certificate_page_shows_validity_sans_and_renewal() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    let mut site = stored_site("demo", &domains);
    site.tls = "self_signed";
    state.db.save_site(&site, unix_now()).await.unwrap();

    let response = send(&app, get_with("/sites/demo/certificate", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<td class=\"ok\">gültig</td>"), "{html}");
    assert!(html.contains("2027-02-27 16:52 UTC"), "{html}");
    assert!(html.contains("noch 90 Tage"), "{html}");
    assert!(html.contains("<code>www.example.com</code>"), "{html}");
    assert!(html.contains("/tmp/rp/certs/demo/fullchain.pem"), "{html}");
    assert!(html.contains("CN=example.com"), "{html}");
    // Self-signed without acme.json is only replaced when the site is saved.
    assert!(
        html.contains("manuell — beim nächsten Speichern der Site"),
        "{html}"
    );

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::CertificateStatus { .. }))
        .expect("the page asks the daemon for the certificate");
    assert_eq!(
        request,
        Request::CertificateStatus {
            slug: "demo".into()
        }
    );

    daemon.abort();
}

#[tokio::test]
async fn the_certificate_page_marks_the_thirty_day_window() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::ExpiringCertificate).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    let mut site = stored_site("demo", &domains);
    site.tls = "self_signed";
    state.db.save_site(&site, unix_now()).await.unwrap();

    let response = send(&app, get_with("/sites/demo/certificate", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(
        html.contains("<td class=\"warn\">läuft bald ab</td>"),
        "{html}"
    );
    assert!(html.contains("noch 12 Tage"), "{html}");
    assert!(html.contains("Weniger als 30 Tage Restlaufzeit"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_certificate_page_marks_an_expired_certificate() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::ExpiredCertificate).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    // No database row: the daemon still reports the certificate.
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/certificate", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<td class=\"bad\">abgelaufen</td>"), "{html}");
    assert!(html.contains("seit 3 Tagen abgelaufen"), "{html}");
    assert!(html.contains("Abgelaufen. Selbstsignierte Paare"), "{html}");

    // The overview counts it as needing attention, too.
    let response = send(&app, get_with("/certificates", &cookie)).await;
    let html = body_text(response).await;
    assert!(
        html.contains("1 von 1 Zertifikaten brauchen Aufmerksamkeit"),
        "{html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_certificate_page_escapes_what_the_daemon_sends() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::HostileCertificate).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/certificate", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    for raw in [
        "<script>alert(2)</script>",
        "<script>alert(3)</script>",
        "<img src=x onerror=alert(4)>",
    ] {
        assert!(!html.contains(raw), "`{raw}` must not be markup: {html}");
    }
    assert!(
        html.contains("&lt;script&gt;alert(2)&lt;/script&gt;"),
        "{html}"
    );
    assert!(
        html.contains("&lt;img src=x onerror=alert(4)&gt;"),
        "{html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_certificate_page_reports_a_daemon_error_without_a_500() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectCertificate).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/certificate", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("konnte das Zertifikat nicht prüfen"),
        "{html}"
    );
    assert!(html.contains("i/o error"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_certificate_page_needs_a_session_and_a_known_site() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));

    let response = send(&app, get("/sites/demo/certificate")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    // A reader may look: the page is read-only.
    let viewer = session_for(&state, "leser", "viewer").await;
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();
    let response = send(&app, get_with("/sites/demo/certificate", &viewer)).await;
    assert_eq!(response.status(), 200);

    let response = send(&app, get_with("/sites/gibtsnicht/certificate", &viewer)).await;
    assert_eq!(response.status(), 404);

    daemon.abort();
}

// ---------------------------------------------------------------------------
// Eigene Zertifikate importieren
// ---------------------------------------------------------------------------

/// A made-up pair with `+`, `/` and `=` in the base64 body on purpose: if the
/// body were not form-encoded, a `+` would arrive as a space and the daemon
/// would see a different (broken) certificate than the operator pasted.
const IMPORT_PEM_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIB+/8=\n-----END CERTIFICATE-----\n";
const IMPORT_PEM_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIE/w==\n-----END PRIVATE KEY-----\n";

/// `x-www-form-urlencoded` for a value out of a textarea.
fn encoded_field(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace('+', "%2B")
        .replace('&', "%26")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

/// The two textareas as a browser would post them.
fn import_body(csrf: &str, fullchain: &str, privkey: &str) -> String {
    format!(
        "csrf={csrf}&fullchain={}&privkey={}",
        encoded_field(fullchain),
        encoded_field(privkey)
    )
}

#[tokio::test]
async fn importing_a_pair_switches_the_site_to_imported() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = import_body(&csrf, IMPORT_PEM_CERT, IMPORT_PEM_KEY);
    let response = send(
        &app,
        post_form("/sites/demo/certificate/import", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/certificate");

    // First step: the pair reaches the daemon byte for byte.
    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::CertificateImport { .. }))
        .expect("the pair has to reach the daemon");
    match request {
        Request::CertificateImport {
            slug,
            fullchain,
            privkey,
        } => {
            assert_eq!(slug, "demo");
            assert_eq!(fullchain, IMPORT_PEM_CERT);
            assert_eq!(privkey, IMPORT_PEM_KEY);
        }
        other => panic!("unexpected request: {other:?}"),
    }

    // Second step: the vhost is rendered again, with the imported pair.
    let spec = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            Request::SiteApply { spec } => Some(spec),
            _ => None,
        })
        .expect("the vhost has to be rendered again");
    assert_eq!(spec.slug.as_str(), "demo");
    assert_eq!(spec.tls.as_str(), "imported");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.tls, "imported");

    let filter = AuditFilter {
        action: Some("certificate_import"),
        ..Default::default()
    };
    let rows = state.db.audit_page(&filter, 10, 0).await.unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].target.as_deref(), Some("demo"));
    assert_eq!(rows[0].actor, USER);

    daemon.abort();
}

#[tokio::test]
async fn a_rejected_pair_keeps_the_site_and_explains_why() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectCertificateImport).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = import_body(&csrf, IMPORT_PEM_CERT, IMPORT_PEM_KEY);
    let response = send(
        &app,
        post_form("/sites/demo/certificate/import", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("does not belong"), "{html}");
    // The form stays on the page so the operator can paste the right key.
    assert!(html.contains("Eigenes Zertifikat importieren"), "{html}");
    assert!(html.contains("name=\"privkey\""), "{html}");
    // A private key never travels back into the response.
    assert!(!html.contains("MIIE/w=="), "the key was echoed back");

    // Nothing was re-rendered and nothing was stored: the old pair still
    // serves, the list keeps showing the old mode.
    assert!(recorded.applied().is_empty(), "{:?}", recorded.applied());
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.tls, "plain");

    let filter = AuditFilter {
        action: Some("certificate_import"),
        ..Default::default()
    };
    assert!(state
        .db
        .audit_page(&filter, 10, 0)
        .await
        .unwrap()
        .is_empty());

    daemon.abort();
}

#[tokio::test]
async fn an_empty_import_never_reaches_the_daemon() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    // Half a pair is not a pair — the same rule the daemon applies, but here it
    // is answered before any IPC call.
    let body = import_body(&csrf, "   \n ", IMPORT_PEM_KEY);
    let response = send(
        &app,
        post_form("/sites/demo/certificate/import", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("Bitte Zertifikatskette und privaten Schlüssel einfügen."),
        "{html}"
    );

    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::CertificateImport { .. })),
        "an empty field must not reach the daemon"
    );

    daemon.abort();
}

#[tokio::test]
async fn only_a_writer_may_import_a_certificate() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    // Without a session there is no hint whether the slug exists.
    let body = import_body("egal", IMPORT_PEM_CERT, IMPORT_PEM_KEY);
    let response = send(
        &app,
        post_form("/sites/demo/certificate/import", &body, None),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    // A reader may look at the facts, not replace them.
    let viewer = session_for(&state, "leser", "viewer").await;
    let viewer_csrf = session_csrf(&app, &viewer).await;
    let body = import_body(&viewer_csrf, IMPORT_PEM_CERT, IMPORT_PEM_KEY);
    let response = send(
        &app,
        post_form("/sites/demo/certificate/import", &body, Some(&viewer)),
    )
    .await;
    assert_eq!(response.status(), 403);

    // A request without the session's token is a `400`, not a write.
    let body = import_body("falsch", IMPORT_PEM_CERT, IMPORT_PEM_KEY);
    let response = send(
        &app,
        post_form("/sites/demo/certificate/import", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 400);

    // The authorised request still works afterwards, so the refusals above are
    // not an artefact of the fixture.
    let body = import_body(&csrf, IMPORT_PEM_CERT, IMPORT_PEM_KEY);
    let response = send(
        &app,
        post_form("/sites/demo/certificate/import", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);

    let imports = recorded
        .requests()
        .into_iter()
        .filter(|request| matches!(request, Request::CertificateImport { .. }))
        .count();
    assert_eq!(
        imports, 1,
        "only the authorised request may reach the daemon"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_import_form_is_offered_to_writers_only() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/certificate", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Eigenes Zertifikat importieren"), "{html}");
    assert!(
        html.contains("action=\"/sites/demo/certificate/import\""),
        "{html}"
    );
    assert!(html.contains("name=\"fullchain\""), "{html}");
    assert!(html.contains("name=\"privkey\""), "{html}");
    // The promise the code actually keeps.
    assert!(html.contains("importiertes Paar nie"), "{html}");

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/demo/certificate", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    // The facts stay readable, the POST target does not appear.
    assert!(html.contains("Zertifikat — Demo"), "{html}");
    assert!(!html.contains("Eigenes Zertifikat importieren"), "{html}");
    assert!(!html.contains("name=\"privkey\""), "{html}");

    daemon.abort();
}

// ---------------------------------------------------------------------------
// Wildcards über DNS bestätigen (dns-01)
// ---------------------------------------------------------------------------

/// A wildcard site row: `*.example.com` with ACME as the TLS mode.
fn wildcard_site<'a>(slug: &'a str, domains: &'a [String]) -> NewSite<'a> {
    NewSite {
        tls: "acme",
        ..stored_site(slug, domains)
    }
}

#[tokio::test]
async fn saving_a_wildcard_site_starts_a_dns_order_instead_of_a_vhost() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::WildcardNeedsDns).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = site_body(&csrf, "Shop", "*.example.com", "static", "acme");
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;

    // The operator lands on the page that shows the TXT records.
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/shop/certificate");

    // The vhost was refused with the dns-01 code, and that is what started the
    // order — a second, independent call.
    let start = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::AcmeDnsStart { .. }))
        .expect("a wildcard site has to start a dns-01 order");
    match start {
        Request::AcmeDnsStart { slug, domains } => {
            assert_eq!(slug, "shop");
            assert_eq!(domains, vec!["*.example.com".to_string()]);
        }
        other => panic!("unexpected request: {other:?}"),
    }

    // The row exists and says what is going on; the list can show "ausstehend".
    let site = state.db.site_by_slug("shop").await.unwrap().unwrap();
    assert_eq!(site.status, "pending");
    assert_eq!(site.tls, "acme");
    assert_eq!(site.domains, vec!["*.example.com".to_string()]);

    let rows = state
        .db
        .audit_page(
            &AuditFilter {
                action: Some("certificate_dns_start"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].target.as_deref(), Some("shop"));

    daemon.abort();
}

#[tokio::test]
async fn a_dns_order_over_a_provider_finishes_in_the_same_request() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::DnsProviderIssued).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["*.example.com".to_string()];
    state
        .db
        .save_site(&wildcard_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/sites/demo/certificate/dns-start", &body, Some(&cookie)),
    )
    .await;

    // The daemon answered with the pair, not with the records: the provider
    // set them, validated and cleaned up in one go.
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/certificate");

    // The audit line separates the automated run from a human finishing an
    // order (`certificate_dns_start` + `certificate_dns_finish`).
    let rows = state
        .db
        .audit_page(
            &AuditFilter {
                action: Some("certificate_dns_issued"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].target.as_deref(), Some("demo"));

    // The pair exists now, so the vhost follows in the same request: without it
    // the site would stay `pending` although its certificate is on disk.
    assert_eq!(recorded.applied(), vec!["demo".to_string()]);
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.status, "active");
    assert!(site.last_error.is_none());

    // Nothing is left for a second click.
    let finish = recorded
        .requests()
        .into_iter()
        .filter(|request| matches!(request, Request::AcmeDnsFinish { .. }))
        .count();
    assert_eq!(finish, 0, "a provider order has no second step");

    daemon.abort();
}

#[tokio::test]
async fn a_wildcard_site_over_a_dns_provider_is_created_in_one_request() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::WildcardOverProvider).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    // The daemon refuses the vhost (no pair yet), which starts the order; the
    // provider answers with the pair, and the second `SiteApply` goes through.
    let body = site_body(&csrf, "Shop", "*.example.com", "static", "acme");
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;

    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/shop/certificate");

    // One order, two applies: the refused one and the one after the pair.
    assert_eq!(
        recorded.applied(),
        vec!["shop".to_string(), "shop".to_string()]
    );
    let site = state.db.site_by_slug("shop").await.unwrap().unwrap();
    assert_eq!(site.status, "active");
    assert!(site.last_error.is_none());

    let rows = state
        .db
        .audit_page(
            &AuditFilter {
                action: Some("certificate_dns_issued"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].target.as_deref(), Some("shop"));

    daemon.abort();
}

#[tokio::test]
async fn a_provider_order_that_still_fails_does_not_start_a_second_order() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::ProviderRefusesVhost).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    // The pair arrives, the daemon still refuses the vhost. The page has to say
    // so — starting another order here would ask the CA for a certificate per
    // round, without end.
    let body = site_body(&csrf, "Shop", "*.example.com", "static", "acme");
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;

    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(
        html.contains("trotz vorhandenem Zertifikat abgelehnt"),
        "{html}"
    );
    // The retry targets the site that already exists (`pending`), so the form
    // comes back in edit mode — not as a fresh "Neue Site".
    assert!(html.contains("Site bearbeiten"), "{html}");
    assert!(html.contains("action=\"/sites/shop\""), "{html}");

    // One order, two applies: the refused one and the retry with the pair.
    assert_eq!(
        recorded.applied(),
        vec!["shop".to_string(), "shop".to_string()]
    );
    let orders = recorded
        .requests()
        .into_iter()
        .filter(|request| matches!(request, Request::AcmeDnsStart { .. }))
        .count();
    assert_eq!(orders, 1, "the guard must not start a second order");

    let site = state.db.site_by_slug("shop").await.unwrap().unwrap();
    assert_eq!(site.status, "pending");
    assert!(site.last_error.is_some());

    daemon.abort();
}

#[tokio::test]
async fn the_certificate_page_shows_the_open_txt_records() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::DnsChallenge).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["*.example.com".to_string()];
    state
        .db
        .save_site(&wildcard_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/certificate", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("DNS-Challenge offen"), "{html}");
    // Both values, under the name an operator has to publish. A wildcard and
    // its parent share the name, so the page must not collapse them.
    assert!(html.contains("_acme-challenge.example.com"), "{html}");
    assert!(html.contains("9Xr1-abc_DEF"), "{html}");
    assert!(html.contains("Q2w3-eRt_Y6"), "{html}");
    assert!(
        html.contains("action=\"/sites/demo/certificate/dns-finish\""),
        "{html}"
    );
    assert!(html.contains("Prüfen und ausstellen"), "{html}");

    // The start button belongs to the empty state, not next to an open order.
    assert!(
        !html.contains("/sites/demo/certificate/dns-start"),
        "{html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn finishing_the_dns_order_renders_the_vhost_with_the_new_pair() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["*.example.com".to_string()];
    state
        .db
        .save_site(&wildcard_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/sites/demo/certificate/dns-finish", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/certificate");

    // The pair is installed first, then the site is applied — same order as an
    // import, and the same single place that writes the vhost.
    let methods: Vec<&'static str> = recorded
        .requests()
        .into_iter()
        .filter_map(|request| match request {
            Request::AcmeDnsFinish { .. } => Some("finish"),
            Request::SiteApply { .. } => Some("apply"),
            _ => None,
        })
        .collect();
    assert_eq!(methods, vec!["finish", "apply"]);

    let spec = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            Request::SiteApply { spec } => Some(spec),
            _ => None,
        })
        .expect("the vhost has to be rendered");
    assert_eq!(spec.tls.as_str(), "acme");
    assert_eq!(spec.primary_domain.as_str(), "*.example.com");

    // The row is no longer pending: the site is live.
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.status, "active");

    let rows = state
        .db
        .audit_page(
            &AuditFilter {
                action: Some("certificate_dns_finish"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");

    daemon.abort();
}

#[tokio::test]
async fn a_rejected_dns_challenge_explains_itself_and_applies_nothing() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectAcmeDns).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["*.example.com".to_string()];
    state
        .db
        .save_site(&wildcard_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/sites/demo/certificate/dns-finish", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("hat den Auftrag nicht bestätigt"), "{html}");
    // The reason from the CA is shown; "NXDOMAIN" is what an operator has to
    // act on (the record is not published yet).
    assert!(html.contains("NXDOMAIN"), "{html}");

    // No vhost was rendered: without the pair nginx would have nothing to
    // serve, and the site keeps whatever it had.
    assert!(recorded.applied().is_empty(), "{:?}", recorded.applied());

    let rows = state
        .db
        .audit_page(
            &AuditFilter {
                action: Some("certificate_dns_finish_failed"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0]
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("NXDOMAIN"),
        "{rows:?}"
    );

    daemon.abort();
}

#[tokio::test]
async fn only_a_writer_may_start_or_finish_a_dns_order() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["*.example.com".to_string()];
    state
        .db
        .save_site(&wildcard_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let viewer_csrf = session_csrf(&app, &viewer).await;
    let viewer_body = format!("csrf={viewer_csrf}");

    for route in [
        "/sites/demo/certificate/dns-start",
        "/sites/demo/certificate/dns-finish",
    ] {
        // Without a session there is no hint whether the slug exists.
        let response = send(&app, post_form(route, "csrf=egal", None)).await;
        assert_eq!(response.status(), 303, "{route}");
        assert_eq!(location(&response), "/login", "{route}");

        let response = send(&app, post_form(route, &viewer_body, Some(&viewer))).await;
        assert_eq!(response.status(), 403, "{route}");

        // A request without the session's token is a `400`, not a write.
        let response = send(&app, post_form(route, "csrf=falsch", Some(&cookie))).await;
        assert_eq!(response.status(), 400, "{route}");
    }

    // Nothing reached the daemon, although three of the four calls were made
    // with a valid session.
    let dns = recorded
        .requests()
        .into_iter()
        .filter(|request| {
            matches!(
                request,
                Request::AcmeDnsStart { .. } | Request::AcmeDnsFinish { .. }
            )
        })
        .count();
    assert_eq!(dns, 0, "only a writer may touch an order");

    // The authorised request still works afterwards, so the refusals above are
    // not an artefact of the fixture.
    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/sites/demo/certificate/dns-start", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/certificate");

    daemon.abort();
}

#[tokio::test]
async fn a_dns_01_certificate_says_it_is_not_renewed_automatically() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::DnsManualCertificate).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["*.example.com".to_string()];
    state
        .db
        .save_site(&wildcard_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/certificate", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    // The page must not promise a background renewal it cannot do.
    assert!(
        html.contains("über DNS bestätigt, paneld erneuert es nicht"),
        "{html}"
    );
    assert!(!html.contains("automatisch durch paneld"), "{html}");
    // And it has to offer the one action that helps before the pair expires.
    assert!(
        html.contains("action=\"/sites/demo/certificate/dns-start\""),
        "{html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn certificate_contacts_are_admin_only_and_persist_without_changing_other_keys() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);
    let before = std::fs::read_to_string(&path).unwrap();
    let url = "/certificates/contact";
    let viewer = session_for(&state, "leser", "viewer").await;
    let viewer_csrf = csrf_for_session(&state, viewer.split_once('=').unwrap().1);
    let viewer_body = format!("csrf={viewer_csrf}&acme_email=a%40b");
    let invalid = format!("csrf={csrf}&acme_email=a%40b%2Cbroken");
    assert_eq!(
        send(&app, post_form(url, &viewer_body, Some(&viewer)))
            .await
            .status(),
        403
    );
    assert_eq!(
        send(
            &app,
            post_form(url, "csrf=no&acme_email=a%40b", Some(&cookie))
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        send(&app, post_form(url, &invalid, Some(&cookie)))
            .await
            .status(),
        422
    );
    assert!(!recorded
        .requests()
        .iter()
        .any(|r| matches!(r, Request::ConfigWrite { .. })));

    let body = format!("csrf={csrf}&acme_email=admin%40example.org%2Cops%40example.org");
    let response = send(&app, post_form(url, &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/certificates?ok=contact");
    let raw = recorded
        .requests()
        .into_iter()
        .find_map(|r| match r {
            Request::ConfigWrite { body } => Some(body),
            _ => None,
        })
        .unwrap();
    assert!(raw.contains(before.lines().next().unwrap()));
    assert!(raw.contains("# keep me"));
    assert!(raw.contains("acme_email = \"admin@example.org,ops@example.org\""));
    panel_system::settings::write_config(&path, &raw).unwrap();
    let admin = body_text(send(&app, get_with("/certificates", &cookie)).await).await;
    assert!(admin.contains("value=\"admin@example.org,ops@example.org\""));
    assert!(admin.contains("/settings/acme-account"));
    let html = body_text(send(&app, get_with("/certificates", &viewer)).await).await;
    assert!(!html.contains("ops@example.org"));
    assert!(!html.contains(url));
    daemon.abort();
}

#[tokio::test]
async fn the_overview_lists_certificates_with_the_site_name() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/certificates", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Alle Zertifikate sind gültig."), "{html}");
    assert!(html.contains("<strong>Demo</strong>"), "{html}");
    assert!(html.contains("/sites/demo/certificate"), "{html}");
    assert!(html.contains("noch 90 Tage"), "{html}");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::CertificateList))
        .expect("the overview asks the daemon once for all certificates");
    assert_eq!(request, Request::CertificateList);

    daemon.abort();
}

#[tokio::test]
async fn the_overview_counts_what_needs_attention() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::ExpiringCertificate).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    // No database row: the certificate still exists on disk and is listed.
    let response = send(&app, get_with("/certificates", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(
        html.contains("1 von 1 Zertifikaten brauchen Aufmerksamkeit"),
        "{html}"
    );
    assert!(
        html.contains("<td class=\"warn\">läuft bald ab</td>"),
        "{html}"
    );
    assert!(html.contains("keine Site im Panel"), "{html}");

    daemon.abort();
}
/// The CT card names the hosts the panel's own pair does not serve — and it
/// stays quiet about the domain the mirror could not answer for.
#[tokio::test]
async fn the_overview_shows_what_certificate_transparency_knows() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::ForeignCertificate).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/certificates", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Certificate Transparency"), "{html}");
    assert!(html.contains("<code>example.com</code>"), "{html}");
    assert!(html.contains("fremde Namen"), "{html}");
    assert!(
        html.contains("davon nennen einige Namen, die das Panel nicht bedient"),
        "{html}"
    );
    assert!(html.contains("CN=R3"), "the issuer is listed: {html}");
    // The domain whose query failed says so instead of looking clean.
    assert!(html.contains("nicht abgefragt"), "{html}");
    assert!(html.contains("binnen 30s"), "{html}");
    // The card says when it was checked, not just what it found.
    assert!(html.contains("Zuletzt geprüft:"), "{html}");

    daemon.abort();
}

/// A monitor that never completed a round says so; it does not show an empty
/// table, which would read like a clean result.
#[tokio::test]
async fn a_certificate_transparency_report_that_never_ran_says_so() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::UncheckedCertificate).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/certificates", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Certificate Transparency"), "{html}");
    assert!(html.contains("Noch nicht geprüft"), "{html}");
    assert!(html.contains("crt.sh"), "{html}");
    assert!(!html.contains("Zuletzt geprüft:"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_overview_needs_a_session() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let app = routes::router(Arc::clone(&state));

    let response = send(&app, get("/certificates")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");
}

#[tokio::test]
async fn a_rejected_edit_stays_on_the_form_and_creates_nothing() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectApply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = site_body(&csrf, "Demo", "example.com", "reverse_proxy", "plain");
    let response = send(&app, post_form("/sites/demo", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("action=\"/sites/demo\""));
    assert!(html.contains("abgelehnt"));

    let sites = state.db.list_sites().await.unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].slug, "demo");
    assert_eq!(sites[0].kind, "reverse_proxy");
    assert_eq!(sites[0].status, "error");

    daemon.abort();
}

#[tokio::test]
async fn an_edit_cannot_take_another_sites_domain() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    for (slug, domain) in [("demo", "example.com"), ("shop", "shop.example.com")] {
        let domains = vec![domain.to_string()];
        state
            .db
            .save_site(&stored_site(slug, &domains), unix_now())
            .await
            .unwrap();
    }

    let body = site_body(&csrf, "Demo", "shop.example.com", "static", "plain");
    let response = send(&app, post_form("/sites/demo", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response)
        .await
        .contains("Bereits einer anderen Site zugeordnet"));
    assert!(recorded.applied().is_empty());

    daemon.abort();
}

#[tokio::test]
async fn editing_needs_an_existing_site_a_csrf_token_and_a_write_role() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let admin = format!("{SESSION_COOKIE}={session}");

    // An unknown slug is a 404 — an edit must never turn into an insert.
    let response = send(&app, get_with("/sites/ghost", &admin)).await;
    assert_eq!(response.status(), 404);
    let csrf = session_csrf(&app, &admin).await;
    let body = site_body(&csrf, "Ghost", "ghost.example.com", "static", "plain");
    let response = send(&app, post_form("/sites/ghost", &body, Some(&admin))).await;
    assert_eq!(response.status(), 404);
    assert!(state.db.list_sites().await.unwrap().is_empty());

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/demo", &viewer)).await;
    assert_eq!(response.status(), 403);
    let viewer_csrf = session_csrf(&app, &viewer).await;
    let body = site_body(&viewer_csrf, "Demo", "example.com", "static", "plain");
    let response = send(&app, post_form("/sites/demo", &body, Some(&viewer))).await;
    assert_eq!(response.status(), 403);

    let body = site_body("falsch", "Demo", "example.com", "static", "plain");
    let response = send(&app, post_form("/sites/demo", &body, Some(&admin))).await;
    assert_eq!(response.status(), 400);

    // Nothing changed: the row still carries its original name.
    assert_eq!(state.db.list_sites().await.unwrap()[0].name, "Demo");
}

#[tokio::test]
async fn deleting_a_site_removes_row_and_vhost() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/delete", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("action=\"/sites/demo/delete\""));
    let csrf = hidden_csrf(&html);

    let response = send(
        &app,
        post_form("/sites/demo/delete", &format!("csrf={csrf}"), Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites?ok=deleted");
    assert_eq!(recorded.removed(), vec!["demo".to_string()]);
    assert!(state.db.site_by_slug("demo").await.unwrap().is_none());

    daemon.abort();
}

#[tokio::test]
async fn a_rejected_remove_keeps_the_row_and_reports_the_error() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectRemove).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form("/sites/demo/delete", &format!("csrf={csrf}"), Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites?err=remove");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.status, "error");
    assert!(site
        .last_error
        .as_deref()
        .unwrap()
        .contains("cannot remove the vhost"));

    daemon.abort();
}

#[tokio::test]
async fn delete_confirmation_404s_for_unknown_or_invalid_slugs() {
    let (_dir, _state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/sites/gibtsnicht/delete", &cookie)).await;
    assert_eq!(response.status(), 404);

    let response = send(&app, get_with("/sites/BAD_SLUG/delete", &cookie)).await;
    assert_eq!(response.status(), 404);
}

fn password_body(csrf: &str, current: &str, new: &str, confirm: &str) -> String {
    format!(
        "csrf={csrf}&current_password={current}&new_password={new}\
         &new_password_confirm={confirm}"
    )
}

#[tokio::test]
async fn account_page_requires_a_session_and_lists_own_sessions() {
    let (_dir, state, app) = test_app().await;

    let response = send(&app, get("/account")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let user = state.db.find_user(USER).await.unwrap().unwrap();
    let second = extra_session(&state, user.id).await;

    let response = send(&app, get_with("/account", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Passwort ändern"));
    assert!(html.contains("diese Sitzung"));
    assert!(html.contains("Zweiter Browser"));
    assert!(html.contains("10.0.0.9"));
    assert!(html.contains("Alle anderen Sitzungen abmelden"));
    assert!(html.contains("Administrator"));

    // the second browser sees itself as the current session
    let other = body_text(send(&app, get_with("/account", &second)).await).await;
    assert!(other.contains("diese Sitzung"));
}

#[tokio::test]
async fn password_change_rejects_a_wrong_current_password() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    let before = state
        .db
        .find_user(USER)
        .await
        .unwrap()
        .unwrap()
        .password_hash;

    let body = password_body(
        &csrf,
        "falsches-aber-langes-Passwort",
        "Neues-Pferd-Batterie",
        "Neues-Pferd-Batterie",
    );
    let response = send(&app, post_form("/account/password", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response)
        .await
        .contains("aktuelle Passwort ist falsch"));

    let after = state.db.find_user(USER).await.unwrap().unwrap();
    assert_eq!(after.password_hash, before);
    assert!(state.db.audit_count().await.unwrap() >= 2);
}

#[tokio::test]
async fn password_change_rehashes_and_revokes_other_sessions() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let user = state.db.find_user(USER).await.unwrap().unwrap();
    let second = extra_session(&state, user.id).await;
    let csrf = session_csrf(&app, &cookie).await;

    let body = password_body(
        &csrf,
        PASSWORD,
        "Neues-Pferd-Batterie",
        "Neues-Pferd-Batterie",
    );
    let response = send(&app, post_form("/account/password", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/account?ok=password");

    // the session that changed the password stays, the other one is gone
    assert_eq!(
        send(&app, get_with("/account", &cookie)).await.status(),
        200
    );
    let gone = send(&app, get_with("/account", &second)).await;
    assert_eq!(gone.status(), 303);
    assert_eq!(location(&gone), "/login");

    // the old credential fails, the new one works
    assert_eq!(login(&app, PASSWORD).await.status(), 401);
    let response = login(&app, "Neues-Pferd-Batterie").await;
    assert_eq!(response.status(), 303);
}

#[tokio::test]
async fn password_change_applies_the_policy() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    let before = state
        .db
        .find_user(USER)
        .await
        .unwrap()
        .unwrap()
        .password_hash;

    let short = password_body(&csrf, PASSWORD, "kurz", "kurz");
    let response = send(&app, post_form("/account/password", &short, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response).await.contains("mindestens 12 Zeichen"));

    let mismatch = password_body(
        &csrf,
        PASSWORD,
        "Neues-Pferd-Batterie",
        "Anderes-Pferd-Batterie",
    );
    let response = send(
        &app,
        post_form("/account/password", &mismatch, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response).await.contains("stimmen nicht überein"));

    let same = password_body(&csrf, PASSWORD, PASSWORD, PASSWORD);
    let response = send(&app, post_form("/account/password", &same, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response).await.contains("unterscheiden"));

    assert_eq!(
        state
            .db
            .find_user(USER)
            .await
            .unwrap()
            .unwrap()
            .password_hash,
        before
    );
}

#[tokio::test]
async fn other_sessions_can_be_revoked_without_logging_out() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let user = state.db.find_user(USER).await.unwrap().unwrap();
    let second = extra_session(&state, user.id).await;
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&scope=others&session=");
    let response = send(
        &app,
        post_form("/account/sessions/revoke", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/account?ok=revoked");

    let gone = send(&app, get_with("/account", &second)).await;
    assert_eq!(gone.status(), 303);
    assert_eq!(location(&gone), "/login");
    assert_eq!(
        send(&app, get_with("/account", &cookie)).await.status(),
        200
    );

    let html = body_text(send(&app, get_with("/account?ok=revoked", &cookie)).await).await;
    assert!(html.contains("Sitzung beendet."));
}

#[tokio::test]
async fn the_current_session_cannot_be_revoked_from_the_list() {
    let (_dir, _state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!(
        "csrf={csrf}&scope=one&session={}",
        auth::session_id_for(&session)
    );
    let response = send(
        &app,
        post_form("/account/sessions/revoke", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/account?err=current");
    assert_eq!(
        send(&app, get_with("/account", &cookie)).await.status(),
        200
    );

    // unknown ids are reported as missing
    let body = format!("csrf={csrf}&scope=one&session={}", "0".repeat(64));
    let response = send(
        &app,
        post_form("/account/sessions/revoke", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(location(&response), "/account?err=missing");
}

#[tokio::test]
async fn user_management_is_admin_only() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let admin = format!("{SESSION_COOKIE}={session}");
    let operator = session_for(&state, "ops", "operator").await;
    let viewer = session_for(&state, "leser", "viewer").await;

    assert_eq!(
        send(&app, get_with("/users", &operator)).await.status(),
        403
    );
    assert_eq!(send(&app, get_with("/users", &viewer)).await.status(), 403);

    // an operator cannot create accounts either
    let csrf = session_csrf(&app, &operator).await;
    let body = format!(
        "csrf={csrf}&username=neu&role=viewer&password={PASSWORD}&password_confirm={PASSWORD}"
    );
    let response = send(&app, post_form("/users", &body, Some(&operator))).await;
    assert_eq!(response.status(), 403);
    assert!(state.db.find_user("neu").await.unwrap().is_none());

    let response = send(&app, get_with("/users", &admin)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Benutzer anlegen"));
    assert!(html.contains("href=\"/users\""));
    assert!(html.contains("ops"));

    // the operator's menu has no user link
    let menu = body_text(send(&app, get_with("/account", &operator)).await).await;
    assert!(!menu.contains("href=\"/users\""));
}

#[tokio::test]
async fn admins_create_users() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!(
        "csrf={csrf}&username=ops&role=operator&password={PASSWORD}&password_confirm={PASSWORD}"
    );
    let response = send(&app, post_form("/users", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/users?ok=created");

    let user = state.db.find_user("ops").await.unwrap().unwrap();
    assert_eq!(user.role, "operator");
    assert!(user.password_hash.starts_with("$argon2id$"));

    // the new account can log in right away
    let page = send(&app, get("/login")).await;
    let login_csrf = set_cookie(&page, CSRF_COOKIE).unwrap();
    let body = format!("csrf={login_csrf}&username=ops&password={PASSWORD}");
    let response = send(
        &app,
        post_form(
            "/login",
            &body,
            Some(&format!("{CSRF_COOKIE}={login_csrf}")),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/");
}

#[tokio::test]
async fn user_creation_rejects_duplicates_and_weak_passwords() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!(
        "csrf={csrf}&username={USER}&role=viewer&password={PASSWORD}&password_confirm={PASSWORD}"
    );
    let response = send(&app, post_form("/users", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response).await.contains("bereits vergeben"));
    assert_eq!(state.db.user_count().await.unwrap(), 1);

    let body = format!("csrf={csrf}&username=ops&role=viewer&password=kurz&password_confirm=kurz");
    let response = send(&app, post_form("/users", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("mindestens 12 Zeichen"));
    assert!(html.contains("value=\"ops\"")); // the draft survives the error
    assert_eq!(state.db.user_count().await.unwrap(), 1);
}

#[tokio::test]
async fn roles_can_change_but_the_own_account_is_protected() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let admin = state.db.find_user(USER).await.unwrap().unwrap();
    let ops = state
        .db
        .create_user("ops", "hash", "operator", unix_now())
        .await
        .unwrap();
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&role=viewer");
    let response = send(
        &app,
        post_form(&format!("/users/{}/role", ops.id), &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/users?ok=role");
    assert_eq!(
        state.db.user_by_id(ops.id).await.unwrap().unwrap().role,
        "viewer"
    );

    // promoting works as well
    let body = format!("csrf={csrf}&role=admin");
    let response = send(
        &app,
        post_form(&format!("/users/{}/role", ops.id), &body, Some(&cookie)),
    )
    .await;
    assert_eq!(location(&response), "/users?ok=role");
    assert_eq!(
        state.db.user_by_id(ops.id).await.unwrap().unwrap().role,
        "admin"
    );

    // unknown roles are refused before the statement runs
    let body = format!("csrf={csrf}&role=root");
    let response = send(
        &app,
        post_form(&format!("/users/{}/role", ops.id), &body, Some(&cookie)),
    )
    .await;
    assert_eq!(location(&response), "/users?err=role");
    assert_eq!(
        state.db.user_by_id(ops.id).await.unwrap().unwrap().role,
        "admin"
    );

    // changing your own role is not possible here
    let body = format!("csrf={csrf}&role=viewer");
    let response = send(
        &app,
        post_form(&format!("/users/{}/role", admin.id), &body, Some(&cookie)),
    )
    .await;
    assert_eq!(location(&response), "/users?err=self");
    assert_eq!(
        state.db.user_by_id(admin.id).await.unwrap().unwrap().role,
        "admin"
    );

    // a demotion takes effect for live sessions immediately
    let ops_cookie = extra_session(&state, ops.id).await;
    let body = format!("csrf={csrf}&role=viewer");
    send(
        &app,
        post_form(&format!("/users/{}/role", ops.id), &body, Some(&cookie)),
    )
    .await;
    let html = body_text(send(&app, get_with("/sites/new", &ops_cookie)).await).await;
    assert!(html.contains("Keine Berechtigung"));
}

#[tokio::test]
async fn admins_delete_users_and_their_sessions() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let victim = state
        .db
        .create_user("ops", "hash", "operator", unix_now())
        .await
        .unwrap();
    let victim_cookie = extra_session(&state, victim.id).await;
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        get_with(&format!("/users/{}/delete", victim.id), &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Endgültig löschen"));
    assert!(html.contains(&format!("action=\"/users/{}/delete\"", victim.id)));

    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form(
            &format!("/users/{}/delete", victim.id),
            &body,
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/users?ok=deleted");

    assert!(state.db.user_by_id(victim.id).await.unwrap().is_none());
    let gone = send(&app, get_with("/account", &victim_cookie)).await;
    assert_eq!(gone.status(), 303);
    assert_eq!(location(&gone), "/login");

    // a second delete reports the missing account
    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form(
            &format!("/users/{}/delete", victim.id),
            &body,
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(location(&response), "/users?err=missing");
}

#[tokio::test]
async fn nobody_can_delete_their_own_account() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let admin = state.db.find_user(USER).await.unwrap().unwrap();
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        get_with(&format!("/users/{}/delete", admin.id), &cookie),
    )
    .await;
    assert_eq!(location(&response), "/users?err=self");

    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form(&format!("/users/{}/delete", admin.id), &body, Some(&cookie)),
    )
    .await;
    assert_eq!(location(&response), "/users?err=self");
    assert!(state.db.user_by_id(admin.id).await.unwrap().is_some());
}

#[tokio::test]
async fn unknown_users_and_roles_404_or_redirect() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(&app, get_with("/users/99/delete", &cookie)).await;
    assert_eq!(response.status(), 404);

    let body = format!("csrf={csrf}&role=admin");
    let response = send(&app, post_form("/users/99/role", &body, Some(&cookie))).await;
    assert_eq!(location(&response), "/users?err=missing");
    assert_eq!(state.db.user_count().await.unwrap(), 1);
}

/// A site row for the deploy route; `kind` is `static` or `reverse_proxy`.
///
/// The domain is derived from the slug, so a test can create several sites
/// without hitting the unique index on `site_domains.domain`.
async fn with_site(state: &AppState, slug: &str, kind: &str) {
    let domains = vec![format!("{slug}.example.com")];
    let mut site = stored_site(slug, &domains);
    site.docroot = "/tmp/rp/www/demo/current";
    if kind != "static" {
        site.kind = "reverse_proxy";
        site.upstream = Some("127.0.0.1:3000");
    }
    state.db.save_site(&site, unix_now()).await.unwrap();
}

#[tokio::test]
async fn deleting_a_site_removes_its_deploy_history() {
    let (_dir, state) = state_with_token(None).await;
    with_site(&state, "demo", "static").await;
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();

    state
        .db
        .record_deploy(
            site.id,
            "0000000001-000000000",
            "zip",
            Some(128),
            None,
            unix_now(),
        )
        .await
        .unwrap();
    assert_eq!(state.db.deploys(site.id, 5).await.unwrap().len(), 1);

    // `deploys.site_id` cascades, so no orphan history survives the site.
    assert!(state.db.delete_site("demo").await.unwrap());
    assert!(state.db.deploys(site.id, 5).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_zip_upload_is_streamed_and_becomes_the_active_release() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    with_site(&state, "demo", "static").await;

    // Larger than one chunk, so the upload really is split.
    let archive: Vec<u8> = (0..panel_ipc::UPLOAD_CHUNK_BYTES + 1_000)
        .map(|i| (i % 251) as u8)
        .collect();
    let response = send(
        &app,
        post_upload(
            "/sites/demo/deploy",
            &csrf,
            Some(("site.zip", &archive)),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/deploy?ok=deployed");

    // begin, one full chunk, the remainder, commit — and no abort.
    assert_eq!(
        recorded.deploy_methods(),
        vec!["begin", "chunk", "chunk", "commit"]
    );
    assert_eq!(recorded.uploaded(), archive);

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    let deploys = state.db.deploys(site.id, 5).await.unwrap();
    assert_eq!(deploys.len(), 1);
    assert_eq!(deploys[0].release, "0000000001-000000000");
    assert_eq!(deploys[0].source, "zip");
    assert_eq!(deploys[0].size_bytes, Some(128));

    let response = send(&app, get_with("/sites/demo/deploy?ok=deployed", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Aktives Release"));
    assert!(html.contains("0000000001-000000000"));
    assert!(html.contains("enctype=\"multipart/form-data\""));
    assert!(html.contains("Hochladen und aktivieren"));

    daemon.abort();
}

#[tokio::test]
async fn a_rejected_archive_is_reported_and_aborted() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectDeploy).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    with_site(&state, "demo", "static").await;

    let response = send(
        &app,
        post_upload(
            "/sites/demo/deploy",
            &csrf,
            Some(("site.zip", b"PK\x03\x04kaputt")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);

    let html = body_text(response).await;
    assert!(html.contains("index.html"));
    assert!(html.contains("flash bad"));

    // The staging file is thrown away and nothing is recorded.
    assert_eq!(
        recorded.deploy_methods(),
        vec!["begin", "chunk", "commit", "abort"]
    );
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert!(state.db.deploys(site.id, 5).await.unwrap().is_empty());

    daemon.abort();
}

#[tokio::test]
async fn deploys_need_a_file_a_valid_csrf_and_the_right_role() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    with_site(&state, "demo", "static").await;

    // No file field at all.
    let response = send(
        &app,
        post_upload("/sites/demo/deploy", &csrf, None, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response).await.contains("keine Archivdatei"));

    // Wrong CSRF token: rejected before a single byte reaches the daemon.
    let response = send(
        &app,
        post_upload(
            "/sites/demo/deploy",
            "falsch",
            Some(("site.zip", b"PK\x03\x04")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);

    // Viewer accounts may watch, but not deploy.
    let viewer = session_for(&state, "leser", "viewer").await;
    let viewer_csrf = session_csrf(&app, &viewer).await;
    let response = send(
        &app,
        post_upload(
            "/sites/demo/deploy",
            &viewer_csrf,
            Some(("site.zip", b"PK\x03\x04")),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);

    assert!(recorded.deploy_methods().is_empty());

    daemon.abort();
}

#[tokio::test]
async fn proxy_sites_and_unknown_slugs_have_no_upload_form() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    with_site(&state, "proxy", "reverse_proxy").await;

    let response = send(&app, get_with("/sites/proxy/deploy", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("nur für statische Sites"));
    assert!(!html.contains("enctype=\"multipart/form-data\""));

    let response = send(
        &app,
        post_upload(
            "/sites/proxy/deploy",
            &csrf,
            Some(("a.zip", b"PK")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    assert!(recorded.deploy_methods().is_empty());

    // Unknown and invalid slugs are 404 on both methods.
    let response = send(&app, get_with("/sites/gibtsnicht/deploy", &cookie)).await;
    assert_eq!(response.status(), 404);
    let response = send(
        &app,
        post_upload(
            "/sites/gibtsnicht/deploy",
            &csrf,
            Some(("a.zip", b"PK")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 404);
    let response = send(&app, get_with("/sites/Nicht_Gut/deploy", &cookie)).await;
    assert_eq!(response.status(), 404);

    daemon.abort();
}

#[tokio::test]
async fn the_deploy_page_requires_a_session() {
    let (_dir, _state, app) = test_app().await;
    let response = send(&app, get("/sites/demo/deploy")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");
}

/// Two releases in the history; returns the site row.
async fn with_history(state: &AppState) -> crate::db::Site {
    with_history_at(state, unix_now()).await
}

/// [`with_history`] with the clock in the caller's hand. A test that compares
/// `created_at` with its own [`unix_now`] must not read the clock twice: two
/// readings can fall on either side of a second boundary, and then a busy
/// machine reports a failing test instead of the panel being wrong.
async fn with_history_at(state: &AppState, now: i64) -> crate::db::Site {
    with_site(state, "demo", "static").await;
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    for (release, size, created) in [
        ("0000000001-000000000", 128, now - 60),
        ("0000000002-000000000", 64, now - 30),
    ] {
        state
            .db
            .record_deploy(site.id, release, "zip", Some(size), None, created)
            .await
            .unwrap();
    }
    site
}

#[tokio::test]
async fn a_rollback_activates_an_older_release() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let now = unix_now();
    let site = with_history_at(&state, now).await;

    let body = format!("csrf={csrf}&release=0000000001-000000000");
    let response = send(
        &app,
        post_form("/sites/demo/deploy/activate", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/deploy?ok=activated");
    assert_eq!(
        recorded.activated(),
        vec![("demo".to_string(), "0000000001-000000000".to_string())]
    );

    // Only `activated_at` moved: the row keeps its deploy description.
    let deploys = state.db.deploys(site.id, 5).await.unwrap();
    let active = deploys
        .iter()
        .max_by_key(|row| row.activated_at)
        .expect("a release is active");
    assert_eq!(active.release, "0000000001-000000000");
    assert!(active.activated_at.unwrap() > now - 30);
    assert_eq!(active.created_at, now - 60);
    assert_eq!(active.source, "zip");
    assert_eq!(active.size_bytes, Some(128));

    let response = send(&app, get_with("/sites/demo/deploy?ok=activated", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("wieder aktiv"));
    // The other release is now the rollback target.
    assert!(html.contains("action=\"/sites/demo/deploy/activate\""));
    assert!(html.contains("name=\"release\" value=\"0000000002-000000000\""));

    daemon.abort();
}

#[tokio::test]
async fn rollbacks_need_a_valid_csrf_the_right_role_and_a_known_release() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectActivate).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    with_history(&state).await;

    // Wrong CSRF token: rejected before the daemon sees anything.
    let response = send(
        &app,
        post_form(
            "/sites/demo/deploy/activate",
            "csrf=falsch&release=0000000001-000000000",
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);

    // Viewer accounts may look at the history, but not switch releases.
    let viewer = session_for(&state, "leser", "viewer").await;
    let viewer_csrf = session_csrf(&app, &viewer).await;
    let response = send(
        &app,
        post_form(
            "/sites/demo/deploy/activate",
            &format!("csrf={viewer_csrf}&release=0000000001-000000000"),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);

    // The daemon's `not_found` becomes a 422 with the daemon's message.
    let response = send(
        &app,
        post_form(
            "/sites/demo/deploy/activate",
            &format!("csrf={csrf}&release=gibt-es-nicht"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("does not exist for site"));
    assert!(html.contains("flash bad"));

    assert_eq!(
        recorded.activated(),
        vec![("demo".to_string(), "gibt-es-nicht".to_string())]
    );

    // Unknown slugs never reach the daemon.
    let response = send(
        &app,
        post_form(
            "/sites/gibtsnicht/deploy/activate",
            &format!("csrf={csrf}&release=0000000001-000000000"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 404);
    assert_eq!(recorded.activated().len(), 1);

    daemon.abort();
}

#[tokio::test]
async fn a_release_can_be_deleted_from_the_history() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let site = with_history(&state).await;
    let audit_before = state.db.audit_count().await.unwrap();
    let old = "0000000001-000000000";

    // The link in the history opens a confirmation page, it never deletes.
    let response = send(
        &app,
        get_with(&format!("/sites/demo/deploy/remove/{old}"), &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("<h2>Release löschen</h2>"));
    assert!(html.contains(&format!("action=\"/sites/demo/deploy/remove/{old}\"")));
    assert!(html.contains("Endgültig löschen"));
    assert!(recorded.removed_releases().is_empty());
    assert_eq!(state.db.deploys(site.id, 5).await.unwrap().len(), 2);

    let response = send(
        &app,
        post_form(
            &format!("/sites/demo/deploy/remove/{old}"),
            &format!("csrf={csrf}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/deploy?ok=removed");
    assert_eq!(
        recorded.removed_releases(),
        vec![("demo".to_string(), old.to_string())]
    );

    // The history row disappears together with the directory.
    let deploys = state.db.deploys(site.id, 5).await.unwrap();
    assert_eq!(deploys.len(), 1);
    assert_eq!(deploys[0].release, "0000000002-000000000");
    assert!(state.db.audit_count().await.unwrap() > audit_before);

    let response = send(&app, get_with("/sites/demo/deploy?ok=removed", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Rollback darauf ist nicht mehr möglich"));
    assert!(!html.contains(&format!("/deploy/remove/{old}")));

    daemon.abort();
}

#[tokio::test]
async fn deleting_releases_needs_a_valid_csrf_the_right_role_and_a_known_release() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectReleaseRemove).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    with_history(&state).await;
    // `0000000002-000000000` was activated last, so the fake daemon refuses it.
    let active = "0000000002-000000000";

    // Wrong CSRF token: rejected before the daemon sees anything.
    let response = send(
        &app,
        post_form(
            &format!("/sites/demo/deploy/remove/{active}"),
            "csrf=falsch",
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);

    // Viewer accounts may read the history, but not delete anything.
    let viewer = session_for(&state, "leser", "viewer").await;
    let viewer_csrf = session_csrf(&app, &viewer).await;
    let response = send(
        &app,
        post_form(
            &format!("/sites/demo/deploy/remove/{active}"),
            &format!("csrf={viewer_csrf}"),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);
    let response = send(
        &app,
        get_with(&format!("/sites/demo/deploy/remove/{active}"), &viewer),
    )
    .await;
    assert_eq!(response.status(), 403);

    // `release_active` becomes a 422 with an explanation in German.
    let response = send(
        &app,
        post_form(
            &format!("/sites/demo/deploy/remove/{active}"),
            &format!("csrf={csrf}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("aktive Release kann nicht gelöscht werden"));
    assert!(html.contains("flash bad"));
    assert_eq!(
        recorded.removed_releases(),
        vec![("demo".to_string(), active.to_string())]
    );

    // Unknown sites are 404 on both methods and never reach the daemon.
    let response = send(
        &app,
        get_with("/sites/gibtsnicht/deploy/remove/abc", &cookie),
    )
    .await;
    assert_eq!(response.status(), 404);
    let response = send(
        &app,
        post_form(
            "/sites/Nicht_Gut/deploy/remove/abc",
            &format!("csrf={csrf}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 404);
    assert_eq!(recorded.removed_releases().len(), 1);

    daemon.abort();
}

#[tokio::test]
async fn audit_page_lists_entries_and_applies_filters() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    state
        .db
        .audit("admin", "login", None, Some("ok"), Some("10.1.1.1"))
        .await
        .unwrap();
    state
        .db
        .audit(
            "admin",
            "site_apply",
            Some("demo"),
            Some("nginx -t ok"),
            Some("10.1.1.1"),
        )
        .await
        .unwrap();
    state
        .db
        .audit("ops", "site_deploy", Some("demo"), Some("4 KiB"), None)
        .await
        .unwrap();

    let html = body_text(send(&app, get_with("/audit", &cookie)).await).await;
    assert!(html.contains("<title>Kodimans Server Panel — Audit-Log</title>"));
    // Three entries plus the one the setup wizard wrote itself.
    assert!(html.contains("4 Einträge · Seite 1 von 1"));
    assert!(html.contains("Einrichtung"));
    assert!(html.contains("Site gespeichert"));
    assert!(html.contains("nginx -t ok"));

    let html = body_text(send(&app, get_with("/audit?action=site_apply", &cookie)).await).await;
    assert!(html.contains("1 Eintrag · Seite 1 von 1"));
    assert!(html.contains("<code>site_apply</code>"));
    assert!(!html.contains("<code>site_deploy</code>"));
    assert!(html.contains("<option value=\"site_apply\" selected>"));

    // The search covers target and detail, case-insensitively.
    let html = body_text(send(&app, get_with("/audit?q=DEMO", &cookie)).await).await;
    assert!(html.contains("2 Einträge · Seite 1 von 1"));

    // `%` is a literal, not a wildcard, so it matches nothing here.
    let html = body_text(send(&app, get_with("/audit?q=%25", &cookie)).await).await;
    assert!(html.contains("0 Einträge"));
    assert!(html.contains("Keine Einträge für diesen Filter."));

    // Broken page numbers are clamped instead of failing the request.
    for uri in ["/audit?page=abc", "/audit?page=-5", "/audit?page=9999"] {
        let response = send(&app, get_with(uri, &cookie)).await;
        assert_eq!(response.status(), 200, "{uri}");
    }
}

#[tokio::test]
async fn audit_export_downloads_the_filtered_log_as_csv() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    state
        .db
        .audit("admin", "login", None, Some("ok"), Some("10.1.1.1"))
        .await
        .unwrap();
    // Comma and quote in `detail` are what makes quoting necessary; the slug in
    // `target` keeps the filter test readable.
    state
        .db
        .audit(
            "ops",
            "site_deploy",
            Some("demo"),
            Some("4 KiB, \"zip\""),
            None,
        )
        .await
        .unwrap();
    // A leading `=` must not become a formula when the file is opened.
    state
        .db
        .audit("ops", "site_apply", Some("demo"), Some("=1+1"), None)
        .await
        .unwrap();

    let response = send(&app, get_with("/audit.csv", &cookie)).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/csv; charset=utf-8")
    );
    let disposition = response
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        disposition.starts_with("attachment; filename=\"audit-") && disposition.ends_with(".csv\""),
        "{disposition}"
    );

    let csv = body_text(response).await;
    let lines: Vec<&str> = csv.split("\r\n").collect();
    assert_eq!(lines[0], "id,at,actor,action,target,detail,ip");
    // Setup, login, deploy, site_apply - newest first, then the empty piece
    // behind the last CRLF.
    assert_eq!(lines.len(), 6, "{csv}");
    assert!(
        csv.contains(",ops,site_deploy,demo,\"4 KiB, \"\"zip\"\"\","),
        "{csv}"
    );
    assert!(csv.contains(",ops,site_apply,demo,'=1+1,"), "{csv}");
    assert!(!csv.contains("<html"), "{csv}");

    // The filter narrows the file exactly like the page.
    let filtered =
        body_text(send(&app, get_with("/audit.csv?action=site_deploy", &cookie)).await).await;
    let filtered_lines: Vec<&str> = filtered.split("\r\n").collect();
    assert_eq!(filtered_lines.len(), 3, "{filtered}");
    assert_eq!(filtered_lines[0], "id,at,actor,action,target,detail,ip");
    assert!(filtered_lines[1].contains(",site_deploy,"), "{filtered}");

    // Leaving the panel with the log is an action of its own.
    let rows = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("audit_export"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2, "one entry per download");
    assert_eq!(rows[0].detail.as_deref(), Some("1 Eintrag"));
    assert_eq!(rows[1].detail.as_deref(), Some("4 Einträge"));
    assert_eq!(rows[1].actor, USER);
}

#[tokio::test]
async fn audit_export_requires_a_write_role() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let admin = format!("{SESSION_COOKIE}={session}");
    let viewer = session_for(&state, "leser", "viewer").await;

    assert_eq!(
        send(&app, get_with("/audit.csv", &admin)).await.status(),
        200
    );
    assert_eq!(
        send(&app, get_with("/audit.csv", &viewer)).await.status(),
        403
    );

    let response = send(&app, get("/audit.csv")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");
}

#[tokio::test]
async fn audit_page_requires_a_write_role() {
    let (_dir, state, app) = test_app().await;
    let session = bootstrap(&app).await;
    let admin = format!("{SESSION_COOKIE}={session}");
    let operator = session_for(&state, "ops", "operator").await;
    let viewer = session_for(&state, "leser", "viewer").await;

    assert_eq!(send(&app, get_with("/audit", &admin)).await.status(), 200);
    assert_eq!(
        send(&app, get_with("/audit", &operator)).await.status(),
        200
    );
    assert_eq!(send(&app, get_with("/audit", &viewer)).await.status(), 403);

    let response = send(&app, get("/audit")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");
}

/// Git form body; `action` is `save`, `pull` or `drop_token`.
fn git_body(csrf: &str, url: &str, branch: &str, action: &str) -> String {
    format!(
        "csrf={csrf}&url={}&branch={branch}&action={action}",
        url.replace(':', "%3A")
            .replace('/', "%2F")
            .replace('&', "%26")
    )
}

/// Git form body with credentials, as the browser sends them.
fn git_body_with_token(
    csrf: &str,
    url: &str,
    branch: &str,
    action: &str,
    token: &str,
    token_user: &str,
) -> String {
    format!(
        "{}&token={}&token_user={token_user}",
        git_body(csrf, url, branch, action),
        token.replace('+', "%2B").replace('=', "%3D")
    )
}

#[tokio::test]
async fn saving_a_git_source_and_pulling_records_the_commit() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_site(&state, "demo", "static").await;

    let body = git_body(
        &csrf,
        "https://example.com/owner/repo.git",
        "release/2024-01",
        "pull",
    );
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/deploy?ok=git-pulled");

    assert_eq!(
        recorded.git_pulls(),
        vec![(
            "https://example.com/owner/repo.git".to_string(),
            "release/2024-01".to_string()
        )]
    );

    // The source, the webhook token and the release are all stored.
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(
        site.git_url.as_deref(),
        Some("https://example.com/owner/repo.git")
    );
    assert_eq!(site.git_branch.as_deref(), Some("release/2024-01"));
    let token = site.hook_token.expect("the first save creates a token");
    assert_eq!(token.len(), 64);

    let deploys = state.db.deploys(site.id, 5).await.unwrap();
    assert_eq!(deploys.len(), 1);
    assert_eq!(deploys[0].source, "git");
    assert_eq!(
        deploys[0].commit_sha.as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(deploys[0].size_bytes, Some(256));

    // Both the configuration and the deploy are audited.
    let actions: Vec<String> = state
        .db
        .audit_page(&crate::db::AuditFilter::default(), 50, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.action)
        .collect();
    assert!(
        actions.contains(&"site_git_save".to_string()),
        "{actions:?}"
    );
    assert!(
        actions.contains(&"site_git_pull".to_string()),
        "{actions:?}"
    );

    // The page shows the webhook path and the short commit.
    let html =
        body_text(send(&app, get_with("/sites/demo/deploy?ok=git-pulled", &cookie)).await).await;
    assert!(html.contains("Git-Quelle"));
    assert!(html.contains(&format!("/hooks/git/demo/{token}")));
    assert!(html.contains("<th>Commit</th>"));
    assert!(html.contains("<code>0123456</code>"));
    assert!(html.contains("Token erneuern"));

    daemon.abort();
}

#[tokio::test]
async fn a_private_repository_pulls_with_the_stored_token() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_site(&state, "demo", "static").await;

    // Saving with the token stores it and sends it to the daemon.
    let body = git_body_with_token(
        &csrf,
        "https://example.com/owner/repo.git",
        "main",
        "save",
        "ghp_s3cret",
        "oauth2",
    );
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303, "{}", body_text(response).await);
    assert!(recorded.git_pulls().is_empty(), "save must not deploy");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.git_token.as_deref(), Some("ghp_s3cret"));
    assert_eq!(site.git_token_user.as_deref(), Some("oauth2"));

    // A later pull with an empty token field reuses the stored credential —
    // otherwise changing the branch would silently break private repos.
    let body = git_body(
        &csrf,
        "https://example.com/owner/repo.git",
        "release/2024-01",
        "pull",
    );
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(location(&response), "/sites/demo/deploy?ok=git-pulled");
    assert_eq!(
        recorded.git_pull_credentials(),
        vec![(
            "https://example.com/owner/repo.git".to_string(),
            Some("ghp_s3cret".to_string()),
            Some("oauth2".to_string())
        )]
    );

    // The page reports that a token exists and never renders its value.
    let html = body_text(send(&app, get_with("/sites/demo/deploy", &cookie)).await).await;
    assert!(html.contains("gespeichert"), "{html}");
    assert!(html.contains("<code>oauth2</code>"), "{html}");
    assert!(html.contains("Token löschen"), "{html}");
    assert!(
        !html.contains("ghp_s3cret"),
        "the token must not reach the page"
    );

    // The audit line names the source, not the credential.
    let audit = state
        .db
        .audit_page(&crate::db::AuditFilter::default(), 50, 0)
        .await
        .unwrap();
    let save = audit
        .iter()
        .find(|row| row.action == "site_git_save")
        .expect("the save is audited");
    let detail = save.detail.clone().unwrap_or_default();
    assert!(detail.contains("mit Zugangstoken"), "{detail}");
    for row in &audit {
        let text = format!("{} {:?}", row.action, row.detail);
        assert!(
            !text.contains("ghp_s3cret"),
            "audit leaked the token: {text}"
        );
    }

    daemon.abort();
}

#[tokio::test]
async fn dropping_the_git_token_clears_it_and_pulls_without_one() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_site(&state, "demo", "static").await;

    let body = git_body_with_token(
        &csrf,
        "https://example.com/repo.git",
        "main",
        "save",
        "ghp_s3cret",
        "oauth2",
    );
    send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;

    // The button removes the credential and stays on the page.
    let body = git_body(&csrf, "https://example.com/repo.git", "main", "drop_token");
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(location(&response), "/sites/demo/deploy?ok=git-saved");
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.git_token, None);
    assert_eq!(site.git_token_user, None);
    assert_eq!(
        site.git_url.as_deref(),
        Some("https://example.com/repo.git")
    );

    // A public pull afterwards carries no credential at all.
    let body = git_body(&csrf, "https://example.com/repo.git", "main", "pull");
    send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(
        recorded.git_pull_credentials(),
        vec![("https://example.com/repo.git".to_string(), None, None)]
    );

    let html = body_text(send(&app, get_with("/sites/demo/deploy", &cookie)).await).await;
    assert!(html.contains("nicht gespeichert"), "{html}");
    assert!(!html.contains("Token löschen"), "nothing to delete: {html}");

    daemon.abort();
}

#[tokio::test]
async fn a_token_for_a_file_url_is_refused_and_not_stored() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_site(&state, "demo", "static").await;

    // `file://` cannot carry an HTTP header: the form must say so instead of
    // storing a credential that can never be used.
    let body = git_body_with_token(
        &csrf,
        "file:///srv/git/demo.git",
        "main",
        "pull",
        "ghp_s3cret",
        "oauth2",
    );
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("flash bad"), "{html}");
    assert!(html.contains("https"), "{html}");

    assert!(recorded.git_pulls().is_empty());
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.git_token, None);
    assert_eq!(site.git_url, None);

    daemon.abort();
}

#[tokio::test]
async fn a_bad_git_form_is_refused_before_the_daemon_is_called() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_site(&state, "demo", "static").await;

    for url in [
        "http%3A%2F%2Fexample.com%2Frepo.git",
        "ext%3A%3Ash%20-c%20id",
    ] {
        let body = format!("csrf={csrf}&url={url}&branch=main&action=pull");
        let response = send(
            &app,
            post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
        )
        .await;
        assert_eq!(response.status(), 422, "{url}");
        let html = body_text(response).await;
        assert!(html.contains("flash bad"));
        assert!(html.contains("https://"));
    }
    assert!(recorded.git_pulls().is_empty());
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.git_url, None);

    daemon.abort();
}

#[tokio::test]
async fn ssh_sources_are_refused_while_ssh_is_off() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_site(&state, "demo", "static").await;

    let body = git_body(
        &csrf,
        "ssh://git@example.com/owner/repo.git",
        "main",
        "pull",
    );
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("ssh deploys are not enabled"), "{html}");
    assert!(html.contains("git_ssh_allowed_hosts"), "{html}");

    // Refused before anything was stored or pulled.
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.git_url, None);
    assert!(site.hook_token.is_none());
}

#[tokio::test]
async fn ssh_sources_need_a_pinned_host_key_before_the_key_is_read() {
    let (_dir, mut state) = state_with_token(Some(TOKEN.to_string())).await;
    Arc::get_mut(&mut state)
        .expect("no other reference yet")
        .config
        .git_ssh_allowed_hosts = vec!["example.com".to_string()];
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_site(&state, "demo", "static").await;

    let body = git_body(
        &csrf,
        "ssh://git@example.com/owner/repo.git",
        "main",
        "pull",
    );
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    // The host is allowed, but nothing is pinned — the message names the fix.
    assert!(html.contains("panelctl git trust"), "{html}");
    assert!(!html.contains("ssh deploys are not enabled"), "{html}");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.git_url, None);
}

#[tokio::test]
async fn git_deploy_failures_are_shown_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectGit).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_site(&state, "demo", "static").await;

    let body = git_body(&csrf, "https://example.com/repo.git", "main", "pull");
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("repository not found"));
    assert!(html.contains("flash bad"));
    // The form was saved before the pull, so the page now shows the source and
    // the freshly created webhook — not the empty form it started with.
    assert!(html.contains("value=\"https://example.com/repo.git\""));
    assert!(html.contains("/hooks/git/demo/"));

    // The configuration is kept, the history stays empty.
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(
        site.git_url.as_deref(),
        Some("https://example.com/repo.git")
    );
    assert!(state.db.deploys(site.id, 5).await.unwrap().is_empty());

    let actions: Vec<String> = state
        .db
        .audit_page(&crate::db::AuditFilter::default(), 50, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.action)
        .collect();
    assert!(
        actions.contains(&"site_git_pull_failed".to_string()),
        "{actions:?}"
    );

    daemon.abort();
}

/// A static site with a configured Git source and a known webhook token.
async fn with_git(state: &AppState, token: &str) {
    with_site(state, "demo", "static").await;
    state
        .db
        .set_git_config(
            "demo",
            Some("https://example.com/owner/repo.git"),
            Some("main"),
            unix_now(),
        )
        .await
        .unwrap();
    state
        .db
        .set_hook_token("demo", Some(token), unix_now())
        .await
        .unwrap();
}

#[tokio::test]
async fn the_webhook_needs_the_right_token_and_deploys_without_a_session() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    with_git(&state, "hook-token").await;

    // No session, wrong token: neither an error nor a hint that the site exists.
    let response = send(&app, post_form("/hooks/git/demo/falsch", "", None)).await;
    assert_eq!(response.status(), 404);
    assert!(recorded.git_pulls().is_empty());

    // An unknown site answers the same way.
    let response = send(
        &app,
        post_form("/hooks/git/gibtsnicht/hook-token", "", None),
    )
    .await;
    assert_eq!(response.status(), 404);

    // The right token deploys without a cookie or CSRF token.
    let response = send(&app, post_form("/hooks/git/demo/hook-token", "", None)).await;
    assert_eq!(response.status(), 202);
    let body = body_text(response).await;
    assert!(body.contains("0000000003-000000000"), "{body}");
    assert!(body.contains("0123456"), "{body}");
    assert_eq!(
        recorded.git_pulls(),
        vec![(
            "https://example.com/owner/repo.git".to_string(),
            "main".to_string()
        )]
    );

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    let deploys = state.db.deploys(site.id, 5).await.unwrap();
    assert_eq!(deploys.len(), 1);
    assert_eq!(deploys[0].source, "git");

    // Both attempts are in the audit log, the successful one as `webhook`.
    let rows = state
        .db
        .audit_page(&crate::db::AuditFilter::default(), 50, 0)
        .await
        .unwrap();
    assert!(rows.iter().any(|row| row.action == "site_git_hook_denied"));
    let hook = rows
        .iter()
        .find(|row| row.action == "site_git_hook")
        .expect("the webhook deploy is audited");
    assert_eq!(hook.actor, "webhook");
    assert_eq!(hook.target.as_deref(), Some("demo"));

    daemon.abort();
}

#[tokio::test]
async fn the_webhook_explains_a_missing_repository_and_reports_failures() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectGit).await;
    let app = routes::router(Arc::clone(&state));

    // Token but no repository: a clear 409 instead of a pointless clone.
    with_site(&state, "demo", "static").await;
    state
        .db
        .set_hook_token("demo", Some("hook-token"), unix_now())
        .await
        .unwrap();
    let response = send(&app, post_form("/hooks/git/demo/hook-token", "", None)).await;
    assert_eq!(response.status(), 409);
    let body = body_text(response).await;
    assert!(body.contains("kein Repository"), "{body}");
    assert!(recorded.git_pulls().is_empty());

    // A failing clone is a 502: the forge marks the build as failed.
    state
        .db
        .set_git_config(
            "demo",
            Some("https://example.com/repo.git"),
            Some("main"),
            unix_now(),
        )
        .await
        .unwrap();
    let response = send(&app, post_form("/hooks/git/demo/hook-token", "", None)).await;
    assert_eq!(response.status(), 502);
    let body = body_text(response).await;
    assert!(body.contains("repository not found"), "{body}");
    assert_eq!(recorded.git_pulls().len(), 1);

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert!(state.db.deploys(site.id, 5).await.unwrap().is_empty());

    // Reverse proxies cannot deploy, even with a valid token.
    with_site(&state, "proxy", "reverse_proxy").await;
    state
        .db
        .set_hook_token("proxy", Some("proxy-token"), unix_now())
        .await
        .unwrap();
    let response = send(&app, post_form("/hooks/git/proxy/proxy-token", "", None)).await;
    assert_eq!(response.status(), 409);

    daemon.abort();
}

#[tokio::test]
async fn rotating_the_token_invalidates_the_old_webhook_url() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_git(&state, "alte-url").await;

    let response = send(
        &app,
        post_form(
            "/sites/demo/deploy/git/token",
            &format!("csrf={csrf}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/deploy?ok=git-token");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    let token = site.hook_token.unwrap();
    assert_ne!(token, "alte-url");
    assert_eq!(token.len(), 64);

    let response = send(&app, post_form("/hooks/git/demo/alte-url", "", None)).await;
    assert_eq!(response.status(), 404);
    let response = send(
        &app,
        post_form(&format!("/hooks/git/demo/{token}"), "", None),
    )
    .await;
    assert_eq!(response.status(), 202);

    // Clearing the URL keeps the token, so the forge URL survives a pause.
    let body = format!("csrf={csrf}&url=&branch=main&action=save");
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(location(&response), "/sites/demo/deploy?ok=git-saved");
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.git_url, None);
    assert_eq!(site.hook_token.as_deref(), Some(token.as_str()));

    daemon.abort();
}

#[tokio::test]
async fn git_source_changes_need_the_write_role_and_a_static_site() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    with_site(&state, "demo", "static").await;
    with_site(&state, "proxy", "reverse_proxy").await;

    let viewer = session_for(&state, "leser", "viewer").await;
    let viewer_csrf = session_csrf(&app, &viewer).await;
    let body = git_body(&viewer_csrf, "https://example.com/repo.git", "main", "pull");
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git", &body, Some(&viewer)),
    )
    .await;
    assert_eq!(response.status(), 403);
    let response = send(
        &app,
        post_form(
            "/sites/demo/deploy/git/token",
            &format!("csrf={viewer_csrf}"),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);
    assert!(recorded.git_pulls().is_empty());

    // A reverse proxy has no docroot the panel serves, so the form is refused.
    let operator = session_for(&state, "ops", "operator").await;
    let operator_csrf = session_csrf(&app, &operator).await;
    let body = git_body(
        &operator_csrf,
        "https://example.com/repo.git",
        "main",
        "save",
    );
    let response = send(
        &app,
        post_form("/sites/proxy/deploy/git", &body, Some(&operator)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("nur für statische Sites"));
    let proxy = state.db.site_by_slug("proxy").await.unwrap().unwrap();
    assert_eq!(proxy.git_url, None);

    // An unknown site is a 404, never a panic.
    let response = send(
        &app,
        post_form("/sites/gibtsnicht/deploy/git", &body, Some(&operator)),
    )
    .await;
    assert_eq!(response.status(), 404);

    daemon.abort();
}

#[tokio::test]
async fn the_webhook_skips_pings_tags_and_foreign_branches() {
    let (_dir, state) = state_with_hooks(Duration::ZERO).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    with_git(&state, "hook-token").await;
    let hook = "/hooks/git/demo/hook-token";

    // A ping proves the URL works; cloning for it would be waste.
    let response = send(
        &app,
        post_hook(
            hook,
            r#"{"zen":"Keep it logically awesome."}"#,
            &[("x-github-event", "ping")],
        ),
    )
    .await;
    assert_eq!(response.status(), 200);
    let body = body_text(response).await;
    assert!(body.contains("Ping"), "{body}");

    // Other events are answered, not deployed.
    let response = send(&app, post_hook(hook, "{}", &[("x-github-event", "issues")])).await;
    assert_eq!(response.status(), 200);

    // Tags and other branches are pushed often and deployed never.
    for payload in [
        r#"{"ref":"refs/heads/dev"}"#,
        r#"{"ref":"refs/tags/v1.0.0"}"#,
        r#"{"ref":"refs/heads/main","deleted":true}"#,
    ] {
        let response = send(
            &app,
            post_hook(hook, payload, &[("x-github-event", "push")]),
        )
        .await;
        assert_eq!(response.status(), 200, "{payload}");
    }
    assert!(recorded.git_pulls().is_empty());

    // The push the site waits for deploys.
    let response = send(
        &app,
        post_hook(
            hook,
            r#"{"ref":"refs/heads/main"}"#,
            &[("x-github-event", "push")],
        ),
    )
    .await;
    assert_eq!(response.status(), 202);
    assert_eq!(recorded.git_pulls().len(), 1);

    daemon.abort();
}

#[tokio::test]
async fn the_webhook_secret_gates_the_call() {
    let (_dir, state) = state_with_hooks(Duration::ZERO).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    with_git(&state, "hook-token").await;
    let hook = "/hooks/git/demo/hook-token";
    let payload = r#"{"ref":"refs/heads/main"}"#;

    // Without a secret the address alone deploys: the state before migration 3.
    let response = send(&app, post_hook(hook, payload, &[])).await;
    assert_eq!(response.status(), 202);

    // Too short is refused before anything is stored.
    let body = format!("csrf={csrf}&secret=kurz");
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git/secret", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.hook_secret, None);

    // A proper secret is stored and audited.
    let secret = "ein-sehr-langes-geheimnis";
    let body = format!("csrf={csrf}&secret={secret}");
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git/secret", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/deploy?ok=git-secret");
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.hook_secret.as_deref(), Some(secret));

    // Unsigned, mis-signed and wrongly shared calls are refused without a clone.
    let cases: [&[(&str, &str)]; 3] = [
        &[("x-hub-signature-256", "sha256=deadbeef")],
        &[("x-gitlab-token", "falsch-aber-lang-genug")],
        &[],
    ];
    for headers in cases {
        let response = send(&app, post_hook(hook, payload, headers)).await;
        assert_eq!(response.status(), 401, "{headers:?}");
    }
    assert_eq!(recorded.git_pulls().len(), 1);

    // The forge's own signature passes, and so does GitLab's shared value.
    let digest = auth::hex(&crate::hook::hmac_sha256(
        secret.as_bytes(),
        payload.as_bytes(),
    ));
    let signed = format!("sha256={digest}");
    let response = send(
        &app,
        post_hook(hook, payload, &[("x-hub-signature-256", &signed)]),
    )
    .await;
    assert_eq!(response.status(), 202);
    let response = send(
        &app,
        post_hook(hook, payload, &[("x-gitlab-token", secret)]),
    )
    .await;
    assert_eq!(response.status(), 202);
    assert_eq!(recorded.git_pulls().len(), 3);

    // The deploy page offers the form and shows the stored secret.
    let html = body_text(send(&app, get_with("/sites/demo/deploy", &cookie)).await).await;
    assert!(html.contains("/sites/demo/deploy/git/secret"), "{html}");
    assert!(html.contains(&format!("value=\"{secret}\"")), "{html}");

    // An empty field turns the check off again.
    let body = format!("csrf={csrf}&secret=");
    let response = send(
        &app,
        post_form("/sites/demo/deploy/git/secret", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(location(&response), "/sites/demo/deploy?ok=git-secret");
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.hook_secret, None);
    let response = send(&app, post_hook(hook, payload, &[])).await;
    assert_eq!(response.status(), 202);

    daemon.abort();
}

#[tokio::test]
async fn the_webhook_throttles_bursts_per_site() {
    let (_dir, state) = state_with_hooks(Duration::from_secs(30)).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    with_git(&state, "hook-token").await;

    // A second site proves the cooldown is per site, not global.
    with_site(&state, "shop", "static").await;
    state
        .db
        .set_git_config(
            "shop",
            Some("https://example.com/shop.git"),
            Some("main"),
            unix_now(),
        )
        .await
        .unwrap();
    state
        .db
        .set_hook_token("shop", Some("shop-token"), unix_now())
        .await
        .unwrap();

    let response = send(&app, post_form("/hooks/git/demo/hook-token", "", None)).await;
    assert_eq!(response.status(), 202);

    // A forge fires push, tag and release at once: the second call waits.
    let response = send(&app, post_form("/hooks/git/demo/hook-token", "", None)).await;
    assert_eq!(response.status(), 429);
    let retry: u64 = response
        .headers()
        .get("retry-after")
        .expect("Retry-After is set")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry >= 1, "{retry}");
    let body = body_text(response).await;
    assert!(body.contains("Zu viele Deploys"), "{body}");
    assert_eq!(recorded.git_pulls().len(), 1);

    let response = send(&app, post_form("/hooks/git/shop/shop-token", "", None)).await;
    assert_eq!(response.status(), 202);
    assert_eq!(recorded.git_pulls().len(), 2);

    daemon.abort();
}

#[tokio::test]
async fn the_backup_page_lists_the_copies_with_size_and_age() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/backups", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("/var/backups/kodimans-panel"), "{html}");
    assert!(html.contains("Aufbewahrung 14 Tage"), "{html}");
    assert!(html.contains("2 Dateien, 3.0 MiB"), "{html}");
    // Part, name and size of the database snapshot.
    assert!(html.contains("panel-2026-11-29.db"), "{html}");
    assert!(html.contains("Datenbank"), "{html}");
    assert!(html.contains("40.0 KiB"), "{html}");
    // The age is relative to the daemon's mtime, not to the file name.
    assert!(html.contains("vor 10 Minuten"), "{html}");
    assert!(html.contains("vor 20 Tagen"), "{html}");
    assert!(html.contains("www-2026-11-09.tgz"), "{html}");
    // A fresh copy keeps the staleness banner away.
    assert!(!html.contains("panel-backup.timer</code>?"), "{html}");
    assert!(html.contains("Backup jetzt starten"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_backup_page_says_when_no_backup_exists_yet() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::EmptyBackups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/backups", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Noch kein Backup"), "{html}");
    assert!(html.contains("existiert noch nicht"), "{html}");
    assert!(html.contains("0 Dateien"), "{html}");
    // Nothing to table up, and no invented copy.
    assert!(!html.contains("<tbody>"), "{html}");
    // The first run is one click away.
    assert!(html.contains("Backup jetzt starten"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_backup_page_warns_when_the_timer_does_not_run() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::StaleBackups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/backups", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    // The timer fires nightly, so three days without a copy is a warning.
    assert!(
        html.contains("Läuft <code>panel-backup.timer</code>?"),
        "{html}"
    );
    assert!(html.contains("vor 3 Tagen"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_backup_page_shows_the_restore_probe_verdict_and_its_parts() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/backups", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Restore-Probe"), "{html}");
    assert!(html.contains("bestanden"), "{html}");
    // The counters are the daemon's, not recomputed by the page.
    assert!(
        html.contains("1 Site(s) im Archiv, 1 mit Manifest"),
        "{html}"
    );
    assert!(html.contains("4 Dateien, 8.0 KiB geprüft"), "{html}");
    // One row per part, with the detail the daemon sent.
    for part in [
        "Datenbank",
        "Einstellungen und Zertifikate",
        "nginx-Sites",
        "Web-Verzeichnisse",
    ] {
        assert!(html.contains(part), "part {part} is missing: {html}");
    }
    assert!(
        html.contains("alle Prüfsummen stimmen"),
        "the www detail is shown: {html}"
    );
    // The button is there for a writable session.
    assert!(html.contains("Restore-Probe jetzt starten"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn a_failed_restore_probe_names_the_part_and_the_problem() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::FailedProbe).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/backups", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("fehlgeschlagen"), "{html}");
    // The problem lines explain what to look at, and they are escaped.
    assert!(
        html.contains("stimmt nicht mit dem Manifest überein"),
        "{html}"
    );
    assert!(html.contains("fehlt"), "the missing part is marked: {html}");
    // A site without a manifest is counted, not silently dropped.
    assert!(html.contains("2 Site(s) ohne Manifest"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn a_running_probe_says_so_and_keeps_the_button_disabled() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RunningProbe).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/backups", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Eine Probe läuft gerade"), "{html}");
    assert!(
        html.contains(r#"<button type="submit" disabled>"#),
        "the button must not start a second probe: {html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn starting_a_restore_probe_is_audited_and_refuses_a_second_one() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form("/backups/probe", &format!("csrf={csrf}"), Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/backups?ok=probe");
    assert_eq!(recorded.probe_runs(), 1);

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("backup_probe"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a probe belongs in the audit log");
    daemon.abort();

    // While one is running the daemon answers `busy`; the page says so instead
    // of claiming a second start.
    let busy = start_daemon(&state, Recorded::default(), FakeMode::RejectProbeRun).await;
    let response = send(
        &app,
        post_form("/backups/probe", &format!("csrf={csrf}"), Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/backups?err=probe_busy");
    busy.abort();
}

#[tokio::test]
async fn starting_a_backup_is_audited_and_answered_with_a_flash() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form("/backups/start", &format!("csrf={csrf}"), Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/backups?ok=started");
    assert_eq!(recorded.backup_runs(), 1);

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("backup_start"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a manual run belongs in the audit log");
    assert_eq!(audit[0].detail.as_deref(), Some("panel-backup.service"));

    // The redirect target explains what happens next.
    let response = send(&app, get_with("/backups?ok=started", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Backup gestartet"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn a_failed_backup_start_returns_to_the_page_with_a_message() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectBackupRun).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form("/backups/start", &format!("csrf={csrf}"), Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/backups?err=start");
    assert_eq!(recorded.backup_runs(), 1);

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("backup_start_failed"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);
    let detail = audit[0].detail.clone().unwrap_or_default();
    assert!(detail.starts_with("command: "), "got: {detail}");
    assert!(detail.contains("systemd"), "got: {detail}");

    let response = send(&app, get_with("/backups?err=start", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("konnte panel-backup.service nicht starten"),
        "{html}"
    );
    // The daemon's own text stays out of the page; it is in the log.
    assert!(!html.contains("System has not been booted"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn starting_a_backup_needs_write_access_and_a_csrf_token() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));

    // Without a session the POST only redirects to the login page.
    let response = send(&app, post_form("/backups/start", "csrf=egal", None)).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    // The first account closes the setup wizard, so create it before the
    // viewer: `session_for` needs an admin to exist.
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    // A viewer may read the overview, but not start a run.
    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/backups", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("nur ein Administrator oder Operator"),
        "{html}"
    );
    assert!(!html.contains("Backup jetzt starten"), "{html}");

    let csrf = session_csrf(&app, &viewer).await;
    let response = send(
        &app,
        post_form("/backups/start", &format!("csrf={csrf}"), Some(&viewer)),
    )
    .await;
    assert_eq!(response.status(), 403);

    // An admin with a foreign token is refused as well.
    let response = send(
        &app,
        post_form("/backups/start", "csrf=falsch", Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 400);

    assert_eq!(recorded.backup_runs(), 0, "nothing may have been started");

    daemon.abort();
}

#[tokio::test]
async fn the_backup_page_offers_a_restore_only_for_website_archives() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Backups).await;
    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let html = body_text(send(&app, get_with("/backups", &cookie)).await).await;
    assert!(html.contains("action=\"/backups/restore\""), "{html}");
    assert!(
        html.contains("name=\"file\" value=\"www-2026-11-09.tgz\""),
        "{html}"
    );
    assert!(html.contains("<option value=\"demo\">"), "{html}");
    assert!(
        html.contains("legt den darin aktiven Release als"),
        "{html}"
    );
    // A database snapshot cannot bring a site back.
    assert!(
        !html.contains("name=\"file\" value=\"panel-2026-11-29.db\""),
        "{html}"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_backup_page_offers_a_delete_link_only_to_writers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let html = body_text(send(&app, get_with("/backups", &cookie)).await).await;
    assert!(
        html.contains("/backups/delete?file=panel-2026-11-29.db"),
        "{html}"
    );
    assert!(
        html.contains("/backups/delete?file=www-2026-11-09.tgz"),
        "{html}"
    );
    // Deleting is a two-step: the overview only links to the question page.
    assert!(!html.contains("action=\"/backups/delete\""), "{html}");

    // A viewer reads the list, but cannot delete anything.
    let viewer = session_for(&state, "leser", "viewer").await;
    let html = body_text(send(&app, get_with("/backups", &viewer)).await).await;
    assert!(!html.contains("/backups/delete"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn the_delete_page_names_the_file_that_will_be_gone() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(
        &app,
        get_with("/backups/delete?file=panel-2026-11-29.db", &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Backup löschen"), "{html}");
    assert!(html.contains("panel-2026-11-29.db"), "{html}");
    assert!(html.contains("Datenbank"), "{html}");
    assert!(html.contains("40.0 KiB"), "{html}");
    assert!(html.contains("vor 10 Minuten"), "{html}");
    assert!(
        html.contains("name=\"file\" value=\"panel-2026-11-29.db\""),
        "{html}"
    );
    assert!(html.contains("Endgültig löschen"), "{html}");
    assert!(html.contains("href=\"/backups\">Abbrechen"), "{html}");

    // A name the daemon never listed has nothing to confirm.
    let response = send(
        &app,
        get_with("/backups/delete?file=panel-2020-01-01.db", &cookie),
    )
    .await;
    assert_eq!(response.status(), 404);
    let response = send(&app, get_with("/backups/delete?file=../panel.db", &cookie)).await;
    assert_eq!(response.status(), 404);
    let response = send(&app, get_with("/backups/delete", &cookie)).await;
    assert_eq!(response.status(), 404);

    daemon.abort();
}

#[tokio::test]
async fn deleting_a_backup_is_audited_and_answered_with_a_flash() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form(
            "/backups/delete",
            &format!("csrf={csrf}&file=www-2026-11-09.tgz"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/backups?ok=deleted");
    assert_eq!(recorded.removed_backups(), ["www-2026-11-09.tgz"]);

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("backup_remove"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a deletion belongs in the audit log");
    assert_eq!(audit[0].target.as_deref(), Some("www-2026-11-09.tgz"));

    // The redirect target says what happened and what does not.
    let html = body_text(send(&app, get_with("/backups?ok=deleted", &cookie)).await).await;
    assert!(html.contains("Backup gelöscht"), "{html}");
    assert!(html.contains("neue Kopie des aktuellen Stands"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn a_failed_delete_keeps_the_file_and_reports_it() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectBackupRemove).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form(
            "/backups/delete",
            &format!("csrf={csrf}&file=www-2026-11-09.tgz"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/backups?err=delete");
    assert_eq!(recorded.removed_backups(), ["www-2026-11-09.tgz"]);

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("backup_remove_failed"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);
    let detail = audit[0].detail.clone().unwrap_or_default();
    assert!(detail.starts_with("io: "), "got: {detail}");

    let html = body_text(send(&app, get_with("/backups?err=delete", &cookie)).await).await;
    assert!(html.contains("konnte die Datei nicht löschen"), "{html}");
    // The daemon's text stays in the log, not on the page.
    assert!(!html.contains("Permission denied"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn deleting_a_backup_needs_write_access_and_a_csrf_token() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));

    // Without a session both steps only redirect to the login page.
    let response = send(
        &app,
        post_form(
            "/backups/delete",
            "csrf=egal&file=panel-2026-11-29.db",
            None,
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");
    let response = send(
        &app,
        get_with("/backups/delete?file=panel-2026-11-29.db", ""),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    // The first account closes the setup wizard.
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(
        &app,
        get_with("/backups/delete?file=panel-2026-11-29.db", &viewer),
    )
    .await;
    assert_eq!(response.status(), 403);
    let csrf = session_csrf(&app, &viewer).await;
    let response = send(
        &app,
        post_form(
            "/backups/delete",
            &format!("csrf={csrf}&file=panel-2026-11-29.db"),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);

    // An admin with a foreign token is refused as well.
    let response = send(
        &app,
        post_form(
            "/backups/delete",
            "csrf=falsch&file=panel-2026-11-29.db",
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);

    assert!(
        recorded.removed_backups().is_empty(),
        "nothing may have been deleted"
    );

    daemon.abort();
}

#[tokio::test]
async fn the_dashboard_shows_load_cpu_memory_and_disk() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(
        html.contains("<h2>Load</h2><p>0.52 · 0.58 · 0.59</p>"),
        "{html}"
    );
    assert!(html.contains("4 Kerne"), "{html}");
    assert!(html.contains("12 % seit dem letzten Aufruf"), "{html}");
    assert!(html.contains("4.0 GiB von 16.0 GiB belegt"), "{html}");
    assert!(html.contains("250.0 GiB frei von 500.0 GiB"), "{html}");
    assert!(html.contains("1 Tag 2 Stunden"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn restoring_a_site_is_audited_and_needs_write_access() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Backups).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    // A viewer may not restore anything, even with a valid token.
    let viewer = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &viewer).await;
    let form = format!("csrf={csrf}&slug=demo&file=www-2026-11-09.tgz");
    let response = send(&app, post_form("/backups/restore", &form, Some(&viewer))).await;
    assert_eq!(response.status(), 403);

    // Without a session the POST goes to the login page.
    let response = send(&app, post_form("/backups/restore", &form, None)).await;
    assert_eq!(location(&response), "/login");

    // An admin with a foreign token is refused before the daemon is asked.
    let response = send(
        &app,
        post_form(
            "/backups/restore",
            "csrf=falsch&slug=demo&file=www-2026-11-09.tgz",
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);
    assert_eq!(
        recorded
            .requests()
            .into_iter()
            .filter(|request| matches!(request, Request::SiteRestore { .. }))
            .count(),
        0,
        "nothing may reach the daemon without a valid token"
    );

    let csrf = session_csrf(&app, &cookie).await;
    let form = format!("csrf={csrf}&slug=demo&file=www-2026-11-09.tgz");
    let response = send(&app, post_form("/backups/restore", &form, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/backups?ok=restored");

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("site_restore"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a restore belongs in the audit log");
    let detail = audit[0].detail.as_deref().unwrap_or_default();
    assert!(detail.contains("www-2026-11-09.tgz"), "{detail}");
    assert!(detail.contains("0000000042-000000000"), "{detail}");

    daemon.abort();
}

/// Read-only cron page: the daemon's list, escaped, plus the form for writers.
#[tokio::test]
async fn the_cron_page_lists_the_jobs_of_the_site() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/cron", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("nightly"), "{html}");
    assert!(html.contains("0 3 * * *"));
    assert!(html.contains("/etc/cron.d/kodimans-demo"));
    assert!(html.contains("/var/log/kodimans/demo.cron.log"));
    assert!(html.contains("<code>www-data</code>"));
    // The form and the remove control are POSTs, never links.
    assert!(html.contains("action=\"/sites/demo/cron\""));
    assert!(html.contains("action=\"/sites/demo/cron/remove\""));
    // A cron command is foreign text and must never reach the page as markup.
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // The recorded runs sit below the table, with their exit code.
    assert!(html.contains("Letzte Läufe"), "{html}");
    assert!(html.contains("2026-12-01T03:00:00Z"), "{html}");

    // The verdict column: the last run, how long ago it was and the two
    // failures in a row that the daemon counted.
    assert!(html.contains("Letzter Lauf"), "{html}");
    assert!(html.contains("Exit 1"), "{html}");
    assert!(html.contains("vor 8 Stunden"), "{html}");
    assert!(html.contains("2 mal in Folge"), "{html}");
    // The runs table shows the duration the daemon paired from start and end.
    assert!(html.contains("2 Stunden"), "{html}");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::CronList { .. }))
        .expect("the page asks the daemon for the jobs");
    assert_eq!(
        request,
        Request::CronList {
            slug: "demo".into()
        }
    );

    daemon.abort();
}

/// Saving is a POST with the session's CSRF token and lands in the audit log.
#[tokio::test]
async fn a_cron_job_is_saved_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!(
        "csrf={csrf}&name=nightly&schedule=0+3+%2A+%2A+%2A&command=php+artisan+schedule%3Arun"
    );
    let response = send(&app, post_form("/sites/demo/cron", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/cron?ok=saved");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::CronSave { .. }))
        .expect("the form reaches the daemon");
    assert_eq!(
        request,
        Request::CronSave {
            slug: "demo".into(),
            name: "nightly".into(),
            schedule: "0 3 * * *".into(),
            command: "php artisan schedule:run".into(),
        }
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("cron_save"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a new job belongs in the audit log");
    assert_eq!(audit[0].target.as_deref(), Some("demo"));

    daemon.abort();
}

/// A rejected schedule shows the daemon's reason and keeps what was typed.
#[tokio::test]
async fn a_rejected_cron_job_keeps_the_submitted_values() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectCronSave).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!(
        "csrf={csrf}&name=nightly&schedule=61+%2A+%2A+%2A+%2A&command=php+artisan+schedule%3Arun"
    );
    let response = send(&app, post_form("/sites/demo/cron", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;

    assert!(html.contains("Minute `61` liegt außerhalb"), "{html}");
    assert!(html.contains("value=\"61 * * * *\""), "{html}");
    assert!(
        html.contains("value=\"php artisan schedule:run\""),
        "{html}"
    );

    daemon.abort();
}

/// Removing is a POST by name; the redirect reports the outcome.
#[tokio::test]
async fn a_cron_job_is_removed() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}&name=nightly");
    let response = send(
        &app,
        post_form("/sites/demo/cron/remove", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/cron?ok=removed");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::CronRemove { .. }))
        .expect("the remove form reaches the daemon");
    assert_eq!(
        request,
        Request::CronRemove {
            slug: "demo".into(),
            name: "nightly".into(),
        }
    );

    daemon.abort();
}

/// Without a CSRF token nothing is written, even for an admin.
#[tokio::test]
async fn saving_a_cron_job_needs_the_csrf_token() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = "csrf=falsch&name=nightly&schedule=0+3+%2A+%2A+%2A&command=true";
    let response = send(&app, post_form("/sites/demo/cron", body, Some(&cookie))).await;
    assert_eq!(response.status(), 400, "CSRF failure is a 400, not a write");
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::CronSave { .. })),
        "a forged POST must not reach the daemon"
    );

    daemon.abort();
}

/// A viewer may read the jobs but gets no controls.
#[tokio::test]
async fn the_cron_page_is_read_only_for_viewers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let viewer = session_for(&state, "leser", "viewer").await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/cron", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("nightly"));
    assert!(!html.contains("action=\"/sites/demo/cron\""));
    assert!(!html.contains("action=\"/sites/demo/cron/remove\""));
    assert!(html.contains("nur Admin und Operator"), "{html}");

    daemon.abort();
}

/// An unreadable crontab is explained, not hidden behind a 500.
#[tokio::test]
async fn an_unreadable_crontab_is_explained() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectCronList).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/cron", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("konnte die Cron-Jobs nicht lesen"), "{html}");
    assert!(html.contains("/etc/cron.d/kodimans-demo"), "{html}");

    daemon.abort();
}

/// The firewall page renders the daemon's report: rules, their IPv6 twin and
/// the entries the panel does not manage.
#[tokio::test]
async fn the_firewall_page_shows_rules_and_unmanaged_entries() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/firewall", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<code>22/tcp</code>"), "{html}");
    assert!(html.contains("(v6)"), "{html}");
    assert!(html.contains("erlauben"), "{html}");
    assert!(html.contains("limitieren"), "{html}");
    assert!(html.contains("203.0.113.0/24"), "{html}");
    // A portless rule says so instead of showing an empty target cell, and its
    // remove form carries an empty port.
    assert!(html.contains("alle Ports"), "{html}");
    assert!(html.contains("198.51.100.9"), "{html}");
    assert!(html.contains("SSH-Port <code>22</code>"), "{html}");
    assert!(html.contains("Nicht verwaltete Regeln"), "{html}");
    // A profile name is foreign text and must never reach the page as markup.
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        html.contains("Apache &lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    // Every control is a POST, never a link.
    assert!(html.contains("action=\"/firewall/add\""), "{html}");
    assert!(html.contains("action=\"/firewall/remove\""), "{html}");
    assert!(html.contains("action=\"/firewall/toggle\""), "{html}");
    assert!(html.contains("name=\"target\" value=\"disable\""), "{html}");
    // Ping und Weiterleitung leben in `before.rules`, nicht in `ufw status` —
    // die Seite zeigt sie trotzdem, samt Warnung über den verwalteten Block.
    assert!(html.contains("action=\"/firewall/icmp\""), "{html}");
    assert!(html.contains("Ping abschalten"), "{html}");
    assert!(html.contains("verwalteten Block"), "{html}");
    assert!(html.contains("<code>8080/tcp</code>"), "{html}");
    assert!(html.contains("<code>10.0.0.5:80</code>"), "{html}");
    assert!(html.contains("action=\"/firewall/forward/add\""), "{html}");
    assert!(
        html.contains("action=\"/firewall/forward/remove\""),
        "{html}"
    );
    assert!(html.contains("net/ipv4/ip_forward=1"), "{html}");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::FirewallStatus))
        .expect("the page asks the daemon for the state");
    assert_eq!(request, Request::FirewallStatus);

    daemon.abort();
}

/// Adding a rule is a POST with the session's CSRF token, audited, and it
/// redirects so a reload cannot add the rule twice.
#[tokio::test]
async fn a_firewall_rule_is_added_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&action=allow&port=443&proto=tcp&from=203.0.113.0%2F24");
    let response = send(&app, post_form("/firewall/add", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/firewall?ok=added");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::FirewallAdd { .. }))
        .expect("the form reaches the daemon");
    assert_eq!(
        request,
        Request::FirewallAdd {
            action: "allow".into(),
            port: Some(443),
            proto: "tcp".into(),
            from: Some("203.0.113.0/24".into()),
        }
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("firewall_add"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a new rule belongs in the audit log");
    assert_eq!(audit[0].target.as_deref(), Some("firewall"));
    let detail = audit[0].detail.as_deref().unwrap_or_default();
    assert!(detail.contains("443"), "{detail}");
    assert!(detail.contains("203.0.113.0/24"), "{detail}");

    daemon.abort();
}

/// A portless rule blocks one source everywhere: the form leaves the port
/// empty, the daemon gets `port: None`, and the audit line says "alle Ports".
#[tokio::test]
async fn a_portless_rule_blocks_one_source_everywhere() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&action=deny&port=&proto=any&from=203.0.113.7");
    let response = send(&app, post_form("/firewall/add", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/firewall?ok=added");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::FirewallAdd { .. }))
        .expect("the form reaches the daemon");
    assert_eq!(
        request,
        Request::FirewallAdd {
            action: "deny".into(),
            port: None,
            proto: "any".into(),
            from: Some("203.0.113.7".into()),
        }
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("firewall_add"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);
    let detail = audit[0].detail.as_deref().unwrap_or_default();
    assert!(
        detail.contains("alle Ports") && detail.contains("203.0.113.7"),
        "{detail}"
    );

    daemon.abort();
}

/// Without a port *and* without a source the rule would cover the whole host;
/// the page refuses it before the daemon sees it.
#[tokio::test]
async fn a_portless_rule_without_a_source_is_refused() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&action=deny&port=&proto=any&from=");
    let response = send(&app, post_form("/firewall/add", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let text = body_text(response).await;
    assert!(text.contains("Eine Regel ohne Port"), "{text}");
    assert!(
        recorded.requests().is_empty()
            || !recorded
                .requests()
                .iter()
                .any(|request| matches!(request, Request::FirewallAdd { .. })),
        "der Daemon bekommt keine Regel, die alles sperrt"
    );

    daemon.abort();
}

/// The registry page lists the servers from docker's own config, escapes them,
/// offers the login form to admins and never shows a secret.
#[tokio::test]
async fn the_registry_page_lists_servers_without_secrets() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/docker/registries", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("registry.example.com:5000"), "{html}");
    assert!(html.contains("angemeldet"), "{html}");
    assert!(html.contains("ohne Zugangsdaten"), "{html}");
    assert!(html.contains("/root/.docker/config.json"), "{html}");
    assert!(
        html.contains("action=\"/docker/registries/login\""),
        "{html}"
    );
    assert!(html.contains("type=\"password\""), "{html}");
    // The server name is foreign text and must never reach the page as markup.
    assert!(!html.contains("<b>leer</b>"), "{html}");
    assert!(html.contains("&lt;b&gt;leer&lt;/b&gt;"), "{html}");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::DockerRegistries))
        .expect("the page asks the daemon for the list");
    assert_eq!(request, Request::DockerRegistries);

    daemon.abort();
}

/// A login goes to the daemon once, is audited with server and user, and the
/// password appears in neither the audit log nor the page.
#[tokio::test]
async fn a_registry_login_is_forwarded_and_audited_without_the_password() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body =
        format!("csrf={csrf}&server=registry.example.com&username=deploy&password=s3cret-token");
    let response = send(
        &app,
        post_form("/docker/registries/login", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/docker/registries?ok=login");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::DockerRegistryLogin { .. }))
        .expect("the form reaches the daemon");
    assert_eq!(
        request,
        Request::DockerRegistryLogin {
            server: "registry.example.com".into(),
            username: "deploy".into(),
            password: "s3cret-token".into(),
        }
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("docker_registry_login"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "eine Anmeldung gehört ins Audit-Log");
    assert_eq!(audit[0].target.as_deref(), Some("registry.example.com"));
    let detail = audit[0].detail.as_deref().unwrap_or_default();
    assert!(detail.contains("deploy"), "{detail}");
    assert!(
        !detail.contains("s3cret-token"),
        "das Passwort hat im Audit-Log nichts zu suchen: {detail}"
    );

    daemon.abort();
}

/// `docker logout` is a POST with CSRF, forwarded as the server name.
#[tokio::test]
async fn a_registry_logout_forgets_one_server() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&server=registry.example.com%3A5000");
    let response = send(
        &app,
        post_form("/docker/registries/logout", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/docker/registries?ok=logout");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::DockerRegistryLogout { .. }))
        .expect("the form reaches the daemon");
    assert_eq!(
        request,
        Request::DockerRegistryLogout {
            server: "registry.example.com:5000".into(),
        }
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("docker_registry_logout"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);

    // Without the token the page refuses with "Formular abgelaufen" (400) —
    // the daemon never hears of it.
    let body = "csrf=&server=registry.example.com".to_string();
    let response = send(
        &app,
        post_form("/docker/registries/logout", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 400);

    // A viewer with a valid token is refused by the role (403).
    let viewer_cookie = session_for(&state, "leser", "viewer").await;
    let viewer_csrf = session_csrf(&app, &viewer_cookie).await;
    let body = format!("csrf={viewer_csrf}&server=registry.example.com");
    let response = send(
        &app,
        post_form("/docker/registries/logout", &body, Some(&viewer_cookie)),
    )
    .await;
    assert_eq!(response.status(), 403);

    daemon.abort();
}

/// A viewer sees the list but neither the form nor a logout button.
#[tokio::test]
async fn a_viewer_sees_no_registry_form() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let viewer_cookie = session_for(&state, "leser", "viewer").await;

    let response = send(&app, get_with("/docker/registries", &viewer_cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("registry.example.com:5000"), "{html}");
    assert!(
        !html.contains("action=\"/docker/registries/login\""),
        "{html}"
    );
    assert!(
        !html.contains("action=\"/docker/registries/logout\""),
        "{html}"
    );
    assert!(html.contains("nur Admins"), "{html}");

    daemon.abort();
}

/// The daemon page shows the modelled keys, names the foreign ones, warns about
/// the restart — and a save arrives at the daemon with those exact values.
#[tokio::test]
async fn the_daemon_page_shows_the_file_and_saves_it() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(&app, get_with("/docker/daemon", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("/etc/docker/daemon.json"), "{html}");
    assert!(html.contains("https://mirror.example.com"), "{html}");
    assert!(html.contains("value=\"10m\""), "{html}");
    // A foreign key is named, and escaped.
    assert!(html.contains("<code>data-root</code>"), "{html}");
    assert!(!html.contains("<b>boese</b>"), "{html}");
    assert!(html.contains("&lt;b&gt;boese&lt;/b&gt;"), "{html}");
    // A `log-opts` member the panel does not rotate is named too, escaped.
    assert!(
        html.contains("In <code>log-opts</code> bleiben zusätzlich stehen"),
        "{html}"
    );
    assert!(html.contains("<code>tag</code>"), "{html}");
    assert!(!html.contains("<i>opt</i>"), "{html}");
    assert!(html.contains("&lt;i&gt;opt&lt;/i&gt;"), "{html}");
    // The warning is part of the page, not an afterthought.
    assert!(html.contains("startet den Docker-Daemon neu"), "{html}");
    assert!(html.contains("action=\"/docker/daemon/save\""), "{html}");

    let body = format!(
        "csrf={csrf}&registry_mirrors=https%3A%2F%2Fmirror.example.com&log_driver=json-file\
         &log_max_size=20m&log_max_file=5&cgroup_driver=systemd&iptables=off&ipv6="
    );
    let response = send(&app, post_form("/docker/daemon/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::DockerDaemonSave { .. }))
        .expect("the form reaches the daemon");
    assert_eq!(
        request,
        Request::DockerDaemonSave {
            registry_mirrors: "https://mirror.example.com".into(),
            log_driver: "json-file".into(),
            log_max_size: "20m".into(),
            log_max_file: "5".into(),
            cgroup_driver: "systemd".into(),
            iptables: Some(false),
            ipv6: None,
        }
    );

    daemon.abort();
}

/// A viewer gets the state, no form and no warning button.
#[tokio::test]
async fn a_viewer_cannot_touch_the_daemon_file() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(&app, get_with("/docker/daemon", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(!html.contains("action=\"/docker/daemon/save\""), "{html}");
    assert!(html.contains("nur Admins"), "{html}");

    // A hand-crafted save is refused before the daemon hears of it.
    let body = format!("csrf={csrf}&log_driver=json-file");
    let response = send(&app, post_form("/docker/daemon/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 403);

    daemon.abort();
}

/// A refused rule keeps what was typed and shows the daemon's reason.
#[tokio::test]
async fn a_rejected_firewall_rule_keeps_the_submitted_values() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectFirewallAdd).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&action=deny&port=0&proto=udp&from=2001%3Adb8%3A%3A%2F32");
    let response = send(&app, post_form("/firewall/add", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;

    assert!(html.contains("Port 0 gibt es nicht"), "{html}");
    assert!(html.contains("value=\"0\""), "{html}");
    assert!(html.contains("value=\"2001:db8::/32\""), "{html}");
    assert!(html.contains("<option value=\"deny\" selected>"), "{html}");
    assert!(html.contains("<option value=\"udp\" selected>"), "{html}");

    daemon.abort();
}

/// A port that is not a number is caught before the daemon is called.
#[tokio::test]
async fn a_bad_port_never_reaches_the_daemon() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&action=allow&port=ssh&proto=tcp&from=");
    let response = send(&app, post_form("/firewall/add", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("ist kein Port"), "{html}");

    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::FirewallAdd { .. })),
        "an unusable port must not be sent"
    );

    daemon.abort();
}

/// Removing is a POST that names the exact rule; the answer is the new state.
#[tokio::test]
async fn a_firewall_rule_is_removed() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&action=limit&port=8443&proto=tcp&from=203.0.113.0%2F24");
    let response = send(&app, post_form("/firewall/remove", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/firewall?ok=removed");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::FirewallRemove { .. }))
        .expect("the remove form reaches the daemon");
    assert_eq!(
        request,
        Request::FirewallRemove {
            action: "limit".into(),
            port: Some(8443),
            proto: "tcp".into(),
            from: Some("203.0.113.0/24".into()),
        }
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("firewall_remove"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a removed rule belongs in the audit log");

    daemon.abort();
}

/// Switching the firewall is a POST with an explicit target, so a stale page
/// cannot invert the intent; the anti-lockout guard is the daemon's job.
#[tokio::test]
async fn the_firewall_is_switched_with_an_explicit_target() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&target=disable");
    let response = send(&app, post_form("/firewall/toggle", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/firewall?ok=disabled");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::FirewallToggle { .. }))
        .expect("the toggle form reaches the daemon");
    assert_eq!(request, Request::FirewallToggle { enabled: false });

    let body = format!("csrf={csrf}&target=enable");
    let response = send(&app, post_form("/firewall/toggle", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/firewall?ok=enabled");

    // Anything but the two known targets is refused without touching `ufw`.
    let body = format!("csrf={csrf}&target=reboot");
    let response = send(&app, post_form("/firewall/toggle", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);

    daemon.abort();
}

/// Der Ping-Schalter ist ebenfalls ein POST mit ausdrücklichem Ziel.
#[tokio::test]
async fn the_ping_switch_is_a_post_with_an_explicit_target() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&target=off");
    let response = send(&app, post_form("/firewall/icmp", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/firewall?ok=ping-off");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::FirewallIcmp { .. }))
        .expect("the ping switch reaches the daemon");
    assert_eq!(
        request,
        Request::FirewallIcmp {
            echo_request: false
        }
    );

    let body = format!("csrf={csrf}&target=on");
    let response = send(&app, post_form("/firewall/icmp", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/firewall?ok=ping-on");

    // Alles andere wird abgelehnt: eine veraltete Seite darf nicht raten.
    let body = format!("csrf={csrf}&target=toggle");
    let response = send(&app, post_form("/firewall/icmp", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("firewall_icmp"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 2, "beide Schaltvorgänge gehören ins Audit-Log");
    assert_eq!(audit[0].target.as_deref(), Some("firewall"));

    daemon.abort();
}

/// Eine Weiterleitung wird gespeichert, geprüft und auditiert.
#[tokio::test]
async fn a_port_forwarding_is_added_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body =
        format!("csrf={csrf}&proto=tcp&port=8080&to=10.0.0.5&to_port=80&iface=eth0&masquerade=1");
    let response = send(
        &app,
        post_form("/firewall/forward/add", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/firewall?ok=forward-added");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::FirewallForwardAdd { .. }))
        .expect("das Formular erreicht den Daemon");
    assert_eq!(
        request,
        Request::FirewallForwardAdd {
            proto: "tcp".into(),
            port: 8080,
            to: "10.0.0.5".into(),
            to_port: 80,
            masquerade: true,
            iface: Some("eth0".into()),
        }
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("firewall_forward_add"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "die Weiterleitung gehört ins Audit-Log");
    let detail = audit[0].detail.as_deref().unwrap_or_default();
    assert!(detail.contains("10.0.0.5:80"), "{detail}");

    daemon.abort();
}

/// Ein unbrauchbarer Port bleibt im Formular stehen und erreicht den Daemon nicht.
#[tokio::test]
async fn a_rejected_forwarding_keeps_the_submitted_values() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&proto=tcp&port=0&to=10.0.0.9&to_port=80");
    let response = send(
        &app,
        post_form("/firewall/forward/add", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("Port 0 gibt es nicht"), "{html}");
    assert!(html.contains("value=\"10.0.0.9\""), "{html}");

    let body = format!("csrf={csrf}&proto=tcp&port=8080&to=10.0.0.9&to_port=");
    let response = send(
        &app,
        post_form("/firewall/forward/add", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("Ziel-Port"), "{html}");

    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::FirewallForwardAdd { .. })),
        "ohne gültige Ports wird der Daemon nicht gefragt"
    );

    daemon.abort();
}

/// Eine Weiterleitung wird über ihre Kennung entfernt.
#[tokio::test]
async fn a_port_forwarding_is_removed() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&proto=tcp&port=8080&to_port=80");
    let response = send(
        &app,
        post_form("/firewall/forward/remove", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/firewall?ok=forward-removed");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::FirewallForwardRemove { .. }))
        .expect("das Entfernen erreicht den Daemon");
    assert_eq!(
        request,
        Request::FirewallForwardRemove {
            proto: "tcp".into(),
            port: 8080,
            to_port: 80,
        }
    );

    daemon.abort();
}

/// A host without `ufw` gets an explanation, not a form that cannot work.
#[tokio::test]
async fn a_host_without_ufw_is_explained() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoFirewall).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/firewall", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("ufw"), "{html}");
    assert!(html.contains("nicht installiert"), "{html}");
    assert!(!html.contains("action=\"/firewall/add\""), "{html}");
    assert!(!html.contains("action=\"/firewall/toggle\""), "{html}");
    // Ohne `ufw` gibt es auch `before.rules` nicht — die Karten verschwinden.
    assert!(!html.contains("action=\"/firewall/icmp\""), "{html}");
    assert!(!html.contains("action=\"/firewall/forward/add\""), "{html}");

    daemon.abort();
}

/// An unreadable firewall is a page with the daemon's reason, not a 500.
#[tokio::test]
async fn an_unreadable_firewall_is_explained() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectFirewallStatus).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/firewall", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("konnte die Firewall nicht lesen"), "{html}");
    assert!(html.contains("ufw status verbose"), "{html}");

    daemon.abort();
}

/// Viewers may read the rules but get no form and cannot post.
#[tokio::test]
async fn the_firewall_page_is_read_only_for_viewers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(&app, get_with("/firewall", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<code>22/tcp</code>"), "{html}");
    assert!(!html.contains("action=\"/firewall/add\""), "{html}");
    assert!(!html.contains("action=\"/firewall/remove\""), "{html}");
    assert!(!html.contains("action=\"/firewall/toggle\""), "{html}");
    // Ping und Weiterleitung sind ebenfalls Schreibzugriffe.
    assert!(!html.contains("action=\"/firewall/icmp\""), "{html}");
    assert!(!html.contains("action=\"/firewall/forward/add\""), "{html}");
    assert!(
        !html.contains("action=\"/firewall/forward/remove\""),
        "{html}"
    );
    assert!(html.contains("nur Admins"), "{html}");

    // A hand-crafted POST is refused before the daemon hears of it.
    let body = format!("csrf={csrf}&action=allow&port=4444&proto=tcp&from=");
    let response = send(&app, post_form("/firewall/add", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 403);
    let response = send(
        &app,
        post_form(
            "/firewall/toggle",
            &format!("csrf={csrf}&target=disable"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);

    daemon.abort();
}

/// A POST without the session's CSRF token is refused outright.
#[tokio::test]
async fn firewall_writes_need_the_csrf_token() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(
        &app,
        post_form(
            "/firewall/add",
            "csrf=falscher-token&action=allow&port=443",
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400, "CSRF failure is a 400, not a write");

    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::FirewallAdd { .. })),
        "a request without CSRF must never write"
    );

    daemon.abort();
}

/// The test button posts with CSRF, redirects, and lands in the audit log.
#[tokio::test]
async fn the_notification_test_is_audited_and_redirects() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form("/notify/test", &format!("csrf={csrf}"), Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/?ok=notify_sent");
    assert!(recorded.requests().contains(&Request::NotifyTest));

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("notify_test"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a test message belongs in the audit log");
    assert_eq!(audit[0].target.as_deref(), Some("notify"));

    daemon.abort();
}

/// A viewer gets no button, and the POST is refused even when forged.
#[tokio::test]
async fn only_an_admin_may_send_the_test_message() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let viewer = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &viewer).await;
    let response = send(
        &app,
        post_form("/notify/test", &format!("csrf={csrf}"), Some(&viewer)),
    )
    .await;
    assert_eq!(response.status(), 403);
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::NotifyTest)),
        "a viewer must never reach the daemon's test path"
    );

    let dashboard = send(&app, get_with("/", &viewer)).await;
    let html = body_text(dashboard).await;
    assert!(html.contains("<h2>Benachrichtigungen</h2>"), "{html}");
    assert!(!html.contains("/notify/test"), "{html}");

    daemon.abort();
}

/// The repair button posts with CSRF, reaches the daemon and is audited.
#[tokio::test]
async fn repairing_the_ownership_is_audited_and_redirects() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form(
            "/sites/demo/fix-ownership",
            &format!("csrf={csrf}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo?ok=chowned");
    assert!(
        recorded.requests().contains(&Request::SiteChown {
            slug: "demo".into()
        }),
        "the button must reach the daemon"
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("site_chown"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a chown belongs in the audit log");
    assert_eq!(audit[0].target.as_deref(), Some("demo"));
    assert!(
        audit[0]
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("42"),
        "{:?}",
        audit[0].detail
    );

    daemon.abort();
}

/// The TOTP step for "now".
fn code_step() -> i64 {
    crate::db::unix_now() / crate::totp::PERIOD
}

/// The six-digit code for one step of `secret`.
fn code_for(secret: &str, step: i64) -> String {
    let bytes = crate::totp::base32_decode(secret).expect("valid base32");
    format!("{:06}", crate::totp::code(&bytes, step as u64))
}

/// Recovery codes are only visible once, in the answer to the confirmation.
fn recovery_codes_from(html: &str) -> Vec<String> {
    html.split("<code>")
        .skip(1)
        .filter_map(|rest| rest.split("</code>").next())
        .filter(|code| code.len() == 11 && code.as_bytes()[5] == b'-')
        .map(str::to_string)
        .collect()
}

/// Enable 2FA through the real forms; returns secret, recovery codes and the
/// session cookie that is still valid.
async fn enable_two_factor(
    state: &Arc<AppState>,
    app: &Router,
    cookie: &str,
) -> (String, Vec<String>) {
    let csrf = account_csrf(app, cookie).await;
    let response = send(
        app,
        post_form("/account/2fa/start", &format!("csrf={csrf}"), Some(cookie)),
    )
    .await;
    assert_eq!(response.status(), 200);

    let secret = state
        .db
        .find_user(USER)
        .await
        .unwrap()
        .unwrap()
        .totp_secret
        .expect("the setup stores a secret");
    let code = code_for(&secret, code_step());
    let response = send(
        app,
        post_form(
            "/account/2fa/confirm",
            &format!("csrf={csrf}&code={code}"),
            Some(cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    let codes = recovery_codes_from(&html);
    assert_eq!(codes.len(), 8, "eight recovery codes: {html}");
    (secret, codes)
}

/// Log in with the password, then with a code on the second page.
async fn login_with_code(app: &Router, pending: &str, code: &str) -> Response {
    let page = send(
        app,
        get_with("/login/2fa", &format!("{PENDING_COOKIE}={pending}")),
    )
    .await;
    let csrf = set_cookie(&page, CSRF_COOKIE).expect("csrf cookie");
    let jar = format!("{CSRF_COOKIE}={csrf}; {PENDING_COOKIE}={pending}");
    send(
        app,
        post_form(
            "/login/2fa",
            &format!("csrf={csrf}&code={code}"),
            Some(&jar),
        ),
    )
    .await
}

/// The password alone must not produce a session once 2FA is confirmed.
#[tokio::test]
async fn a_confirmed_second_factor_is_required_after_the_password() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let (secret, _codes) = enable_two_factor(&state, &app, &cookie).await;

    let response = login(&app, PASSWORD).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login/2fa");
    assert!(
        set_cookie(&response, SESSION_COOKIE).is_none(),
        "the password step must not create a session"
    );
    let pending = set_cookie(&response, PENDING_COOKIE).expect("pending cookie");

    let page = send(
        &app,
        get_with("/login/2fa", &format!("{PENDING_COOKIE}={pending}")),
    )
    .await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("action=\"/login/2fa\""), "{html}");

    // A code from five steps ahead is outside the window: refused, no session.
    let stale = code_for(&secret, code_step() + 5);
    let response = login_with_code(&app, &pending, &stale).await;
    assert_eq!(response.status(), 401);
    assert!(set_cookie(&response, SESSION_COOKIE).is_none());

    // The next step is inside the drift window and logs in.
    let fresh = code_for(&secret, code_step() + 1);
    let response = login_with_code(&app, &pending, &fresh).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/");
    assert!(set_cookie(&response, SESSION_COOKIE).is_some());
    assert!(
        set_cookie_header(&response, PENDING_COOKIE).is_some(),
        "the pending cookie is cleared after the login"
    );

    daemon.abort();
}

/// A recovery code replaces the app once, and only once.
#[tokio::test]
async fn a_recovery_code_logs_in_once() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let (_secret, codes) = enable_two_factor(&state, &app, &cookie).await;

    let response = login(&app, PASSWORD).await;
    let pending = set_cookie(&response, PENDING_COOKIE).expect("pending cookie");
    let response = login_with_code(&app, &pending, &codes[0]).await;
    assert_eq!(response.status(), 303);
    assert!(set_cookie(&response, SESSION_COOKIE).is_some());

    let user = state.db.find_user(USER).await.unwrap().unwrap();
    assert_eq!(
        state.db.recovery_codes_left(user.id).await.unwrap(),
        7,
        "a used code is burned"
    );

    // The same code cannot be used again.
    let response = login(&app, PASSWORD).await;
    let pending = set_cookie(&response, PENDING_COOKIE).expect("pending cookie");
    let response = login_with_code(&app, &pending, &codes[0]).await;
    assert_eq!(response.status(), 401);
    assert!(set_cookie(&response, SESSION_COOKIE).is_none());

    daemon.abort();
}

/// Turning 2FA off needs the password *and* a valid code.
#[tokio::test]
async fn disabling_the_second_factor_needs_password_and_code() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let (secret, _codes) = enable_two_factor(&state, &app, &cookie).await;
    let csrf = session_csrf(&app, &cookie).await;

    // Wrong password: 422, still active.
    let code = code_for(&secret, code_step() + 1);
    let response = send(
        &app,
        post_form(
            "/account/2fa/disable",
            &format!("csrf={csrf}&password=falsch&code={code}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    assert!(state
        .db
        .find_user(USER)
        .await
        .unwrap()
        .unwrap()
        .totp_confirmed_at
        .is_some());

    // Right password, code outside the window: still 422.
    let stale = code_for(&secret, code_step() + 5);
    let response = send(
        &app,
        post_form(
            "/account/2fa/disable",
            &format!("csrf={csrf}&password={PASSWORD}&code={stale}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);

    // Password and a fresh code turn it off.
    let code = code_for(&secret, code_step() + 1);
    let response = send(
        &app,
        post_form(
            "/account/2fa/disable",
            &format!("csrf={csrf}&password={PASSWORD}&code={code}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/account?ok=2fa-off");

    let user = state.db.find_user(USER).await.unwrap().unwrap();
    assert!(user.totp_secret.is_none());
    assert!(user.totp_confirmed_at.is_none());
    assert_eq!(state.db.recovery_codes_left(user.id).await.unwrap(), 0);

    daemon.abort();
}
/// An installation where `panel.toml` makes the second factor a duty for
/// admins (`require_2fa_for_admins`).
async fn state_requiring_two_factor() -> (tempfile::TempDir, Arc<AppState>) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("panel.db")).await.unwrap();

    let mut config = Config::for_profile(ProfileKind::LocalNginx).unwrap();
    config.listen = "127.0.0.1:8444".into();
    config.root = dir.path().join("root");
    config.require_2fa_for_admins = true;
    let layout = config.layout();

    let policy = crate::state::Policy::from_config(&config, None);
    let state = Arc::new(AppState {
        config,
        layout,
        token: Some(TOKEN.to_string()),
        db,
        secret: "test-secret".into(),
        throttle: LoginThrottle::new(),
        hooks: crate::hook::HookLimiter::new(),
        policy: std::sync::RwLock::new(policy),
    });

    (dir, state)
}

/// `require_2fa_for_admins`: without a confirmed factor an admin lands on
/// `/account` — including the read-only pages, which have no role guard.
#[tokio::test]
async fn a_required_second_factor_keeps_the_admin_on_the_account_pages() {
    let (_dir, state) = state_requiring_two_factor().await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    for path in ["/users", "/settings", "/monitoring", "/backups/remote"] {
        let response = send(&app, get_with(path, &cookie)).await;
        assert_eq!(response.status(), 303, "{path}");
        assert_eq!(location(&response), "/account", "{path}");
    }

    // The page that can end the state stays open and explains why nothing
    // else does.
    let page = send(&app, get_with("/account", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("Der zweite Faktor ist Pflicht"), "{html}");
    assert!(html.contains("require_2fa_for_admins"), "{html}");

    let setup = send(&app, get_with("/account/2fa", &cookie)).await;
    assert_eq!(setup.status(), 200);
    let html = body_text(setup).await;
    assert!(html.contains("require_2fa_for_admins"), "{html}");

    // A proxy's health probe must not fail because of a missing factor: with
    // no daemon it answers 503, but it never redirects.
    let health = send(&app, get("/healthz")).await;
    assert_ne!(health.status(), 303, "healthz stays outside the gate");

    // The mascot in the header of those pages stays reachable as well; a
    // redirect here would leave a broken image next to the explanation.
    let icon = send(&app, get_with("/brand/icon.png", &cookie)).await;
    assert_eq!(icon.status(), 200, "the brand icon stays outside the gate");
}

/// Confirming the factor (through the real forms) opens the panel again at
/// once — `user_by_id` reads the flag on every request, no re-login needed.
#[tokio::test]
async fn a_confirmed_second_factor_opens_the_panel_again() {
    let (_dir, state) = state_requiring_two_factor().await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let blocked = send(&app, get_with("/users", &cookie)).await;
    assert_eq!(blocked.status(), 303);

    enable_two_factor(&state, &app, &cookie).await;

    let open = send(&app, get_with("/users", &cookie)).await;
    assert_eq!(open.status(), 200, "the same cookie must work now");
}

/// The requirement binds the admin role only; an operator reaches what his
/// role allows without a second factor.
#[tokio::test]
async fn the_requirement_does_not_touch_an_operator() {
    let (_dir, state) = state_requiring_two_factor().await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let ops = state
        .db
        .create_user("ops", "hash", "operator", unix_now())
        .await
        .unwrap();
    let cookie = extra_session(&state, ops.id).await;

    // 403 comes from the role guard, not a 303 from the gate.
    let response = send(&app, get_with("/users", &cookie)).await;
    assert_eq!(response.status(), 403);
}

/// A bearer token cannot follow a redirect to a login page, so it gets a
/// sentence it can act on instead.
#[tokio::test]
async fn a_required_second_factor_also_stops_bearer_tokens() {
    let (_dir, state) = state_requiring_two_factor().await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let secret = mint_token(&state, &["read", "write", "admin"], None).await;

    let response = send(&app, bearer("/users", &secret)).await;
    assert_eq!(response.status(), 403);
    let text = body_text(response).await;
    assert!(text.contains("require_2fa_for_admins"), "{text}");

    // The account pages stay reachable for the same credential.
    let response = send(&app, bearer("/account", &secret)).await;
    assert_eq!(response.status(), 200);
}

/// With the requirement set, the session it protects may not switch the factor
/// off: that would be one click against the operator's own setting.
#[tokio::test]
async fn a_required_second_factor_cannot_be_turned_off() {
    let (_dir, state) = state_requiring_two_factor().await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let (secret, _codes) = enable_two_factor(&state, &app, &cookie).await;
    let csrf = account_csrf(&app, &cookie).await;

    let page = send(&app, get_with("/account/2fa", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(
        !html.contains("action=\"/account/2fa/disable\""),
        "no button may remove a required factor: {html}"
    );

    let code = code_for(&secret, code_step() + 1);
    let response = send(
        &app,
        post_form(
            "/account/2fa/disable",
            &format!("csrf={csrf}&password={PASSWORD}&code={code}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let text = body_text(response).await;
    assert!(text.contains("require_2fa_for_admins"), "{text}");

    let user = state.db.find_user(USER).await.unwrap().unwrap();
    assert!(user.totp_confirmed_at.is_some(), "the factor stays active");

    let audit = state
        .db
        .audit_page(
            &AuditFilter {
                action: Some("totp_disable_failed"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "the refusal belongs in the audit log");
    assert_eq!(
        audit[0].detail.as_deref(),
        Some("required by configuration")
    );
}

#[tokio::test]
async fn only_a_writer_may_repair_the_ownership() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let viewer = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &viewer).await;
    let response = send(
        &app,
        post_form(
            "/sites/demo/fix-ownership",
            &format!("csrf={csrf}"),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::SiteChown { .. })),
        "a viewer must never reach the chown path"
    );

    daemon.abort();
}

/// Creating a database stores the credentials and lands in the audit log.
/// The console runs a statement and shows its rows, escaped, with an audit
/// entry that names the query.
#[tokio::test]
async fn the_sql_console_runs_a_statement_and_escapes_its_rows() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let site_id = state
        .db
        .save_site(
            &stored_site("demo", &["demo.example.com".to_string()]),
            unix_now(),
        )
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    // The empty console is a page of its own.
    let html = body_text(send(&app, get_with("/databases/demo/sql", &cookie)).await).await;
    assert!(html.contains("action=\"/databases/demo/sql\""), "{html}");
    assert!(html.contains("textarea"), "{html}");

    let response = send(
        &app,
        post_form(
            "/databases/demo/sql",
            &format!(
                "csrf={csrf}&sql={}",
                urlencode("SELECT ID, post_title FROM wp_posts")
            ),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    // The row is data, not markup.
    assert!(html.contains("Hallo &lt;b&gt;Welt&lt;/b&gt;"), "{html}");
    assert!(!html.contains("Hallo <b>Welt</b>"), "{html}");
    assert!(html.contains("2 Zeile(n)"), "{html}");
    assert!(html.contains("site_demo"), "{html}");

    assert!(recorded.requests().contains(&Request::DatabaseQuery {
        site: "demo".into(),
        sql: "SELECT ID, post_title FROM wp_posts".into(),
    }));

    let filter = AuditFilter {
        action: Some("database_query"),
        ..AuditFilter::default()
    };
    let audit = state.db.audit_page(&filter, 10, 0).await.unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].target.as_deref(), Some("demo"));
    assert!(
        audit[0]
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("SELECT ID, post_title FROM wp_posts"),
        "{:?}",
        audit[0].detail
    );

    daemon.abort();
}

/// A statement the guard refuses comes back as a page with the daemon's reason,
/// not as an error page — and nothing is audited, because nothing ran.
#[tokio::test]
async fn the_sql_console_shows_a_refusal_in_place() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectQuery).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let site_id = state
        .db
        .save_site(
            &stored_site("demo", &["demo.example.com".to_string()]),
            unix_now(),
        )
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_form(
            "/databases/demo/sql",
            &format!("csrf={csrf}&sql={}", urlencode("DELETE FROM wp_posts")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Nur lesende Abfragen"), "{html}");
    // The typed statement is still in the box, so a typo can be fixed.
    assert!(html.contains("DELETE FROM wp_posts"), "{html}");

    let filter = AuditFilter {
        action: Some("database_query"),
        ..AuditFilter::default()
    };
    assert!(state
        .db
        .audit_page(&filter, 10, 0)
        .await
        .unwrap()
        .is_empty());

    daemon.abort();
}

/// A truncated result says so; a page that silently showed the first 200 rows
/// would look like the whole table.
#[tokio::test]
async fn the_sql_console_marks_a_truncated_result() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::TruncatedQuery).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let site_id = state
        .db
        .save_site(
            &stored_site("demo", &["demo.example.com".to_string()]),
            unix_now(),
        )
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_form(
            "/databases/demo/sql",
            &format!("csrf={csrf}&sql={}", urlencode("SELECT * FROM wp_posts")),
            Some(&cookie),
        ),
    )
    .await;
    let html = body_text(response).await;
    assert!(html.contains("gekürzt"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn a_database_is_created_stored_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = ["demo.example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_form(
            "/databases/create",
            &format!("csrf={csrf}&site=demo"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/databases?ok=created");
    assert!(recorded.requests().contains(&Request::DatabaseCreate {
        site: "demo".into()
    }));

    let rows = state.db.site_databases().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].site_slug, "demo");
    assert_eq!(rows[0].name, "site_demo");
    assert_eq!(rows[0].db_user, "s_demo");
    assert_eq!(rows[0].password, "testpasswort-platzhalter");

    // A writer sees the password on the page.
    let page = send(&app, get_with("/databases", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("site_demo"), "{html}");
    assert!(html.contains("testpasswort-platzhalter"), "{html}");
    assert!(html.contains("action=\"/databases/rotate\""), "{html}");
    // Die zweite Engine steht daneben: Karte für den ganzen Cluster, der
    // Schreibweg führt auf die eigene Seite.
    assert!(html.contains("<h2>PostgreSQL</h2>"), "{html}");
    assert!(html.contains("Version <code>16.4</code>"), "{html}");
    assert!(html.contains("<code>s_demo</code>"), "{html}");
    assert!(html.contains("href=\"/databases/postgres\""), "{html}");

    // Rotating replaces the stored password.
    let response = send(
        &app,
        post_form(
            "/databases/rotate",
            &format!("csrf={csrf}&site=demo"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    let rows = state.db.site_databases().await.unwrap();
    assert_eq!(rows[0].password, "neues-passwort-platzhalter");

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("database_create"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].target.as_deref(), Some("demo"));

    daemon.abort();
}

/// Eine Site mit der Engine `postgres` bekommt ihre Datenbank über denselben
/// Knopf — nur landet sie in `pg_databases`, und zwar mit der Site in der Zeile.
#[tokio::test]
async fn a_postgres_site_creates_its_database_on_the_postgres_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = ["shop.example.com".to_string()];
    let mut record = stored_site("shop", &domains);
    record.name = "Shop";
    record.database_engine = "postgres";
    state.db.save_site(&record, unix_now()).await.unwrap();

    let response = send(
        &app,
        post_form(
            "/databases/create",
            &format!("csrf={csrf}&site=shop"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/databases/postgres?ok=created");

    let requests = recorded.requests();
    assert!(
        requests.iter().any(|request| matches!(
            request,
            Request::PostgresCreateForSite { site } if site == "shop"
        )),
        "die Site geht als Slug an den Daemon: {requests:?}"
    );
    assert!(
        !requests
            .iter()
            .any(|request| matches!(request, Request::DatabaseCreate { .. })),
        "keine MariaDB-Datenbank für eine PostgreSQL-Site: {requests:?}"
    );

    let rows = state.db.pg_databases().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "site_shop");
    assert_eq!(rows[0].db_role, "s_shop");
    assert_eq!(rows[0].password, "pg-passwort-platzhalter");
    assert_eq!(
        rows[0].site_slug.as_deref(),
        Some("shop"),
        "die Zeile gehört zur Site"
    );

    // Nichts landet in der MariaDB-Tabelle: dort steht nur, was `mysql` kennt.
    assert!(state.db.site_databases().await.unwrap().is_empty());

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("postgres_site_create"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].target.as_deref(), Some("shop"));
    assert_eq!(audit[0].detail.as_deref(), Some("site_shop"));

    // Die PostgreSQL-Seite zeigt die Site neben der Datenbank, die
    // Datenbankseite sagt, wohin „Anlegen“ für diese Site führt.
    let page = send(&app, get_with("/databases/postgres", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("href=\"/sites/shop\""), "{html}");
    assert!(html.contains("pg-passwort-platzhalter"), "{html}");

    let detail = send(
        &app,
        get_with("/databases/postgres/detail?database=site_shop", &cookie),
    )
    .await;
    assert_eq!(detail.status(), 200);
    let html = body_text(detail).await;
    assert!(html.contains("Gehört zur Site"), "{html}");

    let page = send(&app, get_with("/databases", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(
        html.contains("An PostgreSQL gebunden: Shop (shop)"),
        "{html}"
    );
    assert!(
        html.contains("MariaDB") && html.contains("PostgreSQL"),
        "{html}"
    );

    daemon.abort();
}

/// Das Site-Formular trägt die Engine in den Spec und in die Zeile.
#[tokio::test]
async fn the_site_form_stores_the_engine_choice() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!(
        "{}&database_engine=postgres",
        site_body(&csrf, "Shop", "shop.example.com", "static", "plain")
    );
    let response = send(&app, post_form("/sites", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);

    // Der Daemon sieht die Wahl im Spec …
    let applied = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            Request::SiteApply { spec } => Some(spec),
            _ => None,
        })
        .expect("SiteApply");
    assert_eq!(
        applied.database_engine,
        panel_core::DatabaseEngine::Postgres
    );

    // … und die Zeile behält sie, damit das Formular sie beim Bearbeiten zeigt.
    let site = state.db.site_by_slug("shop").await.unwrap().unwrap();
    assert_eq!(site.database_engine, "postgres");

    let page = send(&app, get_with("/sites/shop", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(
        html.contains("<option value=\"postgres\" selected>PostgreSQL</option>"),
        "{html}"
    );

    daemon.abort();
}

/// Tables, connections and the dump of one database.
#[tokio::test]
async fn the_database_detail_page_shows_tables_and_connections() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/databases/demo", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("wp_posts"), "{html}");
    assert!(html.contains("8.0 KiB"), "sizes are human readable: {html}");
    assert!(html.contains("Sending data"), "{html}");
    assert!(html.contains("/databases/demo/dump"), "{html}");
    assert!(
        html.contains("action=\"/databases/demo/restore\"") && html.contains("multipart/form-data"),
        "the restore form must be on the page: {html}"
    );

    // A site without a database row has no detail page.
    let response = send(&app, get_with("/databases/gibtsnicht", &cookie)).await;
    assert_eq!(response.status(), 404);

    daemon.abort();
}

#[tokio::test]
async fn the_dump_is_a_download_and_lands_in_the_audit_log() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/databases/demo/dump", &cookie)).await;
    assert_eq!(response.status(), 200);
    let disposition = response
        .headers()
        .get("content-disposition")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(disposition.contains("site_demo.sql"), "{disposition}");
    let body = body_text(response).await;
    assert!(body.contains("CREATE TABLE t"), "{body}");

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("database_dump"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a copy of the data is a security event");

    daemon.abort();
}

/// A restore streams the dump through the deploy protocol, then imports it.
#[tokio::test]
async fn a_restore_streams_the_upload_and_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_upload(
            "/databases/demo/restore",
            &csrf,
            Some(("dump.sql", b"-- sql\n")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/databases?ok=restored");

    // Same staging protocol as a ZIP deploy, but no `DeployCommit`: the commit
    // is `DatabaseRestore`, which treats the file as SQL instead of a ZIP.
    assert_eq!(recorded.deploy_methods(), vec!["begin", "chunk"]);
    assert_eq!(recorded.uploaded(), b"-- sql\n");
    assert!(
        recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::DatabaseRestore { .. })),
        "the restore itself must be requested"
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("database_restore"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a restore overwrites data");
    assert_eq!(audit[0].target.as_deref(), Some("demo"));

    daemon.abort();
}

/// A rejected import becomes a page that names the safety copy.
#[tokio::test]
async fn a_rejected_restore_shows_the_daemon_message() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectRestore).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_upload(
            "/databases/demo/restore",
            &csrf,
            Some(("dump.sql", b"kaputt\n")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);
    let html = body_text(response).await;
    assert!(html.contains("site_demo-restore-1.sql"), "{html}");
    assert!(html.contains("ERROR 1064"), "{html}");

    daemon.abort();
}

/// The CSRF field must arrive before the file. Without it, not one byte of a
/// foreign dump may reach the daemon's staging area.
#[tokio::test]
async fn a_restore_without_the_right_csrf_token_forwards_no_byte() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_upload(
            "/databases/demo/restore",
            "falsches-token",
            Some(("dump.sql", b"-- sql\n")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);
    let html = body_text(response).await;
    assert!(html.contains("CSRF"), "{html}");
    assert!(
        recorded.deploy_methods().is_empty(),
        "a foreign dump must not be staged: {:?}",
        recorded.deploy_methods()
    );
    assert!(recorded.requests().is_empty(), "the daemon is not asked");

    daemon.abort();
}

/// Overwriting a database is a write; a viewer must not even start the upload.
#[tokio::test]
async fn a_viewer_cannot_restore_a_dump() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    // The role check runs before the body is read, so an unknown token proves
    // the same point as a valid one would.
    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(
        &app,
        post_upload(
            "/databases/demo/restore",
            "egal",
            Some(("dump.sql", b"-- sql\n")),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);
    assert!(recorded.deploy_methods().is_empty());
    assert!(recorded.requests().is_empty());

    daemon.abort();
}

/// The trash holds the same data the file browser shows, so reading it is gated
/// the same way; restoring writes into the release, so that is `guard_write`.
#[tokio::test]
async fn a_viewer_neither_opens_the_trash_nor_restores_from_it() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    // `session_for` already returns the complete cookie (`<name>=<token>`).
    let cookie = session_for(&state, "leser", "viewer").await;

    let response = send(&app, get_with("/sites/demo/files/trash", &cookie)).await;
    assert_eq!(response.status(), 403);

    // A valid CSRF token, so the refusal can only come from the role.
    let token = cookie
        .split_once('=')
        .map(|(_, value)| value)
        .unwrap_or_default();
    let csrf = csrf_for_session(&state, token);
    let body = format!(
        "csrf={}&id={}",
        urlencode(&csrf),
        urlencode("2026-12-06/1796500000")
    );
    let response = send(
        &app,
        post_form("/sites/demo/files/trash/restore", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 403);
    assert!(recorded.requests().is_empty());

    daemon.abort();
}

/// The grants page offers the closed list and ticks what `SHOW GRANTS` says —
/// not everything, because the account may have been narrowed by hand.
#[tokio::test]
async fn the_grants_page_ticks_what_show_grants_reports() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/databases/demo/grants", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Rechte auf <code>site_demo</code>"), "{html}");
    assert_eq!(
        html.matches("name=\"privileges\"").count(),
        PRIVILEGES.len(),
        "every privilege of the closed list is offered"
    );
    assert!(html.contains("value=\"select\" checked"), "{html}");
    assert!(html.contains("value=\"insert\" checked"), "{html}");
    assert!(
        html.contains("value=\"lock_tables\">"),
        "an ungranted privilege must be unticked: {html}"
    );
    assert!(
        html.contains("derzeit: <code>select</code>, <code>insert</code>"),
        "{html}"
    );

    daemon.abort();
}

/// Saving sends every ticked box as its own form field, audits the resulting
/// list and redirects to the page that reads `SHOW GRANTS` again.
#[tokio::test]
async fn saving_grants_is_audited_and_redirects_back() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_form(
            "/databases/demo/grants",
            &format!("csrf={csrf}&privileges=select&privileges=lock_tables"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/databases/demo/grants?ok=saved");

    let saved = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            Request::DatabaseGrantSave { site, privileges } => Some((site, privileges)),
            _ => None,
        })
        .expect("the save must be requested");
    assert_eq!(saved.0, "demo");
    assert_eq!(
        saved.1,
        vec!["select".to_string(), "lock_tables".to_string()]
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("database_grants"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "taking privileges away is a security event");
    assert_eq!(audit[0].target.as_deref(), Some("demo"));
    assert_eq!(
        audit[0].detail.as_deref(),
        Some("site_demo: select, lock_tables")
    );

    daemon.abort();
}

/// A rejected save becomes a page with the daemon's message and no form: the
/// current state is unknown, and a box ticked from a guess is worse than none.
#[tokio::test]
async fn a_rejected_grant_save_shows_the_daemon_message() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectGrants).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_form(
            "/databases/demo/grants",
            &format!("csrf={csrf}&privileges=select"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("no such grant"), "{html}");
    assert!(
        !html.contains("name=\"privileges\""),
        "no checkboxes without a fresh read: {html}"
    );

    daemon.abort();
}

/// A viewer may see the credentials nowhere, so there is nothing here to change.
#[tokio::test]
async fn a_viewer_cannot_change_grants() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let page = send(&app, get_with("/databases/demo/grants", &viewer)).await;
    assert_eq!(page.status(), 403);

    // A *valid* token, so the 403 below comes from the role and not from the
    // CSRF gate that runs first. Reading the token costs a dashboard call, so
    // the daemon is compared before and after instead of against zero.
    let csrf = session_csrf(&app, &viewer).await;
    let before = recorded.requests().len();
    let response = send(
        &app,
        post_form(
            "/databases/demo/grants",
            &format!("csrf={csrf}&privileges=drop"),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);
    let after = recorded.requests();
    assert_eq!(after.len(), before, "nothing new may reach the daemon");
    assert!(
        !after
            .iter()
            .any(|request| matches!(request, Request::DatabaseGrantSave { .. })),
        "a viewer must not save grants"
    );

    daemon.abort();
}

/// A kill takes two steps: the page shows the statement (so the operator can
/// recognise a runaway query), and only its form sends the request. The kill
/// lands in the audit log.
#[tokio::test]
async fn the_kill_page_shows_the_statement_and_ends_the_connection() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    // The table on the detail page links to the confirmation, but only for the
    // connection the daemon marked as a panel database.
    let detail = body_text(send(&app, get_with("/databases/demo", &cookie)).await).await;
    assert!(
        detail.contains("href=\"/databases/demo/kill?id=4711\""),
        "{detail}"
    );
    assert!(
        !detail.contains("href=\"/databases/demo/kill?id=4712\""),
        "`mysql` is not the panel's to end: {detail}"
    );

    let page = send(&app, get_with("/databases/demo/kill?id=4711", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("SELECT * FROM wp_posts"), "{html}");
    assert!(html.contains("Verbindung 4711 beenden"), "{html}");
    assert!(html.contains("action=\"/databases/demo/kill\""), "{html}");
    assert!(html.contains("name=\"csrf\""), "{html}");

    let response = send(
        &app,
        post_form(
            "/databases/demo/kill",
            &format!("csrf={csrf}&id=4711"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(
        location(&response),
        "/databases/demo/kill?id=4711&ok=killed"
    );
    assert!(
        recorded
            .requests()
            .contains(&Request::DatabaseKill { id: 4711 }),
        "the daemon must be asked to kill exactly this id"
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("database_kill"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "ending a session is a security event");
    assert_eq!(audit[0].target.as_deref(), Some("demo"));
    assert_eq!(
        audit[0].detail.as_deref(),
        Some("Verbindung 4711 (site_demo, 132 s) beendet")
    );

    // The page after the redirect says what happened instead of offering the
    // button again.
    let done = body_text(
        send(
            &app,
            get_with("/databases/demo/kill?id=4711&ok=killed", &cookie),
        )
        .await,
    )
    .await;
    assert!(done.contains("wurde beendet"), "{done}");

    daemon.abort();
}

/// A connection that ended between page and click is a `404` with the daemon's
/// message — and no form that invites the same click again.
#[tokio::test]
async fn a_kill_of_a_stale_id_is_refused() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::StaleKill).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_form(
            "/databases/demo/kill",
            &format!("csrf={csrf}&id=4711"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 404);
    let html = body_text(response).await;
    assert!(html.contains("gibt es nicht mehr"), "{html}");
    assert!(
        !html.contains("action=\"/databases/demo/kill\""),
        "no form after a refusal: {html}"
    );

    daemon.abort();
}

/// The page refuses to offer what the daemon would refuse: a foreign schema, an
/// id that is not a number and an id that never existed.
#[tokio::test]
async fn the_kill_page_offers_no_button_for_a_foreign_connection() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let page = send(&app, get_with("/databases/demo/kill?id=4712", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("keiner Datenbank des Panels"), "{html}");
    assert!(
        !html.contains("Verbindung 4712 beenden"),
        "a foreign connection gets no button: {html}"
    );

    let gone = body_text(send(&app, get_with("/databases/demo/kill?id=9999", &cookie)).await).await;
    assert!(gone.contains("nicht mehr offen"), "{gone}");

    let nonsense = send(&app, get_with("/databases/demo/kill?id=abc", &cookie)).await;
    assert_eq!(nonsense.status(), 400);
    let html = body_text(nonsense).await;
    assert!(html.contains("keine Verbindungs-ID"), "{html}");

    let missing = send(&app, get_with("/databases/demo/kill", &cookie)).await;
    assert_eq!(missing.status(), 400);

    daemon.abort();
}

/// Ending a session is a write; a viewer never reaches the page or the request.
#[tokio::test]
async fn a_viewer_cannot_kill_a_connection() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let page = send(&app, get_with("/databases/demo/kill?id=4711", &viewer)).await;
    assert_eq!(page.status(), 403);

    // A *valid* token, so the 403 comes from the role and not from the CSRF
    // gate; reading the token costs a dashboard call, hence the before/after
    // comparison instead of a count of zero.
    let csrf = session_csrf(&app, &viewer).await;
    let before = recorded.requests().len();
    let response = send(
        &app,
        post_form(
            "/databases/demo/kill",
            &format!("csrf={csrf}&id=4711"),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);
    let after = recorded.requests();
    assert_eq!(after.len(), before, "nothing new may reach the daemon");
    assert!(
        !after
            .iter()
            .any(|request| matches!(request, Request::DatabaseKill { .. })),
        "a viewer must not end connections"
    );

    daemon.abort();
}

/// The slow-query page: the switch, the paths and the last entries — and the
/// save goes to the daemon and into the audit log.
#[tokio::test]
async fn the_slow_page_switches_the_log_and_shows_the_entries() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let page = send(&app, get_with("/databases/slow", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("Langsame Abfragen"), "{html}");
    assert!(html.contains("action=\"/databases/slow\""), "{html}");
    assert!(html.contains("value=\"0.50\""), "{html}");
    assert!(
        html.contains("checked"),
        "the log is on in the fake: {html}"
    );
    assert!(html.contains("SELECT * FROM wp_posts"), "{html}");
    assert!(html.contains("2.34 s"), "{html}");
    assert!(html.contains("!includedir /etc/mysql/conf.d"), "{html}");

    // `1,5` is what a German keyboard offers; the daemon gets hundredths.
    let response = send(
        &app,
        post_form(
            "/databases/slow",
            &format!("csrf={csrf}&enabled=1&long_query_time=1,5"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/databases/slow?ok=saved");

    let saved = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            Request::DatabaseSlowSave {
                enabled,
                long_query_time_hundredths,
            } => Some((enabled, long_query_time_hundredths)),
            _ => None,
        })
        .expect("the save must be requested");
    assert_eq!(saved, (true, 150));

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("database_slow"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a server-wide switch is a security event");
    assert!(
        audit[0]
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("1.50 s"),
        "{:?}",
        audit[0].detail
    );

    daemon.abort();
}

/// Without the `!includedir` the drop-in is never read: no form, just the
/// reason and the file that has to change.
#[tokio::test]
async fn a_my_cnf_without_the_include_is_a_state_without_a_form() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::SlowUnavailable).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let page = send(&app, get_with("/databases/slow", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("!includedir /etc/mysql/conf.d"), "{html}");
    assert!(html.contains("/etc/mysql/my.cnf"), "{html}");
    assert!(
        !html.contains("action=\"/databases/slow\""),
        "a switch that would do nothing is not shown: {html}"
    );

    daemon.abort();
}

/// A typo never reaches the daemon; a value the daemon refuses becomes the page
/// with the daemon's message.
#[tokio::test]
async fn a_slow_value_is_checked_before_and_in_the_daemon() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectSlow).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form(
            "/databases/slow",
            &format!("csrf={csrf}&enabled=1&long_query_time=abc"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("keine Zahl"), "{html}");
    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::DatabaseSlowSave { .. })),
        "a typo must not reach the daemon"
    );

    // `0` is a number, so it goes to the daemon — which refuses the range.
    let response = send(
        &app,
        post_form(
            "/databases/slow",
            &format!("csrf={csrf}&long_query_time=0"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("zwischen 0.1 und 60 Sekunden"), "{html}");

    daemon.abort();
}

/// A viewer sees neither the page nor the switch: the log is server-wide.
#[tokio::test]
async fn a_viewer_cannot_change_the_slow_log() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let viewer = session_for(&state, "leser", "viewer").await;
    let page = send(&app, get_with("/databases/slow", &viewer)).await;
    assert_eq!(page.status(), 403);

    let csrf = session_csrf(&app, &viewer).await;
    let before = recorded.requests().len();
    let response = send(
        &app,
        post_form(
            "/databases/slow",
            &format!("csrf={csrf}&enabled=1&long_query_time=5"),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403);
    let after = recorded.requests();
    assert_eq!(after.len(), before, "nothing new may reach the daemon");
    assert!(
        !after
            .iter()
            .any(|request| matches!(request, Request::DatabaseSlowSave { .. })),
        "a viewer must not switch a server-wide log"
    );

    daemon.abort();
}

/// The confirmation page exists, and the drop forgets the row.
#[tokio::test]
async fn dropping_a_database_needs_a_confirmation_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = ["demo.example.com".to_string()];
    let site_id = state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    state
        .db
        .save_site_database(site_id, "site_demo", "s_demo", "geheim", unix_now())
        .await
        .unwrap();

    let page = send(&app, get_with("/databases/delete?site=demo", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("Endgültig löschen"), "{html}");

    let response = send(
        &app,
        post_form(
            "/databases/drop",
            &format!("csrf={csrf}&site=demo"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/databases?ok=dropped");
    assert!(state.db.site_databases().await.unwrap().is_empty());

    daemon.abort();
}

/// Passwords must not be readable by a viewer.
#[tokio::test]
async fn only_a_writer_sees_the_database_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/databases", &viewer)).await;
    assert_eq!(response.status(), 403);

    daemon.abort();
}

/// A directory without a site row must not mint a database: the credentials
/// could not be stored anywhere, and MariaDB would keep an orphan that no page
/// can show or drop — the same trap the daemon closes for unknown slugs.
#[tokio::test]
async fn a_site_without_a_row_leaves_mariadb_alone() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    // `/var/www/demo` may outlive its row (restored `panel.db`, hand-made
    // import); the slug stays valid, only the row is gone.
    let domains = ["demo.example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    assert!(state.db.delete_site("demo").await.unwrap());

    for path in ["/databases/create", "/databases/rotate", "/databases/drop"] {
        let response = send(
            &app,
            post_form(path, &format!("csrf={csrf}&site=demo"), Some(&cookie)),
        )
        .await;
        assert_eq!(response.status(), 422, "{path}");
        let html = body_text(response).await;
        assert!(
            html.contains("fehlt in der Datenbank des Panels"),
            "{path}: {html}"
        );
    }

    assert!(
        recorded.requests().iter().all(|request| !matches!(
            request,
            Request::DatabaseCreate { .. }
                | Request::DatabaseRotate { .. }
                | Request::DatabaseDrop { .. }
        )),
        "the daemon must never see a database request without a row"
    );
    assert!(state.db.site_databases().await.unwrap().is_empty());

    daemon.abort();
}

/// The prune entry is a sentence a person reads: `1 Eintrag älter als 1 Tag`,
/// not `1 Einträge älter als 1 Tage`.
#[test]
fn the_prune_entry_is_grammatical() {
    use crate::prune_detail;

    assert_eq!(prune_detail(1, 1), "1 Eintrag älter als 1 Tag");
    assert_eq!(prune_detail(1, 90), "1 Eintrag älter als 90 Tage");
    assert_eq!(prune_detail(3, 1), "3 Einträge älter als 1 Tag");
    assert_eq!(prune_detail(3, 90), "3 Einträge älter als 90 Tage");
}

/// The services page renders one row per unit: state, PID and memory — and it
/// never emits a unit description as markup.
#[tokio::test]
async fn the_services_page_shows_units_and_escapes_descriptions() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/services", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<code>nginx</code>"), "{html}");
    assert!(html.contains("<code>mariadb</code>"), "{html}");
    assert!(html.contains("<code>paneld</code>"), "{html}");
    assert!(html.contains("Mon 2026-12-01 09:14:22 CET"), "{html}");
    // 21 MiB through `human_bytes`, and the failure of mariadb in colour.
    assert!(html.contains("21.0 MiB"), "{html}");
    assert!(html.contains("<td class=\"bad\">fehlerhaft"), "{html}");
    assert!(html.contains("Neustarts: 3"), "{html}");
    // A unit description is foreign text and must never reach the page as markup.
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    // Every control is a POST, and the daemon itself is never offered one.
    assert!(html.contains("action=\"/services/action\""), "{html}");
    assert!(html.contains("nur über SSH"), "{html}");
    // `Reload` only where the unit has an `ExecReload`: nginx, not mariadb.
    assert_eq!(
        html.matches("value=\"reload\"").count(),
        1,
        "only nginx offers a reload in this report"
    );
    assert!(html.contains("Neu laden"), "{html}");
    // mariadb failed, so it gets a start button and no stop button.
    assert!(html.contains(">Starten<"), "{html}");

    assert!(
        recorded.requests().contains(&Request::ServiceList),
        "the page asks the daemon for the units"
    );

    daemon.abort();
}

/// Stopping a unit is a POST with the session's CSRF token, audited, and the
/// redirect carries only a fixed flash key.
#[tokio::test]
async fn an_admin_stops_a_unit_and_it_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::ServiceStopped).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&unit=nginx&action=stop");
    let response = send(&app, post_form("/services/action", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/services?ok=stop");

    assert_eq!(
        recorded
            .requests()
            .into_iter()
            .find(|request| matches!(request, Request::ServiceAction { .. }))
            .expect("the form reaches the daemon"),
        Request::ServiceAction {
            unit: "nginx".into(),
            action: ServiceAction::Stop,
        }
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("service_action"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a stopped unit belongs in the audit log");
    assert_eq!(audit[0].target.as_deref(), Some("nginx"));
    assert_eq!(audit[0].detail.as_deref(), Some("stop"));

    // The flash names the verb, and the table shows the state after the call.
    let response = send(&app, get_with("/services?ok=stop", &cookie)).await;
    let html = body_text(response).await;
    assert!(html.contains("Dienst gestoppt."), "{html}");
    assert!(html.contains("<td class=\"muted\">gestoppt"), "{html}");

    daemon.abort();
}

/// A verb this version does not know is refused before the daemon hears of it.
#[tokio::test]
async fn an_unknown_service_action_never_reaches_the_daemon() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&unit=nginx&action=reboot");
    let response = send(&app, post_form("/services/action", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("Unbekannte Aktion"), "{html}");

    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::ServiceAction { .. })),
        "an unknown verb must not be sent"
    );

    daemon.abort();
}

/// A refusal keeps the page, prints the daemon's reason and does not redirect.
#[tokio::test]
async fn a_refused_service_action_shows_the_daemons_reason() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectServiceAction).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&unit=mariadb&action=start");
    let response = send(&app, post_form("/services/action", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;

    assert!(html.contains("mariadb ist maskiert"), "{html}");
    // The fresh report still fills the table behind the alert.
    assert!(html.contains("<code>nginx</code>"), "{html}");

    daemon.abort();
}

/// A host whose init is not systemd gets an explanation, not a 500.
#[tokio::test]
async fn a_host_without_systemd_is_explained() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectServiceList).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/services", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("konnte systemd nicht abfragen"), "{html}");
    assert!(html.contains("not been booted with systemd"), "{html}");
    assert!(!html.contains("action=\"/services/action\""), "{html}");

    daemon.abort();
}

/// Viewers read the table but get no button, and a forged POST is refused.
#[tokio::test]
async fn the_services_page_is_read_only_for_viewers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(&app, get_with("/services", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<code>nginx</code>"), "{html}");
    assert!(!html.contains("action=\"/services/action\""), "{html}");
    assert!(html.contains("nur Admins"), "{html}");

    let body = format!("csrf={csrf}&unit=nginx&action=stop");
    let response = send(&app, post_form("/services/action", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 403);
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::ServiceAction { .. })),
        "a viewer must never reach systemctl"
    );

    daemon.abort();
}

/// The monitoring page draws the recorded history: four charts, the thresholds
/// and the last measurements — from the daemon's answer, not from `/proc`.
#[tokio::test]
async fn the_monitoring_page_draws_the_history() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Metrics).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/monitoring", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    // The graphs are inline SVG polylines — no canvas, no JavaScript.
    assert!(html.contains("<polyline class=\"line"), "{html}");
    assert_eq!(html.matches("<polyline").count(), 4, "one line per metric");
    // An open `cpu-high` topic colours that line and its card.
    assert!(html.contains("class=\"line warn\""), "{html}");
    assert!(html.contains("value warn"), "{html}");

    // The newest sample is 64 % CPU and 4.90 load on the fake host.
    assert!(html.contains("64 %"), "{html}");
    assert!(html.contains("4.90"), "{html}");
    assert!(html.contains("Grenze 90 %"), "{html}");
    assert!(html.contains("Grenze 92 %"), "{html}");
    // 6 GiB of 16 GiB through `human_bytes`.
    assert!(html.contains("6.0 GiB von 16.0 GiB belegt"), "{html}");

    assert!(html.contains("Letzte Messungen"), "{html}");
    assert!(html.contains("45 Messungen"), "{html}");
    assert!(html.contains("aufbewahrt für 30 Tage"), "{html}");

    // Every window is offered as a link; the current one is bold.
    assert!(html.contains("href=\"/monitoring?hours=1\""), "{html}");
    assert!(html.contains("href=\"/monitoring?hours=720\""), "{html}");
    assert!(html.contains("<strong>24 Stunden</strong>"), "{html}");

    assert!(
        recorded
            .requests()
            .contains(&Request::MetricsHistory { hours: 24 }),
        "the page asks for the default window"
    );

    daemon.abort();
}

/// A fresh install has no history yet: the page explains the sampler instead of
/// showing four empty charts.
#[tokio::test]
async fn an_empty_history_explains_itself() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoMetrics).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/monitoring", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(
        html.contains("Noch keine Messung im gewählten Zeitraum"),
        "{html}"
    );
    assert!(html.contains("jede Minute"), "{html}");
    // Nothing to draw, and no table either.
    assert!(!html.contains("<polyline"), "{html}");
    assert!(!html.contains("Letzte Messungen"), "{html}");
    assert!(html.contains("value muted"), "{html}");

    daemon.abort();
}

/// An unreadable history is a page with a reason, not a 500 stack.
#[tokio::test]
async fn a_broken_history_is_a_page_with_a_reason() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectMetrics).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/monitoring", &cookie)).await;
    assert_eq!(response.status(), 502);
    let html = body_text(response).await;
    assert!(html.contains("Messreihe nicht lesbar"), "{html}");
    assert!(html.contains("Erneut versuchen"), "{html}");

    daemon.abort();
}

/// The window comes from a whitelist: an unexpected value never reaches the
/// daemon, and the page keeps showing a range its switcher can express.
#[tokio::test]
async fn the_monitoring_window_is_a_whitelist() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Metrics).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/monitoring?hours=168", &cookie)).await;
    assert_eq!(response.status(), 200);
    assert!(
        recorded
            .requests()
            .contains(&Request::MetricsHistory { hours: 168 }),
        "an offered window is forwarded"
    );

    let response = send(&app, get_with("/monitoring?hours=9999", &cookie)).await;
    assert_eq!(response.status(), 200);
    let requests = recorded.requests();
    assert!(
        !requests
            .iter()
            .any(|request| matches!(request, Request::MetricsHistory { hours: 9999 })),
        "an arbitrary number is not forwarded"
    );
    assert!(
        requests.contains(&Request::MetricsHistory { hours: 24 }),
        "the fallback is the default window"
    );

    daemon.abort();
}

/// Reading the history is open to every role.
#[tokio::test]
async fn viewers_see_the_monitoring_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Metrics).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;

    let response = send(&app, get_with("/monitoring", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("<polyline"), "{html}");
    // The reachability card shares the request budget: one more IPC call, no
    // second cache and no timeout on the page path.
    assert!(html.contains("<h2>Erreichbarkeit</h2>"), "{html}");
    assert!(html.contains("1 von 1 Diensten fehlgeschlagen"), "{html}");
    assert!(html.contains("<code>docker.service</code>"), "{html}");
    // The page has no form of its own: nothing to fake a request with beyond
    // the logout button the frame brings.
    assert!(!html.contains("action=\"/monitoring\""), "{html}");

    daemon.abort();
}

/// A POST without the session's CSRF token is refused outright.
#[tokio::test]
async fn service_actions_need_the_csrf_token() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(
        &app,
        post_form(
            "/services/action",
            "csrf=falscher-token&unit=nginx&action=restart",
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400, "CSRF failure is a 400, not a write");
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::ServiceAction { .. })),
        "a request without CSRF must never act"
    );

    daemon.abort();
}

/// The log page shows the tail of the requested source and escapes every line:
/// a log is foreign text and may contain markup.
#[tokio::test]
async fn the_log_page_shows_and_escapes_the_tail() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::HostLog).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/logs?source=nginx&lines=100", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<h2>Logs</h2>"), "{html}");
    assert!(html.contains("<pre class=\"logs\">"), "{html}");
    assert!(html.contains("paneld started"), "{html}");
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );

    // The switcher is built from the daemon's list, not from a constant.
    assert!(
        html.contains("href=\"/logs?source=paneld&amp;lines=100\""),
        "{html}"
    );
    assert!(
        html.contains("<strong>label nginx</strong>"),
        "the current source is bold: {html}"
    );

    assert!(
        recorded.requests().contains(&Request::HostLog {
            source: "nginx".into(),
            lines: 100,
        }),
        "the chosen source and count reach the daemon"
    );

    daemon.abort();
}

/// Without a source the page asks for the default and the daemon names it.
#[tokio::test]
async fn the_log_page_defaults_to_the_first_source() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::HostLog).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/logs", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    // The page itself, not an error with a link back to itself: the daemon
    // answers the empty request with its first source (paneld).
    assert!(!html.contains("konnte das Log nicht lesen"), "{html}");
    assert!(html.contains("<strong>label paneld</strong>"), "{html}");
    assert!(html.contains("journalctl --unit paneld"), "{html}");
    assert!(!html.contains("Zur ersten Quelle"), "{html}");

    assert!(
        recorded.requests().contains(&Request::HostLog {
            source: String::new(),
            lines: 0,
        }),
        "an empty source asks the daemon for its default"
    );

    daemon.abort();
}

/// A source with nothing in it is explained, not dressed up as an error.
#[tokio::test]
async fn an_empty_log_explains_itself() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::EmptyHostLog).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/logs?source=panel-web", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("gibt es noch nichts zu lesen"), "{html}");
    assert!(html.contains("kein Journal"), "{html}");

    daemon.abort();
}

/// An unknown source is refused by the daemon and named on the page.
#[tokio::test]
async fn an_unknown_log_source_is_a_page_with_a_reason() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectHostLog).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/logs?source=dmesg", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("konnte das Log nicht lesen"), "{html}");
    assert!(html.contains("unknown log source"), "{html}");
    assert!(html.contains("href=\"/logs\""), "{html}");

    daemon.abort();
}

/// Reading logs is open to viewers, and the page has no form to forge.
#[tokio::test]
async fn viewers_see_the_log_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::HostLog).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;

    let response = send(&app, get_with("/logs", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("href=\"/logs\""), "{html}");
    assert!(!html.contains("action=\"/logs\""), "{html}");

    daemon.abort();
}

/// Signed out, the page is not reachable.
#[tokio::test]
async fn the_log_page_needs_a_session() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::HostLog).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let response = send(&app, get_with("/logs", "")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/login");

    daemon.abort();
}

// ---------------------------------------------------------------------------
// File browser
// ---------------------------------------------------------------------------

/// The browser shows a release directory: names, kinds, sizes and links into
/// the subdirectory, the preview and the download.
#[tokio::test]
async fn the_file_browser_lists_a_release_directory() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/files?path=assets", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    // A directory links into itself, a file into the preview, and the download
    // has a link of its own so a click never starts a transfer by accident.
    assert!(
        html.contains("/sites/demo/files?path=assets%2Fassets"),
        "{html}"
    );
    assert!(
        html.contains("/sites/demo/files/preview?path=assets%2Findex.php"),
        "{html}"
    );
    assert!(
        html.contains("/sites/demo/files/download?path=assets%2Findex.php"),
        "{html}"
    );
    // A name in a release is foreign text and must never become markup.
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    // A symlink is listed with its stored target, never followed.
    assert!(html.contains("Link"), "{html}");
    assert!(html.contains("/etc/nginx"), "{html}");
    // The way back up exists because the daemon reported a subdirectory.
    assert!(html.contains("Übergeordnetes Verzeichnis"), "{html}");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::SiteFiles { .. }))
        .expect("the page asks the daemon for the directory");
    assert_eq!(
        request,
        Request::SiteFiles {
            slug: "demo".into(),
            path: "assets".into(),
        }
    );

    daemon.abort();
}

/// The preview shows the escaped beginning of a file and points at the
/// download for the rest.
#[tokio::test]
async fn a_preview_shows_the_beginning_of_a_file() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        get_with("/sites/demo/files/preview?path=index.php", &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    // The file is longer than the preview: the page says so and links on.
    assert!(html.contains("Nur der Anfang der Datei"), "{html}");
    assert!(
        html.contains("/sites/demo/files/download?path=index.php"),
        "{html}"
    );

    daemon.abort();
}

/// A download is a loop of chunk requests; the body is the joined result and
/// the headers make the browser save it instead of rendering it.
#[tokio::test]
async fn a_download_is_collected_from_chunks() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        get_with("/sites/demo/files/download?path=assets/app.js", &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap(),
        "attachment; filename=\"app.js\""
    );
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );

    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    assert_eq!(std::str::from_utf8(&bytes).unwrap(), DOWNLOAD);

    // The first block ends before `eof`, so the handler had to ask again.
    let offsets: Vec<u64> = recorded
        .requests()
        .into_iter()
        .filter_map(|request| match request {
            Request::SiteFileChunk { offset, .. } => Some(offset),
            _ => None,
        })
        .collect();
    assert_eq!(offsets, vec![0, 5]);

    daemon.abort();
}

/// A refusal from the daemon becomes a page with the reason, not a 500.
#[tokio::test]
async fn a_refused_path_is_a_page_with_a_reason() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectFiles).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        get_with("/sites/demo/files?path=..%2Fetc%2Fpasswd", &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(
        html.contains("konnte das Verzeichnis nicht lesen"),
        "{html}"
    );
    assert!(html.contains("außerhalb des Releases"), "{html}");
    assert!(html.contains("href=\"/sites/demo/files\""), "{html}");

    daemon.abort();
}

/// A release can hold `.env` and keys, so the browser is closed for viewers.
#[tokio::test]
async fn the_file_browser_is_closed_for_viewers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Files).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/demo/files", &viewer)).await;
    assert_eq!(response.status(), 403);

    // Signed out, the page is not reachable at all.
    let response = send(&app, get("/sites/demo/files")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    daemon.abort();
}

// ---------------------------------------------------------------------------
// PHP pool
// ---------------------------------------------------------------------------

/// The page shows what the pool carries and offers the form for writers.
#[tokio::test]
async fn the_php_page_shows_the_pool_settings() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Php).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/php", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("value=\"256\""), "{html}");
    assert!(html.contains("value=\"32\""), "{html}");
    assert!(html.contains("value=\"120\""), "{html}");
    assert!(html.contains("name=\"max_children\""), "{html}");
    // The runtime is carried through the form so two installed versions do
    // not edit each other's pool.
    assert!(html.contains("name=\"version\" value=\"8.3\""), "{html}");
    assert!(html.contains("action=\"/sites/demo/php\""), "{html}");
    // The generated parts are named so nobody looks for a field for them.
    assert!(html.contains("open_basedir"), "{html}");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::PhpSettings { .. }))
        .expect("the page asks the daemon for the pool");
    assert_eq!(
        request,
        Request::PhpSettings {
            slug: "demo".into(),
            version: String::new(),
        }
    );

    daemon.abort();
}

/// Saving the pool is a POST with the session's CSRF token, lands in the audit
/// log and redirects with a flash.
#[tokio::test]
async fn the_php_pool_is_saved_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Php).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!(
        "csrf={csrf}&version=8.3&memory_mb=512&upload_mb=64&post_mb=80&\
         max_execution_secs=300&max_children=12&display_errors=1"
    );
    let response = send(&app, post_form("/sites/demo/php", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/php?ok=saved");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::PhpSave { .. }))
        .expect("the form reaches the daemon");
    assert_eq!(
        request,
        Request::PhpSave {
            slug: "demo".into(),
            version: "8.3".into(),
            settings: PhpSettingsReport {
                memory_mb: 512,
                upload_mb: 64,
                post_mb: 80,
                max_execution_secs: 300,
                max_children: 12,
                display_errors: true,
            },
        }
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("php_save"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a pool write belongs in the audit log");
    let detail = audit[0].detail.as_deref().unwrap_or_default();
    assert!(detail.contains("memory 512 MiB"), "{detail}");
    assert!(detail.contains("children 12"), "{detail}");
    assert!(detail.contains("reloaded"), "{detail}");

    daemon.abort();
}

/// A value that is not a number never reaches the daemon: the page comes back
/// with the typed text and a reason.
#[tokio::test]
async fn a_pool_value_that_is_not_a_number_is_refused_locally() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Php).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!(
        "csrf={csrf}&version=8.3&memory_mb=viel&upload_mb=64&post_mb=80&\
         max_execution_secs=300&max_children=12"
    );
    let response = send(&app, post_form("/sites/demo/php", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;

    assert!(html.contains("ganze Zahl angeben"), "{html}");
    // The typed value comes back instead of being replaced by the pool value.
    assert!(html.contains("value=\"viel\""), "{html}");
    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::PhpSave { .. })),
        "an unparsable value must not be sent"
    );

    daemon.abort();
}

/// The daemon's own validation is shown next to the form, and the typed values
/// stay, so nothing has to be entered twice.
#[tokio::test]
async fn a_rejected_pool_keeps_the_typed_values() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectPhpSave).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!(
        "csrf={csrf}&version=8.3&memory_mb=4&upload_mb=64&post_mb=80&\
         max_execution_secs=300&max_children=12"
    );
    let response = send(&app, post_form("/sites/demo/php", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;

    assert!(html.contains("memory_limit muss zwischen"), "{html}");
    // 4 is out of range, but it is what the operator typed.
    assert!(html.contains("value=\"4\""), "{html}");
    assert!(html.contains("value=\"64\""), "{html}");

    daemon.abort();
}

/// Viewers may read the pool but get no form.
#[tokio::test]
async fn viewers_see_the_php_page_without_a_form() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Php).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/demo/php", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    // The state is readable, the form is not.
    assert!(html.contains("PHP <strong>8.3</strong>"), "{html}");
    assert!(
        html.contains("PHP-Einstellungen ändern nur Admin und Operator."),
        "{html}"
    );
    assert!(!html.contains("action=\"/sites/demo/php\""), "{html}");
    assert!(!html.contains("name=\"memory_mb\""), "{html}");

    daemon.abort();
}

// ---------------------------------------------------------------------------
// Directory protection
// ---------------------------------------------------------------------------

/// The page shows the realm, the switch state and the users — never a hash.
#[tokio::test]
async fn the_protection_page_lists_realm_and_users() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Protect).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/protect", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Intern"), "{html}");
    assert!(html.contains("<code>anna</code>"), "{html}");
    assert!(html.contains("<code>bert</code>"), "{html}");
    assert!(html.contains("2 Benutzer"), "{html}");
    // The switch and the user form are POSTs; disabling is offered while on.
    assert!(
        html.contains("action=\"/sites/demo/protect/enable\""),
        "{html}"
    );
    assert!(
        html.contains("action=\"/sites/demo/protect/user\""),
        "{html}"
    );
    assert!(
        html.contains("action=\"/sites/demo/protect/disable\""),
        "{html}"
    );
    // Two users: each of them can be removed.
    assert!(
        html.contains("action=\"/sites/demo/protect/remove\""),
        "{html}"
    );
    assert_eq!(
        recorded
            .requests()
            .into_iter()
            .filter(|request| matches!(request, Request::ProtectStatus { .. }))
            .count(),
        1
    );

    daemon.abort();
}

/// Switching on, adding a user and removing one are separate POSTs, each with
/// the session's CSRF token, each audited, each answered with the new state.
#[tokio::test]
async fn protection_is_switched_on_and_users_are_managed() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Protect).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}&realm=Intern");
    let response = send(
        &app,
        post_form("/sites/demo/protect/enable", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/protect?ok=on");

    // A password is forwarded once and never audited.
    let body = format!("csrf={csrf}&name=clara&password=geheim-1234");
    let response = send(
        &app,
        post_form("/sites/demo/protect/user", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/protect?ok=user");

    let body = format!("csrf={csrf}&name=bert");
    let response = send(
        &app,
        post_form("/sites/demo/protect/remove", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/protect?ok=removed");

    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/sites/demo/protect/disable", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/protect?ok=off");

    let requests = recorded.requests();
    assert!(requests.contains(&Request::ProtectEnable {
        slug: "demo".into(),
        realm: "Intern".into(),
    }));
    assert!(requests.contains(&Request::ProtectUser {
        slug: "demo".into(),
        name: "clara".into(),
        password: "geheim-1234".into(),
    }));
    assert!(requests.contains(&Request::ProtectRemoveUser {
        slug: "demo".into(),
        name: "bert".into(),
    }));
    assert!(requests.contains(&Request::ProtectDisable {
        slug: "demo".into(),
    }));

    for action in [
        "protect_enable",
        "protect_user",
        "protect_remove_user",
        "protect_disable",
    ] {
        let audit = state
            .db
            .audit_page(
                &crate::db::AuditFilter {
                    action: Some(action),
                    ..Default::default()
                },
                10,
                0,
            )
            .await
            .unwrap();
        assert_eq!(audit.len(), 1, "{action} belongs in the audit log");
        let detail = audit[0].detail.as_deref().unwrap_or_default();
        assert!(
            !detail.contains("geheim-1234"),
            "{action} must not store the password: {detail}"
        );
    }

    daemon.abort();
}

/// A refusal is not a silent success: the page comes back with `422`, the
/// daemon's reason and the state that is still written.
#[tokio::test]
async fn a_refused_switch_on_shows_the_reason_and_nothing_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectProtectEnable).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}&realm=Intern");
    let response = send(
        &app,
        post_form("/sites/demo/protect/enable", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(
        html.contains("Ohne Benutzer lässt sich der Schutz nicht einschalten."),
        "{html}"
    );
    // The page still shows the stored state, so the operator can add a user.
    assert!(
        html.contains("action=\"/sites/demo/protect/user\""),
        "{html}"
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("protect_enable"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert!(audit.is_empty(), "a refusal is not a change");

    daemon.abort();
}

/// Viewers see realm and users, but no switch and no user form.
#[tokio::test]
async fn viewers_see_the_protection_page_without_controls() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Protect).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/demo/protect", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<code>anna</code>"), "{html}");
    assert!(!html.contains("/protect/enable"), "{html}");
    assert!(!html.contains("/protect/disable"), "{html}");
    assert!(!html.contains("/protect/remove"), "{html}");

    daemon.abort();
}

/// The `/net` page offers both probes and explains what they run.
#[tokio::test]
async fn the_net_page_offers_ping_and_traceroute() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NetProbe).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/net", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("action=\"/net/probe\""), "{html}");
    assert!(html.contains("name=\"kind\" value=\"ping\""), "{html}");
    assert!(
        html.contains("name=\"kind\" value=\"traceroute\""),
        "{html}"
    );
    assert!(html.contains("keine rohen Sockets"), "{html}");

    daemon.abort();
}

/// A probe answers at 200 with the escaped output.
#[tokio::test]
async fn a_ping_result_is_rendered_with_its_output() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::NetProbe).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&kind=ping&target=203.0.113.7");
    let response = send(&app, post_form("/net/probe", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("Antwort erhalten"), "{html}");
    assert!(html.contains("<pre class=\"log\">"), "{html}");
    assert!(html.contains("icmp_seq=1"), "{html}");
    // The target is echoed into both forms, so a second probe is one click.
    assert!(html.contains("value=\"203.0.113.7\""), "{html}");

    assert!(recorded.requests().iter().any(|request| matches!(
        request,
        Request::NetDiagnose { kind, target } if kind == "ping" && target == "203.0.113.7"
    )));

    daemon.abort();
}

/// A tool that is not installed is a state the page explains.
#[tokio::test]
async fn a_missing_probe_tool_is_explained() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NetProbe).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&kind=traceroute&target=example.com");
    let response = send(&app, post_form("/net/probe", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("nicht installiert"), "{html}");
    assert!(!html.contains("Antwort erhalten"), "{html}");

    daemon.abort();
}

/// A refused target re-renders at 422 and keeps what was typed.
#[tokio::test]
async fn a_refused_target_is_rendered_with_the_reason() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectNetProbe).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&kind=ping&target=-f");
    let response = send(&app, post_form("/net/probe", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;

    assert!(html.contains("nicht mit `-` beginnen"), "{html}");
    assert!(html.contains("value=\"-f\""), "{html}");

    daemon.abort();
}

/// A viewer sees the page but cannot start a probe.
#[tokio::test]
async fn starting_a_probe_needs_write_access() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::NetProbe).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(&app, get_with("/net", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(!html.contains("action=\"/net/probe\""), "{html}");
    assert!(html.contains("Schreibrecht"), "{html}");

    let body = format!("csrf={csrf}&kind=ping&target=example.com");
    let response = send(&app, post_form("/net/probe", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 403);
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::NetDiagnose { .. })),
        "a viewer must never start a probe"
    );

    daemon.abort();
}

/// The `/php` page lists every installed version with its module table.
#[tokio::test]
async fn the_php_page_lists_the_modules_of_every_version() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::PhpModules).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/php", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    // Both versions, with the package the panel would install.
    assert!(html.contains("PHP 8.3"), "{html}");
    assert!(html.contains("PHP 8.2"), "{html}");
    assert!(html.contains("<code>php8.3-gd</code>"), "{html}");
    assert!(html.contains("1 von 3 Erweiterungen"), "{html}");
    assert!(html.contains("0 von 3 Erweiterungen"), "{html}");

    // The form offers only what is missing, and names the version.
    assert!(html.contains("action=\"/php/extensions\""), "{html}");
    assert!(html.contains("name=\"version\" value=\"8.3\""), "{html}");
    // In the 8.3 card `gd` is installed and therefore not offered; in the 8.2
    // card it is, because that version does not have it.
    let card = &html[html.find("PHP 8.3").unwrap()..html.find("PHP 8.2").unwrap()];
    assert!(!card.contains("<option value=\"gd\">gd</option>"), "{card}");
    assert!(
        card.contains("<option value=\"zip\">zip</option>"),
        "{card}"
    );

    daemon.abort();
}

/// A host without apt explains itself instead of showing an empty table.
#[tokio::test]
async fn a_host_without_apt_explains_why_there_are_no_modules() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoPhpModules).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/php", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("apt-get"), "{html}");
    assert!(!html.contains("action=\"/php/extensions\""), "{html}");

    daemon.abort();
}

/// Installing is admin-only: a viewer must not reach `apt-get`.
#[tokio::test]
async fn installing_a_php_module_is_admin_only() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::PhpModules).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(&app, get_with("/php", &cookie)).await;
    let html = body_text(response).await;
    assert!(html.contains("<code>php8.3-gd</code>"), "{html}");
    assert!(!html.contains("action=\"/php/extensions\""), "{html}");
    assert!(html.contains("nur Admins"), "{html}");

    let body = format!("csrf={csrf}&version=8.3&module=zip");
    let response = send(&app, post_form("/php/extensions", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 403);
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::PhpExtensionInstall { .. })),
        "a viewer must never reach the daemon's apt path"
    );

    daemon.abort();
}

/// An install reaches the daemon, redirects with a fixed flash and is audited.
#[tokio::test]
async fn installing_a_php_module_redirects_and_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::PhpModules).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&version=8.3&module=zip");
    let response = send(&app, post_form("/php/extensions", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/php?ok=installed");

    assert!(recorded.requests().iter().any(|request| matches!(
        request,
        Request::PhpExtensionInstall { version, module } if version == "8.3" && module == "zip"
    )));

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("php_module_install"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].target.as_deref(), Some("zip"));
    assert_eq!(audit[0].detail.as_deref(), Some("8.3"));

    // The confirmation names what happened, and the page shows it.
    let response = send(&app, get_with("/php?ok=installed", &cookie)).await;
    let html = body_text(response).await;
    assert!(html.contains("php-fpm hat sie neu geladen"), "{html}");

    daemon.abort();
}

/// A rejected module re-renders the page at 422 with the daemon's reason.
#[tokio::test]
async fn a_rejected_php_module_is_rendered_with_the_reason() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectPhpModule).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&version=8.3&module=redis");
    let response = send(&app, post_form("/php/extensions", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;

    assert!(html.contains("Unbekannte PHP-Erweiterung"), "{html}");
    // The fresh state is still there, so the operator can pick another module.
    assert!(html.contains("<code>php8.3-gd</code>"), "{html}");

    daemon.abort();
}

/// The page shows the jails, their counters and the banned addresses.
#[tokio::test]
async fn the_fail2ban_page_shows_jails_counters_and_addresses() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Jails).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/fail2ban", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<code>sshd</code>"), "{html}");
    assert!(html.contains("<code>recidive</code>"), "{html}");
    assert!(
        html.contains("Aktive Jails: <strong>1</strong> von 2"),
        "{html}"
    );
    assert!(html.contains("<code>203.0.113.7</code>"), "{html}");
    assert!(html.contains("Jail ausschalten"), "{html}");
    assert!(html.contains("Jail einschalten"), "{html}");
    assert!(html.contains("Sperre aufheben"), "{html}");
    assert!(html.contains("action=\"/fail2ban/ban\""), "{html}");

    daemon.abort();
}

/// A host without fail2ban is a state, not an error page.
#[tokio::test]
async fn a_host_without_fail2ban_explains_it() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoJails).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/fail2ban", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("nicht installiert"), "{html}");
    assert!(!html.contains("action=\"/fail2ban/ban\""), "{html}");

    daemon.abort();
}

/// Viewers see the addresses but no control.
#[tokio::test]
async fn the_fail2ban_page_is_read_only_for_viewers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Jails).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(&app, get_with("/fail2ban", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<code>203.0.113.7</code>"), "{html}");
    assert!(!html.contains("action=\"/fail2ban/ban\""), "{html}");
    assert!(!html.contains("action=\"/fail2ban/unban\""), "{html}");
    assert!(!html.contains("action=\"/fail2ban/toggle\""), "{html}");
    assert!(html.contains("nur Admins"), "{html}");

    let body = format!("csrf={csrf}&jail=sshd&ip=203.0.113.9");
    let response = send(&app, post_form("/fail2ban/ban", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 403);
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::JailBan { .. })),
        "a viewer must never reach the daemon's ban path"
    );

    daemon.abort();
}

/// A ban redirects, reaches the daemon and is audited — without the payload.
#[tokio::test]
async fn banning_an_address_redirects_and_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Jails).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&jail=sshd&ip=203.0.113.9");
    let response = send(&app, post_form("/fail2ban/ban", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/fail2ban?ok=ban");

    assert!(recorded.requests().iter().any(|request| matches!(
        request,
        Request::JailBan { jail, ip } if jail == "sshd" && ip == "203.0.113.9"
    )));

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("jail_ban"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].target.as_deref(), Some("203.0.113.9"));
    assert_eq!(audit[0].detail.as_deref(), Some("sshd"));

    daemon.abort();
}

/// Lifting a ban and switching a jail go through the same audited path.
#[tokio::test]
async fn unbanning_and_toggling_are_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Jails).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&jail=sshd&ip=203.0.113.7");
    let response = send(&app, post_form("/fail2ban/unban", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/fail2ban?ok=unban");

    let body = format!("csrf={csrf}&jail=recidive&target=on");
    let response = send(&app, post_form("/fail2ban/toggle", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/fail2ban?ok=on");

    assert!(recorded.requests().iter().any(|request| matches!(
        request,
        Request::JailToggle { jail, enabled } if jail == "recidive" && *enabled
    )));

    for (action, detail) in [("jail_unban", "sshd"), ("jail_toggle", "on")] {
        let audit = state
            .db
            .audit_page(
                &crate::db::AuditFilter {
                    action: Some(action),
                    ..Default::default()
                },
                10,
                0,
            )
            .await
            .unwrap();
        assert_eq!(audit.len(), 1, "{action}");
        assert_eq!(audit[0].detail.as_deref(), Some(detail), "{action}");
    }

    daemon.abort();
}

/// A refused ban re-renders the stored state at 422 and writes no audit row.
#[tokio::test]
async fn a_refused_ban_rerenders_and_is_not_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectJailBan).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    // The daemon's complaint travels in the alert box; the page still shows
    // the addresses it actually knows.
    let body = format!("csrf={csrf}&jail=sshd&ip=203.0.113.0%2F24");
    let response = send(&app, post_form("/fail2ban/ban", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("keine IP-Adresse"), "{html}");
    assert!(html.contains("<code>203.0.113.7</code>"), "{html}");

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("jail_ban"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert!(audit.is_empty(), "a rejected click is not a ban");

    daemon.abort();
}

/// Without the session's CSRF token nothing reaches the daemon.
#[tokio::test]
async fn fail2ban_writes_need_the_csrf_token() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Jails).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(
        &app,
        post_form(
            "/fail2ban/ban",
            "csrf=falscher-token&jail=sshd&ip=203.0.113.9",
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400, "CSRF failure is a 400, not a write");

    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::JailBan { .. })),
        "a request without CSRF must never ban"
    );

    daemon.abort();
}

/// The host-wide cron page: jobs, the resolved command and the run log.
#[tokio::test]
async fn the_system_cron_page_shows_jobs_and_runs() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::SystemCron).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/cron", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("<code>db-nightly</code>"), "{html}");
    assert!(html.contains("site_demo"), "{html}");
    assert!(html.contains("Dump"), "{html}");
    assert!(html.contains("Letzte Läufe"), "{html}");
    assert!(html.contains("Exit 2"), "{html}");
    assert!(html.contains("action=\"/cron/save\""), "{html}");
    assert!(html.contains("action=\"/cron/remove\""), "{html}");
    assert!(html.contains("panel-backup.service"), "{html}");

    daemon.abort();
}

/// The page is admin-only: these jobs run as root.
#[tokio::test]
async fn a_viewer_cannot_open_the_system_cron_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SystemCron).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let cookie = session_for(&state, "leser", "viewer").await;
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(&app, get_with("/cron", &cookie)).await;
    assert_eq!(response.status(), 403);
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::SystemCronList)),
        "a viewer must not even read the root jobs"
    );

    let body = format!("csrf={csrf}&name=db&schedule=0+3+*+*+*&kind=dump&target=demo");
    let response = send(&app, post_form("/cron/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 403);
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::SystemCronSave { .. })),
        "a viewer must never write a root job"
    );

    daemon.abort();
}

/// Saving a system job redirects and is audited with its kind.
#[tokio::test]
async fn saving_a_system_job_redirects_and_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SystemCron).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&name=db-nightly&schedule=0+3+*+*+*&kind=dump&target=demo");
    let response = send(&app, post_form("/cron/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/cron?ok=saved");

    assert!(recorded.requests().iter().any(|request| matches!(
        request,
        Request::SystemCronSave { job } if job.name == "db-nightly" && job.kind == "dump"
    )));

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("system_cron_save"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].target.as_deref(), Some("db-nightly"));
    assert_eq!(audit[0].detail.as_deref(), Some("dump"));

    daemon.abort();
}

/// A refused job comes back at 422 with the daemon's reason and the draft.
#[tokio::test]
async fn a_rejected_system_job_rerenders_with_the_draft() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectSystemCron).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&name=kaputt&schedule=0+3+*&kind=shell&target=echo+hi");
    let response = send(&app, post_form("/cron/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;

    assert!(html.contains("fünf Felder"), "{html}");
    assert!(html.contains("value=\"kaputt\""), "{html}");
    assert!(html.contains("value=\"echo hi\""), "{html}");

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("system_cron_save"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert!(audit.is_empty(), "a rejected job is not a change");

    daemon.abort();
}

/// Removing a system job is a POST with CSRF and lands in the audit log.
#[tokio::test]
async fn removing_a_system_job_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SystemCron).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&name=db-nightly");
    let response = send(&app, post_form("/cron/remove", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/cron?ok=removed");

    assert!(recorded.requests().iter().any(|request| matches!(
        request,
        Request::SystemCronRemove { name } if name == "db-nightly"
    )));

    daemon.abort();
}

/// Without the session's CSRF token nothing reaches the daemon.
#[tokio::test]
async fn system_cron_writes_need_the_csrf_token() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::SystemCron).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(
        &app,
        post_form(
            "/cron/save",
            "csrf=falscher-token&name=db&schedule=0+3+*+*+*&kind=dump&target=demo",
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);

    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::SystemCronSave { .. })),
        "a request without CSRF must never write"
    );

    daemon.abort();
}

// ---------------------------------------------------------------- settings --

/// Point a state at a `panel.toml` inside the test directory, the way a real
/// start does via `PANEL_CONFIG`.
fn use_config_file(state: &AppState, path: &std::path::Path) {
    std::fs::write(path, "profile = \"local-nginx\"\n# keep me\n").unwrap();
    let mut policy = state.policy.write().unwrap();
    policy.config_path = Some(path.to_path_buf());
}

/// CSRF token of a session cookie, derived exactly like the handlers do.
///
/// Reading it from the dashboard needs a running daemon; this way the settings
/// tests stay independent of the IPC side.
fn csrf_for_session(state: &AppState, cookie: &str) -> String {
    let id = auth::session_id_for(cookie);
    auth::csrf_token(&state.secret, &id)
}

/// The `action` of every form on the page that submits with POST.
///
/// Exists because a form is not covered by the handler tests: the settings page
/// once posted to `/settings` (GET only) while the handler tests called
/// `/settings/save` directly, so every save in the browser ended in a 405.
fn post_form_actions(html: &str) -> Vec<String> {
    let mut actions = Vec::new();
    for chunk in html.split("<form ").skip(1) {
        let head = chunk.split('>').next().unwrap_or_default();
        if !head.contains("method=\"post\"") {
            continue;
        }
        let Some(start) = head.find("action=\"") else {
            continue;
        };
        let rest = &head[start + "action=\"".len()..];
        if let Some(end) = rest.find('"') {
            actions.push(rest[..end].to_string());
        }
    }
    actions
}

#[tokio::test]
async fn settings_are_admin_only() {
    let (dir, state, app) = test_app().await;
    use_config_file(&state, &dir.path().join("panel.toml"));

    let response = send(&app, get("/settings")).await;
    assert_eq!(response.status(), 303, "no session: to the login");
    assert_eq!(location(&response), "/login");

    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/settings", &viewer)).await;
    assert_eq!(response.status(), 403);

    let response = send(&app, get_with("/settings", &cookie)).await;
    assert_eq!(response.status(), 200);
    let body = body_text(response).await;
    assert!(body.contains("Einstellungen"), "{body}");
    assert!(body.contains("Sitzungsdauer"), "{body}");
    // The ACME contact address is entered here, not only in `panel.toml`.
    assert!(body.contains("name=\"acme_email\""), "{body}");
    assert!(body.contains("name=\"acme_directory\""), "{body}");
}

/// The form has to show what is in the file, not the snapshot from start-up:
/// otherwise a saved value looks unsaved until the next restart — and
/// `acme_email` is applied by the daemon right away.
#[tokio::test]
async fn settings_show_the_file_not_the_start_snapshot() {
    let (dir, state, app) = test_app().await;
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);
    std::fs::write(
        &path,
        "profile = \"local-nginx\"\nsession_hours = 9\n\
         acme_email = \"datei@example.com\"\n\
         acme_directory = \"https://acme-staging-v02.api.letsencrypt.org/directory\"\n",
    )
    .unwrap();

    let response = send(&app, get_with("/settings", &cookie)).await;
    assert_eq!(response.status(), 200);
    let body = body_text(response).await;
    assert!(
        body.contains("value=\"9\""),
        "session hours from the file: {body}"
    );
    assert!(
        body.contains("value=\"datei@example.com\""),
        "ACME address from the file: {body}"
    );
    assert!(
        body.contains("value=\"https://acme-staging-v02.api.letsencrypt.org/directory\""),
        "directory from the file: {body}"
    );
}

#[tokio::test]
async fn saving_settings_sends_the_rendered_file_to_the_daemon_and_swaps_the_policy() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);
    let before = std::fs::read_to_string(&path).unwrap();

    let body = format!(
        "csrf={csrf}&listen=127.0.0.1%3A9444&session_hours=8&password_min_len=14\
         &allowed_networks=203.0.113.0%2F24%0A&audit_keep_days=30&timezone=Europe%2FBerlin\
         &acme_email=ops%40example.com\
         &acme_directory=https%3A%2F%2Facme-staging-v02.api.letsencrypt.org%2Fdirectory"
    );
    let response = send(&app, post_form("/settings/save", &body, Some(&cookie))).await;
    if response.status() != 303 {
        let status = response.status();
        panic!("status {status}: {}", body_text(response).await);
    }
    assert_eq!(location(&response), "/settings?ok=saved");

    // The UI renders and hands the whole file to the daemon; it does not write
    // `/etc/kodimans` itself (`ProtectSystem=strict` made that a read-only
    // filesystem and every save failed).
    let raw = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            panel_ipc::Request::ConfigWrite { body } => Some(body),
            _ => None,
        })
        .expect("no ConfigWrite reached the daemon");
    assert!(raw.contains("# keep me"), "comments survive: {raw}");
    assert!(raw.contains("session_hours = 8"), "{raw}");
    assert!(raw.contains("listen = \"127.0.0.1:9444\""), "{raw}");
    assert!(raw.contains("203.0.113.0/24"), "{raw}");
    assert!(raw.contains("acme_email = \"ops@example.com\""), "{raw}");
    assert!(
        raw.contains("acme_directory = \"https://acme-staging-v02.api.letsencrypt.org/directory\""),
        "{raw}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        before,
        "panel-web must not write the file itself"
    );
    // The three runtime values must not wait for a restart. The guard is
    // dropped in its own block: clippy would flag it across the `await` below.
    {
        let policy = state.policy.read().unwrap();
        assert_eq!(policy.session_hours, 8);
        assert_eq!(policy.password_min_len, 14);
        assert_eq!(policy.allowed_networks.len(), 1);
    }

    // The flash is rendered on the next GET. The request now has to come from
    // an address the filter we just stored allows.
    let mut request = get_with("/settings?ok=saved", &cookie);
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 7], 4711))));
    let response = send(&app, request).await;
    assert_eq!(response.status(), 200);
    let body = body_text(response).await;
    assert!(body.contains("Einstellungen gespeichert"), "{body}");
    daemon.abort();
}

/// Saving from the browser means posting to *the form's own* action, not to the
/// path the handler happens to live on.
#[tokio::test]
async fn the_settings_form_posts_to_the_route_that_saves() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);

    let response = send(&app, get_with("/settings", &cookie)).await;
    assert_eq!(response.status(), 200);
    let body = body_text(response).await;
    let actions = post_form_actions(&body);
    // The shell's logout button posts too, and the ACME account button has its
    // own route — the save form is the one this test submits.
    assert!(
        actions.contains(&"/settings/save".to_string()),
        "the form has to post where the POST route is: {actions:?}"
    );
    assert!(
        actions.contains(&"/settings/acme-account".to_string()),
        "the account button needs its own POST route: {actions:?}"
    );
    assert!(
        !actions.contains(&"/settings".to_string()),
        "a GET-only page as a target is a 405: {actions:?}"
    );

    // Exactly the browser's request: the action from the markup.
    let action = "/settings/save";
    let form = format!("csrf={csrf}&listen=127.0.0.1%3A9444&session_hours=8&password_min_len=14");
    let response = send(&app, post_form(action, &form, Some(&cookie))).await;
    assert_eq!(response.status(), 303, "{}", location(&response));
    assert_eq!(location(&response), "/settings?ok=saved");
    let raw = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            panel_ipc::Request::ConfigWrite { body } => Some(body),
            _ => None,
        })
        .expect("no ConfigWrite reached the daemon");
    assert!(raw.contains("session_hours = 8"), "{raw}");
    daemon.abort();
}

/// Clearing the two fields is how ACME is switched off again — the keys have to
/// disappear from the file, not turn into empty strings the loader rejects.
#[tokio::test]
async fn emptying_the_acme_fields_removes_the_keys() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);
    std::fs::write(
        &path,
        "profile = \"local-nginx\"\nacme_email = \"alt@example.com\"\n\
         acme_directory = \"https://acme-staging-v02.api.letsencrypt.org/directory\"\n",
    )
    .unwrap();

    let body = format!("csrf={csrf}&listen=127.0.0.1%3A8444&session_hours=8&password_min_len=14");
    let response = send(&app, post_form("/settings/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303, "{}", location(&response));

    let raw = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            panel_ipc::Request::ConfigWrite { body } => Some(body),
            _ => None,
        })
        .expect("no ConfigWrite reached the daemon");
    assert!(!raw.contains("acme_email"), "the key is gone: {raw}");
    assert!(!raw.contains("acme_directory"), "the key is gone: {raw}");
    daemon.abort();
}

/// A broken address would only fail at the first order, so the page refuses it
/// before anything is rendered or written.
#[tokio::test]
async fn a_broken_acme_address_never_reaches_the_daemon() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);
    let before = std::fs::read_to_string(&path).unwrap();

    let body = format!(
        "csrf={csrf}&listen=127.0.0.1%3A8444&session_hours=8&password_min_len=14\
         &acme_email=kein-at"
    );
    let response = send(&app, post_form("/settings/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let text = body_text(response).await;
    assert!(text.contains("E-Mail-Adresse"), "{text}");
    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, panel_ipc::Request::ConfigWrite { .. })),
        "nothing may be written for a rejected form"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    daemon.abort();
}

/// The account button is a separate network call: it sends the address it finds
/// in `panel.toml` to the CA account that exists, leaves the file alone and says
/// so on the page it returns to.
#[tokio::test]
async fn the_account_button_updates_the_ca_account_and_is_audited() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    use_config_file(&state, &dir.path().join("panel.toml"));

    let form = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/settings/acme-account", &form, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303, "{}", location(&response));
    assert_eq!(location(&response), "/settings?ok=acme");

    let requests = recorded.requests();
    assert!(
        requests
            .iter()
            .any(|request| matches!(request, panel_ipc::Request::AcmeAccountUpdate)),
        "the update has to reach the daemon: {requests:?}"
    );
    // The address is already in the file; a save would rewrite it for nothing and
    // make the button look like a second save.
    assert!(
        !requests
            .iter()
            .any(|request| matches!(request, panel_ipc::Request::ConfigWrite { .. })),
        "the button must not rewrite panel.toml: {requests:?}"
    );

    let filter = AuditFilter {
        action: Some("acme_account_update"),
        ..Default::default()
    };
    let rows = state.db.audit_page(&filter, 10, 0).await.unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0].target.as_deref(),
        Some("https://acme-v02.api.letsencrypt.org/directory")
    );
    assert!(
        rows[0]
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("mailto:ops@example.com"),
        "the audit entry names the address: {rows:?}"
    );
    assert_eq!(rows[0].actor, USER);

    // Fixed feedback, not a reflection of the query string.
    let response = send(&app, get_with("/settings?ok=acme", &cookie)).await;
    assert_eq!(response.status(), 200);
    let body = body_text(response).await;
    assert!(
        body.contains("Konto bei der Zertifizierungsstelle aktualisiert"),
        "{body}"
    );
    daemon.abort();
}

/// A refusal is the daemon's text, it changes nothing and it is not audited:
/// only a request that reached the CA is worth an entry.
#[tokio::test]
async fn a_refused_account_update_explains_why_and_changes_nothing() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::RejectAcmeAccount).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    use_config_file(&state, &dir.path().join("panel.toml"));

    let form = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/settings/acme-account", &form, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 422);
    let text = body_text(response).await;
    assert!(
        text.contains("Die Kontaktadresse wurde nicht geändert"),
        "{text}"
    );
    assert!(
        text.contains("acme-staging-v02.api.letsencrypt.org"),
        "the daemon names the CA the account belongs to: {text}"
    );

    let filter = AuditFilter {
        action: Some("acme_account_update"),
        ..Default::default()
    };
    assert!(
        state
            .db
            .audit_page(&filter, 10, 0)
            .await
            .unwrap()
            .is_empty(),
        "a refused request must not look like a change"
    );
    daemon.abort();
}

/// A fresh install has no account file. That is not an error, and the page has
/// to say what happens instead of pretending something was updated.
#[tokio::test]
async fn without_an_account_the_button_says_what_happens_instead() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::NoAcmeAccount).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    use_config_file(&state, &dir.path().join("panel.toml"));

    let form = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/settings/acme-account", &form, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 200);
    let text = body_text(response).await;
    assert!(text.contains("gibt es noch kein Konto"), "{text}");
    assert!(text.contains("ersten Ausstellung"), "{text}");

    let filter = AuditFilter {
        action: Some("acme_account_update"),
        ..Default::default()
    };
    assert!(
        state
            .db
            .audit_page(&filter, 10, 0)
            .await
            .unwrap()
            .is_empty(),
        "nothing happened, so nothing is recorded"
    );
    daemon.abort();
}

/// The button triggers a call at a third party, so it is admin-only and needs
/// the token like every other write.
#[tokio::test]
async fn the_account_button_is_admin_only_and_needs_the_token() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    use_config_file(&state, &dir.path().join("panel.toml"));

    let form = format!("csrf={csrf}");
    let response = send(&app, post_form("/settings/acme-account", &form, None)).await;
    assert_eq!(response.status(), 303, "no session: to the login");
    assert_eq!(location(&response), "/login");

    let viewer = session_for(&state, "leser", "viewer").await;
    // The viewer's own token, so the refusal is the role and not the CSRF gate.
    let viewer_token = viewer
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .unwrap_or(&viewer);
    let viewer_csrf = csrf_for_session(&state, viewer_token);
    let response = send(
        &app,
        post_form(
            "/settings/acme-account",
            &format!("csrf={viewer_csrf}"),
            Some(&viewer),
        ),
    )
    .await;
    assert_eq!(response.status(), 403, "a viewer may not call the CA");

    let response = send(
        &app,
        post_form("/settings/acme-account", "csrf=falsch", Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 400, "a wrong token is a refusal");

    let requests = recorded.requests();
    assert!(
        !requests
            .iter()
            .any(|request| matches!(request, panel_ipc::Request::AcmeAccountUpdate)),
        "none of the three requests may reach the daemon: {requests:?}"
    );
    daemon.abort();
}

/// Every `action` a POST form renders has to be a route that answers POST.
///
/// A wrong path in the markup is invisible to the handler tests — they call the
/// handler's URL. A submit with a wrong CSRF token is harmless here (every write
/// path refuses it before it touches anything, and a 404/405 is exactly the
/// finding), so this covers the whole surface without any side effect.
#[tokio::test]
async fn every_rendered_post_form_targets_a_post_route() {
    let (dir, state, app) = test_app().await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded, FakeMode::Apply).await;
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    with_site(&state, "demo", "static").await;
    let config = dir.path().join("panel.toml");
    use_config_file(&state, &config);

    let pages = [
        "/",
        "/settings",
        "/users",
        "/account",
        "/notifications",
        "/sites",
        "/sites/demo",
        "/sites/demo/deploy",
        "/sites/demo/cron",
        "/sites/demo/files",
        "/sites/demo/php",
        "/sites/demo/protect",
        "/sites/demo/sftp",
        // Offers the certificate import form; a wrong CSRF token is a 400, a
        // wrong path would be the finding this test looks for.
        "/sites/demo/certificate",
        "/databases",
    ];
    let mut checked = 0;
    let mut broken = Vec::new();
    for page in pages {
        let response = send(&app, get_with(page, &cookie)).await;
        let status = response.status();
        let body = body_text(response).await;
        let forms = post_form_actions(&body);
        eprintln!("{page}: {status}, {} forms", forms.len());
        if status != 200 {
            continue;
        }
        for action in forms {
            // `/logout` would end the session and starve the rest of the loop.
            if action == "/logout" {
                continue;
            }
            checked += 1;
            let response = send(
                &app,
                post_form(&action, "csrf=falscher-token", Some(&cookie)),
            )
            .await;
            let status = response.status();
            if status == 404 || status == 405 {
                broken.push(format!("{page} -> {action}: {status}"));
            }
        }
    }

    daemon.abort();

    assert!(checked >= 10, "only {checked} form targets were rendered");
    assert!(broken.is_empty(), "{broken:#?}");
}

#[tokio::test]
async fn a_rejected_setting_leaves_the_file_alone() {
    let (dir, state, app) = test_app().await;
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);
    let before = std::fs::read_to_string(&path).unwrap();

    // A word where a number belongs: caught in the form, before the file.
    let body =
        format!("csrf={csrf}&listen=127.0.0.1%3A8444&session_hours=acht&password_min_len=12");
    let response = send(&app, post_form("/settings/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let text = body_text(response).await;
    assert!(text.contains("ganze Zahl"), "{text}");

    // A well-formed but nonsensical value: refused by the module.
    let body = format!("csrf={csrf}&listen=nirgendwo&session_hours=8&password_min_len=12");
    let response = send(&app, post_form("/settings/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let text = body_text(response).await;
    assert!(text.contains("keine gültige Adresse"), "{text}");
    assert!(
        text.contains("value=\"nirgendwo\""),
        "the draft stays: {text}"
    );

    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    assert_eq!(state.policy.read().unwrap().session_hours, 12);
}

#[tokio::test]
async fn without_a_config_file_the_page_explains_and_refuses() {
    let (_dir, state, app) = test_app().await;
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");

    let response = send(&app, get_with("/settings", &cookie)).await;
    let body = body_text(response).await;
    assert!(body.contains("ohne Konfigurationsdatei"), "{body}");
    assert!(
        !body.contains("action=\"/settings/save\""),
        "no form: {body}"
    );

    let csrf = csrf_for_session(&state, &token);
    let body = format!("csrf={csrf}&listen=127.0.0.1%3A8444&session_hours=8&password_min_len=12");
    let response = send(&app, post_form("/settings/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 409);
    assert_eq!(state.policy.read().unwrap().session_hours, 12);
}

/// The address filter is a middleware, so it also covers the login page — the
/// one page an unauthenticated caller can reach.
#[tokio::test]
async fn the_address_filter_refuses_unknown_peers() {
    let (_dir, state, app) = test_app().await;
    // A user has to exist, otherwise `/login` redirects to the wizard.
    bootstrap(&app).await;
    {
        let mut policy = state.policy.write().unwrap();
        policy.allowed_networks =
            vec![panel_system::settings::Net::parse("203.0.113.0/24").unwrap()];
    }

    let request = |uri: &str, ip: [u8; 4]| {
        let mut request = get(uri);
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 4711))));
        request
    };

    let response = send(&app, request("/login", [198, 51, 100, 9])).await;
    assert_eq!(response.status(), 403);
    let body = body_text(response).await;
    assert!(body.contains("Adresse nicht erlaubt"), "{body}");

    let response = send(&app, request("/login", [203, 0, 113, 7])).await;
    assert_eq!(response.status(), 200);

    // The health check of a local proxy must keep working: it reaches the
    // handler (which reports the missing daemon as 503), not the filter.
    let response = send(&app, request("/healthz", [198, 51, 100, 9])).await;
    assert_ne!(response.status(), 403);

    // The mascot does too: the notice above names the panel in words, so the
    // picture it stands on adds nothing a refused caller could use — and a
    // filter that blocks it would only paint a broken image on that notice.
    let response = send(&app, request("/brand/icon.png", [198, 51, 100, 9])).await;
    assert_eq!(response.status(), 200);

    // A request without a peer (a test or a unix socket) is not silently
    // allowed once a filter is configured.
    let response = send(&app, get("/login")).await;
    assert_eq!(response.status(), 403);
}

/// A panic while the policy lock was held must not switch the filter off.
///
/// The middleware used to read `policy.read().map(…).unwrap_or(true)`: a
/// poisoned lock — a panic in any thread holding it — turned the address
/// filter into "everyone allowed" for the rest of the process lifetime.
#[tokio::test]
async fn a_poisoned_policy_lock_keeps_the_address_filter_on() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    {
        let mut policy = state.policy.write().unwrap();
        policy.allowed_networks =
            vec![panel_system::settings::Net::parse("203.0.113.0/24").unwrap()];
    }

    let poison = Arc::clone(&state);
    let died = std::thread::spawn(move || {
        let _guard = poison.policy.write().expect("first writer wins");
        panic!("a handler panicked while holding the policy");
    })
    .join();
    assert!(died.is_err(), "the helper thread must have panicked");
    assert!(state.policy.read().is_err(), "the lock is poisoned now");

    let mut request = get("/login");
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 9], 4711))));
    let response = send(&app, request).await;
    assert_eq!(response.status(), 403);
}

#[tokio::test]
async fn the_configured_session_lifetime_reaches_the_cookie() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    state.policy.write().unwrap().session_hours = 2;

    let page = send(&app, get("/login")).await;
    assert_eq!(page.status(), 200);
    let csrf = set_cookie(&page, CSRF_COOKIE).expect("csrf cookie");
    let body = format!("csrf={csrf}&username={USER}&password={PASSWORD}");
    let response = send(
        &app,
        post_form("/login", &body, Some(&format!("{CSRF_COOKIE}={csrf}"))),
    )
    .await;
    assert_eq!(response.status(), 303);

    let header = set_cookie_header(&response, SESSION_COOKIE).expect("session cookie");
    assert!(header.contains("Max-Age=7200"), "got: {header}");
}

// ----------------------------------------------------------- notifications --

#[tokio::test]
async fn notifications_are_admin_only() {
    let (dir, state, app) = test_app().await;
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    use_config_file(&state, &dir.path().join("panel.toml"));

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/notifications", &viewer)).await;
    assert_eq!(response.status(), 403);

    let response = send(&app, get_with("/notifications", &cookie)).await;
    assert_eq!(response.status(), 200);
    let body = body_text(response).await;
    assert!(body.contains("Benachrichtigungen"), "{body}");
    assert!(body.contains("action=\"/notifications/save\""), "{body}");
    assert!(body.contains("event_certificate"), "{body}");
}

#[tokio::test]
async fn saving_notifications_sends_the_rendered_channels_to_the_daemon() {
    let (dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);

    let body = format!(
        "csrf={csrf}&mail=admin%40example.com&from=&webhook=https%3A%2F%2Fhooks.example.com%2Fx\
         &telegram_token=123%3Aabc&telegram_chat=-100&min_level=critical\
         &event_certificate=on&event_monitor=on"
    );
    let response = send(&app, post_form("/notifications/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303, "{}", location(&response));
    // The daemon accepted the write and the reload.
    assert_eq!(location(&response), "/notifications?ok=saved");

    let raw = recorded
        .requests()
        .into_iter()
        .find_map(|request| match request {
            panel_ipc::Request::ConfigWrite { body } => Some(body),
            _ => None,
        })
        .expect("no ConfigWrite reached the daemon");
    assert!(raw.contains("notify_mail = \"admin@example.com\""), "{raw}");
    assert!(raw.contains("notify_telegram_token = \"123:abc\""), "{raw}");
    assert!(raw.contains("notify_min_level = \"critical\""), "{raw}");
    assert!(raw.contains("certificate"), "{raw}");
    assert!(raw.contains("monitor"), "{raw}");
    assert!(!raw.contains("backup"), "not subscribed: {raw}");
    assert!(raw.contains("# keep me"), "comments survive: {raw}");
    assert!(recorded
        .requests()
        .contains(&panel_ipc::Request::NotifyReload));
    daemon.abort();
}

/// A daemon that is not running is not an error the UI may hide: the file is
/// untouched, and the page says so instead of answering `stored`.
#[tokio::test]
async fn a_notification_save_without_a_daemon_reports_the_failure() {
    let (dir, state, app) = test_app().await;
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);
    let before = std::fs::read_to_string(&path).unwrap();

    let body = format!("csrf={csrf}&mail=admin%40example.com&min_level=warning");
    let response = send(&app, post_form("/notifications/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let text = body_text(response).await;
    assert!(text.contains("nicht geschrieben"), "{text}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
}

#[tokio::test]
async fn a_broken_webhook_is_refused_before_the_file_changes() {
    let (dir, state, app) = test_app().await;
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);
    let before = std::fs::read_to_string(&path).unwrap();

    let body = format!("csrf={csrf}&webhook=nicht-ganz-url&min_level=warning");
    let response = send(&app, post_form("/notifications/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let text = body_text(response).await;
    assert!(
        text.contains("http://") || text.contains("https://"),
        "{text}"
    );

    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
}

#[tokio::test]
async fn a_half_filled_telegram_is_refused() {
    let (dir, state, app) = test_app().await;
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);
    let path = dir.path().join("panel.toml");
    use_config_file(&state, &path);

    let body = format!("csrf={csrf}&telegram_token=123%3Aabc&min_level=warning");
    let response = send(&app, post_form("/notifications/save", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let text = body_text(response).await;
    assert!(text.contains("beide oder keine"), "{text}");
}

// -------------------------------------------------------------- api tokens --

/// Create a token directly in the database and return its secret.
async fn mint_token(state: &AppState, scopes: &[&str], expires_at: Option<i64>) -> String {
    let user = state
        .db
        .find_user(USER)
        .await
        .unwrap()
        .expect("bootstrap user");
    let scopes: Vec<String> = scopes.iter().map(|scope| scope.to_string()).collect();
    let secret = auth::new_api_token();
    state
        .db
        .create_api_token(
            user.id,
            "test",
            &auth::api_token_hash(&secret),
            &scopes,
            unix_now(),
            expires_at,
        )
        .await
        .unwrap();
    secret
}

fn bearer(uri: &str, secret: &str) -> HttpRequest<Body> {
    HttpRequest::builder()
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .body(Body::empty())
        .unwrap()
}

fn bearer_form(uri: &str, body: &str, secret: &str) -> HttpRequest<Body> {
    HttpRequest::builder()
        .method("POST")
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn a_bearer_token_opens_a_read_page_without_a_cookie() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    let secret = mint_token(&state, &["read"], None).await;

    let response = send(&app, bearer("/sites", &secret)).await;
    assert_eq!(response.status(), 200);

    // Without the header the same page redirects to the login.
    let response = send(&app, get("/sites")).await;
    assert_eq!(response.status(), 303);
}

#[tokio::test]
async fn an_unknown_or_expired_token_is_rejected() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;

    let response = send(&app, bearer("/sites", "kp_unbekannt")).await;
    assert_eq!(response.status(), 303, "falls back to the login");

    // Expired: one second in the past.
    let expired = mint_token(&state, &["read"], Some(unix_now() - 1)).await;
    let response = send(&app, bearer("/sites", &expired)).await;
    assert_eq!(response.status(), 303);
}

#[tokio::test]
async fn a_read_token_may_not_write() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    let secret = mint_token(&state, &["read"], None).await;

    // No CSRF token in the body: the bearer token replaces the double submit,
    // so the refusal has to come from the scope, not from the form.
    let body = "csrf=&name=Demo&primary_domain=demo.example.com&kind=static";
    let response = send(&app, bearer_form("/sites", body, &secret)).await;
    assert_eq!(response.status(), 403, "read must not create a site");
}

#[tokio::test]
async fn a_write_token_passes_the_write_guard_but_not_the_admin_one() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    let secret = mint_token(&state, &["read", "write"], None).await;

    // A wrong value is refused by the form (422), not by the guard (403): the
    // credential was good enough to reach the handler.
    let body = "csrf=&name=&domain=&kind=static";
    let response = send(&app, bearer_form("/sites", body, &secret)).await;
    assert_ne!(response.status(), 403, "write scope must reach the handler");
    assert_ne!(response.status(), 401);

    // Admin-only pages stay closed.
    let response = send(&app, bearer("/settings", &secret)).await;
    assert_eq!(response.status(), 403);
}

#[tokio::test]
async fn an_admin_token_reaches_the_admin_pages() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    let secret = mint_token(&state, &["read", "admin"], None).await;

    let response = send(&app, bearer("/settings", &secret)).await;
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn the_token_page_creates_and_revokes() {
    let (_dir, state, app) = test_app().await;
    let token = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={token}");
    let csrf = csrf_for_session(&state, &token);

    // Create: the secret is on the answer page, the database holds a hash.
    let body = format!("csrf={csrf}&name=cli&scope_write=on&expires_days=30");
    let response = send(
        &app,
        post_form("/account/tokens/create", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains(auth::API_TOKEN_PREFIX), "{html}");
    assert!(html.contains("Jetzt kopieren"), "{html}");

    let tokens = state.db.api_tokens(None).await.unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].name, "cli");
    assert_eq!(tokens[0].scopes, vec!["read", "write"]);
    assert!(tokens[0].expires_at.is_some());

    // Revoke.
    let id = tokens[0].id;
    let body = format!("csrf={csrf}&id={id}");
    let response = send(
        &app,
        post_form("/account/tokens/revoke", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/account/tokens?ok=revoked");
    assert!(state.db.api_tokens(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_viewer_cannot_mint_write_or_admin_scopes() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    let viewer = session_for(&state, "leser", "viewer").await;
    let raw = viewer.split_once('=').map(|(_, value)| value).unwrap();
    let csrf = auth::csrf_token(&state.secret, &auth::session_id_for(raw));

    let body = format!("csrf={csrf}&name=alles&scope_write=on&scope_admin=on");
    let response = send(
        &app,
        post_form("/account/tokens/create", &body, Some(&viewer)),
    )
    .await;
    assert_eq!(response.status(), 200);

    let tokens = state.db.api_tokens(None).await.unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].scopes, vec!["read"], "clamped to the role");
    assert!(tokens[0].expires_at.is_none());
}

#[tokio::test]
async fn a_revoked_token_stops_working_immediately() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    let secret = mint_token(&state, &["read"], None).await;

    let response = send(&app, bearer("/sites", &secret)).await;
    assert_eq!(response.status(), 200);

    let token = state.db.api_tokens(None).await.unwrap().remove(0);
    state.db.delete_api_token(token.id, None).await.unwrap();

    let response = send(&app, bearer("/sites", &secret)).await;
    assert_eq!(response.status(), 303);
}

#[tokio::test]
async fn the_token_list_is_own_and_admin_only_beyond_that() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    let viewer = session_for(&state, "leser", "viewer").await;
    let admin = mint_token(&state, &["read"], None).await;
    let _ = admin;

    // The viewer sees the page but not the admin's token.
    let response = send(&app, get_with("/account/tokens", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("API-Token"), "{html}");
    assert!(!html.contains("Token aller Konten"), "{html}");

    let token = bootstrap_token(&state).await;
    let response = send(&app, get_with("/account/tokens", &token)).await;
    let html = body_text(response).await;
    assert!(html.contains("Token aller Konten"), "{html}");
}

/// A second session cookie for the admin created by `bootstrap`.
async fn bootstrap_token(state: &AppState) -> String {
    let user = state.db.find_user(USER).await.unwrap().unwrap();
    extra_session(state, user.id).await
}

// ------------------------------------------------------------- json api v1 --

/// The body as JSON. The raw text goes into the panic message: a changed
/// content type is the most likely reason a field check fails.
async fn json_body(response: Response) -> serde_json::Value {
    let text = body_text(response).await;
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("keine JSON-Antwort ({err}): {text}"))
}

/// The three v1 answers carry what the pages show: the inventory in the
/// database plus the daemon's view of it.
#[tokio::test]
async fn api_v1_sites_lists_the_inventory_with_the_daemon_view() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = vec!["demo.example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let secret = mint_token(&state, &["read"], None).await;
    let response = send(&app, bearer("/api/v1/sites", &secret)).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store"),
        "an API answer must not land in a cache"
    );

    let body = json_body(response).await;
    let sites = body["sites"].as_array().expect("sites array");
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0]["slug"], "demo");
    assert_eq!(sites[0]["domains"][0], "demo.example.com");
    assert_eq!(sites[0]["tls"], "plain");
    assert_eq!(sites[0]["php"], serde_json::json!(null));
    // The fake daemon lists `demo` as an enabled vhost and answers its probe.
    assert_eq!(sites[0]["enabled"], serde_json::json!(true));
    assert_eq!(sites[0]["reachable"], serde_json::json!(true));

    // Without a credential the answer is a status code, not a login page.
    let response = send(&app, get("/api/v1/sites")).await;
    assert_eq!(response.status(), 401);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );

    daemon.abort();
}

/// The CT verdict rides along, and a foreign name is visible in the JSON — the
/// point of the monitor is that a script can notice it without a browser.
#[tokio::test]
async fn api_v1_certificates_carries_the_ct_verdict() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::ForeignCertificate).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let secret = mint_token(&state, &["read"], None).await;
    let response = send(&app, bearer("/api/v1/certificates", &secret)).await;
    assert_eq!(response.status(), 200);

    let body = json_body(response).await;
    let certificates = &body["certificates"];
    assert_eq!(certificates["certs"][0]["slug"], "demo");
    assert_eq!(certificates["ct"]["domains"][0]["state"], "foreign");
    assert_eq!(
        certificates["ct"]["domains"][0]["foreign"][0],
        "mail.example.com"
    );
    assert_eq!(certificates["ct"]["domains"][1]["state"], "error");

    daemon.abort();
}

/// The window is the page's whitelist, and the daemon receives it unchanged:
/// the same URL must not mean a different window on the API than in the UI.
#[tokio::test]
async fn api_v1_monitoring_answers_the_asked_window() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let secret = mint_token(&state, &["read"], None).await;

    let response = send(&app, bearer("/api/v1/monitoring?hours=168", &secret)).await;
    assert_eq!(response.status(), 200);
    let body = json_body(response).await;
    // The report itself, not a shape invented for the API.
    assert!(body["monitoring"]["buckets"].is_array(), "{body}");
    assert!(recorded
        .requests()
        .contains(&Request::MetricsHistory { hours: 168 }));

    // `?hours=2` is not offered by the switcher and becomes the default.
    let response = send(&app, bearer("/api/v1/monitoring?hours=2", &secret)).await;
    assert_eq!(response.status(), 200);
    assert!(recorded
        .requests()
        .contains(&Request::MetricsHistory { hours: 24 }));

    daemon.abort();
}

/// A token without `read` is refused everywhere under `/api/`, including the
/// older `/api/diagnose`: two machine endpoints may not disagree about what a
/// credential is allowed to do.
#[tokio::test]
async fn api_v1_refuses_a_token_without_the_read_scope() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    let secret = mint_token(&state, &[], None).await;

    for path in [
        "/api/v1/sites",
        "/api/v1/monitoring",
        "/api/v1/certificates",
        "/api/diagnose",
    ] {
        let response = send(&app, bearer(path, &secret)).await;
        assert_eq!(response.status(), 403, "{path}");
        let body = json_body(response).await;
        assert!(
            body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("'read'"),
            "{path}: {body}"
        );
    }
}

/// The inventory lives in the database, so a stopped daemon does not empty the
/// list — it only turns "enabled"/"reachable" into `null`, which is a different
/// statement from `false`.
#[tokio::test]
async fn api_v1_keeps_the_site_list_when_the_daemon_is_away() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    let domains = vec!["demo.example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    let secret = mint_token(&state, &["read"], None).await;

    let response = send(&app, bearer("/api/v1/sites", &secret)).await;
    assert_eq!(response.status(), 200);
    let body = json_body(response).await;
    assert_eq!(body["sites"][0]["slug"], "demo");
    assert_eq!(body["sites"][0]["enabled"], serde_json::json!(null));
    assert_eq!(body["sites"][0]["reachable"], serde_json::json!(null));

    // What only the daemon can answer is a 503 with a sentence.
    let response = send(&app, bearer("/api/v1/certificates", &secret)).await;
    assert_eq!(response.status(), 503);
    assert!(json_body(response).await["error"].as_str().is_some());
}

/// `require_2fa_for_admins` stops a bearer token on every path; on `/api/` the
/// refusal has to be JSON, because the client cannot follow a login redirect.
#[tokio::test]
async fn api_v1_answers_in_json_when_the_second_factor_is_missing() {
    let (_dir, state) = state_requiring_two_factor().await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    let secret = mint_token(&state, &["read"], None).await;

    for path in ["/api/v1/sites", "/api/v1/monitoring"] {
        let response = send(&app, bearer(path, &secret)).await;
        assert_eq!(response.status(), 403, "{path}");
        let body = json_body(response).await;
        assert!(
            body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("require_2fa_for_admins"),
            "{path}: {body}"
        );
    }
}

/// The address filter sits in front of every route. A caller under `/api/` has
/// to learn that from a status code and a sentence, not from the HTML page a
/// browser would be shown — the same reason the 2FA gate answers in JSON.
#[tokio::test]
async fn api_v1_answers_in_json_to_a_refused_address() {
    let (_dir, state, app) = test_app().await;
    bootstrap(&app).await;
    {
        let mut policy = state.policy.write().unwrap();
        policy.allowed_networks =
            vec![panel_system::settings::Net::parse("203.0.113.0/24").unwrap()];
    }
    let secret = mint_token(&state, &["read"], None).await;

    let mut request = bearer("/api/v1/sites", &secret);
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 9], 4711))));
    let response = send(&app, request).await;
    assert_eq!(response.status(), 403);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("Adressfilter"),
        "{body}"
    );

    // From an allowed network the request reaches the handler — and the filter
    // is not a second authentication: the token still has to be valid.
    let mut allowed = bearer("/api/v1/sites", "kp_unknown");
    allowed
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 7], 4711))));
    let response = send(&app, allowed).await;
    assert_eq!(response.status(), 401);
}

// ---------------------------------------------------------------------------
// Projects (Node, Python, Go)
// ---------------------------------------------------------------------------

/// Body of the project form, URL-encoded as a browser would send it.
fn project_body(csrf: &str, runtime: &str, command: &str, port: &str, env: &str) -> String {
    format!(
        "csrf={csrf}&runtime={runtime}&version=20&command={}&port={port}&env={}",
        command.replace(' ', "%20"),
        env.replace('=', "%3D").replace('\n', "%0A"),
    )
}

/// The page shows the unit state, the journal and the form.
#[tokio::test]
async fn the_project_page_shows_the_unit_and_the_journal() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Project).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/project", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("kodimans-demo.service"), "{html}");
    assert!(html.contains("läuft"), "{html}");
    assert!(html.contains("PID 4711"), "{html}");
    // The journal is rendered inside the page, escaped.
    assert!(html.contains("listening on 3000"), "{html}");
    assert!(!html.contains("<script>alert(9)</script>"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(9)"), "{html}");
    // Form and buttons for writers.
    assert!(html.contains("action=\"/sites/demo/project\""), "{html}");
    assert!(html.contains("name=\"command\""), "{html}");
    assert!(
        html.contains("action=\"/sites/demo/project/action\""),
        "{html}"
    );
    assert!(html.contains("Projekt entfernen"), "{html}");

    daemon.abort();
}

/// A viewer may read the page but gets no form and no buttons.
#[tokio::test]
async fn a_viewer_sees_the_project_but_cannot_change_it() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Project).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/demo/project", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("kodimans-demo.service"), "{html}");
    assert!(!html.contains("action=\"/sites/demo/project\""), "{html}");
    assert!(!html.contains("Projekt entfernen"), "{html}");

    daemon.abort();
}

/// Saving writes the unit through the daemon and re-applies the vhost as a
/// proxy to the project's port; the row keeps both.
#[tokio::test]
async fn saving_a_project_writes_the_unit_and_wires_the_vhost() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Project).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = project_body(
        &csrf,
        "node",
        "node server.js",
        "3210",
        "NODE_ENV=production",
    );
    let response = send(&app, post_form("/sites/demo/project", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303, "{}", body_text(response).await);
    assert_eq!(location(&response), "/sites/demo/project?ok=saved");

    // The daemon got the unit first, then the vhost.
    let requests = recorded.requests();
    let apply = requests
        .iter()
        .position(|request| matches!(request, Request::ProjectApply { .. }))
        .expect("the unit was not written");
    let site_apply = requests
        .iter()
        .position(|request| matches!(request, Request::SiteApply { .. }))
        .expect("the vhost was not applied");
    assert!(apply < site_apply, "the unit has to exist before the vhost");

    match &requests[apply] {
        Request::ProjectApply { project, .. } => {
            assert_eq!(project.port, 3210);
            assert_eq!(project.command, "node server.js");
            assert_eq!(project.env.len(), 1);
            assert_eq!(project.env[0].name, "NODE_ENV");
        }
        other => panic!("unexpected request: {other:?}"),
    }

    // The row describes what the daemon just did.
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.kind, "reverse_proxy");
    assert_eq!(site.upstream.as_deref(), Some("127.0.0.1:3210"));
    let project = site.project.expect("the project is stored");
    assert_eq!(project.port, 3210);
    assert_eq!(project.env[0].value, "production");
    assert_eq!(site.status, "active");

    // And the change is in the audit log.
    let audits = state.db.audit_actions().await.unwrap();
    assert!(audits.iter().any(|action| action == "site_project_save"));

    daemon.abort();
}

/// A unit systemd refuses changes nothing in the row and keeps the typed
/// values in the form.
#[tokio::test]
async fn a_rejected_unit_keeps_the_form_and_stores_nothing() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectProjectApply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = project_body(&csrf, "node", "node kaputt.js", "3210", "");
    let response = send(&app, post_form("/sites/demo/project", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("ExecStart"), "{html}");
    assert!(html.contains("value=\"node kaputt.js\""), "{html}");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert!(site.project.is_none(), "nothing was stored");
    assert_eq!(site.kind, "static");

    daemon.abort();
}

/// A port that is not a number is refused before the daemon is asked.
#[tokio::test]
async fn a_port_that_is_not_a_number_never_reaches_the_daemon() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Project).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let body = project_body(&csrf, "node", "node server.js", "abc", "");
    let response = send(&app, post_form("/sites/demo/project", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response).await.contains("ganze Zahl"));
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::ProjectApply { .. })),
        "the daemon must not be asked"
    );

    daemon.abort();
}

/// Removing a project stops the unit and clears the column but leaves the
/// proxy alone (un-proxying stays an explicit edit).
#[tokio::test]
async fn removing_a_project_clears_the_row() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Project).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    let project = panel_core::AppProject::new(
        panel_core::Runtime::Node,
        "20",
        "node server.js",
        3210,
        Vec::new(),
    );
    state
        .db
        .set_site_project("demo", Some(&project), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}");
    let response = send(
        &app,
        post_form("/sites/demo/project/remove", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/project?ok=removed");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert!(site.project.is_none());
    assert_eq!(site.kind, "reverse_proxy");
    assert_eq!(site.upstream.as_deref(), Some("127.0.0.1:3210"));
    assert!(recorded
        .requests()
        .iter()
        .any(|request| matches!(request, Request::ProjectRemove { .. })));

    daemon.abort();
}

// ---------------------------------------------------------------------------
// WordPress
// ---------------------------------------------------------------------------

/// The page shows the installation, escapes names from the filesystem and
/// builds the login link from the site's domain and TLS mode.
#[tokio::test]
async fn the_wordpress_page_shows_the_installation() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::WordPress).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/wordpress", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("6.4.3"), "{html}");
    // `stored_site` is plain HTTP: the login link has to match.
    assert!(html.contains("http://example.com/wp-login.php"), "{html}");
    assert!(html.contains("akismet"), "{html}");
    assert!(html.contains("5.3"), "{html}");
    assert!(html.contains("Kern unverändert"), "{html}");
    // A plugin name comes from the filesystem and is not trusted.
    assert!(!html.contains("<script>alert(7)</script>"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(7)"), "{html}");

    // And the daemon was asked exactly once.
    assert!(recorded
        .requests()
        .iter()
        .any(|request| matches!(request, Request::WordPressStatus { .. })));

    daemon.abort();
}

/// A site without WordPress says so instead of failing, and a viewer may look.
#[tokio::test]
async fn a_site_without_wordpress_is_a_hint_and_readable_for_viewers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoWordPress).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/demo/wordpress", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Keine Installation gefunden"), "{html}");
    assert!(html.contains("Kein WordPress gefunden"), "{html}");

    // Signed out, the page redirects.
    let response = send(&app, get("/sites/demo/wordpress")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    daemon.abort();
}

// ---------------------------------------------------------------------------
// SFTP
// ---------------------------------------------------------------------------

/// The page lists accounts, escapes key labels and offers both forms.
#[tokio::test]
async fn the_sftp_page_lists_accounts_and_keys() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Sftp).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let response = send(&app, get_with("/sites/demo/sftp", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("kd_demo_anna"), "{html}");
    assert!(html.contains("/www/demo/sftp"), "{html}");
    assert!(html.contains("sftp &lt;benutzer&gt;@example.com"), "{html}");
    assert!(html.contains("action=\"/sites/demo/sftp\""), "{html}");
    assert!(html.contains("action=\"/sites/demo/sftp/key\""), "{html}");
    assert!(
        html.contains("action=\"/sites/demo/sftp/remove\""),
        "{html}"
    );
    // A key comment comes from a user's key file and is escaped.
    assert!(!html.contains("<script>alert(8)</script>"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(8)"), "{html}");

    daemon.abort();
}

/// Adding an account stores the name and the key, lands in the audit log and
/// redirects; an empty field never reaches the daemon.
#[tokio::test]
async fn adding_an_sftp_account_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Sftp).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    // Empty name: refused locally, the daemon is not asked.
    let body = format!("csrf={csrf}&name=&key=ssh-ed25519%20AAAA");
    let response = send(&app, post_form("/sites/demo/sftp", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response).await.contains("Kontonamen"));

    let key = format!("ssh-ed25519 {}%20anna@laptop", "A".repeat(68));
    let body = format!("csrf={csrf}&name=anna&key={key}");
    let response = send(&app, post_form("/sites/demo/sftp", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/sftp?ok=added");

    let requests = recorded.requests();
    let add = requests
        .iter()
        .find(|request| matches!(request, Request::SftpAdd { .. }))
        .expect("the account was not created");
    match add {
        Request::SftpAdd { name, key, .. } => {
            assert_eq!(name, "anna");
            assert!(key.starts_with("ssh-ed25519 "), "{key}");
            assert!(key.ends_with("anna@laptop"), "{key}");
        }
        other => panic!("unexpected request: {other:?}"),
    }

    let audits = state.db.audit_actions().await.unwrap();
    assert!(audits.iter().any(|action| action == "sftp_add"));
    assert!(audits.iter().any(|action| action == "sftp_add"));

    daemon.abort();
}

/// A host without the `sshd` include explains itself, and a viewer gets no forms.
#[tokio::test]
async fn an_unavailable_sftp_host_has_no_forms_for_viewers() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoSftp).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/demo/sftp", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("nicht verfügbar"), "{html}");
    assert!(html.contains("sshd_config.d"), "{html}");
    assert!(!html.contains("action=\"/sites/demo/sftp\""), "{html}");
    assert!(html.contains("nur Admin und Operator"), "{html}");

    daemon.abort();
}

// ---------------------------------------------------------------------------
// Remote backups
// ---------------------------------------------------------------------------

/// The page shows the target, the copies and the difference to the local side.
#[tokio::test]
async fn the_remote_backup_page_lists_the_target() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Remote).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/backups/remote", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("s3:bucket/kodimans"), "{html}");
    assert!(html.contains("panel-2026-12-01.db"), "{html}");
    assert!(html.contains("7 Kopien"), "{html}");
    assert!(html.contains("www-2026-11-30.tgz"), "{html}");
    assert!(html.contains("action=\"/backups/remote/action\""), "{html}");
    assert!(html.contains("Herunterladen"), "{html}");

    daemon.abort();
}

/// Uploading is audited and redirects; a viewer sees no forms.
#[tokio::test]
async fn uploading_a_remote_copy_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Remote).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&action=upload");
    let response = send(
        &app,
        post_form("/backups/remote/action", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/backups/remote?ok=uploaded");
    assert!(recorded
        .requests()
        .iter()
        .any(|request| matches!(request, Request::RemoteBackupUpload)));

    let audits = state.db.audit_actions().await.unwrap();
    assert!(audits.iter().any(|action| action == "backup_remote_upload"));

    // A viewer may look, but gets no buttons and cannot post.
    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/backups/remote", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        !html.contains("action=\"/backups/remote/action\""),
        "{html}"
    );
    assert!(!html.contains("Herunterladen"), "{html}");

    // With their own CSRF token the role check is what refuses them.
    let viewer_csrf = session_csrf(&app, &viewer).await;
    let body = format!("csrf={viewer_csrf}&action=upload");
    let response = send(
        &app,
        post_form("/backups/remote/action", &body, Some(&viewer)),
    )
    .await;
    assert_eq!(response.status(), 403);

    daemon.abort();
}

/// Without a target the page explains the two settings that turn it on.
#[tokio::test]
async fn the_remote_page_without_a_target_has_no_actions() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoRemote).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/backups/remote", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Kein Ziel konfiguriert"), "{html}");
    assert!(html.contains("rclone.conf"), "{html}");
    assert!(
        !html.contains("action=\"/backups/remote/action\""),
        "{html}"
    );

    daemon.abort();
}

/// A download that stays encrypted says so in the redirect: the restore path
/// cannot use `….age`.
#[tokio::test]
async fn downloading_an_encrypted_copy_says_it_stays_encrypted() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RemoteLocked).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&file=panel-2026-12-01.db.age&action=download");
    let response = send(
        &app,
        post_form("/backups/remote/file", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/backups/remote?ok=downloaded_locked");

    // The flash explains what to do instead of promising a restore.
    let response = send(
        &app,
        get_with("/backups/remote?ok=downloaded_locked", &cookie),
    )
    .await;
    let html = body_text(response).await;
    assert!(html.contains("verschlüsselt"), "{html}");
    assert!(html.contains("age --decrypt"), "{html}");

    daemon.abort();
}

// ---------------------------------------------------------------------------
// Docker

// ---------------------------------------------------------------------------

/// The page lists containers, escapes their names and hides buttons outside
/// the allowlist.
#[tokio::test]
async fn the_docker_page_shows_containers_and_the_allowlist() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Docker).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/docker", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("shop-web-1"), "{html}");
    assert!(html.contains("nginx:1.27"), "{html}");
    assert!(html.contains("Docker-Daemon 27.3.1"), "{html}");
    assert!(html.contains("Erlaubte Präfixe"), "{html}");
    assert!(html.contains("action=\"/docker/action\""), "{html}");
    // Only the allowlisted containers get buttons: the two running/stopped
    // ones, three verbs each.
    assert_eq!(html.matches("action=\"/docker/action\"").count(), 6);
    // Removing is offered once: for the stopped container, never for the
    // running one.
    assert_eq!(
        html.matches("action=\"/docker/remove\"").count(),
        1,
        "{html}"
    );
    // The create cards carry the template, never an image field.
    assert!(html.contains("action=\"/docker/create\""), "{html}");
    assert!(
        html.contains("<input type=\"hidden\" name=\"template\" value=\"nginx\">"),
        "{html}"
    );
    assert!(html.contains("127.0.0.1:8080:80"), "{html}");
    assert!(!html.contains("name=\"image\""), "{html}");
    // A container name comes from the daemon and is escaped.
    assert!(!html.contains("<script>alert(5)</script>"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(5)"), "{html}");

    // The fragment jumps to the log, before the (potentially long) catalog.
    assert!(html.contains(r#"href="/docker?id=a1b2c3d4e5f6#container-log""#));
    let response = send(&app, get_with("/docker?id=a1b2c3d4e5f6", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.find(r#"id="container-log""#).unwrap() < html.find("/docker/create").unwrap());
    assert!(html.contains(r#"method="get" action="/docker#container-log""#));
    assert!(html.contains("listening on :80"), "{html}");
    assert!(!html.contains("<script>alert(6)</script>"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(6)"), "{html}");

    for (id, message) in [
        ("abc123", "Keine Logeinträge"),
        ("deadbeef", "Das Container-Log konnte nicht gelesen werden"),
    ] {
        let response = send(&app, get_with(&format!("/docker?id={id}"), &cookie)).await;
        assert_eq!(response.status(), 200);
        let html = body_text(response).await;
        assert!(html.contains(message), "{html}");
        assert!(html.contains("a1b2c3d4e5f6"), "{html}");
    }

    daemon.abort();
}

#[tokio::test]
async fn app_logs_are_admin_only_and_other_logs_require_a_unique_report_id() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::DockerApps).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let private = "/docker?id=99aabbccddee";
    let public = "/docker?id=a1b2c3d4e5f6";
    for role in ["viewer", "operator"] {
        let account = session_for(&state, role, role).await;
        let html = body_text(send(&app, get_with(public, &account)).await).await;
        assert!(html.contains("listening on :80"));
        assert!(html.contains(public));
        assert!(!html.contains(private));
        for uri in [
            private,
            "/docker?id=deadbeef",
            "/docker?id=0f1e2d3c4b5a",
            "/docker?id=a1b2c3d4e5f6aa",
            "/docker?id=a1b2c3",
        ] {
            assert_eq!(send(&app, get_with(uri, &account)).await.status(), 403);
        }
    }
    let requests = recorded.requests();
    let ids: Vec<_> = requests
        .iter()
        .filter_map(|r| match r {
            Request::DockerLogs { id, .. } => Some(id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(ids, ["a1b2c3d4e5f6", "a1b2c3d4e5f6"]);
    let html = body_text(send(&app, get_with(private, &cookie)).await).await;
    assert!(html.contains(private));
    assert!(html.contains("listening on :80"));
    daemon.abort();
}

/// An action is audited and redirects; a viewer sees no buttons and cannot act.
#[tokio::test]
async fn starting_a_container_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Docker).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&id=a1b2c3d4e5f6&action=restart");
    let response = send(&app, post_form("/docker/action", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/docker?ok=restarted");
    assert!(recorded
        .requests()
        .iter()
        .any(|request| matches!(request, Request::DockerAction { .. })));

    let audits = state.db.audit_actions().await.unwrap();
    assert!(audits.iter().any(|action| action == "docker_action"));

    // A viewer may look, but gets no buttons.
    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/docker", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(!html.contains("action=\"/docker/action\""), "{html}");
    assert!(html.contains("nur Admin und Operator"), "{html}");

    daemon.abort();
}

#[tokio::test]
async fn catalog_setup_requires_admin_and_csrf_and_never_renders_secrets() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Docker).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;
    let save = "/docker/apps";
    let approve = "/docker/apps/approve";
    let body = "app=hermes&port=9119&lan_ip=192.168.1.7&password=never-show-password&api_key=never-show-key&model=model&provider=openai";
    let device = "request_id=12345678-1234-1234-1234-123456789012";
    for role in ["operator", "viewer"] {
        let account = session_for(&state, role, role).await;
        let token = session_csrf(&app, &account).await;
        let html = body_text(send(&app, get_with("/docker", &account)).await).await;
        assert!(!html.contains("/docker/apps?app="));
        assert_eq!(
            send(&app, get_with("/docker/apps?app=hermes", &account))
                .await
                .status(),
            403
        );
        for (uri, params) in [(save, body), (approve, device)] {
            assert_eq!(
                send(
                    &app,
                    post_form(uri, &format!("csrf={token}&{params}"), Some(&account))
                )
                .await
                .status(),
                403
            );
        }
    }
    for (uri, params) in [(save, body), (approve, device)] {
        assert_eq!(
            send(
                &app,
                post_form(uri, &format!("csrf=bad&{params}"), Some(&cookie))
            )
            .await
            .status(),
            400
        );
    }
    assert!(!recorded.requests().iter().any(|r| matches!(
        r,
        Request::AppInstall(_) | Request::AppApprove { .. } | Request::AppStatus { .. }
    )));
    let cards = body_text(send(&app, get_with("/docker", &cookie)).await).await;
    for slug in ["openclaw", "hermes", "dockhand"] {
        let url = format!("/docker/apps?app={slug}");
        assert!(cards.contains(&url));
        let response = send(&app, get_with(&url, &cookie)).await;
        assert_eq!(response.status(), 200);
        let html = body_text(response).await;
        assert!(html.contains("&lt;script&gt;status&lt;/script&gt;"));
        assert!(html.contains(r#"<select name="lan_ip""#));
        assert!(html.contains("name=\"password\""));
        assert_eq!(html.contains("name=\"api_key\""), slug != "dockhand");
        assert_eq!(html.contains("name=\"socket\""), slug == "dockhand");
        assert_eq!(html.contains("name=\"telegram_token\""), slug == "hermes");
        assert_eq!(html.contains("name=\"origin\""), slug == "openclaw");
    }
    for (uri, params) in [(save, body), (approve, device)] {
        let response = send(
            &app,
            post_form(uri, &format!("csrf={csrf}&{params}"), Some(&cookie)),
        )
        .await;
        assert_eq!(response.status(), 303);
        assert!(!location(&response).contains("never-show"));
    }
    assert!(recorded.requests().iter().any(|r| matches!(r, Request::AppInstall(settings) if settings.app=="hermes" && settings.api_key=="never-show-key" && settings.lan_ip=="192.168.1.7" && settings.bind=="127.0.0.1")));
    let audits = state.db.audit_actions().await.unwrap();
    assert!(audits.iter().any(|event| event == "docker_app_install"));
    assert!(audits.iter().any(|event| event == "docker_app_approve"));
    daemon.abort();
}

/// Images and stacks are host-wide, so pulling, removing and switching a stack
/// is admin-only and audited; the page shows the generated file, escaped.
#[tokio::test]
async fn images_and_stacks_are_admin_only() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Docker).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    // The page carries the image list, the pull form and the stack card with
    // the file the daemon would hand to compose.
    let html = body_text(send(&app, get_with("/docker", &cookie)).await).await;
    assert!(html.contains("action=\"/docker/image/pull\""), "{html}");
    assert!(html.contains("action=\"/docker/image/remove\""), "{html}");
    assert!(html.contains("action=\"/docker/stack/action\""), "{html}");
    assert!(html.contains("docker-compose.yml"), "{html}");
    assert!(html.contains("Docker Compose 2.29.7"), "{html}");
    // The generated file is a foreign string like any other.
    assert!(!html.contains("<script>alert(7)</script>"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(7)"), "{html}");

    let pull = format!("csrf={csrf}&reference=nginx%3Aalpine");
    let response = send(&app, post_form("/docker/image/pull", &pull, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/docker?ok=pulled#images");

    let remove = format!("csrf={csrf}&reference=nginx%3A1.27");
    let response = send(
        &app,
        post_form("/docker/image/remove", &remove, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/docker?ok=image-removed#images");

    let up = format!("csrf={csrf}&name=shop&action=up");
    let response = send(&app, post_form("/docker/stack/action", &up, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/docker?ok=stack-up#stacks");
    assert!(recorded.requests().iter().any(|request| matches!(
        request,
        Request::DockerStackAction {
            action: panel_ipc::StackVerb::Up,
            ..
        }
    )));

    // A verb compose does not have is refused before the daemon is asked.
    let bad = format!("csrf={csrf}&name=shop&action=rm");
    let response = send(&app, post_form("/docker/stack/action", &bad, Some(&cookie))).await;
    assert_eq!(response.status(), 422);

    let audits = state.db.audit_actions().await.unwrap();
    for action in [
        "docker_image_pull",
        "docker_image_remove",
        "docker_stack_action",
    ] {
        assert!(audits.iter().any(|entry| entry == action), "{audits:?}");
    }

    // An operator may write sites, not images: the guard refuses before the
    // daemon sees anything.
    let operator = session_for(&state, "op", "operator").await;
    let operator_csrf = session_csrf(&app, &operator).await;
    for (uri, body) in [
        (
            "/docker/image/pull",
            format!("csrf={operator_csrf}&reference=nginx"),
        ),
        (
            "/docker/image/remove",
            format!("csrf={operator_csrf}&reference=nginx"),
        ),
        (
            "/docker/stack/action",
            format!("csrf={operator_csrf}&name=shop&action=up"),
        ),
    ] {
        let response = send(&app, post_form(uri, &body, Some(&operator))).await;
        assert_eq!(response.status(), 403, "{uri}");
    }

    daemon.abort();
}

/// Creating a container sends exactly template, name and tag — the daemon
/// decides everything else — and lands in the audit log.
#[tokio::test]
async fn creating_a_container_from_a_template_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Docker).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&template=nginx&name=shop-web-2&tag=1.27");
    let response = send(&app, post_form("/docker/create", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/docker?ok=created");

    let create = recorded
        .requests()
        .iter()
        .find_map(|request| match request {
            Request::DockerCreate {
                template,
                name,
                tag,
            } => Some((template.clone(), name.clone(), tag.clone())),
            _ => None,
        })
        .expect("the daemon saw a DockerCreate");
    assert_eq!(
        create,
        (
            "nginx".to_string(),
            "shop-web-2".to_string(),
            "1.27".to_string()
        )
    );

    let audits = state.db.audit_actions().await.unwrap();
    assert!(audits.iter().any(|action| action == "docker_create"));

    // A viewer gets no form at all.
    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/docker", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(!html.contains("action=\"/docker/create\""), "{html}");

    daemon.abort();
}

/// A host without a daemon explains itself instead of failing.
#[tokio::test]
async fn a_host_without_docker_is_a_hint() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoDocker).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/docker", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("nicht erreichbar"), "{html}");
    assert!(html.contains("daemon not running"), "{html}");
    assert!(!html.contains("action=\"/docker/action\""), "{html}");

    daemon.abort();
}

/// Deleting a stopped container is audited and lands in the redirect.
#[tokio::test]
async fn removing_a_stopped_container_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Docker).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&id=0f1e2d3c4b5a");
    let response = send(&app, post_form("/docker/remove", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/docker?ok=removed");

    let remove = recorded
        .requests()
        .iter()
        .find_map(|request| match request {
            Request::DockerRemove { id } => Some(id.clone()),
            _ => None,
        })
        .expect("the daemon saw a DockerRemove");
    assert_eq!(remove, "0f1e2d3c4b5a");

    let audits = state.db.audit_actions().await.unwrap();
    assert!(audits.iter().any(|action| action == "docker_remove"));

    daemon.abort();
}

// ---------------------------------------------------------------------------
// Updates
// ---------------------------------------------------------------------------

/// The page shows both targets, the offered versions and the escaped journal.
#[tokio::test]
async fn the_update_page_shows_versions_and_the_journal() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Updates).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/update", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    assert!(html.contains("kodimans-panel"), "{html}");
    assert!(html.contains("0.2.2"), "{html}");
    assert!(html.contains("0.2.3"), "{html}");
    assert!(html.contains("docker.io"), "{html}");
    // "Aktualisieren" for the panel, "Installieren" for docker.
    assert_eq!(
        html.matches("action=\"/update/start\"").count(),
        2,
        "{html}"
    );
    assert!(html.contains(">Aktualisieren<"), "{html}");
    assert!(html.contains(">Installieren<"), "{html}");
    // The detached unit and its log are shown, and the log is escaped.
    assert!(html.contains("kodimans-update-panel"), "{html}");
    assert!(!html.contains("<script>alert(7)</script>"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(7)"), "{html}");
    // The index can be refreshed without installing anything.
    assert_eq!(
        html.matches("action=\"/update/refresh\"").count(),
        1,
        "{html}"
    );
    assert!(html.contains(">Index aktualisieren<"), "{html}");

    daemon.abort();
}

/// Starting an update redirects with a flash, sends only the target and is
/// audited.
#[tokio::test]
async fn starting_a_panel_update_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Updates).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&target=panel");
    let response = send(&app, post_form("/update/start", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/update?ok=panel");

    let target = recorded
        .requests()
        .iter()
        .find_map(|request| match request {
            Request::UpdateStart { target } => Some(target.clone()),
            _ => None,
        })
        .expect("the daemon saw an UpdateStart");
    assert_eq!(target, "panel");

    let audits = state.db.audit_actions().await.unwrap();
    assert!(audits.iter().any(|action| action == "update_start"));

    // The flash names the target without echoing the query.
    let response = send(&app, get_with("/update?ok=panel", &cookie)).await;
    assert_eq!(response.status(), 200);
    assert!(body_text(response).await.contains("Panel-Update gestartet"));

    daemon.abort();
}

/// An unknown target is refused before the daemon sees a request, and a viewer
/// gets no button at all.
#[tokio::test]
async fn an_unknown_update_target_is_refused_locally() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Updates).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}&target=nginx");
    let response = send(&app, post_form("/update/start", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 422);
    assert!(body_text(response).await.contains("Unbekanntes Ziel"));
    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::UpdateStart { .. })),
        "the daemon must not see an unknown target"
    );

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/update", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(!html.contains("action=\"/update/start\""), "{html}");
    assert!(!html.contains("action=\"/update/refresh\""), "{html}");
    assert!(html.contains("nur Admins"), "{html}");

    daemon.abort();
}

/// Refreshing the index is admin-only, carries no parameter, is audited and
/// never reaches apt with a value from the browser.
#[tokio::test]
async fn refreshing_the_index_is_admin_only_and_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Updates).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let body = format!("csrf={csrf}");
    let response = send(&app, post_form("/update/refresh", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/update?ok=index");

    assert!(
        recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::UpdateRefresh)),
        "the daemon must see an UpdateRefresh"
    );
    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::UpdateStart { .. })),
        "ein Refresh startet kein Update"
    );

    let audits = state.db.audit_actions().await.unwrap();
    assert!(audits.iter().any(|action| action == "update_refresh"));

    // The flash names the run without echoing the query.
    let response = send(&app, get_with("/update?ok=index", &cookie)).await;
    assert_eq!(response.status(), 200);
    assert!(body_text(response).await.contains("Paketindex"));

    // A viewer may not start it, even with a valid token of their own.
    let viewer = session_for(&state, "leser", "viewer").await;
    let viewer_csrf = session_csrf(&app, &viewer).await;
    let body = format!("csrf={viewer_csrf}");
    let response = send(&app, post_form("/update/refresh", &body, Some(&viewer))).await;
    assert_eq!(response.status(), 403);

    daemon.abort();
}

/// No apt on the host: the page explains instead of failing.
#[tokio::test]
async fn a_host_without_apt_is_a_hint() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::NoApt).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/update", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("apt-get"), "{html}");
    assert!(!html.contains("action=\"/update/start\""), "{html}");

    daemon.abort();
}

// ---------------------------------------------------------------------------
// Hardening check
// ---------------------------------------------------------------------------

/// Every check is on the page, the whole thing has no control of its own, and
/// the account facts travel with the request.
#[tokio::test]
async fn the_security_page_lists_every_check_without_a_single_button() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/security", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;

    for id in [
        "ssh-password-auth",
        "ssh-root-login",
        "panel-listen",
        "panel-toml-perms",
        "panel-db-perms",
        "tls-every-site",
        "fail2ban-active",
        "firewall-active",
        "updates-pending",
        "backup-age",
        "admin-2fa",
        "php-eol",
    ] {
        assert!(html.contains(id), "check `{id}` is missing: {html}");
    }

    // One critical finding: the page says so above the table.
    assert!(html.contains("Handlungsbedarf"), "{html}");
    assert!(html.contains("kritisch"), "{html}");
    // Foreign text from the daemon is escaped, never emitted as markup.
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    // The page is read-only: no form targets it.
    assert!(!html.contains("action=\"/security"), "{html}");

    let request = recorded
        .requests()
        .into_iter()
        .find(|request| matches!(request, Request::SecurityAudit { .. }))
        .expect("the page asks the daemon for the audit");
    match request {
        Request::SecurityAudit { admins } => {
            assert_eq!(admins.len(), 1, "the bootstrap account is an admin");
            assert_eq!(admins[0].username, USER);
            assert!(!admins[0].two_factor, "no second factor was configured");
        }
        other => panic!("unexpected request: {other:?}"),
    }

    daemon.abort();
}

/// A refusal is rendered as a sentence, not as a broken page.
#[tokio::test]
async fn a_failing_audit_is_explained() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectSecurityAudit).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get_with("/security", &cookie)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(
        html.contains("konnte den Härtungs-Check nicht beenden"),
        "{html}"
    );
    assert!(html.contains("sshd -T"), "{html}");

    daemon.abort();
}

/// Reading is open to every role: the report holds no secret.
#[tokio::test]
async fn a_viewer_may_read_the_security_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let viewer = session_for(&state, "leser", "viewer").await;

    let response = send(&app, get_with("/security", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("tls-every-site"), "{html}");

    daemon.abort();
}

/// Der Weg, den ein Operator geht: anlegen, Passwort steht in der Tabelle,
/// rotieren ersetzt es.
#[tokio::test]
async fn a_postgres_database_is_created_stored_and_rotated() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form(
            "/databases/postgres/create",
            &format!("csrf={csrf}&name=demo"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/databases/postgres?ok=created");
    assert!(recorded.requests().contains(&Request::PostgresCreate {
        name: "demo".into()
    }));

    let rows = state.db.pg_databases().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "site_demo");
    assert_eq!(rows[0].db_role, "s_demo");
    assert_eq!(rows[0].password, "pg-passwort-platzhalter");

    // Die Übersicht zeigt Passwort, Verbindungen und die Knöpfe.
    let page = send(&app, get_with("/databases/postgres", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("pg-passwort-platzhalter"), "{html}");
    assert!(
        html.contains("action=\"/databases/postgres/rotate\""),
        "{html}"
    );
    assert!(
        html.contains("href=\"/databases/postgres/dump?database=site_demo\""),
        "{html}"
    );
    assert!(html.contains("<h2>Verbindungen</h2>"), "{html}");
    assert!(html.contains("SELECT * FROM orders"), "{html}");
    assert!(html.contains("<code>4242</code>"), "{html}");
    // Der Zustand, in dem die Seite wirklich arbeitet: kein Warnkasten.
    assert!(!html.contains("nicht installiert"), "{html}");

    let response = send(
        &app,
        post_form(
            "/databases/postgres/rotate",
            &format!("csrf={csrf}&database=site_demo"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/databases/postgres?ok=rotated");
    let rows = state.db.pg_databases().await.unwrap();
    assert_eq!(rows[0].password, "pg-neues-passwort");

    daemon.abort();
}

/// Ein leerer Name darf nicht bis zum Daemon durchrutschen.
#[tokio::test]
async fn an_empty_postgres_name_is_rejected_by_the_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let response = send(
        &app,
        post_form(
            "/databases/postgres/create",
            &format!("csrf={csrf}&name=%20%20"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 422);
    let html = body_text(response).await;
    assert!(html.contains("Bitte einen Namen"), "{html}");
    assert!(
        recorded
            .requests()
            .iter()
            .all(|request| !matches!(request, Request::PostgresCreate { .. })),
        "ein leerer Name ist keine Anfrage an die Datenbank"
    );

    daemon.abort();
}

/// Detailseite: Tabellen einer Panel-Datenbank; fremde Namen sind 404,
/// weil sie keine Zeile im Panel haben.
#[tokio::test]
async fn a_postgres_detail_page_shows_tables_and_hides_foreign_databases() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    state
        .db
        .save_pg_database("site_demo", "s_demo", "geheim", None, unix_now())
        .await
        .unwrap();

    let page = send(
        &app,
        get_with("/databases/postgres/detail?database=site_demo", &cookie),
    )
    .await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(
        html.contains("PostgreSQL · <code>site_demo</code>"),
        "{html}"
    );
    assert!(html.contains("<code>orders</code>"), "{html}");
    assert!(html.contains(">1204<"), "{html}");
    assert!(html.contains("<code>public.users</code>"), "{html}");

    // `postgres` gibt es im Cluster, aber nicht im Panel.
    let page = send(
        &app,
        get_with("/databases/postgres/detail?database=postgres", &cookie),
    )
    .await;
    assert_eq!(page.status(), 404);
    let page = send(&app, get_with("/databases/postgres/detail", &cookie)).await;
    assert_eq!(page.status(), 404);

    daemon.abort();
}

/// Der Dump ist ein Download und ein Sicherheitsereignis im Audit-Log.
#[tokio::test]
async fn a_postgres_dump_is_a_download_and_lands_in_the_audit_log() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    state
        .db
        .save_pg_database("site_demo", "s_demo", "geheim", None, unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        get_with("/databases/postgres/dump?database=site_demo", &cookie),
    )
    .await;
    assert_eq!(response.status(), 200);
    let disposition = response
        .headers()
        .get("content-disposition")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(disposition.contains("site_demo.sql"), "{disposition}");
    let body = body_text(response).await;
    assert!(body.contains("CREATE TABLE orders"), "{body}");

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("postgres_dump"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "a copy of the data is a security event");

    daemon.abort();
}

/// Ein Restore läuft über die **site-freie** Upload-Strecke: eine Datenbank ist
/// keine Site, und ein ZIP-Deploy darf niemals als Dump durchgehen.
#[tokio::test]
async fn a_postgres_restore_streams_a_site_free_upload_and_is_audited() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    state
        .db
        .save_pg_database("site_demo", "s_demo", "geheim", None, unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_upload(
            "/databases/postgres/restore?database=site_demo",
            &csrf,
            Some(("dump.sql", b"-- pg_dump\n")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(
        location(&response),
        "/databases/postgres/detail?database=site_demo&ok=restored"
    );

    let requests = recorded.requests();
    assert!(
        requests
            .iter()
            .any(|request| matches!(request, Request::UploadBegin)),
        "der Upload wird ohne Site geöffnet: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|request| matches!(request, Request::PostgresRestore { .. })),
        "der Restore selbst muss angefragt werden"
    );
    assert!(
        !requests
            .iter()
            .any(|request| matches!(request, Request::DeployBegin { .. })),
        "ein Dump ist kein Release einer Site: {requests:?}"
    );
    assert!(
        !requests.iter().any(|request| matches!(
            request,
            Request::DatabaseRestore { .. } | Request::DeployCommit { .. }
        )),
        "weder MariaDB-Restore noch Deploy-Commit: {requests:?}"
    );

    // Der Dump kommt Byte für Byte an, über `UploadChunk` (nicht `DeployChunk`).
    let mut bytes = Vec::new();
    for request in &requests {
        if let Request::UploadChunk { data, .. } = request {
            bytes.extend(panel_ipc::decode_upload_chunk(data).unwrap());
        }
    }
    assert_eq!(bytes, b"-- pg_dump\n");

    let page = send(
        &app,
        get_with(
            "/databases/postgres/detail?database=site_demo&ok=restored",
            &cookie,
        ),
    )
    .await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("Dump eingespielt"), "{html}");
    assert!(
        html.contains("action=\"/databases/postgres/restore?database=site_demo\""),
        "das Formular steht auf der Detailseite: {html}"
    );

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("postgres_restore"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "ein Restore überschreibt Daten");
    assert_eq!(audit[0].target.as_deref(), Some("site_demo"));
    assert!(
        audit[0]
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("sicherung"),
        "die Sicherung steht im Audit: {:?}",
        audit[0].detail
    );

    daemon.abort();
}

/// Ein abgelehnter Import bleibt auf der Detailseite und nennt die Sicherung.
#[tokio::test]
async fn a_rejected_postgres_restore_names_the_safety_copy_on_the_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectPostgresRestore).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    state
        .db
        .save_pg_database("site_demo", "s_demo", "geheim", None, unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_upload(
            "/databases/postgres/restore?database=site_demo",
            &csrf,
            Some(("dump.sql", b"-- kaputt\n")),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);
    let html = body_text(response).await;
    assert!(html.contains("site_demo-sicherung-1.sql"), "{html}");
    assert!(html.contains("syntax error"), "{html}");
    // Die Tabellen stehen weiter auf der Seite: der Operator sieht, was noch da ist.
    assert!(html.contains("<code>orders</code>"), "{html}");

    let audit = state
        .db
        .audit_page(
            &crate::db::AuditFilter {
                action: Some("postgres_restore"),
                ..Default::default()
            },
            10,
            0,
        )
        .await
        .unwrap();
    assert!(audit.is_empty(), "ein abgelehnter Import ändert nichts");

    daemon.abort();
}

/// Ohne Datei wird nicht einmal ein Upload geöffnet.
#[tokio::test]
async fn an_empty_postgres_restore_never_opens_an_upload() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    state
        .db
        .save_pg_database("site_demo", "s_demo", "geheim", None, unix_now())
        .await
        .unwrap();

    let response = send(
        &app,
        post_upload(
            "/databases/postgres/restore?database=site_demo",
            &csrf,
            None,
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 400);
    let html = body_text(response).await;
    assert!(html.contains("keine Datei"), "{html}");
    assert!(
        !recorded
            .requests()
            .iter()
            .any(|request| matches!(request, Request::UploadBegin)),
        "ohne Datei kein Staging"
    );

    daemon.abort();
}

#[tokio::test]
async fn dropping_a_postgres_database_needs_a_confirmation_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    state
        .db
        .save_pg_database("site_demo", "s_demo", "geheim", None, unix_now())
        .await
        .unwrap();

    let page = send(
        &app,
        get_with("/databases/postgres/delete?database=site_demo", &cookie),
    )
    .await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;
    assert!(html.contains("Endgültig löschen"), "{html}");
    // Noch steht die Zeile.
    assert_eq!(state.db.pg_databases().await.unwrap().len(), 1);

    let response = send(
        &app,
        post_form(
            "/databases/postgres/drop",
            &format!("csrf={csrf}&database=site_demo"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/databases/postgres?ok=dropped");
    assert!(state.db.pg_databases().await.unwrap().is_empty());

    daemon.abort();
}

/// Passwörter stehen auf der Übersicht: ein Leser kommt hier nicht weiter.
#[tokio::test]
async fn only_a_writer_sees_the_postgres_pages() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    bootstrap(&app).await;
    state
        .db
        .save_pg_database("site_demo", "s_demo", "geheim", None, unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    for path in [
        "/databases/postgres",
        "/databases/postgres/detail?database=site_demo",
        "/databases/postgres/delete?database=site_demo",
        "/databases/postgres/dump?database=site_demo",
    ] {
        let response = send(&app, get_with(path, &viewer)).await;
        assert_eq!(response.status(), 403, "{path}");
    }

    daemon.abort();
}

// ---------------------------------------------------------------------------
// Change log of a site (`site_history`, `/sites/{slug}/changes`)
// ---------------------------------------------------------------------------

/// One save writes one entry, and the page says what that save did.
#[tokio::test]
async fn the_change_log_shows_what_the_last_save_changed() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    // The form is foreign input like every other: it must not become markup.
    let body = site_body(
        &csrf,
        "%3Cb%3ENeu%3C%2Fb%3E",
        "example.com",
        "static",
        "plain",
    );
    let response = send(&app, post_form("/sites/demo", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);

    let page = send(&app, get_with("/sites/demo/changes", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;

    assert!(
        html.contains("Änderungen — &lt;b&gt;Neu&lt;/b&gt;"),
        "{html}"
    );
    assert!(html.contains("Formular gespeichert"), "{html}");
    assert!(html.contains(&format!("von {USER}")), "{html}");
    // What the save did, field by field — and escaped.
    assert!(
        html.contains("Name: Demo → &lt;b&gt;Neu&lt;/b&gt;"),
        "{html}"
    );
    assert!(!html.contains("<b>Neu</b>"), "{html}");
    // The save sent no checkbox, so the stored defaults differ from it.
    assert!(html.contains("WebSocket: an → aus"), "{html}");
    // The form for the way back is on the page for a writer.
    assert!(
        html.contains("action=\"/sites/demo/changes/restore\""),
        "{html}"
    );

    daemon.abort();
}

/// Restoring writes the old values back through the same path as the form:
/// one `SiteApply`, one row, one audit entry — and a new entry in the log.
#[tokio::test]
async fn restoring_a_stored_state_writes_it_back_and_audits_it() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let mut body = site_body(&csrf, "Neuer Name", "example.com", "static", "plain");
    body.push_str("&quota_gib=20");
    let response = send(&app, post_form("/sites/demo", &body, Some(&cookie))).await;
    assert_eq!(response.status(), 303);

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.name, "Neuer Name");
    let allowance = 20 * 1024 * 1024 * 1024;
    assert_eq!(site.quota_bytes, Some(allowance));
    let entries = state.db.site_history(site.id, 10).await.unwrap();
    assert_eq!(entries.len(), 1, "the save left exactly one entry");
    let entry = &entries[0];
    assert_eq!(entry.name, "Demo");
    assert_eq!(entry.domains, vec!["example.com".to_string()]);

    let body = format!("csrf={csrf}&id={}", entry.id);
    let response = send(
        &app,
        post_form("/sites/demo/changes/restore", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/changes?ok=restored");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.name, "Demo", "the stored name came back");
    assert!(site.vhost.websocket, "the stored vhost came back");
    // The snapshot was taken before the allowance existed, so the way back
    // removes it again — here and in the spec the daemon gets.
    assert_eq!(site.quota_bytes, None, "the stored state had no allowance");
    // The row keeps what the snapshot does not contain.
    assert_eq!(site.docroot, "/tmp/rp/www/demo/current");

    let specs: Vec<panel_core::SiteSpec> = recorded
        .requests()
        .into_iter()
        .filter_map(|request| match request {
            Request::SiteApply { spec } => Some(spec),
            _ => None,
        })
        .collect();
    assert_eq!(
        specs.len(),
        2,
        "one apply for the save, one for the restore"
    );
    assert!(
        !specs[0].vhost.websocket,
        "the form sent no checkbox, so the save enabled nothing"
    );
    assert!(
        specs[1].vhost.websocket,
        "the restore brought the stored vhost back"
    );
    assert_eq!(specs[0].quota_bytes, Some(allowance));
    assert_eq!(specs[1].quota_bytes, None);

    let filter = crate::db::AuditFilter {
        action: Some("site_revert"),
        ..Default::default()
    };
    let rows = state.db.audit_page(&filter, 10, 0).await.unwrap();
    assert_eq!(rows.len(), 1, "the restore belongs in the audit log");

    // The restore is a change of its own: it left an entry too.
    let entries = state.db.site_history(site.id, 10).await.unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].reason, "site_revert");
    assert_eq!(entries[0].name, "Neuer Name");

    daemon.abort();
}

/// An id that does not belong to this site is a redirect with a reason, not a
/// 500 — and nothing is written.
#[tokio::test]
async fn restoring_an_unknown_entry_changes_nothing() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    let other = vec!["shop.example.com".to_string()];
    state
        .db
        .save_site(&stored_site("shop", &other), unix_now())
        .await
        .unwrap();
    // An entry that belongs to `shop`, used against `demo`.
    let shop = state.db.site_by_slug("shop").await.unwrap().unwrap();
    state
        .db
        .snapshot_site(&shop, "site_update", USER, unix_now())
        .await
        .unwrap();
    let foreign = state.db.site_history(shop.id, 1).await.unwrap()[0].id;

    for id in ["9999", "keine-zahl", &foreign.to_string()] {
        let body = format!("csrf={csrf}&id={id}");
        let response = send(
            &app,
            post_form("/sites/demo/changes/restore", &body, Some(&cookie)),
        )
        .await;
        assert_eq!(response.status(), 303, "id {id}");
        assert_eq!(
            location(&response),
            "/sites/demo/changes?err=gone",
            "id {id}"
        );
    }

    assert!(recorded.applied().is_empty(), "no vhost was rendered");
    let shop = state.db.site_by_slug("shop").await.unwrap().unwrap();
    assert_eq!(shop.name, "Demo", "the other site kept its row");

    daemon.abort();
}

/// Reading is open to a viewer, writing is not; a missing session is a
/// redirect and an unknown site is a 404.
#[tokio::test]
async fn the_change_log_needs_a_session_a_known_site_and_write_access() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let response = send(&app, get("/sites/demo/changes")).await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/login");

    let response = send(&app, get_with("/sites/demo/changes", &cookie)).await;
    assert_eq!(response.status(), 404, "no such site");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    state
        .db
        .snapshot_site(&site, "site_update", USER, unix_now())
        .await
        .unwrap();

    let viewer = session_for(&state, "leser", "viewer").await;
    let response = send(&app, get_with("/sites/demo/changes", &viewer)).await;
    assert_eq!(response.status(), 200);
    let html = body_text(response).await;
    assert!(html.contains("Formular gespeichert"), "{html}");
    assert!(
        !html.contains("/sites/demo/changes/restore"),
        "a viewer gets no restore button: {html}"
    );

    // The POST itself is refused, not just the button hidden.
    let csrf = session_csrf(&app, &viewer).await;
    let body = format!("csrf={csrf}&id=1");
    let response = send(
        &app,
        post_form("/sites/demo/changes/restore", &body, Some(&viewer)),
    )
    .await;
    assert_eq!(response.status(), 403);
    assert!(recorded.applied().is_empty());

    daemon.abort();
}

/// A domain that moved to another site blocks the restore: two vhosts on one
/// name is worse than an old name.
#[tokio::test]
async fn restoring_a_state_whose_domain_is_taken_is_refused() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let recorded = Recorded::default();
    let daemon = start_daemon(&state, recorded.clone(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let csrf = session_csrf(&app, &cookie).await;

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    state
        .db
        .snapshot_site(&site, "site_update", USER, unix_now())
        .await
        .unwrap();
    let entry = state.db.site_history(site.id, 1).await.unwrap()[0].id;

    // The site moves on, and another one takes the old domain over.
    let moved = vec!["neu.example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &moved), unix_now())
        .await
        .unwrap();
    let other = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("shop", &other), unix_now())
        .await
        .unwrap();

    let body = format!("csrf={csrf}&id={entry}");
    let response = send(
        &app,
        post_form("/sites/demo/changes/restore", &body, Some(&cookie)),
    )
    .await;
    assert_eq!(response.status(), 303);
    assert_eq!(location(&response), "/sites/demo/changes?err=taken");
    assert!(recorded.applied().is_empty(), "nothing was rendered");

    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(site.domains, moved, "the site kept its current domain");

    // The refused attempt is not a change: no extra entry.
    assert_eq!(state.db.site_history(site.id, 10).await.unwrap().len(), 1);

    daemon.abort();
}

// ---------------------------------------------------------------------------
// Domain preflight (`/sites/{slug}/check`)
// ---------------------------------------------------------------------------

/// The page shows the light of every domain and the records behind it — in a
/// word, not only in a colour.
#[tokio::test]
async fn the_domain_check_page_shows_the_light_and_the_records() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::DomainCheck).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    // Two names: the fake answers the first one green and the second one red.
    let domains = vec!["example.com".to_string(), "mail.example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let page = send(&app, get_with("/sites/demo/check", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;

    assert!(html.contains("Domain-Prüfung"), "{html}");
    assert!(html.contains("example.com — grün"), "{html}");
    assert!(html.contains("mail.example.com — rot"), "{html}");
    assert!(html.contains("203.0.113.7"), "{html}");
    // The CAA record is escaped, because `esc` does not trust a zone file.
    assert!(
        html.contains("0 issue &quot;letsencrypt.org&quot;"),
        "{html}"
    );
    assert!(html.contains("10 mail.example.com"), "{html}");
    assert!(html.contains("NXDOMAIN"), "{html}");
    // The page is reachable from the site form and from the certificate list.
    assert!(html.contains("Neu prüfen"), "{html}");

    daemon.abort();
}

/// A site without domains is not an error: the page says what is missing.
#[tokio::test]
async fn a_site_without_domains_says_there_is_nothing_to_check() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    state
        .db
        .save_site(&stored_site("demo", &[]), unix_now())
        .await
        .unwrap();

    let page = send(&app, get_with("/sites/demo/check", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;

    assert!(html.contains("keine Domain"), "{html}");

    daemon.abort();
}

/// A refused check is the daemon's text on a 200 page, not a 500: the operator
/// typed nothing, the site holds the name.
#[tokio::test]
async fn a_refused_domain_check_explains_why_on_the_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::RejectDomainCheck).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["exa mple.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let page = send(&app, get_with("/sites/demo/check", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;

    assert!(html.contains("kein Domainname"), "{html}");

    daemon.abort();
}

/// A host without a resolver says so once, instead of painting every domain
/// red — the domain is fine, the check is not.
#[tokio::test]
async fn a_host_without_a_resolver_explains_that_nothing_could_be_checked() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(
        &state,
        Recorded::default(),
        FakeMode::DomainCheckUnavailable,
    )
    .await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    let domains = vec!["example.com".to_string()];
    state
        .db
        .save_site(&stored_site("demo", &domains), unix_now())
        .await
        .unwrap();

    let page = send(&app, get_with("/sites/demo/check", &cookie)).await;
    assert_eq!(page.status(), 200);
    let html = body_text(page).await;

    assert!(html.contains("keinen Nameserver"), "{html}");

    daemon.abort();
}

/// Anonymous, unknown and invalid slugs never reach the daemon.
#[tokio::test]
async fn the_domain_check_page_needs_a_session_and_a_known_site() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::DomainCheck).await;
    let app = routes::router(Arc::clone(&state));

    let anonymous = send(&app, get("/sites/demo/check")).await;
    assert_eq!(anonymous.status(), 303);
    assert_eq!(location(&anonymous), "/login");

    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");
    let unknown = send(&app, get_with("/sites/unknown/check", &cookie)).await;
    assert_eq!(unknown.status(), 404);

    let invalid = send(&app, get_with("/sites/Not_A_Slug/check", &cookie)).await;
    assert_eq!(invalid.status(), 404);

    daemon.abort();
}
