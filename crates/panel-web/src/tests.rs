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
    BackupEntry, BackupKind, BackupListReport, CertState, CertificateListReport, CertificateReport,
    CronJobReport, CronListReport, DatabaseAccessReport, DatabaseStatusReport, DeployReport,
    DiagnoseReport, FirewallReport, FirewallRuleReport, FirewallUnmanagedReport, GitReport,
    Handler, LogKind, NotifyReport, NotifyTopicReport, OwnershipReport, PathCheck, Request,
    Response as IpcResponse, RpcError, ScannedSite, Server, SiteAppliedReport, SiteLogsReport,
    SiteRestoredReport, SystemStatsReport,
};
use panel_system::{Config, ProfileKind};
use tower::ServiceExt;

use crate::auth::{self, LoginThrottle, CSRF_COOKIE, PENDING_COOKIE, SESSION_COOKIE};
use crate::db::{unix_now, Db, NewSite};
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

    let state = Arc::new(AppState {
        config,
        layout,
        token,
        db,
        secret: "test-secret".into(),
        throttle: LoginThrottle::new(),
        hooks,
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

    let state = Arc::new(AppState {
        config,
        layout,
        token: None,
        db,
        secret: "test-secret".into(),
        throttle: LoginThrottle::new(),
        hooks: crate::hook::HookLimiter::new(),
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
    /// `FirewallStatus` fails like a missing `ufw` binary that the daemon
    /// cannot read, as opposed to a host where `ufw` is simply absent.
    RejectFirewallStatus,
    /// `FirewallAdd` refuses the rule.
    RejectFirewallAdd,
    /// `ufw` is not installed: reading works, everything else is empty.
    NoFirewall,
    /// Firewall installed and off, so the page offers to switch it on.
    FirewallInactive,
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
    };

    match mode {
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
        };
    }

    FirewallReport {
        available: true,
        enabled: mode != FakeMode::FirewallInactive,
        default_incoming: "deny".into(),
        default_outgoing: "allow".into(),
        ssh_port: 22,
        rules: vec![
            FirewallRuleReport {
                action: "allow".into(),
                port: 22,
                proto: "tcp".into(),
                from: None,
                ipv6: true,
            },
            FirewallRuleReport {
                action: "limit".into(),
                port: 8443,
                proto: "tcp".into(),
                from: Some("203.0.113.0/24".into()),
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

fn fake_handler(recorded: Recorded, mode: FakeMode) -> Handler {
    Arc::new(move |request: Request| {
        recorded.0.lock().unwrap().push(request.clone());
        match request {
            Request::Diagnose => IpcResponse::Diagnose(diagnose_report()),
            Request::SiteApply { .. } if mode == FakeMode::RejectApply => IpcResponse::Error(
                RpcError::new("nginx_test", "nginx: [emerg] unknown directive"),
            ),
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
            Request::CertificateList => IpcResponse::Certificates(CertificateListReport {
                certs: vec![certificate_report("demo", mode)],
            }),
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
            | Request::FirewallToggle { .. } => IpcResponse::Firewall(firewall_report(mode)),
            Request::SiteRestore { slug, file } => IpcResponse::SiteRestored(SiteRestoredReport {
                slug,
                file,
                source_release: "0000000001-000000000".into(),
                release: "0000000042-000000000".into(),
                files: 7,
                bytes: 4096,
                skipped: 0,
            }),
            Request::NotifyStatus => IpcResponse::Notify(NotifyReport {
                enabled: true,
                mail: Some("admin@example.com".into()),
                webhook: Some("https://hooks.example.com/…".into()),
                min_level: "warning".into(),
                open: vec![NotifyTopicReport {
                    level: "warning".into(),
                    topic: "backup-stale".into(),
                    text: "Das jüngste Backup ist 72 Stunden alt.".into(),
                }],
                error: None,
            }),
            Request::NotifyTest => IpcResponse::NotifyTested {
                delivered: 1,
                failures: Vec::new(),
            },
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

fn stored_site<'a>(slug: &'a str, domains: &'a [String]) -> NewSite<'a> {
    NewSite {
        slug,
        name: "Demo",
        kind: "static",
        upstream: None,
        preset: "none",
        tls: "plain",
        php: None,
        status: "active",
        docroot: "/tmp/rp/www/demo/current",
        last_error: None,
        domains,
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
    let state = Arc::new(AppState {
        config,
        layout,
        token: None,
        db,
        secret: "test-secret".into(),
        throttle: LoginThrottle::new(),
        hooks: crate::hook::HookLimiter::new(),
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

/// The menu bar colours exactly the entry of the page that is open; the paths
/// cover every entry of the bar plus two detail pages of an already open one.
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

#[tokio::test]
async fn navigation_colours_the_open_page() {
    let (_dir, state) = state_with_token(Some(TOKEN.to_string())).await;
    let daemon = start_daemon(&state, Recorded::default(), FakeMode::Apply).await;
    let app = routes::router(Arc::clone(&state));
    let session = bootstrap(&app).await;
    let cookie = format!("{SESSION_COOKIE}={session}");

    for (path, href) in [
        ("/", "/"),
        ("/sites", "/sites"),
        ("/sites/new", "/sites"),
        ("/sites/import", "/sites"),
        ("/certificates", "/certificates"),
        ("/firewall", "/firewall"),
        ("/backups", "/backups"),
        ("/databases", "/databases"),
        ("/audit", "/audit"),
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
    with_site(state, "demo", "static").await;
    let site = state.db.site_by_slug("demo").await.unwrap().unwrap();
    let now = unix_now();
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

    let site = with_history(&state).await;
    let now = unix_now();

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
            port: 443,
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
            port: 8443,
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
    let csrf = session_csrf(app, cookie).await;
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
