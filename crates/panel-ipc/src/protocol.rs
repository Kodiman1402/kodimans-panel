//! Wire protocol between `panel-web` (unprivileged) and `paneld` (root).
//!
//! Framing: one JSON document per line, UTF-8, maximum [`MAX_FRAME_LEN`] bytes.
//! Every request carries an explicit method tag so the daemon can dispatch on
//! an allowlist instead of parsing ad-hoc strings.

use panel_core::{SiteSpec, ValidationError};
use serde::{Deserialize, Serialize};

/// Hard limit for a single request line (1 MiB).
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// Largest archive `DeployBegin`/`DeployChunk` accept (64 MiB).
///
/// This matches `client_max_body_size 64m` in the generated nginx root config,
/// so the limit enforced by nginx, the web layer and the daemon is the same.
pub const MAX_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// Raw bytes per upload chunk before base64 encoding.
///
/// 512 KiB becomes ~683 KiB of base64 plus JSON overhead, comfortably below
/// [`MAX_FRAME_LEN`].
pub const UPLOAD_CHUNK_BYTES: usize = 512 * 1024;

/// Lines a log request returns when the client does not ask for a count.
pub const DEFAULT_LOG_LINES: u32 = 100;

/// Upper bound for `lines` in [`Request::SiteLogs`].
///
/// The web layer offers 100/200/500; the cap keeps a single frame well below
/// [`MAX_FRAME_LEN`] even with long access-log lines.
pub const MAX_LOG_LINES: u32 = 500;

/// Which nginx log of a site to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogKind {
    /// `<logs>/<slug>.access.log`
    Access,
    /// `<logs>/<slug>.error.log`
    Error,
}

impl LogKind {
    /// File-name segment, e.g. `access` for `<slug>.access.log`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Error => "error",
        }
    }

    /// Parse the query-string/CLI spelling (`access`, `error`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "access" => Some(Self::Access),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    /// The other log, for the link that switches the view.
    pub fn other(self) -> Self {
        match self {
            Self::Access => Self::Error,
            Self::Error => Self::Access,
        }
    }
}

/// Requests the daemon accepts. Anything else is rejected before touching the
/// system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Request {
    /// Must be the first message on every connection.
    Authenticate {
        token: String,
    },
    Ping,
    /// Read-only system report, used by `panelctl doctor`.
    Diagnose,
    /// Render, test and activate a vhost (with rollback on failure).
    SiteApply {
        spec: SiteSpec,
    },
    /// Deactivate and delete a vhost.
    SiteRemove {
        slug: String,
    },
    /// Validate the nginx configuration without changing anything.
    NginxTest,
    /// Open a staging file for a ZIP deploy of `slug`.
    ///
    /// The response is [`Response::DeployStarted`] with an opaque upload id.
    /// At most one upload per site is expected at a time, but the daemon keys
    /// uploads by id, so parallel deploys never share a file.
    DeployBegin {
        slug: String,
    },
    /// Append one base64 chunk (see [`crate::encode_upload_chunk`]).
    DeployChunk {
        upload: String,
        data: String,
    },
    /// Unpack the archive into a new release, activate it and prune old ones.
    DeployCommit {
        upload: String,
    },
    /// Throw an upload away (user cancelled, connection broke, wrong file).
    DeployAbort {
        upload: String,
    },
    /// Clone a Git repository and deploy its working tree as a new release.
    ///
    /// The daemon validates `url`/`branch` again (the web layer only pre-checks
    /// the form), clones into a staging directory below `uploads/`, copies the
    /// tree into a release and activates it. `branch` empty means `main`.
    ///
    /// `token` is the access token for a private repository (`None` for public
    /// ones) and `token_user` the user name that goes with it (`None` means
    /// `x-access-token`). The daemon never logs either: like
    /// [`Request::Authenticate`]`::token`, they are credentials in the request.
    GitPull {
        slug: String,
        url: String,
        branch: String,
        #[serde(default)]
        token: Option<String>,
        #[serde(default)]
        token_user: Option<String>,
    },
    /// Point `current` at an existing release again (rollback).
    ///
    /// `release` is the directory name from [`DeployReport::release`]; the
    /// daemon looks it up below `www/<slug>/releases` instead of joining a
    /// path, so a client cannot address anything else. The archive is not
    /// touched: only the symlink moves.
    ReleaseActivate {
        slug: String,
        release: String,
    },
    /// Delete one release directory that is not the active one.
    ///
    /// `release` is resolved like in [`Request::ReleaseActivate`]. The active
    /// release is refused with `release_active`, so the docroot keeps pointing
    /// at files that exist.
    ReleaseRemove {
        slug: String,
        release: String,
    },
    /// List the release directories of a site, newest first.
    ///
    /// Only directory names travel: a client displays them and passes one back
    /// to [`Request::ReleaseActivate`] or [`Request::ReleaseRemove`], it never
    /// builds a path from them.
    ReleaseList {
        slug: String,
    },
    /// Read the last lines of one nginx log of a site.
    ///
    /// Read-only. `lines` is clamped to `1..=MAX_LOG_LINES`, and the daemon
    /// only reads the tail of the file (`MAX_TAIL_BYTES`), so a large log
    /// cannot be pulled through the socket. A site whose log does not exist
    /// yet answers with an empty, `missing` report instead of an error.
    SiteLogs {
        slug: String,
        which: LogKind,
        lines: u32,
    },
    /// Inspect the certificate of one site.
    ///
    /// Read-only. The certificate lives below `<ssl>/<slug>` with mode 0700 and
    /// belongs to root, so the unprivileged UI cannot read it; the daemon reads
    /// the facts (subject, issuer, validity, SANs) once and sends them.
    CertificateStatus {
        slug: String,
    },
    /// Inspect every certificate below `<ssl>`.
    ///
    /// Used by the overview page: one request instead of one per site. Only
    /// directories that hold a `fullchain.pem` are reported, because those are
    /// the ones nginx serves.
    CertificateList,
    /// List the files in the backup directory.
    ///
    /// Read-only. `/var/backups/kodimans-panel` is `0700 root`, so the
    /// unprivileged UI cannot list it; the daemon sends names, sizes and
    /// modification times, never contents — the copies hold the session table
    /// and the password hashes.
    BackupList,
    /// Start one backup run through `panel-backup.service`.
    ///
    /// The daemon does not run the helper itself: the unit carries the sandbox
    /// (read-only `/etc`, write access only below `/var/backups`), so a manual
    /// run produces the same copy as the nightly timer. The call returns once
    /// systemd accepted the job, not when the copy is complete.
    BackupRun,
    /// Delete one file from the backup directory.
    ///
    /// `file` is a **name**, not a path — the same gate as [`Request::SiteRestore`]:
    /// no path separator, and `.`/`..` are rejected outright. The daemon resolves
    /// it inside its own backup directory and removes it as root. Only regular
    /// files are accepted; a symlink or a directory is refused. Deletion is
    /// permanent: the next run of `panel-backup` writes the *current* state, not
    /// the deleted copy.
    BackupRemove {
        file: String,
    },
    /// Restore one site from a `www-YYYY-MM-DD.tgz` backup.
    ///
    /// `file` is a **name**, not a path: the daemon only accepts a plain file
    /// name from [`Request::BackupList`] (prefix `www-`, suffix `.tgz`, no
    /// separators) and resolves it inside the backup directory. The archive's
    /// active release is unpacked into a staging directory and copied into a
    /// **new** release, so the live one is never written in place and the
    /// previous one stays available for a rollback.
    SiteRestore {
        slug: String,
        file: String,
    },
    /// Load, CPU, memory, uptime and disk usage of the host.
    ///
    /// Read-only and cheap: `/proc` files and one `statvfs`. The CPU percentage
    /// is the delta to the previous call, so the first call after a daemon
    /// restart reports the average since boot (`cpu_percent: None`).
    SystemStats,
}

/// Responses are tagged so that clients never have to guess.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Pong {
        version: String,
    },
    Authenticated,
    Diagnose(DiagnoseReport),
    SiteApplied(SiteAppliedReport),
    NginxTested {
        output: String,
    },
    DeployStarted {
        upload: String,
        max_bytes: u64,
    },
    Deployed(DeployReport),
    GitDeployed(GitReport),
    Releases(ReleaseListReport),
    Logs(SiteLogsReport),
    Certificate(CertificateReport),
    Certificates(CertificateListReport),
    Backups(BackupListReport),
    /// `panel-backup.service` accepted the job.
    BackupStarted {
        unit: String,
    },
    /// The daemon removed one file from the backup directory.
    BackupRemoved {
        file: String,
    },
    /// A site was restored from a backup into a new release.
    SiteRestored(SiteRestoredReport),
    /// Host metrics for the dashboard.
    SystemStats(SystemStatsReport),
    Error(RpcError),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[error("{code}: {message}")]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

impl RpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn unauthorized() -> Self {
        Self::new("unauthorized", "missing or invalid daemon token")
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_request", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", message)
    }

    pub fn from_validation(err: &ValidationError) -> Self {
        Self::new("validation", err.to_string())
    }
}

/// Result of `SiteApply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteAppliedReport {
    pub slug: String,
    pub config_path: String,
    pub docroot: String,
    pub reloaded: bool,
    pub nginx_output: String,
}

/// Result of `Request::SiteLogs`.
///
/// `path` is the absolute file the daemon read, so the operator can find it on
/// the shell (`tail -f`); the lines themselves are already the selected tail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteLogsReport {
    pub slug: String,
    pub which: LogKind,
    pub path: String,
    /// Lines, oldest first. Empty when the file is missing or empty.
    pub lines: Vec<String>,
    /// Size of the whole file when it was read (0 when missing).
    pub bytes: u64,
    /// True when older lines were dropped (long file or more lines than asked).
    pub truncated: bool,
    /// True when nginx has not written this log yet.
    pub missing: bool,
}

/// Health of one certificate directory.
///
/// The first two states describe the filesystem, the other three the
/// certificate itself; the web layer colours them and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertState {
    /// No `fullchain.pem`: a TLS vhost for this site cannot work.
    Missing,
    /// The file exists, but `openssl` cannot read a certificate out of it.
    Unreadable,
    /// `notAfter` is in the past.
    Expired,
    /// Fewer than 30 days left — the renewal window of `paneld`.
    Expiring,
    Valid,
}

/// Result of `Request::CertificateStatus` / one row of `CertificateList`.
///
/// `days_left` is `None` when the file could not be read; `error` then says
/// why. Everything else is `None`/empty for a certificate that does not carry
/// the field (a self-signed pair without SANs, for example).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateReport {
    pub slug: String,
    /// Directory the daemon inspected, so the operator can `ls` it.
    pub dir: String,
    /// `<dir>/fullchain.pem`.
    pub fullchain: String,
    pub state: CertState,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    /// Whole days until `not_after`, negative once expired.
    pub days_left: Option<i64>,
    /// DNS names from the certificate's subject alternative name extension.
    pub names: Vec<String>,
    /// Subject and issuer in RFC 2253 form; equal for a self-signed pair.
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub self_signed: bool,
    /// True when `acme.json` sits next to the certificate: `paneld` renews it
    /// automatically. Self-signed pairs are only replaced when the site is
    /// saved again.
    pub managed: bool,
    /// Why the certificate could not be read (`state == unreadable`).
    pub error: Option<String>,
}

/// Result of `Request::CertificateList`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateListReport {
    /// Report of every site certificate, the most urgent first.
    pub certs: Vec<CertificateReport>,
}

/// Which part of the panel a backup file holds.
///
/// The variants mirror the four files `panel-backup` writes per run; `Other`
/// keeps an operator's own copy visible instead of hiding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    /// `panel-YYYY-MM-DD.db`
    Database,
    /// `paneld-etc-YYYY-MM-DD.tgz` — `/etc/paneld` and `/etc/kodimans`
    PaneldEtc,
    /// `nginx-sites-YYYY-MM-DD.tgz`
    NginxSites,
    /// `www-YYYY-MM-DD.tgz`
    Www,
    /// Not one of the patterns above.
    Other,
}

/// One file in the backup directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEntry {
    /// File name only; `BackupListReport::dir` says where it lives.
    pub file: String,
    pub kind: BackupKind,
    /// `YYYY-MM-DD` from the file name, `None` for unknown files.
    pub date: Option<String>,
    pub bytes: u64,
    /// Modification time in Unix seconds.
    pub modified: i64,
}

/// Result of `Request::BackupList`.
///
/// `missing` means the directory does not exist yet: a fresh install has no
/// backups, which is a state and not an error. `keep_days` is the retention the
/// helper applies, so the page can explain why old copies disappear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupListReport {
    pub dir: String,
    pub keep_days: u32,
    pub missing: bool,
    /// Newest first.
    pub entries: Vec<BackupEntry>,
}

/// Result of `Request::SystemStats`.
///
/// Flat and all-optional: a macOS sandbox has no `/proc`, and a dashboard must
/// render "nicht verfügbar" instead of failing. Byte values are bytes, not KiB,
/// so the view can format them without guessing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemStatsReport {
    /// Load average in hundredths (`52` = `0.52`); integers keep the report
    /// `Eq`, which `Response` requires, without losing two decimal places.
    pub load1_hundredths: Option<u16>,
    pub load5_hundredths: Option<u16>,
    pub load15_hundredths: Option<u16>,
    pub cores: Option<u32>,
    /// Percentage since the previous request; `None` on the first request.
    pub cpu_percent: Option<u8>,
    pub memory_total: Option<u64>,
    pub memory_available: Option<u64>,
    pub uptime_secs: Option<u64>,
    /// Filesystem of the panel root (where releases and the database live).
    pub disk_path: String,
    pub disk_total: Option<u64>,
    pub disk_available: Option<u64>,
}

/// Result of `Request::SiteRestore`.
///
/// `release` is the new release directory the daemon created (not the one from
/// the archive), so the page can link to the history. `source_release` says
/// which release inside the backup was restored, which is what an operator
/// recognises when the backup is older than the live site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteRestoredReport {
    pub slug: String,
    /// Backup file name the data came from.
    pub file: String,
    pub source_release: String,
    /// Name of the new release below `www/<slug>/releases`.
    pub release: String,
    pub files: u64,
    pub bytes: u64,
    /// Entries skipped on purpose (symlinks, hardlinks, …).
    pub skipped: u64,
}

/// Result of `DeployCommit`.
///
/// `release` is the directory name below `www/<slug>/releases`, not a path: the
/// web layer only stores and displays it, the daemon owns the filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployReport {
    pub slug: String,
    pub release: String,
    /// Number of regular files written.
    pub files: u64,
    /// Number of bytes written (uncompressed).
    pub bytes: u64,
}

/// Result of `GitPull`.
///
/// `release` is the directory name below `www/<slug>/releases`; `commit` is the
/// full hash of the deployed revision, which the web layer stores in its deploy
/// history so a release can be traced back to a commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitReport {
    pub slug: String,
    pub release: String,
    /// Number of regular files written.
    pub files: u64,
    /// Number of bytes written.
    pub bytes: u64,
    /// Commit `HEAD` pointed at after the clone.
    pub commit: String,
}

/// Result of `ReleaseList`.
///
/// `active` is the release `current` points at, so a client can mark the row
/// that is currently served without a second request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseListReport {
    pub slug: String,
    /// Directory names below `www/<slug>/releases`, newest first.
    pub releases: Vec<String>,
    #[serde(default)]
    pub active: Option<String>,
}

/// Snapshot of the daemon's view of the system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnoseReport {
    pub version: String,
    pub profile: String,
    pub root: String,
    pub nginx_bin: String,
    pub nginx_version: String,
    pub reload_style: String,
    pub socket: String,
    /// ACME directory URL, or `None` when Let's Encrypt is not configured.
    #[serde(default)]
    pub acme: Option<String>,
    pub paths: Vec<PathCheck>,
    pub warnings: Vec<String>,
    /// Slugs of currently enabled vhosts.
    #[serde(default)]
    pub sites: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathCheck {
    pub path: String,
    pub exists: bool,
    pub writable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_core::{RewritePreset, SiteKind, TlsState, Upstream};

    fn demo_spec() -> SiteSpec {
        SiteSpec::new(
            "Demo",
            "example.com",
            vec!["www.example.com".to_string()],
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
            },
            RewritePreset::None,
        )
        .unwrap()
        .with_tls(TlsState::SelfSigned)
    }

    #[test]
    fn ping_uses_adjacent_tags() {
        let json = serde_json::to_value(Request::Ping).unwrap();
        assert_eq!(json, serde_json::json!({ "method": "ping" }));

        let json = serde_json::to_value(Response::Pong {
            version: "0.1.0".into(),
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "status": "pong", "data": { "version": "0.1.0" } })
        );
    }

    #[test]
    fn site_apply_carries_the_spec() {
        let req = Request::SiteApply { spec: demo_spec() };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["method"], "site_apply");
        assert_eq!(json["params"]["spec"]["slug"], "demo");
        assert_eq!(json["params"]["spec"]["primary_domain"], "example.com");
        assert_eq!(json["params"]["spec"]["tls"], "self_signed");

        let back: Request = serde_json::from_value(json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn site_apply_rejects_invalid_spec_on_decode() {
        let json = serde_json::json!({
            "method": "site_apply",
            "params": {
                "spec": {
                    "slug": "demo",
                    "primary_domain": "../etc/passwd",
                    "aliases": [],
                    "kind": { "type": "static" }
                }
            }
        });
        assert!(serde_json::from_value::<Request>(json).is_err());
    }

    #[test]
    fn unknown_methods_are_rejected() {
        let json = serde_json::json!({ "method": "exec_shell", "params": { "cmd": "rm -rf /" } });
        assert!(serde_json::from_value::<Request>(json).is_err());
    }

    #[test]
    fn deploy_upload_roundtrips() {
        let begin = Request::DeployBegin {
            slug: "demo".into(),
        };
        assert_eq!(
            serde_json::to_value(&begin).unwrap(),
            serde_json::json!({ "method": "deploy_begin", "params": { "slug": "demo" } })
        );

        let chunk = Request::DeployChunk {
            upload: "abc123".into(),
            data: crate::encode_upload_chunk(b"PK\x03\x04"),
        };
        let json = serde_json::to_value(&chunk).unwrap();
        assert_eq!(json["method"], "deploy_chunk");
        assert_eq!(
            serde_json::from_value::<Request>(json).unwrap(),
            chunk,
            "binary bytes survive the base64 hop"
        );

        let report = Response::Deployed(DeployReport {
            slug: "demo".into(),
            release: "0000000001-000000000".into(),
            files: 3,
            bytes: 42,
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "deployed");
        assert_eq!(json["data"]["release"], "0000000001-000000000");
    }

    #[test]
    fn deploy_requests_need_their_arguments() {
        let json = serde_json::json!({ "method": "deploy_commit", "params": {} });
        assert!(serde_json::from_value::<Request>(json).is_err());
    }

    #[test]
    fn git_pull_roundtrips_with_its_commit() {
        let request = Request::GitPull {
            slug: "demo".into(),
            url: "https://example.com/owner/repo.git".into(),
            branch: "release/2024-01".into(),
            token: Some("ghp_secret".into()),
            token_user: Some("oauth2".into()),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "git_pull");
        assert_eq!(json["params"]["branch"], "release/2024-01");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // The credentials are optional: a public repository pulls without them,
        // and an older client that does not know the fields still works.
        let public = serde_json::json!({
            "method": "git_pull",
            "params": { "slug": "demo", "url": "https://example.com/r.git", "branch": "main" }
        });
        let parsed: Request = serde_json::from_value(public).unwrap();
        assert_eq!(
            parsed,
            Request::GitPull {
                slug: "demo".into(),
                url: "https://example.com/r.git".into(),
                branch: "main".into(),
                token: None,
                token_user: None,
            }
        );

        // Every argument is mandatory: no pull without a repository.
        for params in [
            serde_json::json!({ "slug": "demo" }),
            serde_json::json!({ "slug": "demo", "url": "https://example.com/r.git" }),
            serde_json::json!({ "url": "https://example.com/r.git", "branch": "main" }),
        ] {
            let json = serde_json::json!({ "method": "git_pull", "params": params });
            assert!(serde_json::from_value::<Request>(json).is_err());
        }

        let report = Response::GitDeployed(GitReport {
            slug: "demo".into(),
            release: "0000000001-000000000".into(),
            files: 7,
            bytes: 1024,
            commit: "0123456789abcdef0123456789abcdef01234567".into(),
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "git_deployed");
        assert_eq!(json["data"]["files"], 7);
        assert_eq!(
            json["data"]["commit"],
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), report);
    }

    #[test]
    fn release_activate_and_remove_round_trip() {
        let request = Request::ReleaseActivate {
            slug: "demo".into(),
            release: "0000000001-000000000".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "release_activate");
        assert_eq!(json["params"]["release"], "0000000001-000000000");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let request = Request::ReleaseRemove {
            slug: "demo".into(),
            release: "0000000000-000000001".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "release_remove");
        assert_eq!(json["params"]["slug"], "demo");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // Both arguments are mandatory in either direction.
        let missing =
            serde_json::json!({ "method": "release_activate", "params": { "slug": "demo" } });
        assert!(serde_json::from_value::<Request>(missing).is_err());
        let missing =
            serde_json::json!({ "method": "release_remove", "params": { "slug": "demo" } });
        assert!(serde_json::from_value::<Request>(missing).is_err());
    }

    #[test]
    fn release_list_round_trips() {
        let request = Request::ReleaseList {
            slug: "demo".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "release_list");
        assert_eq!(json["params"]["slug"], "demo");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // The slug is mandatory: without it a listing could only be guessed.
        let missing = serde_json::json!({ "method": "release_list", "params": {} });
        assert!(serde_json::from_value::<Request>(missing).is_err());

        let report = Response::Releases(ReleaseListReport {
            slug: "demo".into(),
            releases: vec!["0000000002-000000000".into(), "0000000001-000000000".into()],
            active: Some("0000000002-000000000".into()),
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "releases");
        assert_eq!(json["data"]["releases"][0], "0000000002-000000000");
        assert_eq!(json["data"]["active"], "0000000002-000000000");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), report);

        // A site whose `current` link does not resolve yet reports no active
        // release instead of failing the whole listing.
        let json = serde_json::json!({
            "status": "releases",
            "data": { "slug": "demo", "releases": [] }
        });
        assert_eq!(
            serde_json::from_value::<Response>(json).unwrap(),
            Response::Releases(ReleaseListReport {
                slug: "demo".into(),
                releases: Vec::new(),
                active: None,
            })
        );
    }

    #[test]
    fn site_logs_round_trips() {
        let request = Request::SiteLogs {
            slug: "demo".into(),
            which: LogKind::Error,
            lines: 50,
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "site_logs");
        assert_eq!(json["params"]["which"], "error");
        assert_eq!(json["params"]["lines"], 50);
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // The daemon builds a path from `which`, so an unknown value must not
        // silently become the access log.
        let unknown = serde_json::json!({
            "method": "site_logs",
            "params": { "slug": "demo", "which": "auth", "lines": 10 }
        });
        assert!(serde_json::from_value::<Request>(unknown).is_err());

        let report = Response::Logs(SiteLogsReport {
            slug: "demo".into(),
            which: LogKind::Access,
            path: "/var/log/nginx/demo.access.log".into(),
            lines: vec!["1.2.3.4 - - \"GET / HTTP/1.1\" 200".into()],
            bytes: 4096,
            truncated: true,
            missing: false,
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "logs");
        assert_eq!(json["data"]["which"], "access");
        assert_eq!(json["data"]["truncated"], true);
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), report);
    }

    #[test]
    fn log_kind_maps_both_directions() {
        assert_eq!(LogKind::parse("access"), Some(LogKind::Access));
        assert_eq!(LogKind::parse("error"), Some(LogKind::Error));
        assert_eq!(LogKind::parse("ACCESS"), None);
        assert_eq!(LogKind::Access.as_str(), "access");
        assert_eq!(LogKind::Error.as_str(), "error");
        assert_eq!(LogKind::Access.other(), LogKind::Error);
        assert_eq!(LogKind::Error.other(), LogKind::Access);
    }

    #[test]
    fn upload_limits_leave_room_for_the_frame() {
        let base64_len = crate::encode_upload_chunk(&vec![0u8; UPLOAD_CHUNK_BYTES]).len();
        assert!(base64_len + 128 < MAX_FRAME_LEN);
        // A larger protocol limit would only ever be cut off by the proxy
        // (`client_max_body_size 64m`).
        const {
            assert!(MAX_UPLOAD_BYTES <= 64 * 1024 * 1024);
        }
    }

    #[test]
    fn certificate_status_roundtrips_and_keeps_its_state() {
        let request = Request::CertificateStatus {
            slug: "demo".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "method": "certificate_status", "params": { "slug": "demo" } })
        );

        let list = serde_json::to_value(Request::CertificateList).unwrap();
        assert_eq!(list, serde_json::json!({ "method": "certificate_list" }));
        assert_eq!(
            serde_json::from_value::<Request>(list).unwrap(),
            Request::CertificateList
        );

        let report = CertificateReport {
            slug: "demo".into(),
            dir: "/var/lib/paneld/certs/demo".into(),
            fullchain: "/var/lib/paneld/certs/demo/fullchain.pem".into(),
            state: CertState::Expiring,
            not_before: Some(1_795_971_130),
            not_after: Some(1_803_000_000),
            days_left: Some(12),
            names: vec!["example.com".into(), "www.example.com".into()],
            subject: Some("CN=example.com".into()),
            issuer: Some("CN=R3,O=Let's Encrypt,C=US".into()),
            self_signed: false,
            managed: true,
            error: None,
        };
        let response = Response::Certificates(CertificateListReport {
            certs: vec![report.clone()],
        });
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "certificates");
        assert_eq!(json["data"]["certs"][0]["state"], "expiring");
        assert_eq!(json["data"]["certs"][0]["days_left"], 12);
        assert_eq!(json["data"]["certs"][0]["managed"], true);
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);

        let single = serde_json::to_value(Response::Certificate(report)).unwrap();
        assert_eq!(single["status"], "certificate");
        assert_eq!(single["data"]["state"], "expiring");
    }

    /// The daemon builds a path from the slug, so a request without one (or
    /// with an unknown state in a response) must not decode.
    #[test]
    fn certificate_requests_need_their_arguments() {
        let json = serde_json::json!({ "method": "certificate_status", "params": {} });
        assert!(serde_json::from_value::<Request>(json).is_err());

        let json = serde_json::json!({
            "status": "certificate",
            "data": { "slug": "demo", "state": "renewing" }
        });
        assert!(serde_json::from_value::<Response>(json).is_err());
    }

    #[test]
    fn backup_list_and_run_round_trip() {
        assert_eq!(
            serde_json::to_value(Request::BackupList).unwrap(),
            serde_json::json!({ "method": "backup_list" })
        );
        assert_eq!(
            serde_json::to_value(Request::BackupRun).unwrap(),
            serde_json::json!({ "method": "backup_run" })
        );
        for request in [Request::BackupList, Request::BackupRun] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
        }

        let report = BackupListReport {
            dir: "/var/backups/kodimans-panel".into(),
            keep_days: 14,
            missing: false,
            entries: vec![
                BackupEntry {
                    file: "panel-2026-11-29.db".into(),
                    kind: BackupKind::Database,
                    date: Some("2026-11-29".into()),
                    bytes: 40_960,
                    modified: 1_796_000_000,
                },
                BackupEntry {
                    file: "notiz.txt".into(),
                    kind: BackupKind::Other,
                    date: None,
                    bytes: 12,
                    modified: 1_795_000_000,
                },
            ],
        };
        let response = Response::Backups(report);
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "backups");
        assert_eq!(json["data"]["keep_days"], 14);
        assert_eq!(json["data"]["entries"][0]["kind"], "database");
        assert_eq!(json["data"]["entries"][0]["date"], "2026-11-29");
        assert_eq!(json["data"]["entries"][1]["kind"], "other");
        assert_eq!(json["data"]["entries"][1]["date"], serde_json::Value::Null);
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);

        let started = Response::BackupStarted {
            unit: "panel-backup.service".into(),
        };
        let json = serde_json::to_value(&started).unwrap();
        assert_eq!(json["status"], "backup_started");
        assert_eq!(json["data"]["unit"], "panel-backup.service");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), started);
    }

    /// Deleting is a struct variant like `SiteRestore`: the name is mandatory in
    /// both directions, so no client can ask for "delete everything".
    #[test]
    fn backup_remove_round_trips_with_its_file_name() {
        let request = Request::BackupRemove {
            file: "www-2026-11-29.tgz".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "backup_remove");
        assert_eq!(json["params"]["file"], "www-2026-11-29.tgz");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let missing = serde_json::json!({ "method": "backup_remove", "params": {} });
        assert!(serde_json::from_value::<Request>(missing).is_err());

        let removed = Response::BackupRemoved {
            file: "www-2026-11-29.tgz".into(),
        };
        let json = serde_json::to_value(&removed).unwrap();
        assert_eq!(json["status"], "backup_removed");
        assert_eq!(json["data"]["file"], "www-2026-11-29.tgz");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), removed);
    }

    /// A client shows the kind, so an unknown one must not decode silently.
    #[test]
    fn an_unknown_backup_kind_is_rejected() {
        let json = serde_json::json!({
            "status": "backups",
            "data": {
                "dir": "/var/backups/kodimans-panel",
                "keep_days": 14,
                "missing": false,
                "entries": [
                    { "file": "x.zip", "kind": "zip", "date": null, "bytes": 1, "modified": 0 }
                ]
            }
        });
        assert!(serde_json::from_value::<Response>(json).is_err());
    }

    #[test]
    fn error_responses_are_structured() {
        let resp = Response::Error(RpcError::from_validation(
            &ValidationError::DomainDuplicate("example.com".into()),
        ));
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["status"], "error");
        assert_eq!(json["data"]["code"], "validation");
        assert!(json["data"]["message"]
            .as_str()
            .unwrap()
            .contains("example.com"));
    }
}
