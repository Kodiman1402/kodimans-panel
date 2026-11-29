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
    GitPull {
        slug: String,
        url: String,
        branch: String,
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
}

/// Responses are tagged so that clients never have to guess.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Pong { version: String },
    Authenticated,
    Diagnose(DiagnoseReport),
    SiteApplied(SiteAppliedReport),
    NginxTested { output: String },
    DeployStarted { upload: String, max_bytes: u64 },
    Deployed(DeployReport),
    GitDeployed(GitReport),
    Releases(ReleaseListReport),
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
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "git_pull");
        assert_eq!(json["params"]["branch"], "release/2024-01");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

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
