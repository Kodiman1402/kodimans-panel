//! IPC layer between the unprivileged web process and the privileged daemon.
//!
//! Design constraints (see `docs/ARCHITECTURE.md`):
//! * `paneld` never opens a network listener, only a Unix socket with 0600.
//! * Requests are an allowlisted, typed enum — no shell strings, no "eval".
//! * Every request is re-validated in the daemon, even if the web layer already
//!   validated it.
//! * Frames are newline delimited JSON, capped at [`MAX_FRAME_LEN`].

pub mod client;
pub mod error;
pub mod framing;
pub mod protocol;
pub mod server;
pub mod upload;

pub use client::{Client, IpcError};
pub use error::FrameError;
pub use protocol::{
    BackupEntry, BackupKind, BackupListReport, CertState, CertificateListReport, CertificateReport,
    CronJobReport, CronListReport, DatabaseAccessReport, DatabaseStatusReport, DeployReport,
    DiagnoseReport, FirewallReport, FirewallRuleReport, FirewallUnmanagedReport, GitReport,
    LogKind, NotifyReport, NotifyTopicReport, OwnershipReport, PathCheck, ReleaseListReport,
    Request, Response, RpcError, ScannedSite, SiteAppliedReport, SiteLogsReport,
    SiteRestoredReport, SystemStatsReport, DEFAULT_LOG_LINES, MAX_FRAME_LEN, MAX_LOG_LINES,
    MAX_UPLOAD_BYTES, UPLOAD_CHUNK_BYTES,
};
pub use server::{constant_time_eq, Handler, ServeError, Server};
pub use upload::{decode_upload_chunk, encode_upload_chunk};
