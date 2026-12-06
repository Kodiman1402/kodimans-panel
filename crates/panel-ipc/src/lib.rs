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
    BackupEntry, BackupKind, BackupListReport, BackupProbePart, BackupProbeReport,
    BackupProbeStatus, CertState, CertificateListReport, CertificateReport, CronJobReport,
    CronJobStateReport, CronListReport, CronRunReport, CtDomain, CtReport, CtState,
    DatabaseAccessReport, DatabaseDumpReport, DatabaseGrantsReport, DatabaseKilledReport,
    DatabaseProcessReport, DatabaseProcessesReport, DatabaseQueryReport, DatabaseRestoreReport,
    DatabaseSlowReport, DatabaseStatusReport, DatabaseTableReport, DatabaseTablesReport,
    DeployReport, DiagnoseReport, DiskEntry, DiskReport, DnsTxtRecord, DockerContainerReport,
    DockerDaemonReport, DockerDiskReport, DockerImageReport, DockerJobReport, DockerNetworkReport,
    DockerRegistryEntryReport, DockerRegistryReport, DockerReport, DockerStackReport,
    DockerTemplateReport, DockerVolumeReport, DomainCheckReport, DomainStatusReport,
    FileChunkReport, FileEntryReport, FileListingReport, FilePreviewReport, FileTrashEntryReport,
    FileTrashReport, FirewallForwardReport, FirewallReport, FirewallRuleReport,
    FirewallUnmanagedReport, GitReport, HostLogReport, HostLogSource, IntegrityReport, JailReport,
    JailStatusReport, LogKind, MetricsBucket, MetricsPoint, MetricsReport, MetricsThresholds,
    NetProbeReport, NetReport, NotifyReport, NotifyTopicReport, OwnershipReport, PathCheck,
    PhpExtensionsReport, PhpModuleReport, PhpReport, PhpSettingsReport, PhpVersionModulesReport,
    PostgresAccessReport, PostgresActivityReport, PostgresDatabaseReport, PostgresDumpReport,
    PostgresProcessReport, PostgresReport, PostgresRestoreReport, PostgresTableReport,
    PostgresTablesReport, ProcessEntry, ProcessReport, ProjectReport, ProtectReport,
    ReleaseListReport, RemoteBackupFileReport, RemoteBackupReport, Request, Response, RpcError,
    ScannedSite, SecurityAdmin, SecurityCheck, SecurityLevel, SecurityReport, ServiceAction,
    ServiceListReport, ServiceUnitReport, SftpAccountReport, SftpReport, SiteAgentStat,
    SiteAppliedReport, SiteDayStat, SiteDayVisitors, SiteHistoryDay, SiteLogsReport, SitePathStat,
    SiteRestoredReport, SiteSourceStat, SiteStatsHistoryReport, SiteStatsReport, SiteUptime,
    SlowQueryReport, SshKeyReport, SshReport, SshSettingsReport, StackVerb, SystemCronJobReport,
    SystemCronReport, SystemStatsReport, TemplateSource, UnitHealth, UpdateJobReport,
    UpdatePackageReport, UpdateReport, UptimeReport, UptimeState, WordPressReport,
    WordPressUpdateReport, CRITICAL_UNITS, DEFAULT_HOST_LOG_LINES, DEFAULT_LOG_LINES,
    DEFAULT_PROCESSES, DEFAULT_SITE_HISTORY_DAYS, DEFAULT_SITE_STATS_DAYS, DIRECT_REFERRER,
    MAX_FRAME_LEN, MAX_HOST_LOG_LINES, MAX_LOG_LINES, MAX_PROCESSES, MAX_SITE_HISTORY_DAYS,
    MAX_UPLOAD_BYTES, MAX_WORDPRESS_LISTED, RECENT_POINTS, SITE_HISTORY_WINDOWS,
    SITE_STATS_WINDOWS, UPLOAD_CHUNK_BYTES, UPTIME_FAILURE_THRESHOLD,
};
pub use server::{constant_time_eq, Handler, ServeError, Server};
pub use upload::{decode_bytes, decode_upload_chunk, encode_bytes, encode_upload_chunk};
