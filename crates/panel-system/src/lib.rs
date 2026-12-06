//! Privileged system adapters for Kodimans Server Panel.
//!
//! Everything that touches the host (nginx, filesystem layout, certificates,
//! releases) lives here. The web layer never imports this crate directly, it
//! talks to `paneld` over `panel-ipc`.

pub mod acme;
pub mod backup;
pub mod backupage;
pub mod backupprobe;
pub mod catalog;
pub mod certs;
pub mod clock;
pub mod config;
pub mod cron;
pub mod ct;
pub mod database;
pub mod deploy;
pub mod dns;
pub mod docker;
pub mod dockerdaemon;
pub mod domaincheck;
pub mod error;
pub mod exec;
pub mod fail2ban;
pub mod files;
pub mod firewall;
pub mod git;
pub mod hostlog;
pub mod hostrestore;
pub mod integrity;
pub mod layout;
pub mod logs;
pub mod monitor;
pub mod netdiag;
pub mod nginx;
pub mod notify;
pub mod ownership;
pub mod pgsql;
pub mod php;
pub mod phpext;
pub mod processes;
pub mod project;
pub mod protect;
pub mod registry;
pub mod release;
pub mod remote;
pub mod restore;
pub mod services;
pub mod settings;
pub mod sftp;
pub mod sitestats;
pub mod slowlog;
pub mod ssh;
pub mod stathistory;
pub mod sysinfo;
pub mod systemcron;
pub mod ufwfiles;
pub mod update;
pub mod users;
pub mod wordpress;

pub use acme::{
    AccountContacts, AcmeConfig, AcmeIssuer, ChallengeKind, DnsRecord, EabKey, Renewal,
};
pub use backup::{BackupFile, BackupKind};
pub use backupage::AgeConfig;
pub use backupprobe::{
    PartResult as ProbePart, ProbeStatus, Report as ProbeReport, STATE_FILE as PROBE_STATE_FILE,
};
pub use certs::{CertIssuer, CertPaths, OpenSslCertIssuer, EXPIRY_WARNING_SECS};
pub use clock::local_stamp;
pub use config::{Config, ProfileKind, ReloadStyle};
pub use cron::{CronJob, MAX_JOBS as CRON_MAX_JOBS};
pub use deploy::{DeployLimits, DeployOutcome, Deployer, KEEP_RELEASES};
pub use docker::{
    Action as DockerAction, Container as DockerContainer, Docker, DockerReport,
    Image as DockerImage, Job as DockerJob, Runner as DockerRunner, Stack as DockerStackReport,
    StackAction as DockerStackAction,
};
pub use error::{Result, SystemError};
pub use firewall::{
    Action as FirewallAction, CommandRunner as FirewallRunner, Proto as FirewallProto,
    Rule as FirewallRule, Status as FirewallStatus, UnmanagedRule as FirewallUnmanagedRule,
    DEFAULT_SSH_PORT,
};
pub use git::{Checkout, GitAuth, GitSource, GitSourceError, SshKey};
pub use hostlog::{HostLog, Journal as HostLogJournal, Journalctl, Source as HostLogSource};
pub use integrity::{
    Manifest as IntegrityManifest, Report as IntegrityReport, MAX_BYTES as INTEGRITY_MAX_BYTES,
    MAX_FILES as INTEGRITY_MAX_FILES, MAX_REPORT_ROWS as INTEGRITY_MAX_ROWS,
};
pub use layout::Layout;
pub use logs::{LogTail, MAX_TAIL_BYTES};
pub use monitor::{Bucket, History as MetricsHistory, Sample as MetricsSample, Thresholds};
pub use nginx::{ApplyReport, NginxInstaller};
pub use notify::{Level as NotifyLevel, Notice, Notifier, STATE_FILE as NOTIFY_STATE_FILE};
pub use ownership::{chown_tree, ChownReport, Owner};
pub use php::{PhpInstaller, PhpSettings, PoolReport};
pub use processes::{
    Disk, DiskReport, NetReport, Process, Report as ProcessReport, DEFAULT_PROCESSES, MAX_PROCESSES,
};
pub use project::{
    unit_name as project_unit_name, Action as ProjectAction, ProjectInstaller, ProjectStatus,
};
pub use protect::{ProtectReport, ProtectState, Protector};
pub use release::{ReleaseManager, Removal};
pub use remote::{Remote, RemoteConfig, RemoteFile, RemoteReport, Runner as RemoteRunner};
pub use restore::{extract_site, RestoreReport};
pub use settings::{Net as SettingsNet, Settings};
pub use sftp::{
    Account as SftpAccount, AccountName as SftpAccountName, PublicKey as SftpKey,
    Runner as SftpRunner, Sftp, SftpReport,
};
pub use sysinfo::{CpuSample, Stats};
pub use update::{
    CommandRunner as UpdateCommandRunner, JobState as UpdateJob, PackageState as UpdatePackage,
    Runner as UpdateRunner, Target as UpdateTarget, Tool as UpdateTool, UpdateReport, Updater,
};
pub use users::{chown_group, chown_owner, resolve_gid, resolve_uid};
pub use wordpress::{Update as WpUpdate, WordPress, WpReport};

/// Version of the panel, taken from the crate metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
