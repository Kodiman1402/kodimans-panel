//! Privileged system adapters for Kodimans Server Panel.
//!
//! Everything that touches the host (nginx, filesystem layout, certificates,
//! releases) lives here. The web layer never imports this crate directly, it
//! talks to `paneld` over `panel-ipc`.

pub mod acme;
pub mod backup;
pub mod certs;
pub mod clock;
pub mod config;
pub mod deploy;
pub mod error;
pub mod git;
pub mod layout;
pub mod logs;
pub mod nginx;
pub mod php;
pub mod release;
pub mod restore;
pub mod sysinfo;
pub mod users;

pub use acme::{AcmeConfig, AcmeIssuer};
pub use backup::{BackupFile, BackupKind};
pub use certs::{CertIssuer, CertPaths, OpenSslCertIssuer, EXPIRY_WARNING_SECS};
pub use clock::local_stamp;
pub use config::{Config, ProfileKind, ReloadStyle};
pub use deploy::{DeployLimits, DeployOutcome, Deployer, KEEP_RELEASES};
pub use error::{Result, SystemError};
pub use git::{Checkout, GitAuth, GitSource, GitSourceError};
pub use layout::Layout;
pub use logs::{LogTail, MAX_TAIL_BYTES};
pub use nginx::{ApplyReport, NginxInstaller};
pub use php::{PhpInstaller, PoolReport};
pub use release::{ReleaseManager, Removal};
pub use restore::{extract_site, RestoreReport};
pub use sysinfo::{CpuSample, Stats};
pub use users::{chown_group, resolve_gid};

/// Version of the panel, taken from the crate metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
