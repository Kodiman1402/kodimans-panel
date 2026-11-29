//! Privileged system adapters for Kodimans Server Panel.
//!
//! Everything that touches the host (nginx, filesystem layout, certificates,
//! releases) lives here. The web layer never imports this crate directly, it
//! talks to `paneld` over `panel-ipc`.

pub mod acme;
pub mod certs;
pub mod config;
pub mod deploy;
pub mod error;
pub mod git;
pub mod layout;
pub mod nginx;
pub mod release;
pub mod users;

pub use acme::{AcmeConfig, AcmeIssuer};
pub use certs::{CertIssuer, CertPaths, OpenSslCertIssuer};
pub use config::{Config, ProfileKind, ReloadStyle};
pub use deploy::{DeployLimits, DeployOutcome, Deployer, KEEP_RELEASES};
pub use error::{Result, SystemError};
pub use git::{Checkout, GitSource, GitSourceError};
pub use layout::Layout;
pub use nginx::{ApplyReport, NginxInstaller};
pub use release::{ReleaseManager, Removal};
pub use users::{chown_group, resolve_gid};

/// Version of the panel, taken from the crate metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
