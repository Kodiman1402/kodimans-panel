//! Pure domain logic for Kodimans Server Panel.
//!
//! This crate contains **no IO** and no knowledge about nginx, the filesystem
//! layout or the operating system. Everything here is deterministic and unit
//! tested, which is what makes the security relevant validation rules
//! (domains, slugs, path traversal) reviewable in one place.

pub mod domain;
pub mod error;
pub mod password;
pub mod path;
pub mod site;
pub mod slug;

pub use domain::Domain;
pub use error::ValidationError;
pub use password::{validate_password, validate_username};
pub use path::{ensure_within, sanitize_zip_entry};
pub use site::{PhpVersion, RewritePreset, SiteKind, SiteSpec, TlsState, Upstream};
pub use slug::Slug;

/// Maximum length of a DNS name in presentation form (RFC 1035).
pub const MAX_DOMAIN_LEN: usize = 253;
/// Maximum length of a single DNS label.
pub const MAX_LABEL_LEN: usize = 63;
/// Maximum length of a site slug (kept short because macOS limits PATH_MAX to 1024).
pub const MAX_SLUG_LEN: usize = 40;
