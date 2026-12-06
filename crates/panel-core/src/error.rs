use thiserror::Error;

/// Every rule a site definition has to satisfy before it may reach `paneld`.
///
/// The same rules run twice: once in the web layer for immediate feedback and
/// once again inside the privileged daemon, because the web layer is not
/// trusted (defense in depth).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("domain must not be empty")]
    DomainEmpty,

    #[error("domain is longer than 253 characters")]
    DomainTooLong,

    #[error("`{0}` contains non-ASCII characters; punycode (xn--) input is required for IDNs")]
    NonAscii(String),

    #[error("`{0}` is not a fully qualified domain name (a dot is required)")]
    MissingDot(String),

    #[error("`{0}` is not a valid top level domain (at least two letters)")]
    InvalidTld(String),

    #[error("domain label is empty (consecutive dots)")]
    LabelEmpty,

    #[error("domain label `{0}` is longer than 63 characters")]
    LabelTooLong(String),

    #[error("domain label `{0}` must not start or end with a hyphen")]
    LabelHyphen(String),

    #[error("domain label `{0}` may only contain letters, digits and hyphens")]
    LabelChars(String),

    #[error("IP addresses cannot be used as site domains: `{0}`")]
    IpAddress(String),

    #[error("wildcard domains are not supported yet: `{0}`")]
    Wildcard(String),

    #[error("`{0}` is a reserved name and cannot be used")]
    Reserved(String),

    #[error("slug `{0}` is invalid: it must match ^[a-z0-9][a-z0-9-]{{1,39}}$")]
    SlugInvalid(String),

    #[error("slug `{0}` is reserved")]
    SlugReserved(String),

    #[error("slug `{0}` is too long (max 40 characters)")]
    SlugTooLong(String),

    #[error("path `{0}` escapes the allowed root directory")]
    PathTraversal(String),

    #[error("path `{0}` is not a valid relative path")]
    PathNotRelative(String),

    #[error("upstream `{0}` is malformed; expected HOST:PORT")]
    UpstreamMalformed(String),

    #[error("upstream host `{0}` is not a valid host name or IPv4 address")]
    UpstreamHost(String),

    #[error("upstream port must be between 1 and 65535")]
    UpstreamPort,

    #[error("`{0}` is not a PHP version; expected MAJOR.MINOR such as 8.3")]
    PhpVersion(String),

    #[error("PHP is only available for static sites; a reverse proxy has its own runtime")]
    PhpNeedsStaticSite,

    #[error("a site must have between 1 and 16 domains")]
    DomainCount,

    #[error("domain `{0}` is configured twice on the same site")]
    DomainDuplicate(String),

    #[error("{0}")]
    VhostOptions(String),

    #[error("{0}")]
    Quota(String),

    #[error("`{0}` is not a database engine; expected `mariadb` or `postgres`")]
    EngineInvalid(String),

    #[error("{0}")]
    Project(String),
}
