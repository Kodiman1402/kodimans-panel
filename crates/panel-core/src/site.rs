use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::domain::Domain;
use crate::error::ValidationError;
use crate::slug::Slug;

/// Hard cap on domains (primary + aliases) per site.
pub const MAX_DOMAINS_PER_SITE: usize = 16;

/// How the site is served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SiteKind {
    /// Serve files from the release directory.
    Static,
    /// Forward all requests to a local application server.
    ReverseProxy { upstream: Upstream },
}

impl SiteKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SiteKind::Static => "static",
            SiteKind::ReverseProxy { .. } => "reverse_proxy",
        }
    }
}

/// A `HOST:PORT` target for reverse proxying, e.g. `127.0.0.1:3000`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
}

impl Upstream {
    pub fn parse(input: &str) -> Result<Self, ValidationError> {
        let trimmed = input.trim();

        let (host, port) = if let Some(rest) = trimmed.strip_prefix('[') {
            // [::1]:8080
            let (host, tail) = rest
                .split_once(']')
                .ok_or_else(|| ValidationError::UpstreamMalformed(trimmed.to_string()))?;
            let port = tail
                .strip_prefix(':')
                .ok_or_else(|| ValidationError::UpstreamMalformed(trimmed.to_string()))?;
            (host, port)
        } else {
            trimmed
                .rsplit_once(':')
                .ok_or_else(|| ValidationError::UpstreamMalformed(trimmed.to_string()))?
        };

        if host.is_empty() {
            return Err(ValidationError::UpstreamMalformed(trimmed.to_string()));
        }

        let port: u16 = port.parse().map_err(|_| ValidationError::UpstreamPort)?;
        if port == 0 {
            return Err(ValidationError::UpstreamPort);
        }

        let host_ok = host.parse::<std::net::IpAddr>().is_ok()
            || (host.len() <= 253
                && host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                }));
        if !host_ok {
            return Err(ValidationError::UpstreamHost(host.to_string()));
        }

        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    /// Value for `proxy_pass` / `Host` headers.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.authority())
    }
}

impl FromStr for Upstream {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Optional nginx rewrite/location preset for static sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewritePreset {
    #[default]
    None,
    Wordpress,
    Laravel,
    Spa,
}

impl RewritePreset {
    pub fn as_str(&self) -> &'static str {
        match self {
            RewritePreset::None => "none",
            RewritePreset::Wordpress => "wordpress",
            RewritePreset::Laravel => "laravel",
            RewritePreset::Spa => "spa",
        }
    }
}

impl FromStr for RewritePreset {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Ok(RewritePreset::None),
            "wordpress" | "wp" => Ok(RewritePreset::Wordpress),
            "laravel" => Ok(RewritePreset::Laravel),
            "spa" | "single-page" => Ok(RewritePreset::Spa),
            other => Err(ValidationError::UpstreamMalformed(other.to_string())),
        }
    }
}

/// TLS state of a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsState {
    #[default]
    Plain,
    SelfSigned,
    Acme,
}

impl TlsState {
    pub fn is_enabled(&self) -> bool {
        !matches!(self, TlsState::Plain)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            TlsState::Plain => "plain",
            TlsState::SelfSigned => "self_signed",
            TlsState::Acme => "acme",
        }
    }
}

impl FromStr for TlsState {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "plain" | "off" | "http" => Ok(TlsState::Plain),
            "self_signed" | "self-signed" | "selfsigned" => Ok(TlsState::SelfSigned),
            "acme" | "letsencrypt" | "lets-encrypt" => Ok(TlsState::Acme),
            other => Err(ValidationError::SlugInvalid(other.to_string())),
        }
    }
}

/// PHP version a site runs under, e.g. `8.3`.
///
/// The value ends up in a filesystem path (`/etc/php/<version>/fpm/pool.d`)
/// and in the `php<version>-fpm` unit name, so validation is strict: exactly
/// `MAJOR.MINOR`, digits only, at most two digits per part. `8`, `8.3.1`,
/// `../etc` and `8.3; rm -rf /` are all rejected.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PhpVersion(String);

impl PhpVersion {
    pub fn parse(input: &str) -> Result<Self, ValidationError> {
        let text = input.trim();
        let text = text.strip_prefix("php").unwrap_or(text);

        let (major, minor) = text
            .split_once('.')
            .ok_or_else(|| ValidationError::PhpVersion(input.to_string()))?;

        let digits = |part: &str| {
            !part.is_empty() && part.len() <= 2 && part.chars().all(|c| c.is_ascii_digit())
        };

        if !digits(major) || !digits(minor) {
            return Err(ValidationError::PhpVersion(input.to_string()));
        }

        // Re-format from numbers so that `08.03` becomes `8.3` and cannot name
        // a directory the distribution never creates.
        let major: u8 = major
            .parse()
            .map_err(|_| ValidationError::PhpVersion(input.to_string()))?;
        let minor: u8 = minor
            .parse()
            .map_err(|_| ValidationError::PhpVersion(input.to_string()))?;

        Ok(Self(format!("{major}.{minor}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PhpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PhpVersion {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Everything `paneld` needs to render and apply one nginx server block.
///
/// The struct is the IPC boundary: it is validated on construction *and* on
/// deserialisation inside the daemon (see `panel-ipc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteSpec {
    pub slug: Slug,
    pub primary_domain: Domain,
    #[serde(default)]
    pub aliases: Vec<Domain>,
    pub kind: SiteKind,
    #[serde(default)]
    pub preset: RewritePreset,
    #[serde(default)]
    pub tls: TlsState,
    /// Serve `.php` through the site's own FPM pool. `None` keeps the hard
    /// `return 404` for PHP files.
    #[serde(default)]
    pub php: Option<PhpVersion>,
}

impl SiteSpec {
    /// Build a spec from raw user input, deriving the slug from the site name.
    pub fn new(
        name: &str,
        primary: &str,
        aliases: impl IntoIterator<Item = String>,
        kind: SiteKind,
        preset: RewritePreset,
    ) -> Result<Self, ValidationError> {
        let mut parsed_aliases = Vec::new();
        for alias in aliases {
            let alias = alias.trim();
            if alias.is_empty() {
                continue;
            }
            parsed_aliases.push(Domain::parse(alias)?);
        }

        let spec = Self {
            slug: Slug::from_name(name)?,
            primary_domain: Domain::parse(primary)?,
            aliases: parsed_aliases,
            kind,
            preset,
            tls: TlsState::Plain,
            php: None,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Attach a TLS state (builder style, re-validates nothing else).
    pub fn with_tls(mut self, tls: TlsState) -> Self {
        self.tls = tls;
        self
    }

    /// Run the site's PHP through its own FPM pool (builder style).
    pub fn with_php(mut self, php: Option<PhpVersion>) -> Self {
        self.php = php;
        self
    }

    /// Re-run every invariant. Must be called by `paneld` after deserialising
    /// a request, because the web layer is not trusted.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.aliases.len() + 1 > MAX_DOMAINS_PER_SITE {
            return Err(ValidationError::DomainCount);
        }

        let mut seen: Vec<&Domain> = Vec::with_capacity(self.aliases.len() + 1);
        seen.push(&self.primary_domain);
        for alias in &self.aliases {
            if seen.contains(&alias) {
                return Err(ValidationError::DomainDuplicate(alias.to_string()));
            }
            seen.push(alias);
        }

        if self.php.is_some() && !matches!(self.kind, SiteKind::Static) {
            return Err(ValidationError::PhpNeedsStaticSite);
        }

        Ok(())
    }

    /// Primary domain first, then all aliases.
    pub fn all_domains(&self) -> impl Iterator<Item = &Domain> {
        std::iter::once(&self.primary_domain).chain(self.aliases.iter())
    }

    /// Space separated `server_name` value.
    pub fn server_names(&self) -> String {
        self.all_domains()
            .map(|d| d.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ValidationError;

    fn spec(name: &str, primary: &str, aliases: &[&str]) -> Result<SiteSpec, ValidationError> {
        SiteSpec::new(
            name,
            primary,
            aliases.iter().map(|s| s.to_string()),
            SiteKind::Static,
            RewritePreset::None,
        )
    }

    #[test]
    fn builds_valid_site_with_aliases() {
        let s = spec("Demo", "example.com", &["www.example.com"]).unwrap();
        assert_eq!(s.slug.as_str(), "demo");
        assert_eq!(s.server_names(), "example.com www.example.com");
        assert_eq!(s.all_domains().count(), 2);
        assert_eq!(s.tls, TlsState::Plain);
    }

    #[test]
    fn ignores_blank_aliases() {
        let s = spec("Demo", "example.com", &["", "   "]).unwrap();
        assert!(s.aliases.is_empty());
    }

    #[test]
    fn rejects_duplicate_domains() {
        let err = spec("Demo", "example.com", &["example.com"]).unwrap_err();
        assert_eq!(err, ValidationError::DomainDuplicate("example.com".into()));

        let err = spec(
            "Demo",
            "example.com",
            &["www.example.com", "www.example.com"],
        )
        .unwrap_err();
        assert_eq!(
            err,
            ValidationError::DomainDuplicate("www.example.com".into())
        );
    }

    #[test]
    fn enforces_domain_limit() {
        let aliases: Vec<String> = (1..MAX_DOMAINS_PER_SITE)
            .map(|i| format!("a{i}.example.com"))
            .collect();
        assert_eq!(aliases.len(), MAX_DOMAINS_PER_SITE - 1);
        let ok = SiteSpec::new(
            "Demo",
            "example.com",
            aliases,
            SiteKind::Static,
            RewritePreset::None,
        );
        assert!(ok.is_ok(), "exactly 16 domains must be allowed");

        let too_many: Vec<String> = (1..=MAX_DOMAINS_PER_SITE)
            .map(|i| format!("b{i}.example.com"))
            .collect();
        let err = SiteSpec::new(
            "Demo",
            "example.com",
            too_many,
            SiteKind::Static,
            RewritePreset::None,
        );
        assert_eq!(err.unwrap_err(), ValidationError::DomainCount);
    }

    #[test]
    fn parses_upstreams() {
        let up = Upstream::parse("127.0.0.1:3000").unwrap();
        assert_eq!(up.host, "127.0.0.1");
        assert_eq!(up.port, 3000);
        assert_eq!(up.authority(), "127.0.0.1:3000");

        let up = Upstream::parse("  localhost:8080 ").unwrap();
        assert_eq!(up.authority(), "localhost:8080");

        let up = Upstream::parse("app.internal:9000").unwrap();
        assert_eq!(up.authority(), "app.internal:9000");

        let up = Upstream::parse("[::1]:3000").unwrap();
        assert_eq!(up.authority(), "[::1]:3000");
    }

    #[test]
    fn rejects_malformed_upstreams() {
        for bad in [
            "",
            "127.0.0.1",
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:70000",
            ":8080",
            "a b:80",
        ] {
            assert!(
                Upstream::parse(bad).is_err(),
                "upstream `{bad}` must be rejected"
            );
        }
        assert!(matches!(
            Upstream::parse("bad_host:80"),
            Err(ValidationError::UpstreamHost(_))
        ));
    }

    #[test]
    fn parses_presets() {
        assert_eq!("".parse::<RewritePreset>().unwrap(), RewritePreset::None);
        assert_eq!(
            "wordpress".parse::<RewritePreset>().unwrap(),
            RewritePreset::Wordpress
        );
        assert_eq!("SPA".parse::<RewritePreset>().unwrap(), RewritePreset::Spa);
        assert!("drupal".parse::<RewritePreset>().is_err());
    }

    #[test]
    fn tls_state_flags() {
        assert!(!TlsState::Plain.is_enabled());
        assert!(TlsState::SelfSigned.is_enabled());
        assert!(TlsState::Acme.is_enabled());
        assert_eq!(TlsState::Acme.as_str(), "acme");
    }

    #[test]
    fn parses_php_versions() {
        assert_eq!(PhpVersion::parse("8.3").unwrap().as_str(), "8.3");
        assert_eq!(PhpVersion::parse(" php8.4 ").unwrap().as_str(), "8.4");
        assert_eq!(PhpVersion::parse("8.10").unwrap().as_str(), "8.10");
        // Leading zeros are normalised: `/etc/php/08.03` never exists.
        assert_eq!(PhpVersion::parse("08.03").unwrap().as_str(), "8.3");
        assert_eq!("8.2".parse::<PhpVersion>().unwrap().to_string(), "8.2");
    }

    #[test]
    fn rejects_unsafe_php_versions() {
        for bad in [
            "",
            "8",
            "8.",
            ".3",
            "8.3.1",
            "8.3;",
            "8.3\n8.4",
            "../8.3",
            "8.3/x",
            "8.333",
            "eight.three",
            "8.3 fpm",
            "8.-3",
            "8.3\\",
        ] {
            assert!(
                PhpVersion::parse(bad).is_err(),
                "php version `{bad:?}` must be rejected"
            );
        }
    }

    #[test]
    fn php_is_only_valid_for_static_sites() {
        let php = PhpVersion::parse("8.3").unwrap();

        let static_site = spec("Demo", "example.com", &[])
            .unwrap()
            .with_php(Some(php.clone()));
        static_site.validate().unwrap();

        let proxy = SiteSpec::new(
            "Demo",
            "example.com",
            Vec::new(),
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
            },
            RewritePreset::None,
        )
        .unwrap()
        .with_php(Some(php));

        assert_eq!(
            proxy.validate().unwrap_err(),
            ValidationError::PhpNeedsStaticSite
        );
    }

    #[test]
    fn php_survives_the_serde_roundtrip_and_defaults_to_none() {
        let with_php = spec("Demo", "example.com", &[])
            .unwrap()
            .with_php(Some(PhpVersion::parse("8.3").unwrap()));
        let json = serde_json::to_string(&with_php).unwrap();
        assert!(json.contains("\"php\":\"8.3\""), "{json}");
        assert_eq!(serde_json::from_str::<SiteSpec>(&json).unwrap(), with_php);

        let mut value = serde_json::to_value(&with_php).unwrap();
        value.as_object_mut().unwrap().remove("php");
        let without: SiteSpec = serde_json::from_value(value).unwrap();
        assert_eq!(without.php, None);
    }

    #[test]
    fn serde_roundtrip_keeps_spec_intact() {
        let s = SiteSpec::new(
            "Demo",
            "example.com",
            vec!["www.example.com".to_string()],
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
            },
            RewritePreset::Spa,
        )
        .unwrap()
        .with_tls(TlsState::SelfSigned);

        let json = serde_json::to_string(&s).unwrap();
        let back: SiteSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
        back.validate().unwrap();
    }
}
