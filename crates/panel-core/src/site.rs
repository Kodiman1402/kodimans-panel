use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::domain::Domain;
use crate::error::ValidationError;
use crate::slug::Slug;

/// Hard cap on domains (primary + aliases) per site.
pub const MAX_DOMAINS_PER_SITE: usize = 16;

/// Smallest monthly traffic quota the panel accepts: one mebibyte.
///
/// Below that a quota is not a limit but a broken form value (`0` would mean
/// "no traffic at all"), and the monthly counter is a sum of response bodies —
/// a site that is allowed to answer once already exceeds it. The panel refuses
/// the value instead of storing a site that can never be served.
pub const MIN_QUOTA_BYTES: u64 = 1024 * 1024;

/// The database engine a site belongs to.
///
/// MariaDB is the default because it is the engine the panel has managed since
/// wave 4. The choice is a statement *about* the site, not a permission: it
/// decides in which engine "create database" builds the site's database, and
/// nothing else. It travels in the spec so every save carries it to the daemon,
/// but it is never rendered into the vhost — nginx does not know databases.
///
/// Switching the engine does not move data. A site that switches keeps its old
/// database until somebody drops it; the way over is a dump and a restore (both
/// engines have one: `DatabaseDump`/`DatabaseRestore` and
/// `PostgresDump`/`PostgresRestore`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DatabaseEngine {
    /// The site's database is a `site_databases` row, created through `mysql`.
    #[default]
    #[serde(rename = "mariadb")]
    MariaDb,
    /// The site's database is a `pg_databases` row, created through `psql`.
    #[serde(rename = "postgres")]
    Postgres,
}

impl DatabaseEngine {
    pub fn as_str(&self) -> &'static str {
        match self {
            DatabaseEngine::MariaDb => "mariadb",
            DatabaseEngine::Postgres => "postgres",
        }
    }
}

impl fmt::Display for DatabaseEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DatabaseEngine {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "mariadb" | "mysql" => Ok(DatabaseEngine::MariaDb),
            "postgres" | "postgresql" | "pg" => Ok(DatabaseEngine::Postgres),
            other => Err(ValidationError::EngineInvalid(other.to_string())),
        }
    }
}

/// Largest monthly quota: one pebibyte.
///
/// Keeps a typo (`999999999999999999`) from becoming a number nobody can tell
/// apart from "unlimited" — the form asks in gibibytes, and no host answers
/// more than this in a month.
pub const MAX_QUOTA_BYTES: u64 = 1024 * 1024 * 1024 * 1024 * 1024;

/// How the site is served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SiteKind {
    /// Serve files from the release directory.
    Static,
    /// Forward all requests to a local application server.
    ///
    /// Extra path rules live in [`SiteSpec::routes`]: they are part of the
    /// site, not of the enum, so a site can switch its main target without
    /// losing them.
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

/// One path rule of a reverse proxy: requests below `path` reach `upstream`.
///
/// The path always starts and ends with `/`: `/api/` then cannot silently
/// capture `/apix`, and there is no rule that competes with the catch-all
/// `location /` of the site's main upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRoute {
    /// `"/api/"`, `"/socket/"`, …
    pub path: String,
    pub upstream: Upstream,
}

impl ProxyRoute {
    /// How many path rules one site may have.
    ///
    /// Each rule is a `location` in the vhost; a form that produces twenty of
    /// them is a configuration file wearing a web form.
    pub const MAX_ROUTES: usize = 8;
    pub const MAX_PATH_LEN: usize = 64;

    /// Validate a path and a target typed into the form.
    pub fn parse(path: &str, upstream: &str) -> Result<Self, ValidationError> {
        let route = Self {
            path: path.trim().to_string(),
            upstream: Upstream::parse(upstream)?,
        };
        route.validate()?;
        Ok(route)
    }

    /// Re-check a value that came back from the database or the daemon.
    pub fn validate(&self) -> Result<(), ValidationError> {
        let path = self.path.as_str();
        if path.is_empty() {
            return Err(ValidationError::VhostOptions(
                "a proxy route needs a path".to_string(),
            ));
        }
        if path.len() > Self::MAX_PATH_LEN {
            return Err(ValidationError::VhostOptions(format!(
                "a proxy path is longer than {} characters",
                Self::MAX_PATH_LEN
            )));
        }
        if !path.starts_with('/') || !path.ends_with('/') {
            return Err(ValidationError::VhostOptions(format!(
                "a proxy path has to start and end with `/` (`{path}`)"
            )));
        }
        if path == "/" {
            return Err(ValidationError::VhostOptions(
                "the path `/` belongs to the main upstream; use a sub-path such as `/api/`"
                    .to_string(),
            ));
        }
        if path.contains("//") || path.contains("..") {
            return Err(ValidationError::VhostOptions(format!(
                "a proxy path may not contain `..` or `//` (`{path}`)"
            )));
        }
        if let Some(bad) = path
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '~')))
        {
            return Err(ValidationError::VhostOptions(format!(
                "a proxy path may not contain `{bad}`"
            )));
        }
        Ok(())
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
    /// A pair the operator uploaded (bought certificate, internal CA).
    ///
    /// nginx serves whatever lies in `<ssl>/<slug>`, exactly like the other two
    /// modes. The difference is who maintains the pair: paneld never renews an
    /// imported certificate and never overwrites it — only a new upload does.
    Imported,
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
            TlsState::Imported => "imported",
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
            "imported" | "import" | "custom" | "uploaded" => Ok(TlsState::Imported),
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

/// How the vhost is tuned, independent of kind and preset.
///
/// One struct rather than five loose fields: it travels as JSON in
/// `sites.vhost`, crosses the IPC boundary as one object and has exactly one
/// `validate`, so the web form and the daemon cannot disagree about the limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhostOptions {
    /// Send every request to another URL (`return 301`/`302`).
    ///
    /// `None` serves the site itself. The ACME challenge path and the dotfile
    /// rule stay local either way, so a redirect cannot break a renewal.
    #[serde(default)]
    pub redirect: Option<Redirect>,
    /// Refuse asset requests whose `Referer` is a foreign host.
    ///
    /// Only meaningful for a static site: a reverse proxy serves the upstream's
    /// files, so [`SiteSpec::validate`] refuses the option there.
    #[serde(default)]
    pub hotlink: bool,
    /// Forward `Upgrade`/`Connection` and use HTTP/1.1 towards the upstream.
    ///
    /// Default `true`: the two headers are harmless for an upstream that speaks
    /// no WebSocket, while a forgotten checkbox breaks every live update. It is
    /// the pre-existing behaviour of every reverse-proxy site.
    #[serde(default = "default_true")]
    pub websocket: bool,
    /// `expires 7d` + `Cache-Control: immutable` for static assets. Off by
    /// default: a deployment that overwrites `app.css` in place would serve the
    /// old file from the browser cache.
    #[serde(default)]
    pub assets_cache: bool,
    /// `client_max_body_size <n>m`; `None` keeps nginx's default (1 MiB).
    #[serde(default)]
    pub max_body_mb: Option<u32>,
    /// `proxy_read_timeout` / `send_timeout` in seconds; `None` keeps 60.
    #[serde(default)]
    pub timeout_secs: Option<u16>,
    /// `limit_rate <n>k` for every connection of this site; `None` sends at the
    /// speed the line allows.
    ///
    /// A throttle, not a brake: it caps the transfer rate of a **single**
    /// connection (one large download, one video stream), while [`RateLimit`]
    /// caps the number of requests. It therefore lives next to the upload size
    /// instead of next to the rate-limit zones, and it works without them. The
    /// value is KiB per second, because that is what nginx's `k` suffix means.
    #[serde(default)]
    pub bandwidth_kbps: Option<u32>,
    /// `limit_req` / `limit_conn` for this site; `None` leaves nginx unlimited.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    /// Refuse requests that only a scanner or a broken client sends.
    ///
    /// `None` (the default) keeps every request allowed — protection is opt-in
    /// per site, because a rule that is wrong for one site must not be switched
    /// on for all of them by an upgrade.
    #[serde(default)]
    pub protection: Option<Protection>,
    /// `Content-Security-Policy` for this site; `None` sends no header at all.
    #[serde(default)]
    pub csp: Option<Csp>,
}

/// Protection rules that are pure nginx, one switch per category.
///
/// Deliberately **not** a rule language: every category is a fixed list the
/// panel can explain, test and take back. A free-text regex in a vhost is a
/// configuration nobody can review, and a rule set loaded from the internet is
/// a rule set nobody can withdraw.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Protection {
    /// Only `GET`, `HEAD`, `POST` and `OPTIONS`; everything else is `405`.
    #[serde(default)]
    pub methods: bool,
    /// Never serve configuration dumps and backup archives
    /// (`wp-config.php`, `*.sql`, `*.bak`, `*.zip`, …).
    #[serde(default)]
    pub guard_paths: bool,
    /// Refuse empty user agents and known scan tools (`sqlmap`, `nikto`, …).
    #[serde(default)]
    pub block_scanners: bool,
}

impl Protection {
    /// User-agent fragments that only a scanner sends.
    ///
    /// Fixed in the binary on purpose: the list is short, reviewable and ships
    /// with the tests. A file on the host would be a second configuration to
    /// keep in sync, and a downloaded list would change without a release.
    pub const SCANNERS: &'static [&'static str] = &[
        "sqlmap",
        "nikto",
        "nmap",
        "masscan",
        "acunetix",
        "nessus",
        "wpscan",
        "dirbuster",
        "gobuster",
        "nuclei",
        "zgrab",
        "morfeus",
    ];

    /// True when at least one rule is on.
    pub fn is_active(&self) -> bool {
        self.methods || self.guard_paths || self.block_scanners
    }

    /// Name of the `map` variable a rendered vhost references.
    ///
    /// nginx accepts letters, digits and `_` in a variable name; a slug may
    /// contain `-`, so it is replaced. The prefix keeps the variable apart from
    /// anything an operator defines by hand.
    pub fn scanner_variable(slug: &Slug) -> String {
        format!("kodimans_scanner_{}", slug.as_str().replace('-', "_"))
    }

    /// The `map` block for the `http` context (one line per pattern).
    ///
    /// A `map` is a lookup, not a rule chain: `nginx -t` checks it, and the
    /// rendered vhost only asks whether the variable is `1`. An empty
    /// `User-Agent` arrives as `-` in nginx, so both spellings are listed.
    pub fn map_definition(&self, slug: &Slug) -> String {
        let variable = Self::scanner_variable(slug);
        let mut out = format!(
            "# user-agent classes for `{slug}` (written by the panel)\n\
             map $http_user_agent ${variable} {{\n    default 0;\n    \"\" 1;\n    \"-\" 1;\n"
        );
        for needle in Self::SCANNERS {
            out.push_str(&format!("    ~*{needle} 1;\n"));
        }
        out.push_str("}\n");
        out
    }

    /// The lines the server block drops in, in front of every `location`.
    ///
    /// `if` is only used with `return`, which nginx documents as safe: a
    /// rewrite or a return inside `if` runs in the rewrite phase, long before a
    /// file is looked up.
    pub fn server_directives(&self, slug: &Slug) -> String {
        let mut out = String::new();
        if self.methods {
            out.push_str(
                "    # protection: only the methods a site needs\n\
                 \x20   if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) {\n        return 405;\n    }\n",
            );
        }
        if self.block_scanners {
            out.push_str(&format!(
                "    # protection: empty user agents and scan tools\n\
                 \x20   if (${variable}) {{\n        return 403;\n    }}\n",
                variable = Self::scanner_variable(slug),
            ));
        }
        if self.guard_paths {
            out.push_str(
                "    # protection: configuration dumps and backup archives are never served\n\
                 \x20   location ~* /(?:wp-config\\.php|.*\\.(?:sql|bak|old|orig|swp|zip|tar\\.gz|tgz))$ {\n        deny all;\n    }\n",
            );
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }
}

/// Content-Security-Policy of one site.
///
/// Not a free-text header: the panel assembles the policy from a list of
/// allowed origins plus four switches it can explain, validate and take back.
/// A pasted header could hide a directive between two semicolons that nobody
/// reviewed — and every response of the site would carry it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Csp {
    /// Extra origins for scripts, styles, fonts and `connect-src`.
    ///
    /// `'self'` is always part of the policy, so an entry here adds a CDN or an
    /// asset host. Only `https://` origins are accepted: a policy that allows
    /// `http://` would unmask exactly the mixed content the header exists to
    /// stop. A leading `*.` wildcards one label (`*.example.com`).
    #[serde(default)]
    pub sources: Vec<String>,
    /// `'unsafe-inline'` for `script-src` — inline handlers, `javascript:` URLs.
    #[serde(default)]
    pub inline_scripts: bool,
    /// `'unsafe-inline'` for `style-src` — inline `style` attributes.
    #[serde(default)]
    pub inline_styles: bool,
    /// `data:` for `img-src` — icons, inline SVG, CSS sprites.
    #[serde(default)]
    pub data_images: bool,
    /// `frame-ancestors 'self'` instead of `'none'`: the site may be embedded
    /// by its own pages (a preview inside the application, for example).
    #[serde(default)]
    pub allow_frames: bool,
}

impl Csp {
    /// Hard cap on origins. Each entry is one token in the header and the header
    /// has to stay small enough for every proxy on the way to pass it on.
    pub const MAX_SOURCES: usize = 12;

    /// Longest single origin: scheme, host, optional port and path.
    pub const MAX_SOURCE_LEN: usize = 255;

    /// Split a textarea into origins: commas, spaces and newlines separate.
    ///
    /// Duplicates are dropped, so a pasted list does not produce a header
    /// nobody can read.
    pub fn parse_sources(raw: &str) -> Result<Vec<String>, ValidationError> {
        let mut sources: Vec<String> = Vec::new();
        for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            Self::check_source(part)?;
            if !sources.iter().any(|known| known.eq_ignore_ascii_case(part)) {
                sources.push(part.to_string());
            }
        }
        if sources.len() > Self::MAX_SOURCES {
            return Err(ValidationError::VhostOptions(format!(
                "a policy allows at most {} extra origins",
                Self::MAX_SOURCES
            )));
        }
        Ok(sources)
    }

    /// Validate one origin: `https://host[:port][/path]`, `*.` wildcards the
    /// first label.
    ///
    /// The check is a whitelist, not a blacklist: only letters, digits, `-`,
    /// `.`, `/`, `_`, `~` and `:` survive, so a source can never terminate the
    /// header value or start a directive of its own.
    pub fn check_source(raw: &str) -> Result<(), ValidationError> {
        let raw = raw.trim();
        let invalid =
            || ValidationError::VhostOptions(format!("`{raw}` is not a valid CSP source"));

        if raw.is_empty() || raw.len() > Self::MAX_SOURCE_LEN {
            return Err(invalid());
        }

        let Some(rest) = raw.strip_prefix("https://") else {
            return Err(ValidationError::VhostOptions(format!(
                "`{raw}` has to start with `https://` — plain HTTP would allow mixed content"
            )));
        };

        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], Some(&rest[index..])),
            None => (rest, None),
        };

        // Optional `:port`. An IPv6 literal in brackets is not a CSP source the
        // panel offers: a site's own origin is always `'self'`.
        let host = match authority.rsplit_once(':') {
            Some((host, port)) => {
                let valid = !port.is_empty()
                    && port.len() <= 5
                    && port.chars().all(|c| c.is_ascii_digit())
                    && port
                        .parse::<u32>()
                        .is_ok_and(|port| (1..=65_535).contains(&port));
                if !valid {
                    return Err(ValidationError::VhostOptions(format!(
                        "`{raw}` has an invalid port"
                    )));
                }
                host
            }
            None => authority,
        };

        let host = host.strip_prefix("*.").unwrap_or(host);
        if host.is_empty() || host.len() > 253 || !host.contains('.') {
            return Err(ValidationError::VhostOptions(format!(
                "`{raw}` needs a full host name such as `cdn.example.com` or `*.example.com`"
            )));
        }
        for label in host.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return Err(invalid());
            }
        }

        if let Some(path) = path {
            if path.contains("..")
                || !path
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '~'))
            {
                return Err(ValidationError::VhostOptions(format!(
                    "`{raw}` has an invalid path"
                )));
            }
        }

        Ok(())
    }

    /// Re-check an object that came over IPC or out of the database.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.sources.len() > Self::MAX_SOURCES {
            return Err(ValidationError::VhostOptions(format!(
                "a policy allows at most {} extra origins",
                Self::MAX_SOURCES
            )));
        }
        for source in &self.sources {
            Self::check_source(source)?;
        }
        Ok(())
    }

    /// True when at least one setting differs from the strictest policy.
    ///
    /// The vhost sends a header whenever `vhost.csp` is `Some` — a policy that
    /// allows nothing but `'self'` is the strongest one and must stay
    /// expressible. This helper only exists for the summary the page shows.
    pub fn is_active(&self) -> bool {
        !self.sources.is_empty()
            || self.inline_scripts
            || self.inline_styles
            || self.data_images
            || self.allow_frames
    }

    /// The value of the `Content-Security-Policy` header.
    ///
    /// Every directive nginx would otherwise leave open is spelled out: a
    /// policy without `object-src`/`base-uri` is bypassable, and `form-action`
    /// stops a defaced page from posting credentials elsewhere.
    pub fn policy(&self) -> String {
        let extra = if self.sources.is_empty() {
            String::new()
        } else {
            format!(" {}", self.sources.join(" "))
        };
        let scripts = if self.inline_scripts {
            " 'unsafe-inline'"
        } else {
            ""
        };
        let styles = if self.inline_styles {
            " 'unsafe-inline'"
        } else {
            ""
        };
        let images = if self.data_images { " data:" } else { "" };
        let frames = if self.allow_frames {
            "'self'"
        } else {
            "'none'"
        };
        format!(
            "default-src 'self'; script-src 'self'{extra}{scripts}; \
             style-src 'self'{extra}{styles}; img-src 'self'{extra}{images}; \
             font-src 'self'{extra}; connect-src 'self'{extra}; \
             object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors {frames}"
        )
    }

    /// The origins as the form shows them, so an edit starts at the stored list.
    pub fn source_list(&self) -> String {
        self.sources.join(", ")
    }
}

/// Per-site request limits (`limit_req` and `limit_conn`).
///
/// nginx defines a zone in the `http` context and references it in the server
/// block. A zone carries exactly one rate, so every site gets a zone of its
/// own — two sites cannot share one without sharing the limit. The definitions
/// live in a file of their own below `conf.d` (written by `paneld`), never in
/// the distribution's `nginx.conf`: that file belongs to the package and the
/// next nginx update would overwrite it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimit {
    /// Sustained requests per second, per client address.
    pub rps: u32,
    /// Requests a client may send in a burst before nginx starts refusing.
    #[serde(default)]
    pub burst: u32,
    /// Simultaneous connections per client address; `None` leaves
    /// `limit_conn` out entirely.
    #[serde(default)]
    pub conns: Option<u32>,
}

impl RateLimit {
    pub const MIN_RPS: u32 = 1;
    pub const MAX_RPS: u32 = 10_000;
    pub const MAX_BURST: u32 = 10_000;
    pub const MIN_CONNS: u32 = 1;
    pub const MAX_CONNS: u32 = 10_000;
    /// Shared memory per zone. 10 MiB track roughly 160k addresses, far more
    /// than one host serves per second; the two zones of a site are separate.
    pub const ZONE_SIZE: &'static str = "10m";

    /// A limit of one request per second with no burst still lets a browser
    /// load a page with ten assets, so the defaults stay forgiving.
    pub const DEFAULT_BURST: u32 = 20;

    pub fn validate(&self) -> Result<(), ValidationError> {
        if !(Self::MIN_RPS..=Self::MAX_RPS).contains(&self.rps) {
            return Err(ValidationError::VhostOptions(format!(
                "rate limit must be between {} and {} requests per second",
                Self::MIN_RPS,
                Self::MAX_RPS
            )));
        }
        if self.burst > Self::MAX_BURST {
            return Err(ValidationError::VhostOptions(format!(
                "the burst must be at most {} requests",
                Self::MAX_BURST
            )));
        }
        if let Some(conns) = self.conns {
            if !(Self::MIN_CONNS..=Self::MAX_CONNS).contains(&conns) {
                return Err(ValidationError::VhostOptions(format!(
                    "the connection limit must be between {} and {}",
                    Self::MIN_CONNS,
                    Self::MAX_CONNS
                )));
            }
        }
        Ok(())
    }

    /// `(limit_req, limit_conn)` zone names of one site.
    ///
    /// nginx accepts letters, digits and `_` in a zone name; a slug may contain
    /// `-`, so it is replaced. The prefix keeps the zones apart from any zone an
    /// operator defines by hand.
    pub fn zone_names(slug: &Slug) -> (String, String) {
        let base = format!("kodimans_{}", slug.as_str().replace('-', "_"));
        (format!("{base}_req"), format!("{base}_conn"))
    }

    /// The two zone definitions for the `http` context, one per line.
    pub fn zone_definitions(&self, slug: &Slug) -> String {
        let (req, conn) = Self::zone_names(slug);
        format!(
            "limit_req_zone $binary_remote_addr zone={req}:{size} rate={rps}r/s;\n\
             limit_conn_zone $binary_remote_addr zone={conn}:{size};\n",
            size = Self::ZONE_SIZE,
            rps = self.rps,
        )
    }

    /// `burst=<n> nodelay` — the fragment the server block drops in.
    ///
    /// `nodelay` answers a burst immediately instead of queueing it: a queued
    /// request looks like a hang to a browser that is loading a page.
    pub fn burst_argument(&self) -> String {
        format!("burst={} nodelay", self.burst)
    }
}

/// Where a site sends every request, instead of serving it.
///
/// The target is a complete `http(s)://` URL. nginx variables are allowed, but
/// only from `Redirect::VARIABLES`: a typo such as `$requst_uri` would
/// otherwise expand to the empty string and redirect to the bare host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirect {
    /// Absolute target; may contain `$request_uri` and the other allowed
    /// variables.
    pub target: String,
    /// `true` renders `return 301`, `false` `return 302`.
    #[serde(default)]
    pub permanent: bool,
}

impl Redirect {
    /// Longer than any sane URL that still fits a `Location` header.
    pub const MAX_LEN: usize = 512;
    /// nginx variables a target may contain.
    const VARIABLES: [&str; 6] = ["request_uri", "uri", "host", "args", "is_args", "scheme"];

    /// Validate a raw form value and build the option.
    pub fn parse(target: &str, permanent: bool) -> Result<Self, ValidationError> {
        let redirect = Self {
            target: target.trim().to_string(),
            permanent,
        };
        redirect.validate()?;
        Ok(redirect)
    }

    /// HTTP status the redirect answers with.
    pub fn code(&self) -> u16 {
        if self.permanent {
            301
        } else {
            302
        }
    }

    /// Re-check a value that came back from the database as JSON.
    pub fn validate(&self) -> Result<(), ValidationError> {
        let target = self.target.trim();
        if target.is_empty() {
            return Err(ValidationError::VhostOptions(
                "a redirect needs a target".to_string(),
            ));
        }
        if target.len() > Self::MAX_LEN {
            return Err(ValidationError::VhostOptions(format!(
                "the redirect target is longer than {} characters",
                Self::MAX_LEN
            )));
        }
        if !(target.starts_with("http://") || target.starts_with("https://")) {
            return Err(ValidationError::VhostOptions(
                "the redirect target has to start with http:// or https://".to_string(),
            ));
        }
        if let Some(bad) = target.chars().find(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '\\' | ';' | '{' | '}' | '<' | '>' | '|' | '`'
                )
        }) {
            return Err(ValidationError::VhostOptions(format!(
                "the redirect target may not contain `{bad}`"
            )));
        }

        // Every `$name` has to be a variable nginx knows and we allow.
        let mut rest = target;
        while let Some(at) = rest.find('$') {
            let after = &rest[at + 1..];
            let len = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let name = &after[..len];
            if !Self::VARIABLES.contains(&name) {
                return Err(ValidationError::VhostOptions(format!(
                    "unknown variable `${name}` in the redirect target (allowed: {})",
                    Self::VARIABLES.join(", ")
                )));
            }
            rest = &after[len..];
        }
        Ok(())
    }
}

/// `true` for a field that has to default to on (see `websocket`).
fn default_true() -> bool {
    true
}

impl Default for VhostOptions {
    fn default() -> Self {
        Self {
            redirect: None,
            hotlink: false,
            websocket: true,
            assets_cache: false,
            max_body_mb: None,
            timeout_secs: None,
            bandwidth_kbps: None,
            rate_limit: None,
            protection: None,
            csp: None,
        }
    }
}

/// Zone name of the `wp-login.php` brake of a WordPress site.
///
/// One zone per site: a shared zone would let one site's login attempts slow
/// another site's logins down. The name follows the same scheme as the rate
/// limit zones (`kodimans_<slug>_<part>`) so the generated file stays readable.
pub fn login_zone_name(slug: &Slug) -> String {
    format!("kodimans_{}_login", slug.as_str().replace('-', "_"))
}

/// The `http`-context definition of that zone.
///
/// Five attempts per minute and client: a human logging in rarely needs more,
/// and a password spray needs thousands. `burst=10` leaves room for a browser
/// that retries a redirect and a form post in quick succession.
pub fn login_zone_definition(slug: &Slug) -> String {
    format!(
        "limit_req_zone $binary_remote_addr zone={}:10m rate=5r/m;\n",
        login_zone_name(slug)
    )
}

impl VhostOptions {
    /// Largest upload the form may allow: above this a request is a denial of
    /// service against the whole host, not a feature.
    pub const MAX_BODY_MB: u32 = 4096;
    pub const MIN_TIMEOUT_SECS: u16 = 5;
    pub const MAX_TIMEOUT_SECS: u16 = 3600;
    /// Value the proxy timeout falls back to.
    pub const DEFAULT_TIMEOUT_SECS: u16 = 60;
    /// `limit_rate` accepts `0` (and `off`) as "no limit"; the form has an
    /// empty field for that, so the stored value starts at one KiB per second.
    pub const MIN_BANDWIDTH_KBPS: u32 = 1;
    /// One GB/s. Above this a limit is not a limit but a typo, and it would
    /// only hide that the field is wrong.
    pub const MAX_BANDWIDTH_KBPS: u32 = 1_000_000;

    pub fn validate(&self) -> Result<(), ValidationError> {
        if let Some(mb) = self.max_body_mb {
            if mb == 0 || mb > Self::MAX_BODY_MB {
                return Err(ValidationError::VhostOptions(format!(
                    "client_max_body_size must be between 1 and {} MiB",
                    Self::MAX_BODY_MB
                )));
            }
        }
        if let Some(secs) = self.timeout_secs {
            if !(Self::MIN_TIMEOUT_SECS..=Self::MAX_TIMEOUT_SECS).contains(&secs) {
                return Err(ValidationError::VhostOptions(format!(
                    "timeout must be between {} and {} seconds",
                    Self::MIN_TIMEOUT_SECS,
                    Self::MAX_TIMEOUT_SECS
                )));
            }
        }
        if let Some(kbps) = self.bandwidth_kbps {
            if !(Self::MIN_BANDWIDTH_KBPS..=Self::MAX_BANDWIDTH_KBPS).contains(&kbps) {
                return Err(ValidationError::VhostOptions(format!(
                    "the bandwidth limit must be between {} and {} KiB per second",
                    Self::MIN_BANDWIDTH_KBPS,
                    Self::MAX_BANDWIDTH_KBPS
                )));
            }
        }
        if let Some(redirect) = &self.redirect {
            redirect.validate()?;
        }
        if let Some(limit) = &self.rate_limit {
            limit.validate()?;
        }
        if let Some(csp) = &self.csp {
            csp.validate()?;
        }
        Ok(())
    }

    /// Timeout for the rendered `proxy_read_timeout`.
    pub fn proxy_timeout(&self) -> u16 {
        self.timeout_secs.unwrap_or(Self::DEFAULT_TIMEOUT_SECS)
    }

    /// The `limit_rate` value for the vhost: `<n>k`, or `None`.
    ///
    /// nginx reads a bare number as **bytes** per second; the `k` suffix is
    /// what makes the field in the form mean what its label says. `0` would be
    /// "no limit" to nginx, which is why the form has an empty field instead of
    /// a zero and [`Self::validate`] refuses it.
    pub fn bandwidth_value(&self) -> Option<String> {
        self.bandwidth_kbps.map(|kbps| format!("{kbps}k"))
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
    /// Path rules of a reverse proxy; empty for a static site.
    ///
    /// Each rule renders a `location <path>` in front of the catch-all, so an
    /// API on another port can live next to the app without a second site.
    #[serde(default)]
    pub routes: Vec<ProxyRoute>,
    #[serde(default)]
    pub preset: RewritePreset,
    #[serde(default)]
    pub tls: TlsState,
    /// Serve `.php` through the site's own FPM pool. `None` keeps the hard
    /// `return 404` for PHP files.
    #[serde(default)]
    pub php: Option<PhpVersion>,
    /// Upload limit, proxy timeout, asset cache and WebSocket forwarding.
    #[serde(default)]
    pub vhost: VhostOptions,
    /// Monthly traffic allowance of the site in bytes; `None` is unlimited.
    ///
    /// Carried in the spec because `paneld` needs it for two things it does on
    /// its own: the alert scan (`quota:<slug>` at 80 % and 100 %) and — in a
    /// later wave — throttling. The web layer owns the value in `sites`, the
    /// daemon keeps a copy in `<stats>/<slug>.quota`; that file is what makes
    /// the alert independent of the database the daemon never opens.
    ///
    /// It is *not* rendered into the vhost: a limit that only warns must not
    /// change what the site serves.
    #[serde(default)]
    pub quota_bytes: Option<u64>,
    /// The engine "create database" uses for this site (migration 0016).
    ///
    /// Part of the spec so every save carries the choice to the daemon; the
    /// vhost renderer ignores it. See [`DatabaseEngine`].
    #[serde(default)]
    pub database_engine: DatabaseEngine,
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
            vhost: VhostOptions::default(),
            routes: Vec::new(),
            quota_bytes: None,
            database_engine: DatabaseEngine::default(),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Attach a TLS state (builder style, re-validates nothing else).
    pub fn with_tls(mut self, tls: TlsState) -> Self {
        self.tls = tls;
        self
    }

    /// Choose the database engine of the site (builder style).
    pub fn with_database_engine(mut self, engine: DatabaseEngine) -> Self {
        self.database_engine = engine;
        self
    }

    /// Run the site's PHP through its own FPM pool (builder style).
    pub fn with_php(mut self, php: Option<PhpVersion>) -> Self {
        self.php = php;
        self
    }

    /// Attach the vhost options (builder style).
    pub fn with_vhost(mut self, vhost: VhostOptions) -> Self {
        self.vhost = vhost;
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

        // Hotlink protection belongs to the file server: with a reverse proxy
        // the assets come from the upstream and nginx never sees them.
        if self.vhost.hotlink && !matches!(self.kind, SiteKind::Static) {
            return Err(ValidationError::VhostOptions(
                "hotlink protection needs a static site (a reverse proxy serves the upstream's files)"
                    .to_string(),
            ));
        }

        if !self.routes.is_empty() {
            if !matches!(self.kind, SiteKind::ReverseProxy { .. }) {
                return Err(ValidationError::VhostOptions(
                    "path rules need a reverse proxy (a static site serves every path from its files)"
                        .to_string(),
                ));
            }
            if self.routes.len() > ProxyRoute::MAX_ROUTES {
                return Err(ValidationError::VhostOptions(format!(
                    "a reverse proxy takes at most {} path rules",
                    ProxyRoute::MAX_ROUTES
                )));
            }
            let mut seen: Vec<&str> = Vec::with_capacity(self.routes.len());
            for route in &self.routes {
                route.validate()?;
                if seen.contains(&route.path.as_str()) {
                    return Err(ValidationError::VhostOptions(format!(
                        "the proxy path `{}` is listed twice",
                        route.path
                    )));
                }
                seen.push(route.path.as_str());
            }
        }

        self.vhost.validate()?;

        // A quota of zero is not "no traffic" but a value nobody can type into
        // the form on purpose; the smallest accepted quota is one MiB (see
        // [`MIN_QUOTA_BYTES`]).
        if let Some(bytes) = self.quota_bytes {
            if bytes < MIN_QUOTA_BYTES {
                return Err(ValidationError::Quota(format!(
                    "the monthly traffic quota has to be at least {} bytes",
                    MIN_QUOTA_BYTES
                )));
            }
            if bytes > MAX_QUOTA_BYTES {
                return Err(ValidationError::Quota(format!(
                    "the monthly traffic quota may be at most {} bytes",
                    MAX_QUOTA_BYTES
                )));
            }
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
        assert!(TlsState::Imported.is_enabled());
        assert_eq!(TlsState::Acme.as_str(), "acme");
        assert_eq!(TlsState::Imported.as_str(), "imported");
    }

    #[test]
    fn parses_imported_tls() {
        for raw in ["imported", "import", "custom", "uploaded", " Custom "] {
            assert_eq!(raw.parse::<TlsState>().unwrap(), TlsState::Imported);
        }
        // The stored code survives a round trip through the database column.
        assert_eq!(
            TlsState::Imported.as_str().parse::<TlsState>().unwrap(),
            TlsState::Imported
        );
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
    fn vhost_options_are_bounded() {
        let mut vhost = VhostOptions::default();
        vhost.validate().unwrap();
        assert!(vhost.websocket, "WebSocket is on by default");

        vhost.max_body_mb = Some(0);
        assert!(vhost.validate().is_err());
        vhost.max_body_mb = Some(VhostOptions::MAX_BODY_MB + 1);
        assert!(vhost.validate().is_err());
        vhost.max_body_mb = Some(VhostOptions::MAX_BODY_MB);
        vhost.validate().unwrap();

        vhost.timeout_secs = Some(VhostOptions::MIN_TIMEOUT_SECS - 1);
        assert!(vhost.validate().is_err());
        vhost.timeout_secs = Some(VhostOptions::MAX_TIMEOUT_SECS + 1);
        assert!(vhost.validate().is_err());
        vhost.timeout_secs = Some(120);
        vhost.validate().unwrap();
        assert_eq!(vhost.proxy_timeout(), 120);
        assert_eq!(VhostOptions::default().proxy_timeout(), 60);

        // `0` is "no limit" for nginx, so the stored value has no zero: the
        // form says `unbegrenzt` by leaving the field empty.
        vhost.bandwidth_kbps = Some(0);
        assert!(vhost.validate().is_err());
        vhost.bandwidth_kbps = Some(VhostOptions::MAX_BANDWIDTH_KBPS + 1);
        assert!(vhost.validate().is_err());
        vhost.bandwidth_kbps = Some(VhostOptions::MAX_BANDWIDTH_KBPS);
        vhost.validate().unwrap();
        vhost.bandwidth_kbps = Some(1024);
        vhost.validate().unwrap();
        // The `k` suffix is the unit; a bare number would be bytes per second.
        assert_eq!(vhost.bandwidth_value().as_deref(), Some("1024k"));
        assert_eq!(VhostOptions::default().bandwidth_value(), None);
    }

    #[test]
    fn bandwidth_defaults_to_off_and_survives_serde() {
        let mut vhost = VhostOptions::default();
        assert_eq!(vhost.bandwidth_kbps, None);

        vhost.bandwidth_kbps = Some(2048);
        let json = serde_json::to_string(&vhost).unwrap();
        assert_eq!(serde_json::from_str::<VhostOptions>(&json).unwrap(), vhost);

        // A `sites.vhost` row written before the field existed keeps full
        // speed instead of failing to load.
        let mut value = serde_json::to_value(&vhost).unwrap();
        value.as_object_mut().unwrap().remove("bandwidth_kbps");
        let old: VhostOptions = serde_json::from_value(value).unwrap();
        assert_eq!(old.bandwidth_kbps, None);
    }

    #[test]
    fn a_spec_rejects_broken_vhost_options() {
        let broken = VhostOptions {
            max_body_mb: Some(0),
            ..VhostOptions::default()
        };
        assert_eq!(
            spec("Demo", "example.com", &[])
                .unwrap()
                .with_vhost(broken)
                .validate()
                .unwrap_err(),
            ValidationError::VhostOptions(
                "client_max_body_size must be between 1 and 4096 MiB".into()
            )
        );
    }

    #[test]
    fn rate_limits_are_bounded() {
        let ok = RateLimit {
            rps: 10,
            burst: RateLimit::DEFAULT_BURST,
            conns: Some(20),
        };
        ok.validate().unwrap();

        // Zero would refuse every request; above the cap is decoration.
        for rps in [0, RateLimit::MAX_RPS + 1] {
            let bad = RateLimit { rps, ..ok };
            assert!(bad.validate().is_err(), "rps {rps}");
        }
        assert!(RateLimit {
            burst: RateLimit::MAX_BURST + 1,
            ..ok
        }
        .validate()
        .is_err());
        assert!(RateLimit {
            conns: Some(0),
            ..ok
        }
        .validate()
        .is_err());
        assert!(RateLimit {
            conns: Some(RateLimit::MAX_CONNS + 1),
            ..ok
        }
        .validate()
        .is_err());
        // No connection limit is a valid state.
        RateLimit { conns: None, ..ok }.validate().unwrap();
    }

    #[test]
    fn rate_limit_zones_are_named_after_the_slug() {
        let slug = Slug::parse("demo").unwrap();
        let (req, conn) = RateLimit::zone_names(&slug);
        assert_eq!(req, "kodimans_demo_req");
        assert_eq!(conn, "kodimans_demo_conn");

        // A slug may contain `-`; a zone name may not.
        let dashed = Slug::parse("my-app").unwrap();
        let (req, _) = RateLimit::zone_names(&dashed);
        assert_eq!(req, "kodimans_my_app_req");

        let limit = RateLimit {
            rps: 5,
            burst: 10,
            conns: Some(8),
        };
        let body = limit.zone_definitions(&slug);
        assert!(
            body.contains(
                "limit_req_zone $binary_remote_addr zone=kodimans_demo_req:10m rate=5r/s;"
            ),
            "{body}"
        );
        assert!(
            body.contains("limit_conn_zone $binary_remote_addr zone=kodimans_demo_conn:10m;"),
            "{body}"
        );
        assert_eq!(limit.burst_argument(), "burst=10 nodelay");
    }

    #[test]
    fn a_spec_rejects_a_broken_rate_limit() {
        let vhost = VhostOptions {
            rate_limit: Some(RateLimit {
                rps: 0,
                burst: 0,
                conns: None,
            }),
            ..VhostOptions::default()
        };
        assert!(spec("Demo", "example.com", &[])
            .unwrap()
            .with_vhost(vhost)
            .validate()
            .is_err());
    }

    #[test]
    fn rate_limits_default_to_off_and_survive_serde() {
        assert_eq!(VhostOptions::default().rate_limit, None);

        let vhost = VhostOptions {
            rate_limit: Some(RateLimit {
                rps: 30,
                burst: 60,
                conns: Some(10),
            }),
            ..VhostOptions::default()
        };
        let json = serde_json::to_string(&vhost).unwrap();
        assert_eq!(serde_json::from_str::<VhostOptions>(&json).unwrap(), vhost);

        // An old row without the field still deserialises.
        let mut value = serde_json::to_value(&vhost).unwrap();
        value.as_object_mut().unwrap().remove("rate_limit");
        let old: VhostOptions = serde_json::from_value(value).unwrap();
        assert_eq!(old.rate_limit, None);
    }

    #[test]
    fn proxy_paths_are_narrow() {
        for (path, upstream) in [
            ("/api/", "127.0.0.1:9000"),
            ("/v1/users/", "127.0.0.1:9001"),
            ("/ws/", "app.internal:8080"),
        ] {
            let route = ProxyRoute::parse(path, upstream).unwrap();
            assert_eq!(route.path, path);
            assert_eq!(route.upstream.authority(), upstream);
        }

        for bad in [
            "",
            "api/",
            "/api",
            "/",
            "//api/",
            "/api//v1/",
            "/../etc/",
            "/api v1/",
            "/api/;",
            "/api/{x}/",
            "/api/\"",
        ] {
            assert!(
                ProxyRoute::parse(bad, "127.0.0.1:9000").is_err(),
                "path `{bad}` must be refused"
            );
        }

        // The upstream is validated like everywhere else.
        assert!(ProxyRoute::parse("/api/", "127.0.0.1").is_err());
        assert!(ProxyRoute::parse("/api/", "127.0.0.1:0").is_err());
    }

    #[test]
    fn a_spec_carries_its_path_rules() {
        let mut app = SiteSpec::new(
            "App",
            "app.example.com",
            Vec::new(),
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
            },
            RewritePreset::None,
        )
        .unwrap();
        assert!(app.routes.is_empty());

        app.routes = vec![ProxyRoute::parse("/api/", "127.0.0.1:9000").unwrap()];
        app.validate().unwrap();

        // The same path twice is a typo, not a rule.
        app.routes
            .push(ProxyRoute::parse("/api/", "127.0.0.1:9001").unwrap());
        assert!(app.validate().is_err());

        // Too many rules: a vhost is not a router table.
        app.routes = (0..=ProxyRoute::MAX_ROUTES)
            .map(|i| ProxyRoute::parse(&format!("/r{i}/"), "127.0.0.1:9000").unwrap())
            .collect();
        assert!(app.validate().is_err());

        // A static site serves every path from its files.
        let mut plain = spec("Demo", "example.com", &[]).unwrap();
        plain.routes = vec![ProxyRoute::parse("/api/", "127.0.0.1:9000").unwrap()];
        assert!(plain.validate().is_err());
    }

    #[test]
    fn path_rules_survive_the_serde_roundtrip_and_default_to_empty() {
        let mut spec = SiteSpec::new(
            "App",
            "app.example.com",
            Vec::new(),
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
            },
            RewritePreset::None,
        )
        .unwrap();
        spec.routes = vec![ProxyRoute::parse("/api/", "127.0.0.1:9000").unwrap()];

        let json = serde_json::to_string(&spec).unwrap();
        assert_eq!(serde_json::from_str::<SiteSpec>(&json).unwrap(), spec);

        // A spec from before the field still deserialises.
        let mut value = serde_json::to_value(&spec).unwrap();
        value.as_object_mut().unwrap().remove("routes");
        let old: SiteSpec = serde_json::from_value(value).unwrap();
        assert!(old.routes.is_empty());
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

#[cfg(test)]
mod protection_tests {
    use super::*;

    fn slug() -> Slug {
        Slug::parse("demo-shop").unwrap()
    }

    #[test]
    fn nothing_ticked_is_an_inactive_protection() {
        let protection = Protection::default();
        assert!(!protection.is_active());
        assert!(protection.server_directives(&slug()).is_empty());
    }

    #[test]
    fn the_methods_switch_returns_405_instead_of_a_silent_drop() {
        let protection = Protection {
            methods: true,
            ..Protection::default()
        };
        let out = protection.server_directives(&slug());
        assert!(
            out.contains("if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) {"),
            "{out}"
        );
        assert!(out.contains("return 405;"), "{out}");
        // A 444 would be invisible in the access log; 403/405 are not.
        assert!(!out.contains("444"), "{out}");
    }

    #[test]
    fn the_scanner_map_refuses_an_empty_agent_and_every_listed_tool() {
        let protection = Protection {
            block_scanners: true,
            ..Protection::default()
        };
        // A `-` in a slug becomes `_` in the variable name.
        assert_eq!(
            Protection::scanner_variable(&slug()),
            "kodimans_scanner_demo_shop"
        );

        let map = protection.map_definition(&slug());
        assert!(
            map.contains("map $http_user_agent $kodimans_scanner_demo_shop {\n"),
            "{map}"
        );
        assert!(map.contains("default 0;"), "{map}");
        assert!(map.contains("\"\" 1;"), "{map}");
        assert!(map.contains("\"-\" 1;"), "{map}");
        for needle in Protection::SCANNERS {
            assert!(map.contains(&format!("~*{needle} 1;")), "{map}");
        }
        // The server block only asks the question the map answers.
        let directives = protection.server_directives(&slug());
        assert!(
            directives.contains("if ($kodimans_scanner_demo_shop) {"),
            "{directives}"
        );
        assert!(directives.contains("return 403;"), "{directives}");
    }

    #[test]
    fn the_path_guard_covers_the_files_that_leak_a_site() {
        let protection = Protection {
            guard_paths: true,
            ..Protection::default()
        };
        let out = protection.server_directives(&slug());

        assert!(out.contains("location ~*"), "{out}");
        assert!(out.contains("deny all;"), "{out}");
        for name in ["wp-config\\.php", "sql", "bak", "zip", "tar\\.gz", "tgz"] {
            assert!(out.contains(name), "{name} missing in {out}");
        }
        // `.env` and `.git` are dotfiles and covered by the vhost already; a
        // second rule for them would only shadow the existing one.
        assert!(!out.contains(".env"), "{out}");
    }

    #[test]
    fn a_vhost_without_protection_keeps_its_json_shape() {
        // An older row has no `protection` key; deserializing must not fail and
        // must not invent a rule.
        let json = r#"{"websocket":true}"#;
        let vhost: VhostOptions = serde_json::from_str(json).unwrap();
        assert_eq!(vhost.protection, None);
        vhost.validate().unwrap();

        // A protection survives a round trip.
        let with = VhostOptions {
            protection: Some(Protection {
                methods: true,
                guard_paths: false,
                block_scanners: true,
            }),
            ..VhostOptions::default()
        };
        let back: VhostOptions =
            serde_json::from_str(&serde_json::to_string(&with).unwrap()).unwrap();
        assert_eq!(back, with);
    }

    #[test]
    fn a_csp_policy_names_every_directive_it_leaves_open() {
        let csp = Csp::default();
        let policy = csp.policy();

        // `'self'` everywhere, nothing inline, no third-party origin.
        assert!(policy.starts_with("default-src 'self';"), "{policy}");
        assert!(policy.contains("script-src 'self';"), "{policy}");
        assert!(policy.contains("style-src 'self';"), "{policy}");
        assert!(policy.contains("img-src 'self';"), "{policy}");
        // The directives that make a policy bypassable are never missing.
        assert!(policy.contains("object-src 'none'"), "{policy}");
        assert!(policy.contains("base-uri 'self'"), "{policy}");
        assert!(policy.contains("form-action 'self'"), "{policy}");
        assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
        assert!(!policy.contains("unsafe-inline"), "{policy}");

        // An empty policy is not sent at all, so the default stays inactive.
        assert!(!csp.is_active());
    }

    #[test]
    fn the_csp_switches_land_in_the_directive_they_belong_to() {
        let csp = Csp {
            sources: vec!["https://cdn.example.com".to_string()],
            inline_scripts: true,
            inline_styles: true,
            data_images: true,
            allow_frames: true,
        };
        let policy = csp.policy();

        assert!(
            policy.contains("script-src 'self' https://cdn.example.com 'unsafe-inline'"),
            "{policy}"
        );
        assert!(
            policy.contains("style-src 'self' https://cdn.example.com 'unsafe-inline'"),
            "{policy}"
        );
        assert!(
            policy.contains("img-src 'self' https://cdn.example.com data:"),
            "{policy}"
        );
        assert!(
            policy.contains("font-src 'self' https://cdn.example.com"),
            "{policy}"
        );
        assert!(policy.contains("frame-ancestors 'self'"), "{policy}");
        assert!(csp.is_active());
    }

    #[test]
    fn csp_sources_are_parsed_and_deduplicated() {
        let sources = Csp::parse_sources(
            " https://cdn.example.com, https://*.example.net\nhttps://CDN.example.com ",
        )
        .unwrap();
        assert_eq!(
            sources,
            vec!["https://cdn.example.com", "https://*.example.net"]
        );

        // A port and a path are part of an origin and stay together.
        let sources = Csp::parse_sources("https://api.example.com:8443/v1/").unwrap();
        assert_eq!(sources, vec!["https://api.example.com:8443/v1/"]);

        // Blank input is not an error, it is simply no source.
        assert!(Csp::parse_sources(" , \n\t ").unwrap().is_empty());
    }

    #[test]
    fn a_csp_source_cannot_break_out_of_the_header() {
        // Every one of these would either end the header value or start a
        // directive of its own.
        for bad in [
            "https://cdn.example.com\"; script-src 'unsafe-eval",
            "https://cdn.example.com; script-src *",
            "http://cdn.example.com",
            "cdn.example.com",
            "https://",
            "https://localhost",
            "https://cdn..example.com",
            "https://-bad.example.com",
            "https://bad-.example.com",
            "https://cdn.example.com:0",
            "https://cdn.example.com:99999",
            "https://cdn.example.com:abc",
            "https://cdn.example.com/../etc",
            "https://cdn.example.com/a b",
            "https://user@cdn.example.com",
        ] {
            assert!(
                Csp::check_source(bad).is_err(),
                "`{bad}` should have been refused"
            );
        }

        for good in [
            "https://cdn.example.com",
            "https://*.example.com",
            "https://cdn.example.com:8443",
            "https://cdn.example.com/assets/",
            "https://a-b.example.co.uk",
        ] {
            Csp::check_source(good).unwrap_or_else(|err| panic!("`{good}`: {err}"));
        }
    }

    #[test]
    fn a_hand_built_csp_is_rechecked_by_the_vhost() {
        // A crafted IPC client could send a source the form never produces.
        let vhost = VhostOptions {
            csp: Some(Csp {
                sources: vec!["https://ok.example.com; script-src *".to_string()],
                ..Csp::default()
            }),
            ..VhostOptions::default()
        };
        assert!(vhost.validate().is_err());

        // An older row without the key deserializes to "no header".
        let legacy: VhostOptions = serde_json::from_str(r#"{"websocket":true}"#).unwrap();
        assert_eq!(legacy.csp, None);

        let with = VhostOptions {
            csp: Some(Csp {
                sources: vec!["https://cdn.example.com".to_string()],
                data_images: true,
                ..Csp::default()
            }),
            ..VhostOptions::default()
        };
        let back: VhostOptions =
            serde_json::from_str(&serde_json::to_string(&with).unwrap()).unwrap();
        assert_eq!(back, with);
    }

    #[test]
    fn a_quota_is_optional_and_bounded() {
        let build = || {
            SiteSpec::new(
                "Demo",
                "example.com",
                std::iter::empty::<String>(),
                SiteKind::Static,
                RewritePreset::None,
            )
            .unwrap()
        };

        let mut site = build();
        assert_eq!(site.quota_bytes, None, "unlimited unless set");

        site.quota_bytes = Some(MIN_QUOTA_BYTES);
        site.validate().unwrap();
        site.quota_bytes = Some(MAX_QUOTA_BYTES);
        site.validate().unwrap();

        // One byte below the minimum and above the maximum is refused, so the
        // daemon never stores a limit that reads like "no traffic".
        site.quota_bytes = Some(MIN_QUOTA_BYTES - 1);
        assert!(matches!(site.validate(), Err(ValidationError::Quota(_))));
        site.quota_bytes = Some(0);
        assert!(matches!(site.validate(), Err(ValidationError::Quota(_))));
        site.quota_bytes = Some(MAX_QUOTA_BYTES + 1);
        assert!(matches!(site.validate(), Err(ValidationError::Quota(_))));

        // The field is additive on the wire: an older client without it and an
        // explicit `null` both mean "unlimited".
        let json = serde_json::to_string(&build()).unwrap();
        let without = json.replace(",\"quota_bytes\":null", "");
        assert!(!without.contains("quota_bytes"), "{without}");
        let parsed: SiteSpec = serde_json::from_str(&without).unwrap();
        assert_eq!(parsed.quota_bytes, None);
    }

    #[test]
    fn the_database_engine_defaults_to_mariadb_and_parses_both_ways() {
        let build = || {
            SiteSpec::new(
                "Demo",
                "example.com",
                std::iter::empty::<String>(),
                SiteKind::Static,
                RewritePreset::None,
            )
            .unwrap()
        };

        // A site created before migration 0016 belongs to MariaDB; a spec from an
        // older client without the key means the same thing.
        let site = build();
        assert_eq!(site.database_engine, DatabaseEngine::MariaDb);
        let json = serde_json::to_string(&site).unwrap();
        let without = json.replace(",\"database_engine\":\"mariadb\"", "");
        assert!(!without.contains("database_engine"), "{without}");
        let parsed: SiteSpec = serde_json::from_str(&without).unwrap();
        assert_eq!(parsed.database_engine, DatabaseEngine::MariaDb);

        // The choice survives the wire and the builder sets it.
        let site = build().with_database_engine(DatabaseEngine::Postgres);
        let back: SiteSpec = serde_json::from_str(&serde_json::to_string(&site).unwrap()).unwrap();
        assert_eq!(back.database_engine, DatabaseEngine::Postgres);

        // The form sends the short code; aliases are for a human typing a value.
        assert_eq!(
            DatabaseEngine::from_str("postgres").unwrap(),
            DatabaseEngine::Postgres
        );
        assert_eq!(
            DatabaseEngine::from_str(" mysql ").unwrap(),
            DatabaseEngine::MariaDb
        );
        assert_eq!(
            DatabaseEngine::from_str("").unwrap(),
            DatabaseEngine::MariaDb
        );
        assert!(matches!(
            DatabaseEngine::from_str("oracle"),
            Err(ValidationError::EngineInvalid(_))
        ));
        assert_eq!(DatabaseEngine::Postgres.as_str(), "postgres");
        assert_eq!(DatabaseEngine::MariaDb.to_string(), "mariadb");
    }
}
