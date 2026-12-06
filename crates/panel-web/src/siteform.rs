//! Parsing and validating the "new site" form.
//!
//! The form values arrive as strings; this module turns them into a
//! [`SiteSpec`], the single source of truth the daemon accepts. Every error
//! message is user facing German text, because the form is re-rendered with it.
//!
//! `panel-core` already validates domains, slugs and upstreams; this layer adds
//! field-specific messages and rejects the TLS mode that is not implemented yet
//! *before* talking to the daemon.

use std::str::FromStr;

use panel_core::{
    Csp, DatabaseEngine, Domain, PhpVersion, Protection, ProxyRoute, RateLimit, Redirect,
    RewritePreset, SiteKind, SiteSpec, Slug, TlsState, Upstream, ValidationError, VhostOptions,
};

use crate::db::Site;

/// Raw form values, exactly as typed by the user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteDraft {
    pub name: String,
    pub primary_domain: String,
    pub aliases: String,
    pub kind: String,
    pub upstream: String,
    pub preset: String,
    pub tls: String,
    /// `mariadb` (default) or `postgres` — the engine "Datenbank anlegen" uses
    /// for this site. The vhost does not change with it.
    pub database_engine: String,
    /// Empty or `none` for a site without PHP; otherwise `8.3` and friends.
    pub php: String,
    /// WebSocket forwarding (reverse proxy only, defaults to on).
    pub websocket: bool,
    /// Long asset cache for static sites.
    pub assets_cache: bool,
    /// `client_max_body_size` in MiB; empty keeps nginx's default.
    pub max_body_mb: String,
    /// Proxy timeout in seconds; empty keeps 60.
    pub timeout_secs: String,
    /// `limit_rate` in KiB per second; empty means no throttle.
    pub bandwidth_kbps: String,
    /// Monthly traffic allowance in GiB; empty means unlimited.
    ///
    /// Gibibytes because that is the unit an operator talks in; the spec and
    /// the database keep bytes (see [`SiteDraft::quota_bytes`]).
    pub quota_gib: String,
    /// Redirect target; empty serves the site itself.
    pub redirect_to: String,
    /// `true` = 301, `false` = 302.
    pub redirect_permanent: bool,
    /// Refuse foreign referers for images and media (static sites only).
    pub hotlink: bool,
    /// Sustained requests per second per client; empty means no limit.
    pub rate_rps: String,
    /// Allowed burst above the rate; empty keeps the panel default.
    pub rate_burst: String,
    /// Simultaneous connections per client; empty means no `limit_conn`.
    pub rate_conns: String,
    /// Path rules of a reverse proxy, one per line: `/api/ 127.0.0.1:9000`.
    pub proxy_routes: String,
    /// Only `GET`, `HEAD`, `POST`, `OPTIONS` (405 for the rest).
    pub protection_methods: bool,
    /// Never serve `wp-config.php`, `*.sql`, `*.bak`, `*.zip` and friends.
    pub protection_paths: bool,
    /// Refuse empty user agents and known scan tools.
    pub protection_scanners: bool,
    /// Send a `Content-Security-Policy` header (an explicit switch, because the
    /// strictest policy allows nothing but `'self'` and has no other field
    /// set).
    pub csp_enabled: bool,
    /// Extra origins for the policy, separated by commas or whitespace.
    pub csp_sources: String,
    /// `'unsafe-inline'` for scripts.
    pub csp_inline_scripts: bool,
    /// `'unsafe-inline'` for styles.
    pub csp_inline_styles: bool,
    /// `data:` for images.
    pub csp_data_images: bool,
    /// The site may embed itself (`frame-ancestors 'self'`).
    pub csp_allow_frames: bool,
}

impl SiteDraft {
    /// Prefill the form from a stored site, so "bearbeiten" starts at the
    /// current state instead of an empty form.
    pub fn from_site(site: &Site) -> Self {
        let mut domains = site.domains.iter();
        let primary_domain = domains.next().cloned().unwrap_or_default();
        Self {
            name: site.name.clone(),
            primary_domain,
            aliases: domains.cloned().collect::<Vec<_>>().join(", "),
            kind: site.kind.clone(),
            upstream: site.upstream.clone().unwrap_or_default(),
            preset: site.preset.clone(),
            tls: site.tls.clone(),
            database_engine: site.database_engine.clone(),
            php: site.php.clone().unwrap_or_default(),
            websocket: site.vhost.websocket,
            assets_cache: site.vhost.assets_cache,
            max_body_mb: site
                .vhost
                .max_body_mb
                .map(|mb| mb.to_string())
                .unwrap_or_default(),
            timeout_secs: site
                .vhost
                .timeout_secs
                .map(|secs| secs.to_string())
                .unwrap_or_default(),
            bandwidth_kbps: site
                .vhost
                .bandwidth_kbps
                .map(|kbps| kbps.to_string())
                .unwrap_or_default(),
            quota_gib: site.quota_bytes.map(gib_text).unwrap_or_default(),
            redirect_to: site
                .vhost
                .redirect
                .as_ref()
                .map(|redirect| redirect.target.clone())
                .unwrap_or_default(),
            redirect_permanent: site
                .vhost
                .redirect
                .as_ref()
                .map(|redirect| redirect.permanent)
                .unwrap_or(true),
            hotlink: site.vhost.hotlink,
            rate_rps: site
                .vhost
                .rate_limit
                .as_ref()
                .map(|limit| limit.rps.to_string())
                .unwrap_or_default(),
            rate_burst: site
                .vhost
                .rate_limit
                .as_ref()
                .map(|limit| limit.burst.to_string())
                .unwrap_or_default(),
            rate_conns: site
                .vhost
                .rate_limit
                .as_ref()
                .and_then(|limit| limit.conns)
                .map(|conns| conns.to_string())
                .unwrap_or_default(),
            proxy_routes: site
                .routes
                .iter()
                .map(|route| format!("{} {}", route.path, route.upstream.authority()))
                .collect::<Vec<_>>()
                .join("\n"),
            protection_methods: site
                .vhost
                .protection
                .as_ref()
                .is_some_and(|protection| protection.methods),
            protection_paths: site
                .vhost
                .protection
                .as_ref()
                .is_some_and(|protection| protection.guard_paths),
            protection_scanners: site
                .vhost
                .protection
                .as_ref()
                .is_some_and(|protection| protection.block_scanners),
            csp_enabled: site.vhost.csp.is_some(),
            csp_sources: site
                .vhost
                .csp
                .as_ref()
                .map(Csp::source_list)
                .unwrap_or_default(),
            csp_inline_scripts: site
                .vhost
                .csp
                .as_ref()
                .is_some_and(|csp| csp.inline_scripts),
            csp_inline_styles: site.vhost.csp.as_ref().is_some_and(|csp| csp.inline_styles),
            csp_data_images: site.vhost.csp.as_ref().is_some_and(|csp| csp.data_images),
            csp_allow_frames: site.vhost.csp.as_ref().is_some_and(|csp| csp.allow_frames),
        }
    }

    /// Build the spec for an existing site.
    ///
    /// Unlike [`SiteDraft::to_spec`] the slug is taken from the caller, not
    /// derived from the name: renaming a site keeps its vhost, docroot and
    /// deploy history instead of creating a second site next to it.
    pub fn to_spec_for(&self, slug: &Slug) -> Result<SiteSpec, String> {
        let mut spec = self.to_spec()?;
        spec.slug = slug.clone();
        Ok(spec)
    }

    /// Build the spec the daemon will validate again.
    pub fn to_spec(&self) -> Result<SiteSpec, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("Bitte einen Namen für die Site angeben.".to_string());
        }

        if self.primary_domain.trim().is_empty() {
            return Err("Bitte eine primäre Domain angeben, z. B. example.com.".to_string());
        }

        let kind = self.kind()?;
        let tls = self.tls()?;
        let php = self.php()?;
        let preset = RewritePreset::from_str(self.preset.trim())
            .map_err(|_| format!("Unbekanntes Preset „{}“.", self.preset.trim()))?;

        let aliases = self.alias_list();
        for alias in &aliases {
            Domain::parse(alias)
                .map_err(|err| format!("Alias-Domain „{alias}“ ist ungültig: {err}"))?;
        }

        let spec = SiteSpec::new(name, self.primary_domain.trim(), aliases, kind, preset)
            .map_err(|err| format!("Eingabe ungültig: {err}"))?
            .with_tls(tls)
            .with_php(php)
            .with_vhost(self.vhost()?);

        let mut spec = spec;
        spec.routes = self.routes(&spec)?;
        spec.quota_bytes = self.quota_bytes()?;
        spec.database_engine = self.database_engine()?;

        // `php` only becomes part of the spec after `SiteSpec::new`, so the
        // "PHP needs a static site" rule is checked here.
        spec.validate().map_err(validation_message)?;

        Ok(spec)
    }

    /// Whitespace and commas both separate aliases, so a pasted list works.
    pub fn alias_list(&self) -> Vec<String> {
        self.aliases
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn kind(&self) -> Result<SiteKind, String> {
        match self.kind.trim() {
            "" | "static" => Ok(SiteKind::Static),
            "reverse_proxy" | "proxy" => {
                let raw = self.upstream.trim();
                if raw.is_empty() {
                    return Err(
                        "Für einen Reverse-Proxy wird ein Upstream benötigt (host:port)."
                            .to_string(),
                    );
                }
                let upstream = Upstream::parse(raw)
                    .map_err(|err| format!("Upstream „{raw}“ ist ungültig: {err}"))?;
                Ok(SiteKind::ReverseProxy { upstream })
            }
            other => Err(format!("Unbekannter Site-Typ „{other}“.")),
        }
    }

    fn tls(&self) -> Result<TlsState, String> {
        match self.tls.trim() {
            "" | "plain" => Ok(TlsState::Plain),
            "self_signed" => Ok(TlsState::SelfSigned),
            "acme" => Ok(TlsState::Acme),
            "imported" => Ok(TlsState::Imported),
            other => Err(format!("Unbekannter TLS-Modus „{other}“.")),
        }
    }

    /// `mariadb` (the default) or `postgres`.
    ///
    /// The form only offers these two; an unknown value is refused here so the
    /// daemon's English terse error never reaches the form.
    fn database_engine(&self) -> Result<DatabaseEngine, String> {
        match self.database_engine.trim() {
            "" => Ok(DatabaseEngine::MariaDb),
            raw => DatabaseEngine::from_str(raw).map_err(|_| {
                format!("Unbekannte Datenbank-Engine „{raw}“; erwartet wird mariadb oder postgres.")
            }),
        }
    }

    /// `Some("8.3")` for a PHP site, `None` for the hard `.php` 404.
    fn php(&self) -> Result<Option<PhpVersion>, String> {
        let raw = self.php.trim();
        if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
            return Ok(None);
        }

        PhpVersion::parse(raw)
            .map(Some)
            .map_err(|_| format!("Unbekannte PHP-Version „{raw}“; erwartet wird z. B. 8.3."))
    }

    /// The vhost options, with a message per field.
    ///
    /// A blank field means "keep the default"; a number that is out of range is
    /// refused here so the daemon's error (English, terse) never reaches the
    /// form for a value the operator can fix.
    fn vhost(&self) -> Result<VhostOptions, String> {
        let max_body_mb = match self.max_body_mb.trim() {
            "" => None,
            raw => {
                let mb: u32 = raw
                    .parse()
                    .map_err(|_| format!("Upload-Grenze „{raw}“ ist keine ganze Zahl in MiB."))?;
                Some(mb)
            }
        };
        let timeout_secs = match self.timeout_secs.trim() {
            "" => None,
            raw => {
                let secs: u16 = raw
                    .parse()
                    .map_err(|_| format!("Timeout „{raw}“ ist keine ganze Zahl in Sekunden."))?;
                Some(secs)
            }
        };
        let bandwidth_kbps = match self.bandwidth_kbps.trim() {
            "" => None,
            raw => {
                let kbps: u32 = raw.parse().map_err(|_| {
                    format!("Bandbreite „{raw}“ ist keine ganze Zahl in KiB pro Sekunde.")
                })?;
                Some(kbps)
            }
        };

        let redirect = match self.redirect_to.trim() {
            "" => None,
            target => Some(
                Redirect::parse(target, self.redirect_permanent)
                    .map_err(|err| format!("Weiterleitungsziel ungültig: {err}"))?,
            ),
        };

        let vhost = VhostOptions {
            redirect,
            hotlink: self.hotlink,
            websocket: self.websocket,
            assets_cache: self.assets_cache,
            max_body_mb,
            timeout_secs,
            bandwidth_kbps,
            rate_limit: self.rate_limit()?,
            protection: self.protection(),
            csp: self.csp()?,
        };
        vhost
            .validate()
            .map_err(|err| format!("Eingabe ungültig: {err}"))?;
        Ok(vhost)
    }

    /// The monthly allowance in bytes, from a field that asks in GiB.
    ///
    /// A comma is accepted as the decimal separator (a German numpad has `,`
    /// where an English one has `.`); the value is rounded to whole bytes. The
    /// bounds (1 MiB … 1 PiB) are checked by `SiteSpec::validate` right
    /// afterwards, so the daemon and the form agree on one rule.
    fn quota_bytes(&self) -> Result<Option<u64>, String> {
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

        let raw = self.quota_gib.trim().replace(',', ".");
        if raw.is_empty() {
            return Ok(None);
        }

        let gib: f64 = raw
            .parse()
            .map_err(|_| format!("Traffic-Kontingent „{raw}“ ist keine Zahl in GiB."))?;
        if !gib.is_finite() || gib <= 0.0 {
            return Err(
                "Das Traffic-Kontingent muss größer als 0 GiB sein; leer heißt unbegrenzt."
                    .to_string(),
            );
        }

        // `1e300` saturates here and is then refused by the spec's maximum;
        // the cast never panics and never becomes a negative number.
        let bytes = (gib * GIB).round().min(u64::MAX as f64);
        Ok(Some(bytes as u64))
    }

    /// Path rules from the textarea: one `<path> <host:port>` per line.
    ///
    /// Blank lines are skipped, so a trailing newline is not an error. A path
    /// without a target (or the other way round) names the line instead of
    /// guessing, and anything on a static site is refused before the daemon
    /// sees it.
    fn routes(&self, spec: &SiteSpec) -> Result<Vec<ProxyRoute>, String> {
        let mut routes = Vec::new();
        for (index, line) in self.proxy_routes.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if !matches!(spec.kind, SiteKind::ReverseProxy { .. }) {
                return Err(
                    "Pfadregeln gelten nur für Reverse-Proxy-Sites; eine statische Site \
                     liefert jeden Pfad aus ihren Dateien."
                        .to_string(),
                );
            }
            let Some((path, upstream)) = line.split_once(char::is_whitespace) else {
                return Err(format!(
                    "Zeile {}: erwartet wird „/pfad/ host:port“, z. B. „/api/ 127.0.0.1:9000“.",
                    index + 1
                ));
            };
            let route = ProxyRoute::parse(path, upstream.trim())
                .map_err(|err| format!("Zeile {}: Pfadregel ungültig: {err}", index + 1))?;
            routes.push(route);
        }
        Ok(routes)
    }

    /// `limit_req`/`limit_conn` from the three fields.
    ///
    /// Without a rate there is no limit at all; a burst or connection limit on
    /// its own would be silently ignored by nginx, so that is an error instead.
    fn rate_limit(&self) -> Result<Option<RateLimit>, String> {
        let rps_raw = self.rate_rps.trim();
        let burst_raw = self.rate_burst.trim();
        let conns_raw = self.rate_conns.trim();

        if rps_raw.is_empty() {
            if !burst_raw.is_empty() || !conns_raw.is_empty() {
                return Err(
                    "Für ein Rate-Limit fehlt „Anfragen pro Sekunde“; ohne diese Zahl gilt kein Limit."
                        .to_string(),
                );
            }
            return Ok(None);
        }

        let rps: u32 = rps_raw.parse().map_err(|_| {
            format!("Rate-Limit „{rps_raw}“ ist keine ganze Zahl an Anfragen pro Sekunde.")
        })?;

        let burst = if burst_raw.is_empty() {
            RateLimit::DEFAULT_BURST
        } else {
            burst_raw
                .parse()
                .map_err(|_| format!("Burst „{burst_raw}“ ist keine ganze Zahl."))?
        };

        let conns = if conns_raw.is_empty() {
            None
        } else {
            Some(
                conns_raw
                    .parse()
                    .map_err(|_| format!("Verbindungslimit „{conns_raw}“ ist keine ganze Zahl."))?,
            )
        };

        let limit = RateLimit { rps, burst, conns };
        limit
            .validate()
            .map_err(|err| format!("Rate-Limit ungültig: {err}"))?;
        Ok(Some(limit))
    }

    /// The protection switches as one object; `None` when every switch is off.
    ///
    /// The `None` matters: an older vhost JSON without the field and a form with
    /// nothing ticked have to produce the same vhost, otherwise a save would
    /// rewrite every unchanged site.
    fn protection(&self) -> Option<Protection> {
        let protection = Protection {
            methods: self.protection_methods,
            guard_paths: self.protection_paths,
            block_scanners: self.protection_scanners,
        };
        protection.is_active().then_some(protection)
    }

    /// The `Content-Security-Policy`, or `None` when the switch is off.
    ///
    /// Sources and switches without the switch are an error and not silently
    /// dropped: a policy the operator filled in but forgot to enable is exactly
    /// the state nobody notices.
    fn csp(&self) -> Result<Option<Csp>, String> {
        let sources =
            Csp::parse_sources(&self.csp_sources).map_err(|err| format!("CSP-Quellen: {err}"))?;

        let csp = Csp {
            sources,
            inline_scripts: self.csp_inline_scripts,
            inline_styles: self.csp_inline_styles,
            data_images: self.csp_data_images,
            allow_frames: self.csp_allow_frames,
        };

        if !self.csp_enabled {
            if !csp.sources.is_empty() || csp.is_active() {
                return Err(
                    "Für die CSP sind Quellen oder Schalter gesetzt, aber „Policy senden“ ist \
                     nicht angehakt — bitte anhaken oder die Angaben entfernen."
                        .to_string(),
                );
            }
            return Ok(None);
        }

        Ok(Some(csp))
    }
}

/// Turn the daemon's rules into text a user can act on.
fn validation_message(err: ValidationError) -> String {
    match err {
        ValidationError::PhpNeedsStaticSite => {
            "PHP ist nur für statische Sites verfügbar; ein Reverse-Proxy bringt seine eigene \
             Laufzeit mit."
                .to_string()
        }
        ValidationError::Quota(_) => {
            "Das Traffic-Kontingent muss zwischen 1 MiB und 1 PiB liegen.".to_string()
        }
        other => format!("Eingabe ungültig: {other}"),
    }
}

/// Bytes as the GiB value the form shows.
///
/// Whole gibibytes stay whole (`50`); everything else keeps up to three
/// decimals with trailing zeros trimmed, so a value that was typed reads back
/// unchanged. Anything below half a mebibyte would round to `0` and read as
/// "unlimited" after the next save, so the smallest shown value wins.
fn gib_text(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes.is_multiple_of(GIB) {
        return (bytes / GIB).to_string();
    }

    let text = format!("{:.3}", bytes as f64 / GIB as f64);
    let trimmed = text.trim_end_matches('0').trim_end_matches('.');
    if trimmed.is_empty() || trimmed == "0" {
        "0.001".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> SiteDraft {
        SiteDraft {
            name: "Demo".into(),
            primary_domain: "example.com".into(),
            aliases: "www.example.com, cdn.example.com\napi.example.com".into(),
            kind: "static".into(),
            upstream: String::new(),
            preset: "spa".into(),
            tls: "self_signed".into(),
            database_engine: "mariadb".into(),
            php: String::new(),
            websocket: true,
            assets_cache: false,
            max_body_mb: String::new(),
            timeout_secs: String::new(),
            bandwidth_kbps: String::new(),
            quota_gib: String::new(),
            redirect_to: String::new(),
            redirect_permanent: true,
            hotlink: false,
            rate_rps: String::new(),
            rate_burst: String::new(),
            rate_conns: String::new(),
            proxy_routes: String::new(),
            protection_methods: false,
            protection_paths: false,
            protection_scanners: false,
            csp_enabled: false,
            csp_sources: String::new(),
            csp_inline_scripts: false,
            csp_inline_styles: false,
            csp_data_images: false,
            csp_allow_frames: false,
        }
    }

    #[test]
    fn a_ticked_protection_switch_reaches_the_spec() {
        let mut form = draft();
        form.protection_paths = true;
        form.protection_scanners = true;

        let spec = form.to_spec().unwrap();
        let protection = spec.vhost.protection.expect("protection");
        assert!(protection.guard_paths);
        assert!(protection.block_scanners);
        assert!(!protection.methods);
        assert!(protection.is_active());

        // Nothing ticked is `None`, not an empty object: an unchanged site keeps
        // its stored JSON byte for byte.
        assert_eq!(draft().to_spec().unwrap().vhost.protection, None);
    }

    #[test]
    fn the_protection_switches_are_prefilled_from_a_stored_site() {
        let mut site = stored();
        site.vhost.protection = Some(Protection {
            methods: true,
            guard_paths: true,
            block_scanners: false,
        });

        let draft = SiteDraft::from_site(&site);
        assert!(draft.protection_methods);
        assert!(draft.protection_paths);
        assert!(!draft.protection_scanners);
    }

    #[test]
    fn builds_a_static_spec_with_aliases() {
        let spec = draft().to_spec().unwrap();
        assert_eq!(spec.slug.as_str(), "demo");
        assert_eq!(spec.primary_domain.as_str(), "example.com");
        assert_eq!(spec.aliases.len(), 3);
        assert_eq!(spec.tls, TlsState::SelfSigned);
        assert_eq!(spec.preset, RewritePreset::Spa);
        assert!(matches!(spec.kind, SiteKind::Static));
    }

    #[test]
    fn builds_a_reverse_proxy_spec() {
        let mut form = draft();
        form.kind = "reverse_proxy".into();
        form.upstream = "127.0.0.1:3000".into();
        form.tls = "plain".into();

        let spec = form.to_spec().unwrap();
        assert_eq!(
            spec.kind,
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap()
            }
        );
    }

    #[test]
    fn a_proxy_needs_an_upstream() {
        let mut form = draft();
        form.kind = "reverse_proxy".into();
        assert!(form.to_spec().unwrap_err().contains("Upstream"));
    }

    #[test]
    fn the_vhost_fields_reach_the_spec() {
        let mut form = draft();
        form.assets_cache = true;
        form.websocket = false;
        form.max_body_mb = " 64 ".into();
        form.timeout_secs = "120".into();
        form.bandwidth_kbps = "512".into();

        let vhost = form.to_spec().unwrap().vhost;
        assert!(vhost.assets_cache);
        assert!(!vhost.websocket);
        assert_eq!(vhost.max_body_mb, Some(64));
        assert_eq!(vhost.timeout_secs, Some(120));
        assert_eq!(vhost.bandwidth_kbps, Some(512));

        // Blank fields mean "keep the default".
        form.max_body_mb = "  ".into();
        form.timeout_secs = String::new();
        form.bandwidth_kbps = String::new();
        let vhost = form.to_spec().unwrap().vhost;
        assert_eq!(vhost.max_body_mb, None);
        assert_eq!(vhost.timeout_secs, None);
        assert_eq!(vhost.bandwidth_kbps, None);
    }

    /// The bandwidth field works on its own: a site may throttle transfers
    /// without an `limit_req` limit, which is a different feature.
    #[test]
    fn a_bandwidth_limit_needs_no_rate_limit() {
        let mut form = draft();
        form.bandwidth_kbps = "256".into();

        let vhost = form.to_spec().unwrap().vhost;
        assert_eq!(vhost.bandwidth_value().as_deref(), Some("256k"));
        assert_eq!(vhost.rate_limit, None);
    }

    #[test]
    fn a_bandwidth_limit_is_prefilled_from_a_stored_site() {
        let mut site = stored();
        site.vhost.bandwidth_kbps = Some(4096);

        let draft = SiteDraft::from_site(&site);
        assert_eq!(draft.bandwidth_kbps, "4096");
        assert_eq!(SiteDraft::from_site(&stored()).bandwidth_kbps, "");
    }

    #[test]
    fn a_broken_vhost_number_names_the_field() {
        let mut form = draft();
        form.max_body_mb = "viel".into();
        let err = form.to_spec().unwrap_err();
        assert!(err.contains("MiB"), "{err}");

        let mut form = draft();
        form.timeout_secs = "9999".into();
        let err = form.to_spec().unwrap_err();
        assert!(err.contains("timeout"), "{err}");

        let mut form = draft();
        form.bandwidth_kbps = "schnell".into();
        let err = form.to_spec().unwrap_err();
        assert!(err.contains("Bandbreite"), "{err}");

        // Zero is "no limit" for nginx and has its own field state (empty), so
        // the core's bound message comes back instead of a silent switch-off.
        let mut form = draft();
        form.bandwidth_kbps = "0".into();
        let err = form.to_spec().unwrap_err();
        assert!(err.contains("bandwidth limit"), "{err}");
    }

    #[test]
    fn acme_is_accepted_as_a_tls_mode() {
        let mut form = draft();
        form.tls = "acme".into();
        assert_eq!(form.to_spec().unwrap().tls, TlsState::Acme);
    }

    /// `imported` is written by `/certificates`, not chosen here — but the edit
    /// form has to read it back. Without the option the select would show
    /// „kein TLS“ and the next save would silently drop the imported pair.
    #[test]
    fn an_imported_pair_survives_the_form() {
        let mut form = draft();
        form.tls = "imported".into();
        assert_eq!(form.to_spec().unwrap().tls, TlsState::Imported);

        let mut site = stored();
        site.tls = "imported".into();
        assert_eq!(SiteDraft::from_site(&site).tls, "imported");
    }

    #[test]
    fn names_and_domains_are_mandatory() {
        let mut form = draft();
        form.name = "   ".into();
        assert!(form.to_spec().unwrap_err().contains("Namen"));

        let mut form = draft();
        form.primary_domain = String::new();
        assert!(form.to_spec().unwrap_err().contains("primäre Domain"));
    }

    #[test]
    fn invalid_aliases_name_the_offending_value() {
        let mut form = draft();
        form.aliases = "ok.example.com, http://falsch.example.com".into();
        let error = form.to_spec().unwrap_err();
        assert!(error.contains("http://falsch.example.com"), "{error}");
    }

    #[test]
    fn unknown_enums_are_reported() {
        let mut form = draft();
        form.preset = "drupal".into();
        assert!(form.to_spec().unwrap_err().contains("Preset"));

        let mut form = draft();
        form.tls = "quantum".into();
        assert!(form.to_spec().unwrap_err().contains("TLS-Modus"));

        let mut form = draft();
        form.kind = "cgi".into();
        assert!(form.to_spec().unwrap_err().contains("Site-Typ"));
    }

    #[test]
    fn blank_alias_lists_are_ignored() {
        let mut form = draft();
        form.aliases = " , \n\t ".into();
        let spec = form.to_spec().unwrap();
        assert!(spec.aliases.is_empty());
    }

    #[test]
    fn a_rate_limit_reaches_the_spec_with_a_default_burst() {
        let mut form = draft();
        form.rate_rps = " 5 ".into();
        let limit = form.to_spec().unwrap().vhost.rate_limit.expect("limit");
        assert_eq!(limit.rps, 5);
        assert_eq!(limit.burst, RateLimit::DEFAULT_BURST);
        assert_eq!(limit.conns, None);

        form.rate_burst = "40".into();
        form.rate_conns = "10".into();
        let limit = form.to_spec().unwrap().vhost.rate_limit.expect("limit");
        assert_eq!((limit.rps, limit.burst, limit.conns), (5, 40, Some(10)));
    }

    #[test]
    fn an_empty_rate_leaves_the_site_unlimited() {
        let mut form = draft();
        form.rate_rps = "   ".into();
        assert_eq!(form.to_spec().unwrap().vhost.rate_limit, None);
    }

    #[test]
    fn a_burst_without_a_rate_is_refused() {
        let mut form = draft();
        form.rate_burst = "20".into();
        let error = form.to_spec().unwrap_err();
        assert!(error.contains("Anfragen pro Sekunde"), "{error}");

        let mut form = draft();
        form.rate_conns = "10".into();
        assert!(form.to_spec().unwrap_err().contains("Anfragen pro Sekunde"));
    }

    #[test]
    fn broken_rate_numbers_name_their_field() {
        let mut form = draft();
        form.rate_rps = "viele".into();
        assert!(form.to_spec().unwrap_err().contains("Anfragen pro Sekunde"));

        let mut form = draft();
        form.rate_rps = "5".into();
        form.rate_burst = "x".into();
        assert!(form.to_spec().unwrap_err().contains("Burst"));

        let mut form = draft();
        form.rate_rps = "5".into();
        form.rate_conns = "x".into();
        assert!(form.to_spec().unwrap_err().contains("Verbindungslimit"));

        // Zero would refuse every request; the range check catches it.
        let mut form = draft();
        form.rate_rps = "0".into();
        assert!(form.to_spec().unwrap_err().contains("Rate-Limit"));
    }

    #[test]
    fn the_rate_fields_are_prefilled_on_edit() {
        let mut site = stored();
        site.vhost.rate_limit = Some(RateLimit {
            rps: 12,
            burst: 34,
            conns: Some(56),
        });

        let draft = SiteDraft::from_site(&site);
        assert_eq!(draft.rate_rps, "12");
        assert_eq!(draft.rate_burst, "34");
        assert_eq!(draft.rate_conns, "56");
        let limit = draft.to_spec().unwrap().vhost.rate_limit.expect("limit");
        assert_eq!((limit.rps, limit.burst, limit.conns), (12, 34, Some(56)));
    }

    #[test]
    fn proxy_path_rules_reach_the_spec() {
        let mut form = draft();
        form.kind = "reverse_proxy".into();
        form.upstream = "127.0.0.1:3000".into();
        form.proxy_routes = " /api/ 127.0.0.1:9000 \n\n/ws/ app.internal:8080\n".into();

        let spec = form.to_spec().unwrap();
        assert_eq!(spec.routes.len(), 2);
        assert_eq!(spec.routes[0].path, "/api/");
        assert_eq!(spec.routes[0].upstream.authority(), "127.0.0.1:9000");
        assert_eq!(spec.routes[1].path, "/ws/");
    }

    #[test]
    fn path_rules_need_a_reverse_proxy_and_a_target() {
        let mut form = draft();
        form.proxy_routes = "/api/ 127.0.0.1:9000".into();
        let error = form.to_spec().unwrap_err();
        assert!(error.contains("Reverse-Proxy"), "{error}");

        let mut form = draft();
        form.kind = "reverse_proxy".into();
        form.upstream = "127.0.0.1:3000".into();
        form.proxy_routes = "/api/".into();
        let error = form.to_spec().unwrap_err();
        assert!(error.contains("Zeile 1"), "{error}");

        let mut form = draft();
        form.kind = "reverse_proxy".into();
        form.upstream = "127.0.0.1:3000".into();
        form.proxy_routes = "/api 127.0.0.1:9000".into();
        let error = form.to_spec().unwrap_err();
        assert!(error.contains("Zeile 1"), "{error}");
        assert!(error.contains("`/`"), "{error}");
    }

    #[test]
    fn the_path_rules_are_prefilled_on_edit() {
        let mut site = stored();
        site.routes = vec![ProxyRoute::parse("/api/", "127.0.0.1:9000").unwrap()];

        let draft = SiteDraft::from_site(&site);
        assert_eq!(draft.proxy_routes, "/api/ 127.0.0.1:9000");

        let mut draft = draft;
        draft.kind = "reverse_proxy".into();
        draft.upstream = "127.0.0.1:3000".into();
        let spec = draft.to_spec().unwrap();
        assert_eq!(spec.routes, site.routes);
    }

    #[test]
    fn a_ticked_csp_switch_produces_the_policy() {
        let mut form = draft();
        form.csp_enabled = true;

        let csp = form.to_spec().unwrap().vhost.csp.expect("csp");
        assert!(csp.sources.is_empty());
        assert!(!csp.inline_scripts);
        // The strictest policy is still a policy: it allows only `'self'`.
        assert!(csp.policy().starts_with("default-src 'self';"));

        form.csp_sources = "https://cdn.example.com, https://*.example.net".into();
        form.csp_inline_scripts = true;
        form.csp_data_images = true;
        let csp = form.to_spec().unwrap().vhost.csp.expect("csp");
        assert_eq!(
            csp.sources,
            vec!["https://cdn.example.com", "https://*.example.net"]
        );
        assert!(csp.policy().contains(
            "script-src 'self' https://cdn.example.com https://*.example.net 'unsafe-inline'"
        ));
        assert!(csp
            .policy()
            .contains("img-src 'self' https://cdn.example.com https://*.example.net data:"));

        // No switch means no header at all.
        form.csp_enabled = false;
        form.csp_sources = String::new();
        form.csp_inline_scripts = false;
        form.csp_data_images = false;
        assert_eq!(form.to_spec().unwrap().vhost.csp, None);
    }

    #[test]
    fn a_bad_csp_source_names_the_field() {
        let mut form = draft();
        form.csp_enabled = true;
        form.csp_sources = "http://cdn.example.com".into();

        let error = form.to_spec().unwrap_err();
        assert!(error.contains("CSP-Quellen"), "{error}");
        assert!(error.contains("https://"), "{error}");
    }

    #[test]
    fn csp_settings_without_the_switch_are_refused() {
        // Typed a CDN but forgot the switch: silently dropping it would be the
        // state nobody notices.
        let mut form = draft();
        form.csp_sources = "https://cdn.example.com".into();
        let error = form.to_spec().unwrap_err();
        assert!(error.contains("Policy senden"), "{error}");

        // The same for a lone sub-switch.
        let mut form = draft();
        form.csp_data_images = true;
        assert!(form.to_spec().unwrap_err().contains("Policy senden"));
    }

    #[test]
    fn the_csp_fields_are_prefilled_on_edit() {
        let mut site = stored();
        site.vhost.csp = Some(Csp {
            sources: vec!["https://cdn.example.com".to_string()],
            inline_scripts: false,
            inline_styles: true,
            data_images: true,
            allow_frames: false,
        });

        let draft = SiteDraft::from_site(&site);
        assert!(draft.csp_enabled);
        assert_eq!(draft.csp_sources, "https://cdn.example.com");
        assert!(draft.csp_inline_styles);
        assert!(draft.csp_data_images);
        assert!(!draft.csp_inline_scripts);
        assert!(!draft.csp_allow_frames);

        // Round trip: editing nothing keeps the stored policy.
        assert_eq!(draft.to_spec().unwrap().vhost.csp, site.vhost.csp);
    }

    fn stored() -> Site {
        Site {
            id: 1,
            slug: "demo".into(),
            name: "Demo".into(),
            kind: "reverse_proxy".into(),
            upstream: Some("127.0.0.1:3000".into()),
            preset: "none".into(),
            tls: "self_signed".into(),
            php: None,
            status: "active".into(),
            docroot: "/tmp/rp/www/demo/current".into(),
            last_error: None,
            domains: vec!["example.com".into(), "www.example.com".into()],
            git_url: None,
            git_branch: None,
            hook_token: None,
            hook_secret: None,
            git_token: None,
            git_token_user: None,
            vhost: Default::default(),
            routes: Vec::new(),
            project: None,
            quota_bytes: None,
            database_engine: "mariadb".into(),
        }
    }

    #[test]
    fn the_engine_choice_reaches_the_spec_and_the_form() {
        // Default: an empty field is MariaDB, like every site before 0016.
        assert_eq!(
            draft().to_spec().unwrap().database_engine,
            DatabaseEngine::MariaDb
        );

        let mut draft = draft();
        draft.database_engine = "postgres".into();
        assert_eq!(
            draft.to_spec().unwrap().database_engine,
            DatabaseEngine::Postgres
        );

        // An unknown value is refused with the field's name, not silently
        // turned into MariaDB.
        draft.database_engine = "oracle".into();
        let message = draft.to_spec().unwrap_err();
        assert!(message.contains("oracle"), "{message}");
        assert!(message.contains("mariadb"), "{message}");

        // Prefill: editing a PostgreSQL site keeps the choice.
        let mut site = stored();
        site.database_engine = "postgres".into();
        let draft = SiteDraft::from_site(&site);
        assert_eq!(draft.database_engine, "postgres");
        assert_eq!(
            draft.to_spec().unwrap().database_engine,
            DatabaseEngine::Postgres
        );
    }

    #[test]
    fn a_quota_in_gib_becomes_bytes_and_reads_back_unchanged() {
        let mut draft = draft();
        assert_eq!(
            draft.to_spec().unwrap().quota_bytes,
            None,
            "an empty field is unlimited"
        );

        draft.quota_gib = "50".into();
        assert_eq!(
            draft.to_spec().unwrap().quota_bytes,
            Some(50 * 1024 * 1024 * 1024)
        );
        // A comma is what a German numpad produces.
        draft.quota_gib = "12,5".into();
        assert_eq!(
            draft.to_spec().unwrap().quota_bytes,
            Some(12 * 1024 * 1024 * 1024 + 512 * 1024 * 1024)
        );
        draft.quota_gib = " 0.5 ".into();
        assert_eq!(
            draft.to_spec().unwrap().quota_bytes,
            Some(512 * 1024 * 1024)
        );

        // Prefill: what the form shows is what the operator typed.
        let mut site = stored();
        site.quota_bytes = Some(50 * 1024 * 1024 * 1024);
        assert_eq!(SiteDraft::from_site(&site).quota_gib, "50");
        site.quota_bytes = Some(1536 * 1024 * 1024);
        assert_eq!(SiteDraft::from_site(&site).quota_gib, "1.5");
        // A value below what three decimals can show still reads as a limit,
        // not as "unlimited".
        site.quota_bytes = Some(1024 * 1024);
        assert_eq!(SiteDraft::from_site(&site).quota_gib, "0.001");
        site.quota_bytes = None;
        assert_eq!(SiteDraft::from_site(&site).quota_gib, "");
    }

    #[test]
    fn a_quota_that_is_no_number_or_outside_the_bounds_is_refused() {
        let mut draft = draft();
        for bad in ["abc", "-5", "0"] {
            draft.quota_gib = bad.into();
            let err = draft.to_spec().unwrap_err();
            assert!(err.contains("Kontingent"), "{bad}: {err}");
        }

        // Below one mebibyte and above one pebibyte the spec refuses the value;
        // the form repeats that in the words of its own field.
        for bad in ["0.0001", "999999999"] {
            draft.quota_gib = bad.into();
            let err = draft.to_spec().unwrap_err();
            assert!(err.contains("zwischen 1 MiB und 1 PiB"), "{bad}: {err}");
        }
    }

    #[test]
    fn the_form_is_prefilled_from_the_stored_site() {
        let draft = SiteDraft::from_site(&stored());

        assert_eq!(draft.name, "Demo");
        assert_eq!(draft.primary_domain, "example.com");
        assert_eq!(draft.alias_list(), vec!["www.example.com"]);
        assert_eq!(draft.upstream, "127.0.0.1:3000");
        assert_eq!(draft.tls, "self_signed");
        assert_eq!(draft.to_spec().unwrap().slug.as_str(), "demo");
    }

    #[test]
    fn editing_keeps_the_slug_even_when_the_name_changes() {
        let mut draft = SiteDraft::from_site(&stored());
        draft.name = "Neuer Name".into();

        let slug = Slug::parse("demo").unwrap();
        assert_eq!(draft.to_spec_for(&slug).unwrap().slug.as_str(), "demo");
        // The name alone would have produced a different slug, which is exactly
        // how an "edit" used to become a second site.
        assert_eq!(draft.to_spec().unwrap().slug.as_str(), "neuer-name");
    }

    #[test]
    fn a_stored_site_without_domains_leaves_the_primary_field_empty() {
        let mut site = stored();
        site.domains.clear();

        let draft = SiteDraft::from_site(&site);
        assert!(draft.primary_domain.is_empty());
        assert!(draft.aliases.is_empty());
    }

    #[test]
    fn php_versions_are_parsed_and_empty_means_none() {
        let mut form = draft();
        form.php = "8.3".into();
        let spec = form.to_spec().unwrap();
        assert_eq!(spec.php.as_ref().map(|v| v.as_str()), Some("8.3"));

        for empty in ["", "   ", "none", "NONE"] {
            let mut form = draft();
            form.php = empty.into();
            assert_eq!(form.to_spec().unwrap().php, None, "input {empty:?}");
        }
    }

    #[test]
    fn an_invalid_php_version_names_the_value() {
        let mut form = draft();
        form.php = "8".into();
        let error = form.to_spec().unwrap_err();
        assert!(error.contains("PHP-Version"), "{error}");
        assert!(error.contains("8"), "{error}");
    }

    #[test]
    fn php_is_rejected_for_a_reverse_proxy_with_a_readable_message() {
        let mut form = draft();
        form.kind = "reverse_proxy".into();
        form.upstream = "127.0.0.1:3000".into();
        form.php = "8.3".into();

        let error = form.to_spec().unwrap_err();
        assert!(error.contains("nur für statische Sites"), "{error}");
    }

    #[test]
    fn the_php_field_is_prefilled_on_edit() {
        let mut site = stored();
        site.kind = "static".into();
        site.upstream = None;
        site.php = Some("8.3".into());

        let draft = SiteDraft::from_site(&site);
        assert_eq!(draft.php, "8.3");
        assert_eq!(
            draft.to_spec().unwrap().php.map(|v| v.to_string()),
            Some("8.3".to_string())
        );
    }

    #[test]
    fn a_redirect_and_hotlink_protection_reach_the_spec() {
        let mut form = draft();
        form.redirect_to = " https://new.example.com$request_uri ".into();
        form.redirect_permanent = true;
        form.hotlink = true;

        let spec = form.to_spec().unwrap();
        let redirect = spec.vhost.redirect.expect("redirect");
        assert_eq!(redirect.target, "https://new.example.com$request_uri");
        assert_eq!(redirect.code(), 301);
        assert!(spec.vhost.hotlink);
    }

    #[test]
    fn a_temporary_redirect_answers_302() {
        let mut form = draft();
        form.redirect_to = "https://new.example.com".into();
        form.redirect_permanent = false;
        assert_eq!(form.to_spec().unwrap().vhost.redirect.unwrap().code(), 302);
    }

    #[test]
    fn an_empty_redirect_field_keeps_the_site_served() {
        let spec = draft().to_spec().unwrap();
        assert_eq!(spec.vhost.redirect, None);
        assert!(!spec.vhost.hotlink);
    }

    #[test]
    fn a_redirect_target_without_a_scheme_is_refused() {
        let mut form = draft();
        form.redirect_to = "new.example.com".into();
        let error = form.to_spec().unwrap_err();
        assert!(error.contains("Weiterleitungsziel"), "{error}");
        assert!(error.contains("http://"), "{error}");
    }

    #[test]
    fn a_misspelled_variable_in_the_redirect_target_is_refused() {
        let mut form = draft();
        form.redirect_to = "https://new.example.com$requst_uri".into();
        let error = form.to_spec().unwrap_err();
        assert!(error.contains("requst_uri"), "{error}");
        assert!(error.contains("request_uri"), "{error}");
    }

    #[test]
    fn hotlink_protection_is_refused_for_a_reverse_proxy() {
        let mut form = draft();
        form.kind = "reverse_proxy".into();
        form.upstream = "127.0.0.1:3000".into();
        form.hotlink = true;
        let error = form.to_spec().unwrap_err();
        assert!(
            error.contains("Hotlink") || error.contains("hotlink"),
            "{error}"
        );
    }

    #[test]
    fn the_redirect_field_is_prefilled_on_edit() {
        let mut site = stored();
        site.vhost.redirect = Some(Redirect::parse("https://new.example.com", false).unwrap());
        site.vhost.hotlink = true;

        let draft = SiteDraft::from_site(&site);
        assert_eq!(draft.redirect_to, "https://new.example.com");
        assert!(!draft.redirect_permanent);
        assert!(draft.hotlink);
    }
}
