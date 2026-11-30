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
    Domain, PhpVersion, RewritePreset, SiteKind, SiteSpec, Slug, TlsState, Upstream,
    ValidationError,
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
    /// Empty or `none` for a site without PHP; otherwise `8.3` and friends.
    pub php: String,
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
            php: site.php.clone().unwrap_or_default(),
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
            .with_php(php);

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
            other => Err(format!("Unbekannter TLS-Modus „{other}“.")),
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
}

/// Turn the daemon's rules into text a user can act on.
fn validation_message(err: ValidationError) -> String {
    match err {
        ValidationError::PhpNeedsStaticSite => {
            "PHP ist nur für statische Sites verfügbar; ein Reverse-Proxy bringt seine eigene \
             Laufzeit mit."
                .to_string()
        }
        other => format!("Eingabe ungültig: {other}"),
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
            php: String::new(),
        }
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
    fn acme_is_accepted_as_a_tls_mode() {
        let mut form = draft();
        form.tls = "acme".into();
        assert_eq!(form.to_spec().unwrap().tls, TlsState::Acme);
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
}
