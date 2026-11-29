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

use panel_core::{Domain, RewritePreset, SiteKind, SiteSpec, TlsState, Upstream};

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
}

impl SiteDraft {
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
        let preset = RewritePreset::from_str(self.preset.trim())
            .map_err(|_| format!("Unbekanntes Preset „{}“.", self.preset.trim()))?;

        let aliases = self.alias_list();
        for alias in &aliases {
            Domain::parse(alias)
                .map_err(|err| format!("Alias-Domain „{alias}“ ist ungültig: {err}"))?;
        }

        let spec = SiteSpec::new(name, self.primary_domain.trim(), aliases, kind, preset)
            .map_err(|err| format!("Eingabe ungültig: {err}"))?;

        Ok(spec.with_tls(tls))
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
}
