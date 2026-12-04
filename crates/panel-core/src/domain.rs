use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::{MAX_DOMAIN_LEN, MAX_LABEL_LEN};

/// TLDs that resolve locally / are reserved by RFC 6761 and must never be used
/// as a public site domain.
const RESERVED_TLDS: &[&str] = &["local", "localhost", "localdomain", "invalid", "test"];

/// Hostnames that are reserved as a whole.
const RESERVED_HOSTS: &[&str] = &["localhost", "localhost.localdomain", "ip6-localhost"];

/// A validated, canonical (lowercase, no trailing dot) DNS name.
///
/// Only ASCII / punycode input is accepted. IDN conversion is done by the web
/// layer (or the user), which keeps this crate free of heavyweight unicode
/// dependencies and makes the validation rules obvious.
///
/// A wildcard is allowed as exactly one leading label (`*.example.com`); it
/// covers one level below its parent, so it is not a name that resolves on its
/// own. Everything after the `*.` is validated like a normal domain, which is
/// what keeps `*.com` or `foo.*.example.com` out. Certificates for such a name
/// need ACME dns-01 — that is a decision of the issuance layer, not of parsing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Domain(String);

impl Domain {
    /// Parse and canonicalise a DNS name.
    pub fn parse(input: &str) -> Result<Self, ValidationError> {
        let trimmed = input.trim().trim_end_matches('.');

        if trimmed.is_empty() {
            return Err(ValidationError::DomainEmpty);
        }
        if trimmed.len() > MAX_DOMAIN_LEN {
            return Err(ValidationError::DomainTooLong);
        }

        // A wildcard is the *first* label and nothing else: `*.example.com`.
        // Any other `*` is a typo (`foo.*.com`, `a*.com`) and is refused, as is
        // a bare `*.` without a domain behind it.
        let (wildcard, base) = match trimmed.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, trimmed),
        };
        if base.contains('*') || (wildcard && base.is_empty()) {
            return Err(ValidationError::Wildcard(trimmed.to_string()));
        }
        if !trimmed.is_ascii() {
            return Err(ValidationError::NonAscii(trimmed.to_string()));
        }

        let name = base.to_ascii_lowercase();

        if name.parse::<std::net::IpAddr>().is_ok() {
            return Err(ValidationError::IpAddress(name));
        }
        if RESERVED_HOSTS.contains(&name.as_str()) {
            return Err(ValidationError::Reserved(name));
        }

        let labels: Vec<&str> = name.split('.').collect();
        if labels.len() < 2 {
            return Err(ValidationError::MissingDot(name));
        }

        for label in &labels {
            validate_label(label)?;
        }

        let tld = labels[labels.len() - 1];
        if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(ValidationError::InvalidTld(name));
        }
        if RESERVED_TLDS.contains(&tld) {
            return Err(ValidationError::Reserved(name));
        }

        Ok(Self(if wildcard { format!("*.{name}") } else { name }))
    }

    /// The canonical representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `true` for `*.example.com`.
    ///
    /// Such a name never resolves on its own; it only matches one label level
    /// below its parent, and a CA can only validate it over DNS.
    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with("*.")
    }

    /// `example.com` for `*.example.com`, the name itself otherwise.
    ///
    /// This is the name the ACME dns-01 record lives under
    /// (`_acme-challenge.<parent>`).
    pub fn wildcard_parent(&self) -> &str {
        self.0.strip_prefix("*.").unwrap_or(&self.0)
    }

    /// `true` when `self` is `other` or a subdomain of `other`.
    ///
    /// A wildcard covers exactly one label level: `x.example.com` lies within
    /// `*.example.com`, `a.b.example.com` does not. The other direction still
    /// holds — a wildcard lies within its parent.
    pub fn is_within(&self, other: &Domain) -> bool {
        if other.is_wildcard() {
            let Some(rest) = self.0.strip_suffix(other.wildcard_parent()) else {
                return false;
            };
            let Some(label) = rest.strip_suffix('.') else {
                return false;
            };
            return !label.is_empty() && !label.contains('.');
        }

        self.0 == other.0
            || self
                .0
                .strip_suffix(other.0.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
}

fn validate_label(label: &str) -> Result<(), ValidationError> {
    if label.is_empty() {
        return Err(ValidationError::LabelEmpty);
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(ValidationError::LabelTooLong(label.to_string()));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(ValidationError::LabelHyphen(label.to_string()));
    }
    if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(ValidationError::LabelChars(label.to_string()));
    }
    Ok(())
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Domain {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for Domain {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Domain {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Domain> for String {
    fn from(value: Domain) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(input: &str) -> String {
        Domain::parse(input)
            .unwrap_or_else(|e| panic!("expected `{input}` to be valid, got {e}"))
            .to_string()
    }

    fn err(input: &str) -> ValidationError {
        Domain::parse(input)
            .map(|d| d.to_string())
            .expect_err(&format!("expected `{input}` to be rejected"))
    }

    #[test]
    fn accepts_common_domains() {
        assert_eq!(ok("example.com"), "example.com");
        assert_eq!(ok("www.example.co.uk"), "www.example.co.uk");
        assert_eq!(ok("a-b.example.io"), "a-b.example.io");
        assert_eq!(ok("xn--mnchen-3ya.de"), "xn--mnchen-3ya.de");
        assert_eq!(ok("0.example.com"), "0.example.com");
    }

    #[test]
    fn canonicalises_input() {
        assert_eq!(ok("  Example.COM  "), "example.com");
        assert_eq!(ok("example.com."), "example.com");
        assert_eq!(ok("WWW.Example.Org"), "www.example.org");
    }

    #[test]
    fn accepts_max_length_label() {
        let label = "a".repeat(63);
        let domain = format!("{label}.example.com");
        assert_eq!(ok(&domain), domain);
    }

    #[test]
    fn accepts_domain_of_exactly_253_characters() {
        let label = "a".repeat(49);
        let domain = format!("{label}.{label}.{label}.{label}.{label}.com");
        assert_eq!(domain.len(), 253);
        assert_eq!(ok(&domain), domain);
    }

    #[test]
    fn rejects_empty_and_blank() {
        assert_eq!(err(""), ValidationError::DomainEmpty);
        assert_eq!(err("   "), ValidationError::DomainEmpty);
    }

    #[test]
    fn rejects_too_long_domain() {
        let label = "a".repeat(49);
        let longer = "a".repeat(50);
        let domain = format!("{longer}.{label}.{label}.{label}.{label}.com");
        assert_eq!(domain.len(), 254);
        assert_eq!(err(&domain), ValidationError::DomainTooLong);
    }

    #[test]
    fn rejects_non_ascii() {
        assert!(matches!(err("münchen.de"), ValidationError::NonAscii(_)));
    }

    #[test]
    fn rejects_ip_addresses() {
        assert!(matches!(err("192.168.0.1"), ValidationError::IpAddress(_)));
        assert!(matches!(err("10.0.0.1"), ValidationError::IpAddress(_)));
    }

    #[test]
    fn accepts_a_single_leading_wildcard() {
        assert_eq!(ok("*.example.com"), "*.example.com");
        assert_eq!(ok("*.example.co.uk"), "*.example.co.uk");
        // Same canonicalisation as any other name.
        assert_eq!(ok("  *.Example.COM.  "), "*.example.com");

        let wildcard = Domain::parse("*.example.com").unwrap();
        assert!(wildcard.is_wildcard());
        assert_eq!(wildcard.wildcard_parent(), "example.com");

        let plain = Domain::parse("www.example.com").unwrap();
        assert!(!plain.is_wildcard());
        assert_eq!(plain.wildcard_parent(), "www.example.com");
    }

    #[test]
    fn rejects_wildcards_that_are_not_a_leading_label() {
        let wildcard = |input: &str| matches!(err(input), ValidationError::Wildcard(_));

        // A star somewhere else is a typo, not a wildcard.
        assert!(wildcard("foo.*.example.com"));
        assert!(wildcard("a*.example.com"));
        assert!(wildcard("*example.com"));
        assert!(wildcard("**.example.com"));
        assert!(wildcard("*.*.example.com"));
        // A bare star has no domain behind it.
        assert!(wildcard("*."));
        assert!(wildcard("*"));

        // A wildcard still needs a registrable domain: `*.com` is not one, and
        // `*.` over an IP address makes no sense either.
        assert!(matches!(err("*.com"), ValidationError::MissingDot(_)));
        assert!(matches!(
            err("*.192.168.0.1"),
            ValidationError::IpAddress(_)
        ));
        assert!(matches!(
            err("*.example.local"),
            ValidationError::Reserved(_)
        ));
    }

    #[test]
    fn wildcard_is_within_its_parent_but_not_the_other_way_round() {
        let wildcard = Domain::parse("*.example.com").unwrap();
        let parent = Domain::parse("example.com").unwrap();
        let one = Domain::parse("x.example.com").unwrap();
        let deeper = Domain::parse("a.b.example.com").unwrap();

        assert!(wildcard.is_within(&parent));
        // A wildcard stands for exactly one label level.
        assert!(one.is_within(&wildcard));
        assert!(!deeper.is_within(&wildcard));
        // The parent does not sit inside the wildcard: a certificate for
        // `*.example.com` does not cover `example.com`.
        assert!(!parent.is_within(&wildcard));
    }

    #[test]
    fn rejects_missing_dot() {
        assert!(matches!(err("example"), ValidationError::MissingDot(_)));
    }

    #[test]
    fn rejects_bad_tld() {
        assert!(matches!(err("example.c"), ValidationError::InvalidTld(_)));
        assert!(matches!(err("example.123"), ValidationError::InvalidTld(_)));
        assert!(matches!(err("example.c0m"), ValidationError::InvalidTld(_)));
    }

    #[test]
    fn rejects_empty_labels() {
        assert_eq!(err("example..com"), ValidationError::LabelEmpty);
        assert_eq!(err(".example.com"), ValidationError::LabelEmpty);
    }

    #[test]
    fn rejects_label_edge_cases() {
        assert!(matches!(
            err("-bad.example.com"),
            ValidationError::LabelHyphen(_)
        ));
        assert!(matches!(
            err("bad-.example.com"),
            ValidationError::LabelHyphen(_)
        ));
        assert!(matches!(
            err("bad_label.example.com"),
            ValidationError::LabelChars(_)
        ));
        assert!(matches!(
            err(&format!("{}.example.com", "a".repeat(64))),
            ValidationError::LabelTooLong(_)
        ));
        assert!(matches!(
            err("exa mple.com"),
            ValidationError::LabelChars(_)
        ));
    }

    #[test]
    fn rejects_reserved_names() {
        assert_eq!(
            err("localhost"),
            ValidationError::Reserved("localhost".into())
        );
        assert_eq!(
            err("printer.local"),
            ValidationError::Reserved("printer.local".into())
        );
        assert_eq!(
            err("foo.test"),
            ValidationError::Reserved("foo.test".into())
        );
    }

    #[test]
    fn is_within_checks_label_boundaries() {
        let root = Domain::parse("example.com").unwrap();
        assert!(Domain::parse("example.com").unwrap().is_within(&root));
        assert!(Domain::parse("www.example.com").unwrap().is_within(&root));
        assert!(!Domain::parse("notexample.com").unwrap().is_within(&root));
        assert!(!Domain::parse("example.com.evil.net")
            .unwrap()
            .is_within(&root));
        assert!(!Domain::parse("a.example.org").unwrap().is_within(&root));
    }

    #[test]
    fn serde_roundtrip_revalidates() {
        let json = serde_json::to_string(&Domain::parse("example.com").unwrap()).unwrap();
        assert_eq!(json, "\"example.com\"");
        let parsed: Domain = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.as_str(), "example.com");

        let bad: Result<Domain, _> = serde_json::from_str("\"not a domain\"");
        assert!(bad.is_err());
    }
}
