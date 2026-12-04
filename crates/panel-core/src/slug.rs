use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::MAX_SLUG_LEN;

/// Slugs become directory names, nginx config file names and symlink targets,
/// so they are restricted to a conservative subset of ASCII: `[a-z0-9-]`.
///
/// Names that collide with panel-internal paths are rejected.
const RESERVED_SLUGS: &[&str] = &[
    "panel", "admin", "www", "mail", "api", "assets", "static", "releases", "current", "health",
    "internal", "nginx",
    // `/databases/slow` is the server's slow-query log page, a static route
    // that wins against `/databases/{slug}`. Without the entry a site called
    // "slow" silently loses its database overview page.
    "slow",
    // Same reason: `/databases/postgres` is the panel's own PostgreSQL page.
    "postgres",
];

/// A validated site identifier used for filesystem paths and config names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Slug(String);

impl Slug {
    /// Derive a slug from a human friendly site name.
    ///
    /// `"My first Shop"` becomes `"my-first-shop"`. Non-ASCII characters are
    /// replaced by `-`, which is acceptable because the slug is cosmetic; the
    /// domains carry the real identity.
    pub fn from_name(name: &str) -> Result<Self, ValidationError> {
        let mut out = String::with_capacity(name.len());
        let mut last_dash = true;

        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch.to_ascii_lowercase());
                last_dash = false;
            } else if !last_dash {
                out.push('-');
                last_dash = true;
            }
        }

        while out.ends_with('-') {
            out.pop();
        }
        if out.len() > MAX_SLUG_LEN {
            out.truncate(MAX_SLUG_LEN);
            while out.ends_with('-') {
                out.pop();
            }
        }

        Self::parse(&out)
    }

    /// Strictly validate an explicit slug.
    pub fn parse(input: &str) -> Result<Self, ValidationError> {
        let value = input.trim();

        if value.is_empty() || !value.is_ascii() {
            return Err(ValidationError::SlugInvalid(value.to_string()));
        }
        if value.len() > MAX_SLUG_LEN {
            return Err(ValidationError::SlugTooLong(value.to_string()));
        }

        let mut chars = value.chars();
        let first = chars.next().expect("non-empty checked above");
        if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
            return Err(ValidationError::SlugInvalid(value.to_string()));
        }
        let valid = value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !valid || value.ends_with('-') || value.contains("--") {
            return Err(ValidationError::SlugInvalid(value.to_string()));
        }
        if RESERVED_SLUGS.contains(&value) {
            return Err(ValidationError::SlugReserved(value.to_string()));
        }

        Ok(Self(value.to_string()))
    }

    /// The canonical representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Slug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Slug {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Slug {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Slug> for String {
    fn from(value: Slug) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_slug_from_name() {
        assert_eq!(
            Slug::from_name("My first Shop").unwrap().as_str(),
            "my-first-shop"
        );
        assert_eq!(Slug::from_name("  Demo  ").unwrap().as_str(), "demo");
        assert_eq!(
            Slug::from_name("Café Zürich").unwrap().as_str(),
            "caf-z-rich"
        );
        assert_eq!(Slug::from_name("a___b").unwrap().as_str(), "a-b");
    }

    #[test]
    fn truncates_long_names_to_40_chars() {
        let slug = Slug::from_name(&"x".repeat(100)).unwrap();
        assert_eq!(slug.as_str().len(), MAX_SLUG_LEN);
    }

    #[test]
    fn rejects_empty_names() {
        assert!(matches!(
            Slug::from_name("---"),
            Err(ValidationError::SlugInvalid(_))
        ));
        assert!(matches!(
            Slug::from_name("   "),
            Err(ValidationError::SlugInvalid(_))
        ));
    }

    #[test]
    fn rejects_invalid_explicit_slugs() {
        for bad in ["", "-a", "A", "a b", "a_b", "a--b", "a-", "ä", "a/b", ".."] {
            assert!(
                Slug::parse(bad).is_err(),
                "expected slug `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn rejects_reserved_slugs() {
        assert_eq!(
            Slug::parse("panel"),
            Err(ValidationError::SlugReserved("panel".into()))
        );
        assert_eq!(
            Slug::parse("current"),
            Err(ValidationError::SlugReserved("current".into()))
        );
        // `/databases/slow` is the slow-query log page.
        assert_eq!(
            Slug::parse("slow"),
            Err(ValidationError::SlugReserved("slow".into()))
        );
        // `/databases/postgres` is the panel's PostgreSQL page.
        assert_eq!(
            Slug::parse("postgres"),
            Err(ValidationError::SlugReserved("postgres".into()))
        );
    }

    #[test]
    fn rejects_too_long_explicit_slug() {
        assert!(matches!(
            Slug::parse(&"a".repeat(41)),
            Err(ValidationError::SlugTooLong(_))
        ));
    }

    #[test]
    fn slug_never_contains_path_separators() {
        for input in ["a/b", "a\\b", "../x", "x/../y"] {
            assert!(Slug::parse(input).is_err(), "`{input}` must be rejected");
            assert!(Slug::from_name(input).is_ok());
        }
    }
}
