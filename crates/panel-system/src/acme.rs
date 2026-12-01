//! ACME (RFC 8555) issuance against Let's Encrypt, http-01 only.
//!
//! ## Flow
//!
//! 1. `paneld` activates a temporary HTTP-only vhost for the site
//!    ([`crate::nginx::NginxInstaller::apply_acme_bootstrap`]) so that
//!    `http://<domain>/.well-known/acme-challenge/<token>` is reachable.
//! 2. [`AcmeIssuer::issue`] writes the key authorization, asks the CA to
//!    validate it and stores `fullchain.pem`/`privkey.pem`.
//! 3. `paneld` renders the real TLS vhost — and restores the previous
//!    configuration when anything in between failed.
//!
//! ## Renewal
//!
//! A certificate is reissued when it expires within
//! [`ACME_RENEWAL_WINDOW_SECS`] or when the requested domain set or the CA
//! directory changed. Both facts are recorded in `acme.json` next to the
//! certificate, so no extra database is involved.
//!
//! ## Testing
//!
//! Everything except the network round-trip is covered by unit tests: the
//! renewal decision, the challenge file placement, credential handling and the
//! TLS bootstrap/render path. A full issuance needs a public domain and can be
//! exercised against Let's Encrypt staging or Pebble by pointing
//! `acme_directory` at it (see `README.md`).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, ExternalAccountKey,
    Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use panel_core::{Domain, Slug};
use serde::{Deserialize, Serialize};

use crate::certs::{self, CertError, CertPaths, ACME_RENEWAL_WINDOW_SECS};

/// Directory URLs of the Let's Encrypt endpoints.
pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// How long one `poll_ready`/`poll_certificate` loop may take. Let's Encrypt
/// usually answers within seconds, but validation can be slow under load.
const POLL_TIMEOUT: Duration = Duration::from_secs(180);

/// File in `<ssl>/<slug>/` describing which domains the certificate covers.
const META_FILE: &str = "acme.json";
/// Panel-wide account credentials, shared by all sites of one CA directory.
const ACCOUNT_FILE: &str = "acme-account.json";

/// CA endpoint plus the contact address used for the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeConfig {
    pub directory: String,
    /// Registered contact (`mailto:` is added). `None` registers without one.
    pub email: Option<String>,
    /// External Account Binding, as handed out by a CA that requires it
    /// (ZeroSSL, Google Trust Services, most company-internal CAs).
    pub eab: Option<EabKey>,
}

/// `kid` plus HMAC key of an external account, both as the CA prints them.
///
/// The key is kept base64url-encoded until it is used: `panel.toml` holds what
/// the operator pasted, and decoding happens once per registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EabKey {
    pub kid: String,
    pub hmac_key: String,
}

impl EabKey {
    pub fn new(kid: impl Into<String>, hmac_key: impl Into<String>) -> Self {
        Self {
            kid: kid.into(),
            hmac_key: hmac_key.into(),
        }
    }

    /// Raw HMAC key, or `None` when the value is not base64url.
    pub fn decoded(&self) -> Option<Vec<u8>> {
        decode_base64url(&self.hmac_key)
    }
}

impl AcmeConfig {
    pub fn new(directory: impl Into<String>, email: Option<String>) -> Self {
        Self {
            directory: directory.into(),
            email,
            eab: None,
        }
    }

    /// Attach the external account credentials of a CA that requires them.
    pub fn with_eab(mut self, eab: Option<EabKey>) -> Self {
        self.eab = eab;
        self
    }

    /// Production endpoint with an admin contact.
    pub fn production(email: impl Into<String>) -> Self {
        Self::new(LETS_ENCRYPT_PRODUCTION, Some(email.into()))
    }

    /// Staging endpoint: certificates are not trusted, but the rate limits are
    /// generous. Useful to verify that port 80 and the DNS setup work.
    pub fn staging(email: impl Into<String>) -> Self {
        Self::new(LETS_ENCRYPT_STAGING, Some(email.into()))
    }

    /// Reject values that would end up inside an ACME request unescaped.
    pub fn validate(&self) -> Result<(), CertError> {
        if !self.directory.starts_with("https://") {
            return Err(CertError::Other(format!(
                "acme directory `{}` must be an https:// URL",
                self.directory
            )));
        }
        if self
            .directory
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(CertError::Other(
                "acme directory must not contain whitespace".into(),
            ));
        }

        if let Some(email) = &self.email {
            let valid = email.len() >= 3
                && email.len() <= 254
                && email.contains('@')
                && !email.starts_with('@')
                && !email.ends_with('@')
                && !email.chars().any(|c| c.is_whitespace() || c.is_control());
            if !valid {
                return Err(CertError::Other(format!(
                    "acme contact `{email}` is not a valid mail address"
                )));
            }
        }

        // A half-configured EAB would fail only at registration time, long
        // after the form was saved, so both parts are checked here.
        if let Some(eab) = &self.eab {
            if eab.kid.trim().is_empty() || eab.kid.len() > 255 {
                return Err(CertError::Other(
                    "acme EAB key id must be 1..=255 characters".into(),
                ));
            }
            if eab.kid.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(CertError::Other(
                    "acme EAB key id must not contain whitespace".into(),
                ));
            }
            match eab.decoded() {
                // RFC 8555 §7.3.4 leaves the key size to the CA; less than 16
                // bytes is shorter than any CA issues and almost certainly a
                // truncated paste.
                Some(key) if (16..=64).contains(&key.len()) => {}
                Some(key) => {
                    return Err(CertError::Other(format!(
                        "acme EAB HMAC key is {} bytes; expected 16..=64",
                        key.len()
                    )))
                }
                None => {
                    return Err(CertError::Other(
                        "acme EAB HMAC key is not base64url (as printed by the CA)".into(),
                    ))
                }
            }
        }

        Ok(())
    }

    /// `mailto:` URIs as the ACME `contact` field expects them.
    fn contacts(&self) -> Vec<String> {
        self.email
            .iter()
            .map(|email| format!("mailto:{email}"))
            .collect()
    }
}

/// What `acme.json` remembers about the stored certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IssuedMeta {
    domains: Vec<String>,
    directory: String,
}

/// Obtains and renews certificates through ACME http-01.
pub struct AcmeIssuer {
    config: AcmeConfig,
    openssl: PathBuf,
}

impl AcmeIssuer {
    pub fn new(config: AcmeConfig) -> Self {
        Self {
            config,
            openssl: PathBuf::from("openssl"),
        }
    }

    pub fn config(&self) -> &AcmeConfig {
        &self.config
    }

    pub fn directory(&self) -> &str {
        &self.config.directory
    }

    /// `<ssl>/acme-account.json`; the account is shared by every site.
    pub fn account_path(cert_dir: &Path) -> PathBuf {
        match cert_dir.parent() {
            Some(parent) => parent.join(ACCOUNT_FILE),
            None => cert_dir.join(ACCOUNT_FILE),
        }
    }

    /// `true` when a new order is required: no (fresh) certificate, an
    /// expired one, a different domain set or a different CA.
    pub fn needs_issue(&self, cert_dir: &Path, domains: &[Domain]) -> bool {
        if domains.is_empty() {
            return false;
        }
        if !certs::certificate_valid_for(&self.openssl, cert_dir, ACME_RENEWAL_WINDOW_SECS) {
            return true;
        }

        match self.read_meta(cert_dir) {
            Some(meta) => {
                meta.domains != domain_names(domains) || meta.directory != self.config.directory
            }
            None => true,
        }
    }

    /// Issue (or reuse) the certificate for `domains`.
    ///
    /// `webroot` must be the directory nginx serves `/.well-known/acme-challenge/`
    /// from; the bootstrap vhost uses the site root (`www/<slug>`).
    pub fn issue(
        &self,
        domains: &[Domain],
        cert_dir: &Path,
        webroot: &Path,
    ) -> Result<CertPaths, CertError> {
        if domains.is_empty() {
            return Err(CertError::Other("no domains given".into()));
        }
        self.config.validate()?;

        let paths = CertPaths {
            fullchain: cert_dir.join("fullchain.pem"),
            privkey: cert_dir.join("privkey.pem"),
        };

        if !self.needs_issue(cert_dir, domains) {
            tracing::debug!(
                dir = %cert_dir.display(),
                "existing certificate is still valid, skipping issuance"
            );
            return Ok(paths);
        }

        tracing::info!(
            domains = %domain_names(domains).join(","),
            directory = %self.config.directory,
            "requesting certificate"
        );

        block_on(self.run(domains, cert_dir, webroot))?;
        Ok(paths)
    }

    async fn run(
        &self,
        domains: &[Domain],
        cert_dir: &Path,
        webroot: &Path,
    ) -> Result<(), CertError> {
        let challenge_dir = webroot.join(".well-known").join("acme-challenge");
        std::fs::create_dir_all(&challenge_dir).map_err(|source| CertError::Io {
            path: challenge_dir.clone(),
            source,
        })?;

        let mut tokens: Vec<PathBuf> = Vec::new();
        let outcome = self
            .run_order(domains, cert_dir, &challenge_dir, &mut tokens)
            .await;

        // Tokens are single-use; leaving them behind would keep the webroot
        // cluttered and could confuse a later order.
        for token in &tokens {
            if let Err(err) = std::fs::remove_file(token) {
                tracing::debug!(path = %token.display(), error = %err, "cannot remove challenge file");
            }
        }

        outcome
    }
}

impl AcmeIssuer {
    async fn run_order(
        &self,
        domains: &[Domain],
        cert_dir: &Path,
        challenge_dir: &Path,
        tokens: &mut Vec<PathBuf>,
    ) -> Result<(), CertError> {
        let account = self.account(cert_dir).await?;

        let identifiers: Vec<Identifier> = domains
            .iter()
            .map(|domain| Identifier::Dns(domain.as_str().to_string()))
            .collect();
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .map_err(acme_error)?;

        {
            let mut authorizations = order.authorizations();
            while let Some(result) = authorizations.next().await {
                let mut authz = result.map_err(acme_error)?;
                let name = authz.identifier().to_string();
                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => {
                        return Err(CertError::Acme(format!(
                            "authorization for {name} is {other:?}"
                        )))
                    }
                }

                let Some(mut challenge) = authz.challenge(ChallengeType::Http01) else {
                    return Err(CertError::Acme(format!(
                        "the CA offered no http-01 challenge for {name}"
                    )));
                };

                if !is_safe_token(&challenge.token) {
                    return Err(CertError::Acme(format!(
                        "refusing suspicious http-01 token `{}`",
                        challenge.token
                    )));
                }

                let path = challenge_dir.join(&challenge.token);
                std::fs::write(&path, challenge.key_authorization().as_str()).map_err(
                    |source| CertError::Io {
                        path: path.clone(),
                        source,
                    },
                )?;
                tokens.push(path);

                challenge.set_ready().await.map_err(acme_error)?;
            }
        }

        let status = order
            .poll_ready(&retry_policy())
            .await
            .map_err(acme_error)?;
        if status != OrderStatus::Ready {
            return Err(CertError::Acme(format!(
                "certificate order ended in status {status:?}"
            )));
        }

        // `finalize()` generates the key pair and the CSR for exactly the
        // identifiers of this order.
        let privkey_pem = order.finalize().await.map_err(acme_error)?;
        let chain_pem = order
            .poll_certificate(&retry_policy())
            .await
            .map_err(acme_error)?;

        let paths = certs::write_pair(cert_dir, &chain_pem, &privkey_pem)?;
        tracing::info!(fullchain = %paths.fullchain.display(), "certificate issued");

        self.write_meta(cert_dir, domains)
    }

    /// Load the panel-wide account or register a new one.
    async fn account(&self, cert_dir: &Path) -> Result<Account, CertError> {
        let path = Self::account_path(cert_dir);

        if let Ok(raw) = std::fs::read_to_string(&path) {
            let credentials: AccountCredentials = serde_json::from_str(&raw).map_err(|err| {
                CertError::Acme(format!(
                    "cannot parse ACME account file {}: {err}",
                    path.display()
                ))
            })?;

            return Account::builder()
                .map_err(acme_error)?
                .from_credentials(credentials)
                .await
                .map_err(acme_error);
        }

        let contacts = self.config.contacts();
        let contact_refs: Vec<&str> = contacts.iter().map(String::as_str).collect();

        // The CA binds the new account to an existing one through this key;
        // without it a CA that requires EAB answers with `externalAccountRequired`.
        let eab = match &self.config.eab {
            Some(key) => {
                let raw = key
                    .decoded()
                    .ok_or_else(|| CertError::Other("acme EAB HMAC key is not base64url".into()))?;
                Some(ExternalAccountKey::new(key.kid.clone(), &raw))
            }
            None => None,
        };

        let (account, credentials) = Account::builder()
            .map_err(acme_error)?
            .create(
                &NewAccount {
                    contact: &contact_refs,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.config.directory.clone(),
                eab.as_ref(),
            )
            .await
            .map_err(acme_error)?;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| CertError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let json = serde_json::to_string_pretty(&credentials)
            .map_err(|err| CertError::Acme(format!("cannot encode account credentials: {err}")))?;
        certs::write_private_file(&path, &json)?;
        tracing::info!(path = %path.display(), "registered ACME account");

        Ok(account)
    }

    fn read_meta(&self, cert_dir: &Path) -> Option<IssuedMeta> {
        let raw = std::fs::read_to_string(cert_dir.join(META_FILE)).ok()?;
        serde_json::from_str(&raw).ok()
    }

    /// Domains recorded for an already issued certificate.
    pub fn recorded_domains(&self, cert_dir: &Path) -> Option<Vec<Domain>> {
        let meta = self.read_meta(cert_dir)?;
        meta.domains
            .iter()
            .map(|domain| Domain::parse(domain).ok())
            .collect()
    }

    /// Sites below `ssl_dir` that need a new order.
    ///
    /// Only directories with an `acme.json` are considered, so self-signed
    /// certificates are never touched. Renewal needs no bootstrap vhost: every
    /// rendered TLS vhost already answers `/.well-known/acme-challenge/` on
    /// plain HTTP.
    pub fn pending_renewals(&self, ssl_dir: &Path) -> Vec<(Slug, Vec<Domain>)> {
        let mut pending = Vec::new();
        let Ok(entries) = std::fs::read_dir(ssl_dir) else {
            return pending;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(slug) = path
                .file_name()
                .and_then(|name| Slug::parse(&name.to_string_lossy()).ok())
            else {
                continue;
            };
            let Some(domains) = self.recorded_domains(&path) else {
                continue;
            };
            if domains.is_empty() {
                continue;
            }
            if self.needs_issue(&path, &domains) {
                pending.push((slug, domains));
            }
        }

        pending.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        pending
    }

    fn write_meta(&self, cert_dir: &Path, domains: &[Domain]) -> Result<(), CertError> {
        let meta = IssuedMeta {
            domains: domain_names(domains),
            directory: self.config.directory.clone(),
        };
        let json = serde_json::to_string_pretty(&meta)
            .map_err(|err| CertError::Acme(format!("cannot encode {META_FILE}: {err}")))?;
        let path = cert_dir.join(META_FILE);
        std::fs::write(&path, json).map_err(|source| CertError::Io { path, source })
    }
}

/// rustls has no default crypto provider when `aws-lc-rs` is not compiled in.
/// Call this once before the first ACME request; repeated calls are harmless.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn domain_names(domains: &[Domain]) -> Vec<String> {
    domains
        .iter()
        .map(|domain| domain.as_str().to_string())
        .collect()
}

/// ACME tokens are base64url-encoded; anything else must never become a file
/// name, even though the token comes from the CA.
fn is_safe_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn retry_policy() -> RetryPolicy {
    RetryPolicy::default().timeout(POLL_TIMEOUT)
}

/// Decode base64url (RFC 4648 §5), with or without padding.
///
/// `instant_acme` wants the raw HMAC bytes of an EAB key, every CA prints them
/// encoded. Standard base64 (`+`, `/`) is accepted too, because it decodes to
/// the same bytes and a copied key should not fail on an alphabet detail.
fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            // Padding may only trail; whitespace comes from a wrapped paste.
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }

    // Six leftover bits can only come from a truncated group (length mod 4 = 1).
    (bits < 6).then_some(out)
}

fn acme_error(err: instant_acme::Error) -> CertError {
    // `Display` alone says "client error (Connect)"; the source chain carries
    // the actual cause (DNS, refused connection, TLS, …).
    let mut text = err.to_string();
    let mut source = std::error::Error::source(&err);
    while let Some(cause) = source {
        text.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    CertError::Acme(text)
}

/// Drive the async ACME flow from the daemon's synchronous IPC handler.
fn block_on<F: Future>(future: F) -> F::Output {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("cannot build a Tokio runtime for ACME")
    };

    if tokio::runtime::Handle::try_current().is_ok() {
        // Inside the daemon's multi-thread runtime: hand the thread over and
        // run the flow on its own current-thread runtime.
        tokio::task::block_in_place(|| runtime().block_on(future))
    } else {
        runtime().block_on(future)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CertIssuer, OpenSslCertIssuer};

    fn domains() -> Vec<Domain> {
        vec![
            Domain::parse("example.com").unwrap(),
            Domain::parse("www.example.com").unwrap(),
        ]
    }

    fn issuer() -> AcmeIssuer {
        AcmeIssuer::new(AcmeConfig::production("admin@example.com"))
    }

    #[test]
    fn config_defaults_point_at_lets_encrypt() {
        let prod = AcmeConfig::production("admin@example.com");
        assert_eq!(prod.directory, LETS_ENCRYPT_PRODUCTION);
        assert_eq!(prod.contacts(), vec!["mailto:admin@example.com"]);
        prod.validate().unwrap();

        let staging = AcmeConfig::staging("admin@example.com");
        assert_eq!(staging.directory, LETS_ENCRYPT_STAGING);
        staging.validate().unwrap();
    }

    #[test]
    fn config_rejects_plain_http_and_broken_contacts() {
        let plain = AcmeConfig::new("http://localhost:14000/dir", None);
        assert!(plain.validate().is_err());

        for bad in ["", "admin", "@example.com", "admin@", "ad min@example.com"] {
            let config = AcmeConfig::new(LETS_ENCRYPT_PRODUCTION, Some(bad.to_string()));
            assert!(config.validate().is_err(), "`{bad}` must be rejected");
        }

        // No contact at all is allowed by ACME.
        AcmeConfig::new(LETS_ENCRYPT_PRODUCTION, None)
            .validate()
            .unwrap();
    }

    #[test]
    fn account_file_lives_next_to_the_certificates() {
        let path = AcmeIssuer::account_path(Path::new("/var/lib/paneld/certs/demo"));
        assert_eq!(
            path,
            PathBuf::from("/var/lib/paneld/certs/acme-account.json")
        );
    }

    #[test]
    fn tokens_must_be_base64url() {
        assert!(is_safe_token("abcDEF0123456789-_"));
        for bad in ["", "../etc/passwd", "a/b", "a.b", "a b", "a\0b"] {
            assert!(!is_safe_token(bad), "`{bad}` must be rejected");
        }
        assert!(!is_safe_token(&"a".repeat(129)));
    }

    #[test]
    fn missing_certificate_always_needs_issue() {
        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        assert!(issuer().needs_issue(&cert_dir, &domains()));
        // No domains is nothing to issue.
        assert!(!issuer().needs_issue(&cert_dir, &[]));
    }

    #[test]
    fn renewal_is_driven_by_certificate_age_domains_and_directory() {
        let openssl = OpenSslCertIssuer::new();
        if !openssl.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        openssl.issue_self_signed(&domains(), &cert_dir).unwrap();

        let issuer = issuer();
        // Fresh certificate but no metadata: we cannot know what it covers.
        assert!(issuer.needs_issue(&cert_dir, &domains()));

        issuer.write_meta(&cert_dir, &domains()).unwrap();
        assert!(!issuer.needs_issue(&cert_dir, &domains()));

        let more = vec![
            Domain::parse("example.com").unwrap(),
            Domain::parse("cdn.example.com").unwrap(),
        ];
        assert!(issuer.needs_issue(&cert_dir, &more));

        // Same domains, different CA: the certificate must come from there.
        let staging = AcmeIssuer::new(AcmeConfig::staging("admin@example.com"));
        assert!(staging.needs_issue(&cert_dir, &domains()));
    }

    #[test]
    fn existing_certificate_short_circuits_without_network() {
        let openssl = OpenSslCertIssuer::new();
        if !openssl.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("certs/demo");
        openssl.issue_self_signed(&domains(), &cert_dir).unwrap();

        let issuer = issuer();
        issuer.write_meta(&cert_dir, &domains()).unwrap();

        // No CA is contacted here: the files are complete and fresh.
        let paths = issuer
            .issue(&domains(), &cert_dir, dir.path())
            .expect("reuse");
        assert!(paths.fullchain.is_file());
        assert!(paths.privkey.is_file());
        assert!(!dir.path().join(".well-known").exists());
    }

    #[test]
    fn invalid_config_is_rejected_before_any_request() {
        let broken = AcmeIssuer::new(AcmeConfig::new("http://localhost/dir", None));
        let dir = tempfile::tempdir().unwrap();
        let err = broken
            .issue(&domains(), &dir.path().join("demo"), dir.path())
            .unwrap_err();
        assert!(err.to_string().contains("https://"), "got: {err}");
    }

    #[test]
    fn pending_renewals_lists_only_acme_certificates_that_need_an_order() {
        let openssl = OpenSslCertIssuer::new();
        if !openssl.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ssl = dir.path().join("certs");
        std::fs::create_dir_all(&ssl).unwrap();
        let issuer = issuer();

        // Fresh certificate, metadata matches: nothing to do.
        let demo = ssl.join("demo");
        let domains = domains();
        openssl.issue_self_signed(&domains, &demo).unwrap();
        issuer.write_meta(&demo, &domains).unwrap();

        // Fresh certificate, but issued by another CA directory.
        let swap = ssl.join("swap");
        openssl.issue_self_signed(&domains, &swap).unwrap();
        AcmeIssuer::new(AcmeConfig::staging("admin@example.com"))
            .write_meta(&swap, &domains)
            .unwrap();

        // Metadata exists, the certificate file is gone.
        let broken = ssl.join("broken");
        std::fs::create_dir_all(&broken).unwrap();
        issuer
            .write_meta(&broken, &[Domain::parse("broken.example.com").unwrap()])
            .unwrap();

        // Self-signed only: never touched by the renewer.
        openssl
            .issue_self_signed(&domains, &ssl.join("legacy"))
            .unwrap();
        // Not a slug and not a directory: both ignored.
        std::fs::create_dir_all(ssl.join("Bad Slug")).unwrap();
        std::fs::write(ssl.join("acme-account.json"), "{}").unwrap();

        let pending: Vec<(String, Vec<String>)> = issuer
            .pending_renewals(&ssl)
            .into_iter()
            .map(|(slug, domains)| {
                (
                    slug.as_str().to_string(),
                    domains.iter().map(|d| d.as_str().to_string()).collect(),
                )
            })
            .collect();

        assert_eq!(pending.len(), 2, "got: {pending:?}");
        assert_eq!(pending[0].0, "broken");
        assert_eq!(pending[0].1, vec!["broken.example.com".to_string()]);
        assert_eq!(pending[1].0, "swap");
        assert_eq!(
            pending[1].1,
            vec!["example.com".to_string(), "www.example.com".to_string()]
        );
    }

    #[test]
    fn pending_renewals_tolerates_a_missing_ssl_directory() {
        let dir = tempfile::tempdir().unwrap();
        let pending = issuer().pending_renewals(&dir.path().join("nope"));
        assert!(pending.is_empty());
    }

    #[test]
    fn eab_needs_a_key_id_and_a_plausible_hmac_key() {
        let mut config = AcmeConfig::production("admin@example.com");

        // "AAAA" is three bytes: shorter than any CA issues.
        config.eab = Some(EabKey::new("kid-1", "AAAA"));
        assert!(config.validate().is_err());

        config.eab = Some(EabKey::new("kid-1", "not a key!"));
        assert!(config.validate().is_err());

        config.eab = Some(EabKey::new("", "c2VjcmV0LXNlY3JldC0xMjM0NTY3OA"));
        assert!(config.validate().is_err());

        config.eab = Some(EabKey::new("kid-1", "c2VjcmV0LXNlY3JldC0xMjM0NTY3OA"));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn eab_keys_decode_from_base64url_and_base64() {
        assert_eq!(decode_base64url("aGVsbG8").unwrap(), b"hello");
        assert_eq!(decode_base64url("aGVsbG8=").unwrap(), b"hello");
        // URL-safe alphabet, standard alphabet, and a wrapped paste.
        assert_eq!(decode_base64url("-_-_").unwrap(), vec![0xfb, 0xff, 0xbf]);
        assert_eq!(decode_base64url("+/+/").unwrap(), vec![0xfb, 0xff, 0xbf]);
        assert_eq!(decode_base64url("aGVs\nbG8").unwrap(), b"hello");
        assert_eq!(decode_base64url("aGVsbG8*"), None);
        // Five characters carry six bits of an eighth: no whole byte possible.
        assert_eq!(decode_base64url("aGVsb"), None);
    }
}
