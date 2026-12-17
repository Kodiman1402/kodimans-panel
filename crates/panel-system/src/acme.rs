//! ACME (RFC 8555) issuance against Let's Encrypt: http-01 and dns-01.
//!
//! ## Flow
//!
//! http-01 (normal names):
//!
//! 1. `paneld` activates a temporary HTTP-only vhost for the site
//!    ([`crate::nginx::NginxInstaller::apply_acme_bootstrap`]) so that
//!    `http://<domain>/.well-known/acme-challenge/<token>` is reachable.
//! 2. [`AcmeIssuer::issue`] writes the key authorization, asks the CA to
//!    validate it and stores `fullchain.pem`/`privkey.pem`.
//! 3. `paneld` renders the real TLS vhost — and restores the previous
//!    configuration when anything in between failed.
//!
//! dns-01 (`*.example.com`, and names whose port 80 is not reachable) runs in
//! two steps, because the TXT record has to be published by a human:
//!
//! 1. [`AcmeIssuer::start_dns_order`] creates the order and returns the
//!    `_acme-challenge.…` records; it does *not* tell the CA they are ready.
//!    The order URL and the exact values land in `acme-pending.json`.
//! 2. The operator publishes them, then [`AcmeIssuer::finish_dns_order`]
//!    resumes the order, re-checks that the values are still the ones that were
//!    shown, asks the CA to validate and stores the pair.
//!
//! No DNS provider is contacted: the panel has no credentials for one, and a
//! token in `panel.toml` would be one more secret on every host. The price is
//! honest and recorded: a dns-01 certificate is **not** renewed automatically
//! (see [`Renewal::needs_human`]), unlike an http-01 one.
//!
//! ## Renewal
//!
//! A certificate is reissued when it expires within
//! [`ACME_RENEWAL_WINDOW_SECS`] or when the requested domain set or the CA
//! directory changed. Both facts are recorded in `acme.json` next to the
//! certificate, so no extra database is involved. `acme.json` also records the
//! challenge the pair was obtained with: the background renewer must not
//! attempt a dns-01 order it cannot finish.
//!
//! ## Testing
//!
//! Everything except the network round-trip is covered by unit tests: the
//! renewal decision, the challenge file placement, the pending dns-01 state,
//! credential handling and the TLS bootstrap/render path. A full issuance needs
//! a public domain and can be exercised against Let's Encrypt staging or Pebble
//! by pointing `acme_directory` at it (see `README.md`).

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
use crate::dns::DnsProvider;

/// Directory URLs of the Let's Encrypt endpoints.
pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// How long one `poll_ready`/`poll_certificate` loop may take. Let's Encrypt
/// usually answers within seconds, but validation can be slow under load.
const POLL_TIMEOUT: Duration = Duration::from_secs(180);

/// File in `<ssl>/<slug>/` describing which domains the certificate covers.
const META_FILE: &str = "acme.json";
/// File in `<ssl>/<slug>/` for a dns-01 order waiting for its TXT records.
const PENDING_FILE: &str = "acme-pending.json";
/// Panel-wide account credentials, shared by all sites of one CA directory.
const ACCOUNT_FILE: &str = "acme-account.json";
/// Label the dns-01 record lives under.
const ACME_TXT_LABEL: &str = "_acme-challenge";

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
            if !crate::config::valid_acme_contacts(email) {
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
            .flat_map(|list| list.split(',').map(str::trim))
            .map(|email| format!("mailto:{}", email.replace('%', "%25").replace('^', "%5E")))
            .collect()
    }
}

/// What `acme.json` remembers about the stored certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IssuedMeta {
    domains: Vec<String>,
    directory: String,
    /// Challenge the pair was obtained with. Missing in files written before
    /// dns-01 existed — those are http-01, which the renewer handles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    challenge: Option<ChallengeKind>,
    /// DNS provider that published the TXT records, when one was configured.
    /// `None` means a human did it, so the next renewal needs a human again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
}

/// How the CA validated the domain.
///
/// The distinction decides whether `paneld` may renew the pair on its own:
/// http-01 is served by the running vhost, dns-01 needs someone to publish a
/// TXT record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChallengeKind {
    // Named explicitly: `kebab-case` would turn `Http01` into `http01`, and the
    // name in `acme.json` is the one [`ChallengeKind::as_str`] reports.
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "dns-01")]
    Dns01,
}

impl ChallengeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChallengeKind::Http01 => "http-01",
            ChallengeKind::Dns01 => "dns-01",
        }
    }

    /// `true` when a renewal needs a human, because the panel cannot publish
    /// the TXT record itself.
    pub fn needs_human(&self) -> bool {
        matches!(self, ChallengeKind::Dns01)
    }
}

/// One TXT record an operator has to publish for a dns-01 order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    /// `_acme-challenge.example.com`.
    pub name: String,
    /// The value; two records can share a name and differ here.
    pub value: String,
}

impl DnsRecord {
    /// Name and value as one line, for logs and the audit trail.
    pub fn as_line(&self) -> String {
        format!("{} IN TXT \"{}\"", self.name, self.value)
    }
}

/// `acme-pending.json`: the order a dns-01 run waits on.
///
/// The values are public by nature (a CA reads them from DNS), so the file is
/// only protected by the 0700 certificate directory it lives in.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingDns {
    /// Order URL at the CA; `Account::order` resumes it in the second step.
    order: String,
    /// Identifiers of the order, in the order they were requested.
    domains: Vec<String>,
    /// Records as they were shown to the operator.
    records: Vec<DnsRecord>,
}

/// A certificate that needs a new order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renewal {
    pub slug: Slug,
    pub domains: Vec<Domain>,
    /// `true` when the background renewer cannot do it: the pair was issued
    /// over dns-01, so an operator has to publish the TXT records.
    pub needs_human: bool,
}

/// The parts of `acme-account.json` this module reads besides the key.
///
/// `instant_acme::AccountCredentials` keeps its fields private, and the update
/// `POST` goes to the *stored* account URL — so the CA an account belongs to
/// has to be visible here, before any request leaves the host.
#[derive(Debug, Deserialize)]
struct StoredAccount {
    /// Account URL at the CA.
    #[serde(default)]
    id: String,
    /// Directory URL the account belongs to. Missing in files written by older
    /// `instant_acme` releases, which stored the endpoint list instead.
    #[serde(default)]
    directory: Option<String>,
}

/// What the CA holds for the panel-wide account after
/// [`AcmeIssuer::update_account`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountContacts {
    /// Contact URIs as registered now (`mailto:`, exactly what was sent).
    pub contacts: Vec<String>,
    /// Directory URL the stored account belongs to, when the file records it.
    pub directory: Option<String>,
    /// Account URL at the CA.
    pub account: String,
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
    pub fn account_file(ssl_dir: &Path) -> PathBuf {
        ssl_dir.join(ACCOUNT_FILE)
    }

    /// The same file, addressed from one site's certificate directory.
    pub fn account_path(cert_dir: &Path) -> PathBuf {
        match cert_dir.parent() {
            Some(parent) => Self::account_file(parent),
            None => Self::account_file(cert_dir),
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

    /// dns-01 in einem Zug: Order anlegen, TXT-Records über den Anbieter
    /// setzen, validieren, Records wieder entfernen.
    ///
    /// Der Rückweg gehört zum Ablauf: scheitert `present` oder die Validierung,
    /// werden die bereits gesetzten Records trotzdem entfernt und die offene
    /// Order verworfen. Ein liegengebliebener Wert ließe die nächste Order mit
    /// einer Meldung scheitern, die die CA nicht erklärt.
    pub fn issue_dns(
        &self,
        domains: &[Domain],
        cert_dir: &Path,
        provider: &dyn DnsProvider,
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
            provider = provider.kind(),
            directory = %self.config.directory,
            "requesting a certificate over the DNS provider"
        );

        let pending = block_on(self.begin_dns_order(domains, cert_dir))?;
        self.write_pending(cert_dir, &pending)?;

        let mut failed: Option<CertError> = None;
        for record in &pending.records {
            if let Err(err) = provider.present(record) {
                failed = Some(err);
                break;
            }
        }

        let outcome = match failed {
            Some(err) => Err(err),
            None => {
                block_on(self.complete_dns_order(cert_dir, pending.clone(), Some(provider.kind())))
            }
        };

        // Aufräumen gehört zum Ablauf, auch wenn nichts geklappt hat: derselbe
        // Name wird beim nächsten Versuch wieder gebraucht.
        for record in &pending.records {
            if let Err(err) = provider.cleanup(record) {
                tracing::warn!(
                    record = %record.name,
                    error = %err,
                    "cannot remove the challenge record"
                );
            }
        }
        self.discard_dns_order(cert_dir);

        outcome
    }

    /// Send the configured contact address to the account that already exists.
    ///
    /// A new account is registered once, with the address from the first order;
    /// afterwards the CA keeps that address until it is replaced
    /// (RFC 8555 §7.3.2, `POST` to the account URL). `panel.toml` alone cannot
    /// change it, and the request must not sit inside a save — so this is its
    /// own entry point, called once from `/settings`.
    ///
    /// `Ok(None)` means there is no account file yet: the next order registers
    /// one with the current address, nothing to update.
    pub fn update_account(&self, ssl_dir: &Path) -> Result<Option<AccountContacts>, CertError> {
        self.config.validate()?;

        let path = Self::account_file(ssl_dir);
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(CertError::Io { path, source }),
        };
        let stored: StoredAccount = serde_json::from_str(&raw).map_err(|err| {
            CertError::Acme(format!(
                "cannot parse ACME account file {}: {err}",
                path.display()
            ))
        })?;

        // The `POST` addresses the account URL, so it reaches the CA the account
        // was created with. If `acme_directory` was switched since then, that is
        // the *other* endpoint — staging instead of production, say. Editing
        // that record would hide the mistake, so it is refused by name.
        if let Some(directory) = &stored.directory {
            if directory != &self.config.directory {
                return Err(CertError::Other(format!(
                    "the stored ACME account belongs to {directory}, not {}: the contact was not \
                     changed (delete {} to register a fresh account)",
                    self.config.directory,
                    path.display()
                )));
            }
        }

        let credentials: AccountCredentials = serde_json::from_str(&raw).map_err(|err| {
            CertError::Acme(format!(
                "cannot parse ACME account file {}: {err}",
                path.display()
            ))
        })?;

        let contacts = self.config.contacts();
        let contact_refs: Vec<&str> = contacts.iter().map(String::as_str).collect();

        block_on(async {
            let account = Account::builder()
                .map_err(acme_error)?
                .from_credentials(credentials)
                .await
                .map_err(acme_error)?;
            account
                .update_contacts(&contact_refs)
                .await
                .map_err(acme_error)
        })?;

        tracing::info!(
            contacts = %contacts.join(","),
            directory = %self.config.directory,
            "updated the ACME account contacts"
        );

        Ok(Some(AccountContacts {
            contacts,
            directory: stored.directory,
            account: stored.id,
        }))
    }

    /// `true` when the domain set cannot be validated over HTTP.
    ///
    /// A wildcard has no host to fetch `/.well-known/…` from, so the CA asks
    /// for a TXT record instead.
    pub fn dns_required(domains: &[Domain]) -> bool {
        domains.iter().any(Domain::is_wildcard)
    }

    /// Challenge the stored pair was obtained with, `None` without `acme.json`.
    ///
    /// A missing field in `acme.json` means http-01: those files were written
    /// before dns-01 existed, and their certificates *are* renewed in the
    /// background.
    pub fn challenge_of(&self, cert_dir: &Path) -> Option<ChallengeKind> {
        let meta = self.read_meta(cert_dir)?;
        Some(meta.challenge.unwrap_or(ChallengeKind::Http01))
    }

    /// Records of an unfinished dns-01 order, `None` when there is none.
    ///
    /// The certificate page renders these, so a reload keeps the values an
    /// operator already pasted into their DNS zone.
    pub fn pending_dns(&self, cert_dir: &Path) -> Option<Vec<DnsRecord>> {
        self.read_pending(cert_dir)
            .ok()
            .flatten()
            .map(|order| order.records)
    }

    /// First step of a dns-01 order: create it and hand out the TXT records.
    ///
    /// Nothing is confirmed to the CA here. Confirming early would make the CA
    /// validate a record that does not exist yet, and a failed validation costs
    /// a rate-limited attempt.
    ///
    /// An existing unfinished order is replaced: its records are no longer what
    /// the operator needs, and keeping both would only confuse the second step.
    pub fn start_dns_order(
        &self,
        domains: &[Domain],
        cert_dir: &Path,
    ) -> Result<Vec<DnsRecord>, CertError> {
        if domains.is_empty() {
            return Err(CertError::Other("no domains given".into()));
        }
        self.config.validate()?;

        tracing::info!(
            domains = %domain_names(domains).join(","),
            directory = %self.config.directory,
            "starting a dns-01 order"
        );

        let pending = block_on(self.begin_dns_order(domains, cert_dir))?;
        let records = pending.records.clone();
        self.write_pending(cert_dir, &pending)?;

        for record in &records {
            tracing::info!(record = %record.as_line(), "waiting for a TXT record");
        }
        Ok(records)
    }

    /// Second step: the operator published the records, finish the order.
    ///
    /// The TXT values are derived from the account key and the order's tokens,
    /// so they are recomputed and compared with what was shown. A mismatch
    /// means this is not the order the operator answered — publishing a
    /// different value would fail validation with a message the CA does not
    /// explain.
    pub fn finish_dns_order(&self, cert_dir: &Path) -> Result<CertPaths, CertError> {
        self.config.validate()?;

        let pending = self.read_pending(cert_dir)?.ok_or_else(|| {
            CertError::Other(format!(
                "no open DNS challenge in {}: start the order again",
                cert_dir.display()
            ))
        })?;

        block_on(self.complete_dns_order(cert_dir, pending, None))
    }

    /// Forget an unfinished dns-01 order (the site is gone, or the domain set
    /// changed).
    pub fn discard_dns_order(&self, cert_dir: &Path) {
        let path = cert_dir.join(PENDING_FILE);
        match std::fs::remove_file(&path) {
            Ok(()) => tracing::info!(path = %path.display(), "dropped the open dns-01 order"),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => tracing::warn!(
                path = %path.display(),
                error = %err,
                "cannot drop the open dns-01 order"
            ),
        }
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

        self.write_meta(cert_dir, domains, ChallengeKind::Http01, None)
    }

    async fn begin_dns_order(
        &self,
        domains: &[Domain],
        cert_dir: &Path,
    ) -> Result<PendingDns, CertError> {
        let account = self.account(cert_dir).await?;

        let identifiers: Vec<Identifier> = domains
            .iter()
            .map(|domain| Identifier::Dns(domain.as_str().to_string()))
            .collect();
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .map_err(acme_error)?;
        let url = order.url().to_string();

        let mut records: Vec<DnsRecord> = Vec::new();
        {
            let mut authorizations = order.authorizations();
            while let Some(result) = authorizations.next().await {
                let mut authz = result.map_err(acme_error)?;
                let name = authz.identifier().to_string();
                match authz.status {
                    // The CA reused a recent validation: nothing to publish.
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => {
                        return Err(CertError::Acme(format!(
                            "authorization for {name} is {other:?}"
                        )))
                    }
                }

                let Some(challenge) = authz.challenge(ChallengeType::Dns01) else {
                    return Err(CertError::Acme(format!(
                        "the CA offered no dns-01 challenge for {name}"
                    )));
                };

                let record = DnsRecord {
                    name: txt_name(&name),
                    value: challenge.key_authorization().dns_value(),
                };
                // `example.com` and `*.example.com` share one record name but
                // need different values, so only exact duplicates are dropped.
                if !records.contains(&record) {
                    records.push(record);
                }
            }
        }

        Ok(PendingDns {
            order: url,
            domains: domain_names(domains),
            records,
        })
    }

    async fn complete_dns_order(
        &self,
        cert_dir: &Path,
        pending: PendingDns,
        provider: Option<&str>,
    ) -> Result<CertPaths, CertError> {
        let account = self.account(cert_dir).await?;
        let mut order = account
            .order(pending.order.clone())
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
                            "authorization for {name} is {other:?}: start the challenge again"
                        )))
                    }
                }

                let Some(mut challenge) = authz.challenge(ChallengeType::Dns01) else {
                    return Err(CertError::Acme(format!(
                        "the CA offered no dns-01 challenge for {name}"
                    )));
                };

                let record = DnsRecord {
                    name: txt_name(&name),
                    value: challenge.key_authorization().dns_value(),
                };
                if !pending.records.contains(&record) {
                    return Err(CertError::Other(format!(
                        "the open order now expects a different value for {} than the one that \
                         was shown; start the challenge again",
                        record.name
                    )));
                }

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

        let privkey_pem = order.finalize().await.map_err(acme_error)?;
        let chain_pem = order
            .poll_certificate(&retry_policy())
            .await
            .map_err(acme_error)?;

        let paths = certs::write_pair(cert_dir, &chain_pem, &privkey_pem)?;
        tracing::info!(fullchain = %paths.fullchain.display(), "certificate issued over dns-01");

        let domains = pending
            .domains
            .iter()
            .map(|domain| Domain::parse(domain))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                CertError::Other(format!("cannot read back the order's domains: {err}"))
            })?;
        self.write_meta(cert_dir, &domains, ChallengeKind::Dns01, provider)?;
        self.discard_dns_order(cert_dir);

        Ok(paths)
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

    fn read_pending(&self, cert_dir: &Path) -> Result<Option<PendingDns>, CertError> {
        let path = cert_dir.join(PENDING_FILE);
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(CertError::Io { path, source }),
        };
        serde_json::from_str(&raw).map(Some).map_err(|err| {
            CertError::Acme(format!(
                "cannot parse the open dns-01 order {}: {err}",
                path.display()
            ))
        })
    }

    fn write_pending(&self, cert_dir: &Path, pending: &PendingDns) -> Result<(), CertError> {
        let json = serde_json::to_string_pretty(pending)
            .map_err(|err| CertError::Acme(format!("cannot encode {PENDING_FILE}: {err}")))?;
        let path = cert_dir.join(PENDING_FILE);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| CertError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        std::fs::write(&path, json).map_err(|source| CertError::Io { path, source })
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
    /// certificates are never touched. Renewal over http-01 needs no bootstrap
    /// vhost: every rendered TLS vhost already answers
    /// `/.well-known/acme-challenge/` on plain HTTP.
    ///
    /// A pair obtained over dns-01 is listed with
    /// [`Renewal::needs_human`] — unless the same provider that published the
    /// records is still configured (`provider`), because then the renewer can
    /// publish them itself. Without one it must not spend a rate-limited
    /// attempt on a record nobody will write.
    pub fn pending_renewals(&self, ssl_dir: &Path, provider: Option<&str>) -> Vec<Renewal> {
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
                let needs_human = self
                    .challenge_of(&path)
                    .is_some_and(|kind| kind.needs_human())
                    && !self.provider_ready(&path, provider);
                pending.push(Renewal {
                    slug,
                    domains,
                    needs_human,
                });
            }
        }

        pending.sort_by(|a, b| a.slug.as_str().cmp(b.slug.as_str()));
        pending
    }

    /// `true`, wenn `acme.json` einen Anbieter nennt, der genauso gerade
    /// konfiguriert ist — nur dann darf die Erneuerung den Record selbst
    /// setzen.
    fn provider_ready(&self, cert_dir: &Path, configured: Option<&str>) -> bool {
        let Some(configured) = configured else {
            return false;
        };
        self.read_meta(cert_dir)
            .and_then(|meta| meta.provider)
            .is_some_and(|recorded| recorded == configured)
    }

    fn write_meta(
        &self,
        cert_dir: &Path,
        domains: &[Domain],
        challenge: ChallengeKind,
        provider: Option<&str>,
    ) -> Result<(), CertError> {
        let meta = IssuedMeta {
            domains: domain_names(domains),
            directory: self.config.directory.clone(),
            challenge: Some(challenge),
            provider: provider.map(str::to_string),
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

/// `_acme-challenge.example.com` for `example.com` and for `*.example.com`.
///
/// The record of a wildcard lives under its parent: the `*` is not part of the
/// name an operator can publish. The identifier comes straight from the CA, so
/// this uses string surgery instead of [`Domain::parse`] — a CA that answers
/// with something unexpected must produce a record we can show, not an error.
fn txt_name(identifier: &str) -> String {
    let parent = identifier.strip_prefix("*.").unwrap_or(identifier);
    format!("{ACME_TXT_LABEL}.{parent}")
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
///
/// `pub(crate)` because the DNS provider client drives its own HTTPS calls
/// the same way (see `crate::dns`).
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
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
    fn multiple_acme_contacts_are_individual_uris() {
        let legacy = AcmeConfig::production("mail%box@example.org");
        legacy.validate().unwrap();
        assert_eq!(legacy.contacts(), ["mailto:mail%25box@example.org"]);
        let config = AcmeConfig::production("admin@example.com, ops+tls@example.org");
        config.validate().unwrap();
        assert_eq!(
            config.contacts(),
            ["mailto:admin@example.com", "mailto:ops+tls@example.org"]
        );
        for bad in ["a@b,", "a@b, broken", "a@b@c", "a@b?cc=x", "a@b,,c@d"] {
            assert!(AcmeConfig::production(bad).validate().is_err());
        }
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
        // The daemon addresses the same file from the certificate root, because
        // the account is panel-wide and not a site's property.
        assert_eq!(
            AcmeIssuer::account_file(Path::new("/var/lib/paneld/certs")),
            path
        );
    }

    #[test]
    fn an_account_that_does_not_exist_yet_is_not_updated() {
        let dir = tempfile::tempdir().unwrap();
        // No `acme-account.json`: the first order registers the account with the
        // address from `panel.toml`. Reporting that as an update would be a lie,
        // and reporting it as an error would make a fresh install look broken.
        let outcome = issuer().update_account(dir.path()).unwrap();
        assert!(outcome.is_none());
        assert!(!AcmeIssuer::account_file(dir.path()).exists());
    }

    #[test]
    fn an_account_of_another_ca_is_refused_before_any_request() {
        let dir = tempfile::tempdir().unwrap();
        // Registered against staging while the operator was testing; the file
        // carries the directory it was created with.
        std::fs::write(
            AcmeIssuer::account_file(dir.path()),
            format!(
                r#"{{"id":"https://acme-staging-v02.api.letsencrypt.org/acme/acct/1","key_pkcs8":"AAAA","directory":"{LETS_ENCRYPT_STAGING}"}}"#
            ),
        )
        .unwrap();

        // The panel now points at production. Posting would edit the *staging*
        // account's contact, which is not what `/settings` promises.
        let err = issuer().update_account(dir.path()).unwrap_err();
        let text = err.to_string();
        assert!(text.contains(LETS_ENCRYPT_STAGING), "{text}");
        assert!(text.contains(LETS_ENCRYPT_PRODUCTION), "{text}");
        assert!(
            text.contains("acme-account.json"),
            "the operator needs the file that has to go: {text}"
        );

        // The key in the fixture is a dummy, so a path that got past the check
        // would fail on it instead — the message proves the order.
        assert!(!text.contains("key_pkcs8"), "{text}");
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

        issuer
            .write_meta(&cert_dir, &domains(), ChallengeKind::Http01, None)
            .unwrap();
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
        issuer
            .write_meta(&cert_dir, &domains(), ChallengeKind::Http01, None)
            .unwrap();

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
        issuer
            .write_meta(&demo, &domains, ChallengeKind::Http01, None)
            .unwrap();

        // Fresh certificate, but issued by another CA directory.
        let swap = ssl.join("swap");
        openssl.issue_self_signed(&domains, &swap).unwrap();
        AcmeIssuer::new(AcmeConfig::staging("admin@example.com"))
            .write_meta(&swap, &domains, ChallengeKind::Http01, None)
            .unwrap();

        // Metadata exists, the certificate file is gone.
        let broken = ssl.join("broken");
        std::fs::create_dir_all(&broken).unwrap();
        issuer
            .write_meta(
                &broken,
                &[Domain::parse("broken.example.com").unwrap()],
                ChallengeKind::Http01,
                None,
            )
            .unwrap();

        // Valid, but obtained over dns-01: the renewer must leave it alone.
        let manual = ssl.join("manual");
        let wildcard = vec![Domain::parse("*.example.com").unwrap()];
        openssl.issue_self_signed(&wildcard, &manual).unwrap();
        issuer
            .write_meta(&manual, &wildcard, ChallengeKind::Dns01, None)
            .unwrap();

        // Self-signed only: never touched by the renewer.
        openssl
            .issue_self_signed(&domains, &ssl.join("legacy"))
            .unwrap();
        // Not a slug and not a directory: both ignored.
        std::fs::create_dir_all(ssl.join("Bad Slug")).unwrap();
        std::fs::write(ssl.join("acme-account.json"), "{}").unwrap();

        let pending: Vec<(String, Vec<String>)> = issuer
            .pending_renewals(&ssl, None)
            .into_iter()
            .map(|renewal| {
                (
                    renewal.slug.as_str().to_string(),
                    renewal
                        .domains
                        .iter()
                        .map(|d| d.as_str().to_string())
                        .collect(),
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
    fn a_dns_01_certificate_is_listed_as_needing_a_human() {
        let openssl = OpenSslCertIssuer::new();
        if !openssl.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ssl = dir.path().join("certs");
        std::fs::create_dir_all(&ssl).unwrap();
        let issuer = issuer();

        // Fresh http-01 pair: renewed by the daemon, nobody has to look.
        let domains = domains();
        openssl
            .issue_self_signed(&domains, &ssl.join("auto"))
            .unwrap();
        issuer
            .write_meta(&ssl.join("auto"), &domains, ChallengeKind::Http01, None)
            .unwrap();

        // Fresh dns-01 pair that needs a new order (the pair is missing).
        let wildcard = vec![Domain::parse("*.example.com").unwrap()];
        let manual = ssl.join("manual");
        std::fs::create_dir_all(&manual).unwrap();
        issuer
            .write_meta(&manual, &wildcard, ChallengeKind::Dns01, None)
            .unwrap();

        let renewals = issuer.pending_renewals(&ssl, None);
        assert_eq!(renewals.len(), 1, "got: {renewals:?}");
        assert_eq!(renewals[0].slug.as_str(), "manual");
        assert!(
            renewals[0].needs_human,
            "a dns-01 pair cannot be renewed in the background"
        );

        // The renewal decision is unchanged by the challenge kind.
        assert!(issuer.challenge_of(&manual).unwrap().needs_human());
        assert_eq!(
            issuer.challenge_of(&ssl.join("auto")),
            Some(ChallengeKind::Http01)
        );
        // No `acme.json` (self-signed, imported): nothing is known.
        assert_eq!(issuer.challenge_of(&ssl.join("legacy")), None);
    }

    #[test]
    fn an_old_meta_file_without_a_challenge_counts_as_http_01() {
        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        std::fs::create_dir_all(&cert_dir).unwrap();
        // Written before dns-01 existed: the field is simply absent.
        std::fs::write(
            cert_dir.join(META_FILE),
            format!(r#"{{"domains":["example.com"],"directory":"{LETS_ENCRYPT_PRODUCTION}"}}"#),
        )
        .unwrap();

        // Those certificates *are* renewed in the background, so an upgrade
        // must not turn every site into a manual one.
        assert_eq!(
            issuer().challenge_of(&cert_dir),
            Some(ChallengeKind::Http01)
        );
        assert!(!issuer().challenge_of(&cert_dir).unwrap().needs_human());
    }

    /// The challenge name in `acme.json` is a contract: `certificates.rs` and
    /// the docs read `dns-01`, so the writer must not invent `dns01`.
    #[test]
    fn the_challenge_kind_is_written_as_the_rfc_name() {
        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        std::fs::create_dir_all(&cert_dir).unwrap();
        let issuer = issuer();

        issuer
            .write_meta(&cert_dir, &domains(), ChallengeKind::Dns01, None)
            .unwrap();
        let raw = std::fs::read_to_string(cert_dir.join(META_FILE)).unwrap();
        assert!(raw.contains("\"dns-01\""), "got: {raw}");
        assert_eq!(issuer.challenge_of(&cert_dir), Some(ChallengeKind::Dns01));

        issuer
            .write_meta(&cert_dir, &domains(), ChallengeKind::Http01, None)
            .unwrap();
        let raw = std::fs::read_to_string(cert_dir.join(META_FILE)).unwrap();
        assert!(raw.contains("\"http-01\""), "got: {raw}");
        assert_eq!(issuer.challenge_of(&cert_dir), Some(ChallengeKind::Http01));

        // The strings the API reports are the same ones.
        assert_eq!(ChallengeKind::Http01.as_str(), "http-01");
        assert_eq!(ChallengeKind::Dns01.as_str(), "dns-01");
    }

    #[test]
    fn pending_renewals_tolerates_a_missing_ssl_directory() {
        let dir = tempfile::tempdir().unwrap();
        let pending = issuer().pending_renewals(&dir.path().join("nope"), None);
        assert!(pending.is_empty());
    }

    #[test]
    fn only_wildcards_force_dns_01() {
        assert!(!AcmeIssuer::dns_required(&domains()));
        assert!(!AcmeIssuer::dns_required(&[]));

        let wildcard = vec![Domain::parse("*.example.com").unwrap()];
        assert!(AcmeIssuer::dns_required(&wildcard));

        // A mixed set needs it too: the wildcard has no host to fetch
        // `/.well-known/…` from, and one order runs one challenge type.
        let mixed = vec![
            Domain::parse("example.com").unwrap(),
            Domain::parse("*.example.com").unwrap(),
        ];
        assert!(AcmeIssuer::dns_required(&mixed));
    }

    #[test]
    fn txt_records_live_under_the_wildcard_parent() {
        assert_eq!(txt_name("example.com"), "_acme-challenge.example.com");
        // The `*` is not part of a record an operator can publish.
        assert_eq!(txt_name("*.example.com"), "_acme-challenge.example.com");
        assert_eq!(
            txt_name("shop.example.com"),
            "_acme-challenge.shop.example.com"
        );
    }

    #[test]
    fn a_pending_order_can_be_read_back_and_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        let issuer = issuer();

        // Nothing started yet.
        assert!(issuer.pending_dns(&cert_dir).is_none());

        // The file `begin_dns_order` would have written.
        let pending = PendingDns {
            order: "https://acme.example/order/1".to_string(),
            domains: vec!["*.example.com".to_string()],
            records: vec![DnsRecord {
                name: "_acme-challenge.example.com".to_string(),
                value: "abc-_123".to_string(),
            }],
        };
        issuer.write_pending(&cert_dir, &pending).unwrap();

        // The page renders these; a reload must not lose them.
        assert_eq!(issuer.pending_dns(&cert_dir).unwrap(), pending.records);

        issuer.discard_dns_order(&cert_dir);
        assert!(issuer.pending_dns(&cert_dir).is_none());

        // Dropping twice is not an error: a site can be removed twice.
        issuer.discard_dns_order(&cert_dir);
    }

    #[test]
    fn finishing_without_a_pending_order_is_refused_before_any_request() {
        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");

        // No order was started, so there is nothing to finish. The message is
        // produced locally — no CA is contacted with a half-known order.
        let err = issuer().finish_dns_order(&cert_dir).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("no open DNS challenge"), "got: {text}");
        assert!(text.contains("demo"), "got: {text}");
    }

    #[test]
    fn a_broken_pending_file_is_an_error_not_an_empty_state() {
        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join(PENDING_FILE), "{ not json").unwrap();

        // `pending_dns` hides it (the page falls back to "no challenge"), but
        // finishing must say that something is wrong instead of starting a
        // second order behind the operator's back.
        let err = issuer().finish_dns_order(&cert_dir).unwrap_err();
        assert!(err.to_string().contains(PENDING_FILE), "got: {err}");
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

    /// Ein dns-01-Paar, das ein Anbieter ausgestellt hat, ist für den Erneuerer
    /// kein Handarbeitsfall mehr — solange derselbe Anbieter läuft.
    #[test]
    fn a_provider_issued_pair_is_renewed_without_a_human() {
        let dir = tempfile::tempdir().unwrap();
        let ssl = dir.path().join("certs");
        std::fs::create_dir_all(&ssl).unwrap();
        let issuer = issuer();
        let wildcard = vec![Domain::parse("*.example.com").unwrap()];

        // Vom Anbieter ausgestellt (Zertifikat fehlt noch): erneuerbar.
        let auto = ssl.join("auto");
        std::fs::create_dir_all(&auto).unwrap();
        issuer
            .write_meta(&auto, &wildcard, ChallengeKind::Dns01, Some("cloudflare"))
            .unwrap();

        // Von Hand ausgestellt: bleibt beim Menschen.
        let manual = ssl.join("manual");
        std::fs::create_dir_all(&manual).unwrap();
        issuer
            .write_meta(&manual, &wildcard, ChallengeKind::Dns01, None)
            .unwrap();

        let flag = |renewals: &[Renewal], slug: &str| {
            renewals
                .iter()
                .find(|renewal| renewal.slug.as_str() == slug)
                .map(|renewal| renewal.needs_human)
        };

        let renewals = issuer.pending_renewals(&ssl, Some("cloudflare"));
        assert_eq!(flag(&renewals, "auto"), Some(false), "{renewals:?}");
        assert_eq!(flag(&renewals, "manual"), Some(true), "{renewals:?}");

        // Ohne konfigurierten Anbieter braucht auch `auto` einen Menschen.
        let renewals = issuer.pending_renewals(&ssl, None);
        assert_eq!(flag(&renewals, "auto"), Some(true), "{renewals:?}");

        // Ein anderer Anbieter als der gespeicherte zählt nicht.
        let renewals = issuer.pending_renewals(&ssl, Some("route53"));
        assert_eq!(flag(&renewals, "auto"), Some(true), "{renewals:?}");
    }
}
