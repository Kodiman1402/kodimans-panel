//! Certificate Transparency: who else holds a certificate for this name.
//!
//! Every publicly trusted certificate is published to a CT log. `crt.sh` is a
//! searchable mirror of those logs, so one HTTPS query answers a question the
//! panel could not answer on its own: *does a certificate exist for this name
//! that I did not order?* — the earliest sign of a domain that was delegated
//! to the wrong host or a CA that was tricked.
//!
//! ## What this is and what it is not
//!
//! * **Read-only, no promise.** `crt.sh` is a third party with no SLA. A query
//!   that fails is a state, not an alarm: the last report stays, the page says
//!   how old it is, and the next round tries again.
//! * **Cached.** One round per day ([`INTERVAL_SECS`]) writes
//!   `<root>/ct.json`; the page reads that file and never waits for the network.
//! * **Substring search, filtered here.** `crt.sh` matches `q=` as a substring,
//!   so `example.com` also returns `notexample.com`. Every entry is filtered
//!   against the queried name ([`covers`]) before it counts.
//! * **"Foreign" is a hint, not a verdict.** An entry names a host the panel
//!   does not serve with its own pair — a wildcard someone else holds, a
//!   leftover from a previous host, a subdomain a colleague ordered. The page
//!   names the hosts and says so; it does not block anything.
//!
//! ## What leaves the host
//!
//! One GET per domain per day, to `crt.sh`, carrying nothing but the domain
//! name — the same string that is already in the public CT logs. `ct_monitor =
//! false` in `panel.toml` turns every query off.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};

use crate::acme::block_on;
use crate::error::{Result, SystemError};

/// File name of the cached report below `<root>`.
pub const STATE_FILE: &str = "ct.json";

/// How often a round is due. CT logs are append-only and a wrong delegation is
/// rare; a day is early enough and keeps the third party's load low.
pub const INTERVAL_SECS: i64 = 24 * 60 * 60;

/// Age at which the last report stops counting as evidence — two days leave one
/// day of slack for a host that was off during the scheduled round.
pub const STALE_SECS: i64 = 2 * 24 * 60 * 60;

/// Longest a single query may take. `crt.sh` is slow under load and sometimes
/// answers after twenty seconds; the round runs in the background, so waiting
/// costs nobody's page.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Entries kept per domain, newest `notAfter` first. A popular name has
/// thousands; the page shows a count and a few hosts, not a log.
pub const MAX_ENTRIES: usize = 200;

/// Domains one round asks about. Two per site is the normal case (apex, `www`);
/// the cap keeps a host with hundreds of sites from hammering the mirror.
pub const MAX_DOMAINS: usize = 20;

/// Hosts per domain the report names as foreign.
pub const MAX_FOREIGN: usize = 5;

/// Issuers per domain the report lists.
pub const MAX_ISSUERS: usize = 3;

/// Base URL of the mirror.
pub const CRTSH: &str = "https://crt.sh";

/// One certificate as `crt.sh` reports it, reduced to what the page needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// `crt.sh` row id; the same certificate appears once per log, so the id is
    /// also the dedupe key.
    pub id: i64,
    /// Issuer in `crt.sh` notation (`C=US, O=Let's Encrypt, CN=R3`).
    pub issuer: String,
    /// `notBefore` exactly as the mirror sends it (ISO 8601, UTC).
    pub not_before: String,
    pub not_after: String,
    /// `commonName` and every `name_value` entry, lowercased and sorted.
    pub names: Vec<String>,
}

/// Reads the entries the mirror has for one name.
///
/// Behind a trait so the tests never touch the network: they hand in an answer
/// per domain and check what the round made of it.
pub trait CtSource: Send + Sync {
    fn query(&self, domain: &str) -> Result<Vec<Entry>>;
}

/// Verdict of one domain in the report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    /// Entries exist and every host they name is one the panel serves.
    #[default]
    Ok,
    /// At least one entry names a host the panel's own pair does not cover.
    Foreign,
    /// The query failed; the reason is in [`DomainCheck::detail`].
    Error,
}

impl CheckState {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckState::Ok => "ok",
            CheckState::Foreign => "foreign",
            CheckState::Error => "error",
        }
    }
}

/// What one round found for one domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCheck {
    /// The name that was queried (already normalized, no `*.` and no `www.`).
    pub domain: String,
    /// Slugs whose certificate covers this domain, for the page.
    pub slugs: Vec<String>,
    pub state: CheckState,
    /// Certificates the mirror lists for this name, after the substring filter.
    pub entries: usize,
    /// Distinct issuers, newest entry first.
    pub issuers: Vec<String>,
    /// `notAfter` of the newest entry, as the mirror sends it.
    pub newest: Option<String>,
    /// Hosts named by a CT entry that the panel's own pair does not cover.
    pub foreign: Vec<String>,
    /// One sentence: what was found, or why the query failed.
    pub detail: String,
}

/// Result of one round, as stored in `<root>/ct.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    /// Unix seconds of the round.
    pub at: i64,
    /// Domains asked about, alphabetically.
    pub domains: Vec<DomainCheck>,
    /// Set when *no* domain could be queried (no network, mirror down). The
    /// page then says "not checked" instead of showing an empty result.
    pub error: Option<String>,
}

impl Report {
    /// True when the round is older than [`STALE_SECS`] at `now`.
    pub fn stale(&self, now: i64) -> bool {
        now.saturating_sub(self.at) > STALE_SECS
    }

    /// Number of domains with a host the panel does not serve.
    pub fn foreign(&self) -> usize {
        self.domains
            .iter()
            .filter(|check| check.state == CheckState::Foreign)
            .count()
    }
}

/// The SANs of one site's current certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub slug: String,
    /// Names from the certificate (`CertFacts::names`); empty when unreadable.
    pub names: Vec<String>,
}

/// `<root>/ct.json`.
pub fn state_path(root: &Path) -> PathBuf {
    root.join(STATE_FILE)
}

/// The last round, `None` when the monitor never ran.
///
/// A broken or half-written file counts as "never ran": the page shows the
/// schedule instead of an error nobody can act on.
pub fn read_state(root: &Path) -> Option<Report> {
    let raw = std::fs::read(state_path(root)).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Write the report atomically: `…tmp` + `rename`, mode `0600`.
///
/// It names the sites and the hosts the mirror knows, which is the same
/// material `/certificates` shows — root only, next to `backup-probe.json`.
pub fn write_state(root: &Path, report: &Report) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let path = state_path(root);
    let tmp = path.with_extension("json.tmp");
    let raw = serde_json::to_vec_pretty(report)
        .map_err(|err| SystemError::Other(format!("cannot encode the CT report: {err}")))?;
    std::fs::write(&tmp, &raw).map_err(|err| SystemError::io(&tmp, err))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .map_err(|err| SystemError::io(&tmp, err))?;
    std::fs::rename(&tmp, &path).map_err(|err| SystemError::io(&path, err))
}

/// Whether a round is due: never ran, or the last one is a day old.
pub fn due(root: &Path, now: i64) -> bool {
    match read_state(root) {
        Some(report) => now.saturating_sub(report.at) >= INTERVAL_SECS,
        None => true,
    }
}

/// Turn the mirror's JSON answer into entries, newest `notAfter` first.
///
/// `crt.sh` sends one object per log row with far more fields than the page
/// needs; unknown ones are ignored, a row without an `id` is skipped. A body
/// that is not an array is an error — that is what the mirror answers when it is
/// overloaded, and pretending "no entries" would look like a clean domain.
pub fn parse_entries(raw: &str) -> Result<Vec<Entry>> {
    let value: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
        SystemError::Other(format!(
            "crt.sh antwortete mit etwas, das kein JSON ist: {err}"
        ))
    })?;
    let list = value.as_array().ok_or_else(|| {
        // `{"detail":"..."}` is the mirror's way of saying "rate limited".
        SystemError::Other(
            match value.get("detail").and_then(|detail| detail.as_str()) {
                Some(detail) => format!("crt.sh lehnte die Abfrage ab: {detail}"),
                None => "crt.sh antwortete mit einem Objekt statt einer Liste".to_string(),
            },
        )
    })?;

    let mut by_id: BTreeMap<i64, Entry> = BTreeMap::new();
    for item in list {
        let Some(object) = item.as_object() else {
            continue;
        };
        let text = |key: &str| {
            object
                .get(key)
                .and_then(|value| value.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let id = object
            .get("id")
            .and_then(|value| value.as_i64())
            .unwrap_or_default();
        if id == 0 {
            continue;
        }
        let mut names = BTreeSet::new();
        for field in ["common_name", "name_value"] {
            for line in text(field).split('\n') {
                let name = normalize_name(line);
                if !name.is_empty() {
                    names.insert(name);
                }
            }
        }
        by_id.entry(id).or_insert_with(|| Entry {
            id,
            issuer: text("issuer_name"),
            not_before: text("not_before"),
            not_after: text("not_after"),
            names: names.into_iter().collect(),
        });
    }

    let mut entries: Vec<Entry> = by_id.into_values().collect();
    // ISO 8601 in UTC sorts correctly as a string; the newest certificate is
    // the one the page names, not the one with the highest row id.
    entries.sort_by(|a, b| b.not_after.cmp(&a.not_after));
    entries.truncate(MAX_ENTRIES);
    Ok(entries)
}

/// Lowercase, trimmed, without a trailing root dot.
fn normalize_name(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .trim()
        .to_string()
}

/// The name to query for a SAN: no `*.`, no `www.`.
///
/// `crt.sh` matches `q=` as a substring, so asking for the apex also returns
/// `www.example.com`; one query per site is enough. `None` for anything that is
/// not a plain host name (an IP, an empty SAN).
pub fn query_name(raw: &str) -> Option<String> {
    let name = normalize_name(raw);
    let name = name.strip_prefix("*.").unwrap_or(&name).to_string();
    let name = name.strip_prefix("www.").unwrap_or(&name).to_string();
    if is_host(&name) {
        Some(name)
    } else {
        None
    }
}

/// Whether `raw` is a host name this module is willing to put in a URL.
///
/// Deliberately strict: lowercase letters, digits, `-` and `.`, at least one
/// dot, no empty label. That is also what keeps `&output=html` and friends out
/// of the query string without an encoder.
pub fn is_host(raw: &str) -> bool {
    if raw.len() < 4 || raw.len() > 253 || !raw.contains('.') {
        return false;
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return false;
    }
    // An address has no place in a CT query: `crt.sh` logs names, not hosts.
    if raw.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    raw.chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '.')
}

/// Whether `name` is `domain` itself or a subdomain of it.
///
/// The mirror's `q=` is a substring match, so `example.com` also returns
/// `notexample.com`; this is the filter that makes the count honest.
pub fn covers(name: &str, domain: &str) -> bool {
    name == domain
        || name
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Whether the panel's own certificate (its SANs) serves `name`.
///
/// A wildcard covers exactly one label below it — the same rule the browser
/// applies — so a certificate for `*.example.com` says nothing about
/// `example.com` itself.
fn serves(name: &str, owned: &BTreeSet<String>) -> bool {
    if name.starts_with("*.") {
        // A wildcard entry in CT is never covered by a non-wildcard own name.
        return owned.contains(name);
    }
    if owned.contains(name) {
        return true;
    }
    match name.split_once('.') {
        Some((_, parent)) => owned.contains(&format!("*.{parent}")),
        None => false,
    }
}

/// Ask the mirror about every domain the given certificates serve.
///
/// `targets` are the SANs the daemon read from `<ssl>/*/fullchain.pem`; the
/// panel's own names are what "foreign" is measured against. Domains are
/// deduplicated (two sites behind one certificate ask once) and capped at
/// [`MAX_DOMAINS`] — a host with hundreds of sites would otherwise send
/// hundreds of queries to a volunteer service.
///
/// Never fails: a query that does not work becomes a [`CheckState::Error`] for
/// that domain, and when *nothing* could be queried the report carries the
/// reason in [`Report::error`]. The caller stores the report either way.
pub fn round(source: &dyn CtSource, targets: &[Target], now: i64) -> Report {
    // domain -> (every name the panel's own pairs carry, slugs serving it)
    let mut wanted: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for target in targets {
        let own: BTreeSet<String> = target
            .names
            .iter()
            .map(|raw| normalize_name(raw))
            .filter(|name| !name.is_empty())
            .collect();
        if own.is_empty() {
            continue;
        }
        let domains: BTreeSet<String> = own.iter().filter_map(|name| query_name(name)).collect();
        for domain in domains {
            let entry = wanted.entry(domain).or_default();
            entry.0.extend(own.iter().cloned());
            entry.1.insert(target.slug.clone());
        }
    }

    let mut report = Report {
        at: now,
        domains: Vec::new(),
        error: None,
    };
    let mut failures = Vec::new();
    let mut answered = 0;

    for (domain, (own, slugs)) in wanted.into_iter().take(MAX_DOMAINS) {
        let mut check = DomainCheck {
            domain: domain.clone(),
            slugs: slugs.into_iter().collect(),
            ..DomainCheck::default()
        };
        match source.query(&domain) {
            Ok(entries) => {
                answered += 1;
                let entries: Vec<Entry> = entries
                    .into_iter()
                    .filter(|entry| entry.names.iter().any(|name| covers(name, &domain)))
                    .collect();
                check.entries = entries.len();
                check.newest = entries
                    .first()
                    .map(|entry| entry.not_after.clone())
                    .filter(|stamp| !stamp.is_empty());

                let mut issuers = BTreeSet::new();
                for entry in &entries {
                    if !entry.issuer.is_empty() {
                        issuers.insert(entry.issuer.clone());
                    }
                    if issuers.len() == MAX_ISSUERS {
                        break;
                    }
                }
                check.issuers = issuers.into_iter().collect();

                for entry in &entries {
                    for name in &entry.names {
                        if serves(name, &own) || !covers(name, &domain) {
                            continue;
                        }
                        if check.foreign.len() == MAX_FOREIGN {
                            break;
                        }
                        if !check.foreign.contains(name) {
                            check.foreign.push(name.clone());
                        }
                    }
                    if check.foreign.len() == MAX_FOREIGN {
                        break;
                    }
                }

                check.state = if check.foreign.is_empty() {
                    CheckState::Ok
                } else {
                    CheckState::Foreign
                };
                check.detail = if entries.is_empty() {
                    format!("Kein Certificate-Transparency-Eintrag für `{domain}`.")
                } else if check.foreign.is_empty() {
                    format!(
                        "{} Einträge, keiner nennt einen fremden Namen.",
                        entries.len()
                    )
                } else {
                    format!(
                        "{} Einträge, davon nennen einige Namen, die das Panel nicht bedient.",
                        entries.len()
                    )
                };
            }
            Err(err) => {
                let text = err.to_string();
                failures.push(text.clone());
                check.state = CheckState::Error;
                check.detail = format!("Abfrage fehlgeschlagen: {text}");
            }
        }
        report.domains.push(check);
    }

    if answered == 0 && !report.domains.is_empty() {
        report.error = failures.into_iter().next();
    }
    report
}

/// The real mirror: HTTPS through `hyper` + `rustls`, roots from the host.
///
/// The same stack the DNS provider uses ([`crate::dns`]), so this adds no
/// dependency: `ring` as the crypto backend and the system trust store.
pub struct CrtshApi {
    base: String,
    client: Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl CrtshApi {
    pub fn new() -> Result<Self> {
        Self::with_base(CRTSH)
    }

    /// `base` without a trailing slash; a test can point this at a local
    /// listener, the daemon always passes [`CRTSH`].
    pub fn with_base(base: impl Into<String>) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err(SystemError::Other(
                "keine System-Wurzelzertifikate gefunden — ohne sie ist keine \
                 HTTPS-Verbindung zu crt.sh möglich"
                    .into(),
            ));
        }
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        Ok(Self {
            base: base.into().trim_end_matches('/').to_string(),
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }
}

impl CtSource for CrtshApi {
    fn query(&self, domain: &str) -> Result<Vec<Entry>> {
        if !is_host(domain) {
            return Err(SystemError::Invalid(format!(
                "`{domain}` ist kein Name, den dieses Modul abfragen darf"
            )));
        }

        let url = format!("{}/?q={domain}&output=json", self.base);
        let request = Request::builder()
            .method("GET")
            .uri(&url)
            .header("accept", "application/json")
            // A volunteer service deserves a name it can block, not a curl.
            .header(
                "user-agent",
                concat!("kodimans-panel/", env!("CARGO_PKG_VERSION")),
            )
            .body(Full::new(Bytes::new()))
            .map_err(|err| SystemError::Other(format!("ungültige Anfrage an {url}: {err}")))?;

        let (status, body) = block_on(async {
            let answer = tokio::time::timeout(QUERY_TIMEOUT, self.client.request(request))
                .await
                .map_err(|_| {
                    SystemError::Other(format!(
                        "keine Antwort von crt.sh binnen {}s",
                        QUERY_TIMEOUT.as_secs()
                    ))
                })?
                .map_err(|err| SystemError::Other(format!("crt.sh: {err}")))?;
            let status = answer.status().as_u16();
            let bytes = answer.into_body().collect().await.map_err(|err| {
                SystemError::Other(format!("crt.sh: Antwort nicht lesbar: {err}"))
            })?;
            Ok::<_, SystemError>((
                status,
                String::from_utf8_lossy(&bytes.to_bytes()).into_owned(),
            ))
        })?;

        match status {
            200 => parse_entries(&body),
            // The mirror answers 404 for "nothing logged under this name".
            404 => Ok(Vec::new()),
            other => Err(SystemError::Other(format!(
                "crt.sh antwortete mit Status {other}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A mirror that answers from a table — and records what was asked.
    struct Fixed {
        answers: BTreeMap<String, Vec<Entry>>,
        fail: Option<String>,
        asked: Mutex<Vec<String>>,
    }

    impl Fixed {
        fn new(answers: BTreeMap<String, Vec<Entry>>) -> Self {
            Self {
                answers,
                fail: None,
                asked: Mutex::new(Vec::new()),
            }
        }

        fn offline(reason: &str) -> Self {
            Self {
                answers: BTreeMap::new(),
                fail: Some(reason.to_string()),
                asked: Mutex::new(Vec::new()),
            }
        }
    }

    impl CtSource for Fixed {
        fn query(&self, domain: &str) -> Result<Vec<Entry>> {
            self.asked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(domain.to_string());
            if let Some(reason) = &self.fail {
                return Err(SystemError::Other(reason.clone()));
            }
            Ok(self.answers.get(domain).cloned().unwrap_or_default())
        }
    }

    fn entry(id: i64, issuer: &str, not_after: &str, names: &[&str]) -> Entry {
        Entry {
            id,
            issuer: issuer.to_string(),
            not_before: "2026-01-01T00:00:00".to_string(),
            not_after: not_after.to_string(),
            names: names.iter().map(|name| name.to_string()).collect(),
        }
    }

    fn target(slug: &str, names: &[&str]) -> Target {
        Target {
            slug: slug.to_string(),
            names: names.iter().map(|name| name.to_string()).collect(),
        }
    }

    #[test]
    fn the_mirrors_json_becomes_entries_with_the_newest_first() {
        let raw = r#"[
            {"id": 7, "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
             "not_before": "2026-02-01T00:00:00", "not_after": "2026-05-01T00:00:00",
             "common_name": "example.com", "name_value": "example.com\nWWW.example.com."},
            {"id": 9, "issuer_name": "C=US, O=Other, CN=X",
             "not_before": "2026-03-01T00:00:00", "not_after": "2026-06-01T00:00:00",
             "common_name": "example.com", "name_value": "example.com"},
            {"issuer_name": "no id, ignored"},
            {"id": 7, "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
             "not_before": "2026-02-01T00:00:00", "not_after": "2026-05-01T00:00:00",
             "common_name": "example.com", "name_value": "example.com"}
        ]"#;

        let entries = parse_entries(raw).expect("array");
        // The duplicate row id is folded into one entry.
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[0].id, 9, "newest notAfter first");
        assert_eq!(entries[1].id, 7);
        assert_eq!(
            entries[1].names,
            vec!["example.com".to_string(), "www.example.com".to_string()],
            "names are lowercased, the root dot is dropped and sorted"
        );
        assert_eq!(entries[0].issuer, "C=US, O=Other, CN=X");
    }

    #[test]
    fn a_body_that_is_not_a_list_is_an_error_not_an_empty_answer() {
        // The mirror says this when it is overloaded: pretending "nothing
        // logged" would make a domain look clean.
        let err = parse_entries(r#"{"detail":"too many requests"}"#).unwrap_err();
        assert!(err.to_string().contains("too many requests"), "{err}");
        assert!(parse_entries("<html>").is_err());
        assert_eq!(parse_entries("[]").unwrap(), Vec::new());
    }

    #[test]
    fn only_the_queried_name_and_its_subdomains_count() {
        // `q=` is a substring match in the mirror — the filter is what keeps
        // `notexample.com` out of the count.
        assert!(covers("example.com", "example.com"));
        assert!(covers("www.example.com", "example.com"));
        assert!(covers("*.example.com", "example.com"));
        assert!(!covers("notexample.com", "example.com"));
        assert!(!covers("example.company", "example.com"));
        assert!(!covers("example.com", "www.example.com"));
    }

    #[test]
    fn a_name_is_queried_without_wildcard_and_without_www() {
        assert_eq!(query_name("Example.COM.").as_deref(), Some("example.com"));
        assert_eq!(query_name("*.example.com").as_deref(), Some("example.com"));
        assert_eq!(
            query_name("www.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(query_name("192.0.2.10"), None);
        assert_eq!(query_name(""), None);
        assert_eq!(query_name("localhost"), None);
    }

    #[test]
    fn a_substring_hit_is_not_a_ct_entry_for_the_domain() {
        let mut answers = BTreeMap::new();
        answers.insert(
            "example.com".to_string(),
            vec![
                entry(1, "CA", "2026-05-01T00:00:00", &["notexample.com"]),
                entry(
                    2,
                    "CA",
                    "2026-06-01T00:00:00",
                    &["example.com", "www.example.com"],
                ),
            ],
        );

        let source = Fixed::new(answers);
        let report = round(
            &source,
            &[target("shop", &["example.com", "www.example.com"])],
            100,
        );

        assert_eq!(report.domains.len(), 1);
        let check = &report.domains[0];
        assert_eq!(check.domain, "example.com");
        assert_eq!(check.entries, 1, "the foreign-domain hit is filtered out");
        assert_eq!(check.slugs, vec!["shop".to_string()]);
        assert_eq!(check.state, CheckState::Ok);
        assert!(check.foreign.is_empty());
        assert_eq!(check.newest.as_deref(), Some("2026-06-01T00:00:00"));
        assert_eq!(check.issuers, vec!["CA".to_string()]);
        assert!(report.error.is_none());
    }

    #[test]
    fn a_host_the_panels_own_pair_does_not_serve_is_named() {
        let mut answers = BTreeMap::new();
        answers.insert(
            "example.com".to_string(),
            vec![entry(
                3,
                "CA",
                "2026-07-01T00:00:00",
                &["example.com", "mail.example.com"],
            )],
        );

        let source = Fixed::new(answers);
        let report = round(&source, &[target("shop", &["example.com"])], 100);

        let check = &report.domains[0];
        assert_eq!(check.state, CheckState::Foreign);
        assert_eq!(check.foreign, vec!["mail.example.com".to_string()]);
        assert_eq!(report.foreign(), 1);
        assert!(check.detail.contains("nicht bedient"), "{}", check.detail);
    }

    #[test]
    fn the_panels_own_wildcard_covers_a_subdomain_but_not_the_apex() {
        // A wildcard someone else holds for the panel's own domain is exactly
        // what the monitor exists for: the panel's pair is the apex only.
        let mut answers = BTreeMap::new();
        answers.insert(
            "example.com".to_string(),
            vec![entry(4, "CA", "2026-07-01T00:00:00", &["*.example.com"])],
        );
        let source = Fixed::new(answers);
        let report = round(&source, &[target("shop", &["example.com"])], 100);
        assert_eq!(report.domains[0].state, CheckState::Foreign);
        assert_eq!(
            report.domains[0].foreign,
            vec!["*.example.com".to_string()],
            "a wildcard is never covered by a non-wildcard own name"
        );

        // With the wildcard as the panel's own pair, its hosts are its own.
        let mut answers = BTreeMap::new();
        answers.insert(
            "example.com".to_string(),
            vec![entry(5, "CA", "2026-07-01T00:00:00", &["shop.example.com"])],
        );
        let source = Fixed::new(answers);
        let report = round(&source, &[target("shop", &["*.example.com"])], 100);
        assert_eq!(report.domains[0].state, CheckState::Ok);
        assert!(report.domains[0].foreign.is_empty());
    }

    #[test]
    fn two_sites_behind_one_domain_ask_the_mirror_once() {
        let source = Fixed::new(BTreeMap::new());
        let report = round(
            &source,
            &[
                target("shop", &["example.com", "www.example.com"]),
                target("blog", &["example.com"]),
            ],
            100,
        );

        assert_eq!(report.domains.len(), 1);
        assert_eq!(
            report.domains[0].slugs,
            vec!["blog".to_string(), "shop".to_string()]
        );
        assert_eq!(
            *source.asked.lock().expect("lock"),
            vec!["example.com".to_string()]
        );
    }

    #[test]
    fn an_offline_round_keeps_the_reason_instead_of_an_empty_result() {
        let source = Fixed::offline("keine Antwort von crt.sh binnen 30s");
        let report = round(&source, &[target("shop", &["example.com"])], 100);

        assert_eq!(report.domains[0].state, CheckState::Error);
        assert!(
            report.domains[0].detail.contains("binnen 30s"),
            "{}",
            report.domains[0].detail
        );
        assert_eq!(
            report.error.as_deref(),
            Some("keine Antwort von crt.sh binnen 30s")
        );
        assert_eq!(report.foreign(), 0);
    }

    #[test]
    fn one_failing_domain_does_not_hide_the_others() {
        /// Answers for `example.com`, fails for everything else.
        struct Half(Fixed);

        impl CtSource for Half {
            fn query(&self, domain: &str) -> Result<Vec<Entry>> {
                if domain == "example.com" {
                    self.0.query(domain)
                } else {
                    Err(SystemError::Other("rate limited".to_string()))
                }
            }
        }

        let mut answers = BTreeMap::new();
        answers.insert(
            "example.com".to_string(),
            vec![entry(7, "CA", "2026-07-01T00:00:00", &["example.com"])],
        );
        let report = round(
            &Half(Fixed::new(answers)),
            &[
                target("shop", &["example.com"]),
                target("blog", &["example.org"]),
            ],
            100,
        );

        assert_eq!(report.domains.len(), 2);
        assert_eq!(report.domains[0].state, CheckState::Ok);
        assert_eq!(report.domains[1].state, CheckState::Error);
        assert!(
            report.error.is_none(),
            "one success means the mirror was reachable"
        );
    }

    #[test]
    fn a_domain_without_entries_is_a_state_not_a_failure() {
        let source = Fixed::new(BTreeMap::new());
        let report = round(&source, &[target("shop", &["example.com"])], 100);

        let check = &report.domains[0];
        assert_eq!(check.state, CheckState::Ok);
        assert_eq!(check.entries, 0);
        assert!(check.foreign.is_empty());
        assert!(check.detail.contains("Kein"), "{}", check.detail);
    }

    #[test]
    fn the_report_is_written_atomically_and_read_back() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        assert!(read_state(dir.path()).is_none());
        assert!(due(dir.path(), 1_000), "never ran means due");

        let report = Report {
            at: 1_000,
            domains: vec![DomainCheck {
                domain: "example.com".to_string(),
                state: CheckState::Foreign,
                foreign: vec!["mail.example.com".to_string()],
                ..DomainCheck::default()
            }],
            error: None,
        };
        write_state(dir.path(), &report).expect("write");
        assert_eq!(read_state(dir.path()), Some(report));

        let path = state_path(dir.path());
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(!path.with_extension("json.tmp").exists());

        assert!(!due(dir.path(), 1_000 + INTERVAL_SECS - 1));
        assert!(due(dir.path(), 1_000 + INTERVAL_SECS));

        let stored = read_state(dir.path()).expect("stored");
        assert!(!stored.stale(1_000 + STALE_SECS));
        assert!(stored.stale(1_000 + STALE_SECS + 1));
    }
}
