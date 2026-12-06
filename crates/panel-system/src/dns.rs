//! Publishing the dns-01 challenge record through a provider API.
//!
//! Without a provider the panel shows the `_acme-challenge` TXT records and a
//! human pastes them into the zone ([`crate::acme::AcmeIssuer::start_dns_order`]).
//! That works, but every issuance *and* every renewal needs a person — a
//! wildcard certificate therefore never renews itself.
//!
//! With `[dns]` in `panel.toml` the panel publishes the record itself:
//!
//! 1. the order is created and the records are computed (ACME side),
//! 2. [`DnsProvider::present`] creates each TXT record,
//! 3. the CA validates, the pair is stored,
//! 4. [`DnsProvider::cleanup`] removes the records again — also when step 3
//!    failed, so a failed run does not leave values behind that block the next
//!    attempt.
//!
//! ## What the token may do
//!
//! A Cloudflare API token with `Zone:Read` (to find the zone) and `DNS:Edit`
//! (to create and delete the record), limited to the zones in use. The token
//! lives in `panel.toml` — the same file that holds the ACME account and that
//! the hardening check insists is `0600`.
//!
//! ## Zone lookup
//!
//! `_acme-challenge.www.example.com` may belong to the zone `www.example.com`
//! or to `example.com`. Unless `zone` is configured, the candidates are tried
//! from the most specific one down; Cloudflare answers with an empty list for
//! a name it does not host, so the first hit wins. For a delegated
//! `_acme-challenge` sub-zone the answer would be the parent zone and the
//! record would land in the wrong place — set `zone` explicitly in that case.
//!
//! ## Testing
//!
//! Everything except the HTTPS round-trip is covered: the zone candidates, the
//! request paths and bodies, the `success` handling of the API envelope, and
//! that a failed validation still runs the cleanup. A real run needs a token
//! and a zone; it is not part of the unit tests.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{json, Value};

use crate::acme::{block_on, DnsRecord};
use crate::certs::CertError;

/// Longest an API call may take. The panel answers a web request while the
/// record is published, so a hanging API must not hold the form forever.
const API_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Base URL of the Cloudflare API v4.
pub const CLOUDFLARE_API: &str = "https://api.cloudflare.com";

/// Which provider `panel.toml` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    Cloudflare,
}

impl ProviderKind {
    /// Name as written in `panel.toml` and in `acme.json`.
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderKind::Cloudflare => "cloudflare",
        }
    }

    /// Parses the value of the `provider` key.
    pub fn parse(raw: &str) -> Result<Self, CertError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cloudflare" => Ok(ProviderKind::Cloudflare),
            other => Err(CertError::Other(format!(
                "unbekannter DNS-Anbieter `{other}` — unterstützt wird nur `cloudflare`"
            ))),
        }
    }
}

/// The `[dns]` section of `panel.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    /// API token; `Zone:Read` and `DNS:Edit` for the zones in use.
    pub token: String,
    /// Zone holding the records. `None` looks it up from the record name.
    pub zone: Option<String>,
}

impl ProviderConfig {
    pub fn new(kind: ProviderKind, token: impl Into<String>, zone: Option<String>) -> Self {
        Self {
            kind,
            token: token.into(),
            zone,
        }
    }
}

/// Publishes and removes the `_acme-challenge` TXT record.
///
/// Synchronous on purpose: the ACME issuer is called from the daemon's request
/// handler, which is not async, and one record is one or two HTTPS calls.
pub trait DnsProvider: Send + Sync {
    /// Creates the record. Called once per record, before the CA validates.
    fn present(&self, record: &DnsRecord) -> Result<(), CertError>;
    /// Removes the record again. Called after validation, and after a failed
    /// validation — a leftover value makes the next order fail with a message
    /// the CA does not explain.
    fn cleanup(&self, record: &DnsRecord) -> Result<(), CertError>;
    /// Name for `acme.json`, so a later renewal knows who published it.
    fn kind(&self) -> &'static str;
}

/// One JSON call against the provider API — `(status, body)`.
///
/// Behind a trait so the tests run without a network: they hand in an answer
/// per `(method, path)` and check what was sent.
pub trait ApiClient: Send + Sync {
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), CertError>;
}

/// The real API: HTTPS through `hyper` + `rustls`, roots from the host.
pub struct HttpApi {
    base: String,
    token: String,
    client: Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl HttpApi {
    pub fn new(base: impl Into<String>, token: impl Into<String>) -> Result<Self, CertError> {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err(CertError::Other(
                "keine System-Wurzelzertifikate gefunden — ohne sie ist keine \
                 HTTPS-Verbindung zur DNS-API möglich"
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
            token: token.into(),
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }
}

impl ApiClient for HttpApi {
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), CertError> {
        let url = format!("{}{}", self.base, path);
        let request = Request::builder()
            .method(method)
            .uri(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .body(Full::new(Bytes::from(body.unwrap_or_default().to_string())))
            .map_err(|err| CertError::Other(format!("ungültige Anfrage an {url}: {err}")))?;

        block_on(async {
            let answer = tokio::time::timeout(API_TIMEOUT, self.client.request(request))
                .await
                .map_err(|_| {
                    CertError::Other(format!(
                        "keine Antwort von {url} binnen {}s",
                        API_TIMEOUT.as_secs()
                    ))
                })?
                .map_err(|err| CertError::Other(format!("{url}: {err}")))?;
            let status = answer.status().as_u16();
            let bytes = answer
                .into_body()
                .collect()
                .await
                .map_err(|err| CertError::Other(format!("{url}: Antwort nicht lesbar: {err}")))?
                .to_bytes();
            Ok((status, String::from_utf8_lossy(&bytes).to_string()))
        })
    }
}

/// Cloudflare API v4: `POST`/`DELETE` on `/client/v4/zones/<id>/dns_records`.
pub struct Cloudflare {
    zone: Option<String>,
    api: Box<dyn ApiClient>,
}

impl Cloudflare {
    /// Provider from `panel.toml`; talks to the real API.
    pub fn new(config: &ProviderConfig) -> Result<Self, CertError> {
        Ok(Self::with_api(
            config.zone.clone(),
            Box::new(HttpApi::new(CLOUDFLARE_API, &config.token)?),
        ))
    }

    /// Same provider against any [`ApiClient`] — the seam the tests use.
    pub fn with_api(zone: Option<String>, api: Box<dyn ApiClient>) -> Self {
        Self { zone, api }
    }

    /// Zone id for the record name; a configured `zone` wins.
    fn zone_id(&self, name: &str) -> Result<String, CertError> {
        let candidates = match &self.zone {
            Some(zone) => vec![zone.clone()],
            None => zone_candidates(name),
        };
        for candidate in &candidates {
            let path = format!("/client/v4/zones?name={}", encode(candidate));
            let (status, body) = self.api.call("GET", &path, None)?;
            let answer = envelope(status, &body, &path)?;
            let id = answer["result"]
                .as_array()
                .and_then(|list| list.iter().find_map(|zone| zone["id"].as_str()));
            if let Some(id) = id {
                return Ok(id.to_string());
            }
        }
        Err(CertError::Other(format!(
            "keine Zone für `{name}` gefunden (versucht: {}). Steht die Zone unter \
             einem anderen Namen, trage sie in `panel.toml` unter `[dns]` als \
             `zone` ein.",
            candidates.join(", ")
        )))
    }
}

impl DnsProvider for Cloudflare {
    fn present(&self, record: &DnsRecord) -> Result<(), CertError> {
        let zone = self.zone_id(&record.name)?;
        let body = json!({
            "type": "TXT",
            "name": record.name,
            "content": record.value,
            "ttl": 120,
        })
        .to_string();
        let path = format!("/client/v4/zones/{zone}/dns_records");
        let (status, answer) = self.api.call("POST", &path, Some(&body))?;
        envelope(status, &answer, &path)?;
        tracing::info!(
            record = %record.name,
            zone = %zone,
            "TXT-Record für die dns-01-Challenge veröffentlicht"
        );
        Ok(())
    }

    fn cleanup(&self, record: &DnsRecord) -> Result<(), CertError> {
        let zone = self.zone_id(&record.name)?;
        let list_path = format!(
            "/client/v4/zones/{zone}/dns_records?type=TXT&name={}&content={}",
            encode(&record.name),
            encode(&record.value)
        );
        let (status, body) = self.api.call("GET", &list_path, None)?;
        let answer = envelope(status, &body, &list_path)?;
        let ids: Vec<String> = answer["result"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|entry| entry["id"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        if ids.is_empty() {
            tracing::debug!(record = %record.name, "der Challenge-Record war schon weg");
            return Ok(());
        }
        for id in &ids {
            let path = format!("/client/v4/zones/{zone}/dns_records/{id}");
            let (status, body) = self.api.call("DELETE", &path, None)?;
            envelope(status, &body, &path)?;
        }
        tracing::info!(
            record = %record.name,
            removed = ids.len(),
            "TXT-Record der dns-01-Challenge wieder entfernt"
        );
        Ok(())
    }

    fn kind(&self) -> &'static str {
        ProviderKind::Cloudflare.as_str()
    }
}

/// Provider from `panel.toml`, or `None` when the section is missing.
pub fn from_config(
    config: Option<&ProviderConfig>,
) -> Result<Option<Box<dyn DnsProvider>>, CertError> {
    let Some(config) = config else {
        return Ok(None);
    };
    let provider: Box<dyn DnsProvider> = match config.kind {
        ProviderKind::Cloudflare => Box::new(Cloudflare::new(config)?),
    };
    Ok(Some(provider))
}

/// Reads the Cloudflare envelope `{"success":…,"result":…}`.
fn envelope(status: u16, body: &str, path: &str) -> Result<Value, CertError> {
    if status == 401 || status == 403 {
        return Err(CertError::Other(format!(
            "die DNS-API hat den Token abgelehnt (Status {status}) — nötig sind \
             `Zone:Read` und `DNS:Edit` für diese Zone"
        )));
    }
    let value: Value = serde_json::from_str(body).map_err(|err| {
        CertError::Other(format!(
            "die DNS-API antwortete auf {path} mit Status {status}, aber nicht als \
             JSON: {err}"
        ))
    })?;
    if value["success"].as_bool() != Some(true) {
        let messages: Vec<String> = value["errors"]
            .as_array()
            .map(|list| {
                list.iter()
                    .map(|err| err["message"].as_str().unwrap_or("?").to_string())
                    .collect()
            })
            .unwrap_or_default();
        let reason = if messages.is_empty() {
            value.to_string()
        } else {
            messages.join("; ")
        };
        return Err(CertError::Other(format!(
            "die DNS-API hat {path} abgelehnt (Status {status}): {reason}"
        )));
    }
    Ok(value)
}

/// Zone candidates for a record name, most specific first.
///
/// `_acme-challenge.www.example.com` → `www.example.com`, `example.com`.
/// Four candidates cover real zones; the bare TLD is never a zone of ours.
fn zone_candidates(name: &str) -> Vec<String> {
    let mut host = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = host.strip_prefix("_acme-challenge.") {
        host = rest.to_string();
    }
    if let Some(rest) = host.strip_prefix("*.") {
        host = rest.to_string();
    }
    let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
    let mut candidates = Vec::new();
    for start in 0..labels.len().saturating_sub(1).min(3) {
        candidates.push(labels[start..].join("."));
    }
    candidates
}

/// Percent-encodes a query value (`name`, `content`).
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Canned answer per `(method, path)`; records what was sent.
    struct FakeApi {
        replies: Vec<(String, String, u16, String)>,
        calls: Calls,
    }

    /// `(method, path, body)` je Aufruf.
    type Calls = Arc<Mutex<Vec<(String, String, Option<String>)>>>;

    impl FakeApi {
        fn new(replies: &[(&str, &str, u16, &str)]) -> (Self, Calls) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let api = Self {
                replies: replies
                    .iter()
                    .map(|(method, path, status, body)| {
                        (
                            method.to_string(),
                            path.to_string(),
                            *status,
                            body.to_string(),
                        )
                    })
                    .collect(),
                calls: Arc::clone(&calls),
            };
            (api, calls)
        }
    }

    impl ApiClient for FakeApi {
        fn call(
            &self,
            method: &str,
            path: &str,
            body: Option<&str>,
        ) -> Result<(u16, String), CertError> {
            self.calls.lock().unwrap().push((
                method.to_string(),
                path.to_string(),
                body.map(str::to_string),
            ));
            self.replies
                .iter()
                .find(|(m, p, _, _)| m == method && p == path)
                .map(|(_, _, status, body)| (*status, body.clone()))
                .ok_or_else(|| CertError::Other(format!("unerwarteter Aufruf: {method} {path}")))
        }
    }

    fn zone_reply(zone: &str, id: &str) -> String {
        format!("{{\"success\":true,\"result\":[{{\"id\":\"{id}\",\"name\":\"{zone}\"}}]}}")
    }

    fn record() -> DnsRecord {
        DnsRecord {
            name: "_acme-challenge.example.com".to_string(),
            value: "token-value".to_string(),
        }
    }

    #[test]
    fn present_publishes_the_record_in_the_configured_zone() {
        let zone = zone_reply("example.com", "z1");
        let (api, calls) = FakeApi::new(&[
            ("GET", "/client/v4/zones?name=example.com", 200, &zone),
            (
                "POST",
                "/client/v4/zones/z1/dns_records",
                200,
                "{\"success\":true,\"result\":{\"id\":\"r1\"}}",
            ),
        ]);
        let provider = Cloudflare::with_api(Some("example.com".to_string()), Box::new(api));

        provider.present(&record()).unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!(calls[1].0, "POST");
        assert_eq!(calls[1].1, "/client/v4/zones/z1/dns_records");
        let body = calls[1].2.as_deref().unwrap();
        assert!(body.contains("\"type\":\"TXT\""), "{body}");
        assert!(
            body.contains("\"name\":\"_acme-challenge.example.com\""),
            "{body}"
        );
        assert!(body.contains("\"content\":\"token-value\""), "{body}");
        assert!(body.contains("\"ttl\":120"), "{body}");
    }

    #[test]
    fn the_zone_is_looked_up_when_it_is_not_configured() {
        let hit = zone_reply("example.com", "z9");
        let (api, calls) = FakeApi::new(&[
            (
                "GET",
                "/client/v4/zones?name=www.example.com",
                200,
                "{\"success\":true,\"result\":[]}",
            ),
            ("GET", "/client/v4/zones?name=example.com", 200, &hit),
            (
                "POST",
                "/client/v4/zones/z9/dns_records",
                200,
                "{\"success\":true,\"result\":{\"id\":\"r1\"}}",
            ),
        ]);
        let provider = Cloudflare::with_api(None, Box::new(api));
        let record = DnsRecord {
            name: "_acme-challenge.www.example.com".to_string(),
            value: "v".to_string(),
        };

        provider.present(&record).unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls[1].1, "/client/v4/zones?name=example.com", "{calls:?}");
        assert_eq!(calls[2].1, "/client/v4/zones/z9/dns_records");
    }

    #[test]
    fn cleanup_deletes_every_matching_record() {
        let zone = zone_reply("example.com", "z1");
        let (api, calls) = FakeApi::new(&[
            ("GET", "/client/v4/zones?name=example.com", 200, &zone),
            (
                "GET",
                "/client/v4/zones/z1/dns_records?type=TXT&name=_acme-challenge.example.com\
                 &content=token-value",
                200,
                "{\"success\":true,\"result\":[{\"id\":\"a\"},{\"id\":\"b\"}]}",
            ),
            (
                "DELETE",
                "/client/v4/zones/z1/dns_records/a",
                200,
                "{\"success\":true,\"result\":{\"id\":\"a\"}}",
            ),
            (
                "DELETE",
                "/client/v4/zones/z1/dns_records/b",
                200,
                "{\"success\":true,\"result\":{\"id\":\"b\"}}",
            ),
        ]);
        let provider = Cloudflare::with_api(Some("example.com".to_string()), Box::new(api));

        provider.cleanup(&record()).unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 4, "{calls:?}");
        assert_eq!(calls[2].0, "DELETE");
        assert_eq!(calls[3].0, "DELETE");
    }

    #[test]
    fn cleanup_without_matches_is_not_an_error() {
        let zone = zone_reply("example.com", "z1");
        let (api, calls) = FakeApi::new(&[
            ("GET", "/client/v4/zones?name=example.com", 200, &zone),
            (
                "GET",
                "/client/v4/zones/z1/dns_records?type=TXT&name=_acme-challenge.example.com\
                 &content=token-value",
                200,
                "{\"success\":true,\"result\":[]}",
            ),
        ]);
        let provider = Cloudflare::with_api(Some("example.com".to_string()), Box::new(api));

        provider.cleanup(&record()).unwrap();
        assert_eq!(calls.lock().unwrap().len(), 2, "kein DELETE");
    }

    #[test]
    fn an_api_error_names_the_reason() {
        let zone = zone_reply("example.com", "z1");
        let (api, _calls) = FakeApi::new(&[
            ("GET", "/client/v4/zones?name=example.com", 200, &zone),
            (
                "POST",
                "/client/v4/zones/z1/dns_records",
                400,
                "{\"success\":false,\"errors\":[{\"message\":\"record already exists\"}]}",
            ),
        ]);
        let provider = Cloudflare::with_api(Some("example.com".to_string()), Box::new(api));

        let err = provider.present(&record()).unwrap_err();
        assert!(err.to_string().contains("record already exists"), "{err}");
    }

    #[test]
    fn a_rejected_token_is_named() {
        let (api, _calls) = FakeApi::new(&[(
            "GET",
            "/client/v4/zones?name=example.com",
            403,
            "{\"success\":false,\"errors\":[]}",
        )]);
        let provider = Cloudflare::with_api(Some("example.com".to_string()), Box::new(api));

        let err = provider.present(&record()).unwrap_err();
        assert!(err.to_string().contains("Token abgelehnt"), "{err}");
        assert!(err.to_string().contains("DNS:Edit"), "{err}");
    }

    #[test]
    fn a_missing_zone_names_the_candidates() {
        let (api, _calls) = FakeApi::new(&[(
            "GET",
            "/client/v4/zones?name=example.com",
            200,
            "{\"success\":true,\"result\":[]}",
        )]);
        let provider = Cloudflare::with_api(Some("example.com".to_string()), Box::new(api));

        let err = provider.present(&record()).unwrap_err();
        assert!(err.to_string().contains("keine Zone"), "{err}");
        assert!(err.to_string().contains("[dns]"), "{err}");
    }

    #[test]
    fn zone_candidates_start_at_the_exact_name() {
        assert_eq!(
            zone_candidates("_acme-challenge.www.example.com"),
            vec!["www.example.com", "example.com"]
        );
        assert_eq!(
            zone_candidates("_acme-challenge.example.com"),
            vec!["example.com"]
        );
        assert_eq!(
            zone_candidates("_acme-challenge.a.b.example.co.uk"),
            vec!["a.b.example.co.uk", "b.example.co.uk", "example.co.uk"]
        );
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(
            encode("_acme-challenge.example.com"),
            "_acme-challenge.example.com"
        );
        assert_eq!(encode("a+b/c="), "a%2Bb%2Fc%3D");
        assert_eq!(encode("ü"), "%C3%BC");
    }

    #[test]
    fn only_cloudflare_is_accepted() {
        assert_eq!(
            ProviderKind::parse("Cloudflare").unwrap(),
            ProviderKind::Cloudflare
        );
        assert_eq!(
            ProviderKind::parse(" cloudflare ").unwrap(),
            ProviderKind::Cloudflare
        );
        let err = ProviderKind::parse("route53").unwrap_err();
        assert!(err.to_string().contains("route53"), "{err}");
    }

    #[test]
    fn from_config_without_a_section_returns_none() {
        assert!(from_config(None).unwrap().is_none());
    }
}
