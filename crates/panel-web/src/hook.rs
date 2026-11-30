//! Hardening for the forge webhook: signatures, event filtering, rate limit.
//!
//! The webhook is the only route without a session, so the checks that decide
//! whether a call may deploy live here — pure functions plus one in-memory
//! limiter, unit-testable without a router, a database or a daemon.
//!
//! Three independent layers guard it:
//!
//! 1. the token in the URL (unguessable, compared in constant time),
//! 2. an optional per-site secret the forge signs the body with,
//! 3. a cooldown per site, so a burst of events collapses into one deploy.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use sha2::{Digest, Sha256};

use crate::auth;

/// Shortest distance between two webhook deploys of the same site.
///
/// A single `git push` makes GitHub, GitLab and Gitea fire several events; the
/// second clone would only repeat the first one.
pub const MIN_INTERVAL: Duration = Duration::from_secs(10);

/// Upper bound for the request body of a webhook call.
///
/// A push payload is a few KiB even with several commits; anything bigger is
/// not a forge.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Shortest accepted secret: 128 bits of a hex token, long enough to make
/// guessing pointless and short enough for a forge field.
const MIN_SECRET_LEN: usize = 16;
/// Longest accepted secret; GitHub allows 100 characters in its UI.
const MAX_SECRET_LEN: usize = 128;

/// Header each forge uses to announce the event type, plus the value that means
/// "push" (compared case-insensitively).
const FORGE_EVENTS: [(&str, &str); 3] = [
    ("x-github-event", "push"),
    ("x-gitlab-event", "push hook"),
    ("x-gitea-event", "push"),
];

/// What a webhook call asks for, decided from its headers and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Clone the repository and publish a new release.
    Deploy,
    /// Answer `200` without deploying; the reason is shown to the forge.
    Skip(String),
}

/// In-memory cooldown per site.
///
/// State is intentionally not persisted: the cooldown only has to bridge a
/// burst of events, and a restart of `panel-web` is a legitimate operator
/// action that clears it.
#[derive(Debug)]
pub struct HookLimiter {
    interval: Duration,
    entries: Mutex<HashMap<String, Instant>>,
}

impl Default for HookLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl HookLimiter {
    pub fn new() -> Self {
        Self::with_interval(MIN_INTERVAL)
    }

    pub fn with_interval(interval: Duration) -> Self {
        Self {
            interval,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Reserve the deploy slot of `site`.
    ///
    /// `None` means the caller may deploy (and the slot is taken); `Some(wait)`
    /// means it has to wait that long. The slot is taken *before* the clone, so
    /// a repository that fails to clone cannot be hammered either.
    pub fn allow(&self, site: &str) -> Option<Duration> {
        let now = Instant::now();
        let mut entries = self.lock();

        if let Some(last) = entries.get(site) {
            let elapsed = now.saturating_duration_since(*last);
            if elapsed < self.interval {
                return Some(self.interval - elapsed);
            }
        }

        // Keep the map bounded: an entry is only needed while its cooldown runs.
        let keep = self.interval * 8;
        entries.retain(|_, last| now.saturating_duration_since(*last) < keep);
        entries.insert(site.to_string(), now);
        None
    }

    /// Deploys that are still cooling down, for tests and diagnostics.
    #[cfg(test)]
    pub fn tracked(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Instant>> {
        self.entries.lock().unwrap_or_else(|err| err.into_inner())
    }
}

/// A secret pasted into a forge field: printable, no whitespace, 16–128 chars.
///
/// Whitespace is refused because the value travels in an HTTP header
/// (`X-Gitlab-Token`) and would otherwise be trimmed on one side only.
pub fn validate_secret(secret: &str) -> Result<(), String> {
    if secret.len() < MIN_SECRET_LEN {
        return Err(format!(
            "Das Webhook-Secret muss mindestens {MIN_SECRET_LEN} Zeichen lang sein."
        ));
    }
    if secret.len() > MAX_SECRET_LEN {
        return Err(format!(
            "Das Webhook-Secret darf höchstens {MAX_SECRET_LEN} Zeichen lang sein."
        ));
    }
    if !secret.chars().all(|ch| ch.is_ascii_graphic()) {
        return Err(
            "Das Webhook-Secret darf nur druckbare ASCII-Zeichen ohne Leerzeichen enthalten."
                .into(),
        );
    }
    Ok(())
}

/// Should this call deploy, or is it a ping, a tag or a foreign branch?
///
/// Only forges announce their event type in a header; a call without one (a
/// manual `curl`, a self-written script) is deployed when its body carries no
/// `ref` at all. A body that is not JSON is deployed too: the token and the
/// signature already authorised the call, and GitLab can post form-encoded
/// payloads.
pub fn verdict(headers: &HeaderMap, body: &[u8], branch: &str) -> Verdict {
    for (name, wanted) in FORGE_EVENTS {
        let Some(event) = header_str(headers, name) else {
            continue;
        };
        if event.eq_ignore_ascii_case(wanted) {
            continue;
        }
        if event.eq_ignore_ascii_case("ping") {
            return Verdict::Skip("Ping der Forge — es gibt nichts zu deployen".into());
        }
        return Verdict::Skip(format!("Event `{event}` deployt nicht"));
    }

    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Verdict::Deploy;
    };
    if payload.get("deleted").and_then(serde_json::Value::as_bool) == Some(true) {
        return Verdict::Skip("Branch gelöscht — es gibt nichts zu deployen".into());
    }

    let wanted = format!("refs/heads/{branch}");
    match payload.get("ref").and_then(serde_json::Value::as_str) {
        Some(reference) if reference == wanted => Verdict::Deploy,
        Some(reference) => Verdict::Skip(format!(
            "`{reference}` ist nicht der konfigurierte Branch `{branch}`"
        )),
        None => Verdict::Deploy,
    }
}

/// `true` when the request proves it knows `secret`.
///
/// Accepted proofs, in this order:
///
/// * `X-Hub-Signature-256: sha256=<hex>` — HMAC-SHA256 of the body (GitHub),
/// * `X-Gitea-Signature: <hex>` — the same digest without a prefix (Gitea),
/// * `X-Gitlab-Token: <secret>` — the shared value itself (GitLab).
///
/// A header that is present but malformed is a failure, never a fallback to
/// "no signature": otherwise a wrong `sha256=` prefix would bypass the check.
pub fn signature_ok(secret: &str, headers: &HeaderMap, body: &[u8]) -> bool {
    if let Some(value) = header_str(headers, "x-hub-signature-256") {
        let provided = match value.split_once('=') {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("sha256") => rest,
            _ => return false,
        };
        return hex_eq(provided, &hmac_sha256(secret.as_bytes(), body));
    }
    if let Some(value) = header_str(headers, "x-gitea-signature") {
        return hex_eq(value, &hmac_sha256(secret.as_bytes(), body));
    }
    if let Some(value) = header_str(headers, "x-gitlab-token") {
        return auth::const_eq(secret, value);
    }
    false
}

/// HMAC-SHA256 (RFC 2104) over the existing SHA-256 implementation.
///
/// Hand-rolled instead of pulling in a second crypto crate: the construction is
/// a dozen lines and checked against the RFC 4231 test vectors below.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;

    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Sha256::new();
    inner.update(block.map(|byte| byte ^ 0x36));
    inner.update(message);

    let mut outer = Sha256::new();
    outer.update(block.map(|byte| byte ^ 0x5c));
    outer.update(inner.finalize());

    let mut digest = [0u8; 32];
    digest.copy_from_slice(&outer.finalize());
    digest
}

/// Trimmed header value as text.
fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
}

/// Constant-time comparison of a hex digest.
fn hex_eq(provided: &str, digest: &[u8]) -> bool {
    let provided = provided.as_bytes();
    if provided.len() != digest.len() * 2 {
        return false;
    }

    let mut diff = 0u8;
    for (index, byte) in digest.iter().enumerate() {
        let (hi, lo) = (nibble(provided[index * 2]), nibble(provided[index * 2 + 1]));
        match (hi, lo) {
            (Some(hi), Some(lo)) => diff |= ((hi << 4) | lo) ^ byte,
            // The length already matched, so a non-hex character is a mismatch
            // and reveals nothing beyond "you sent the wrong thing".
            _ => return false,
        }
    }
    diff == 0
}

fn nibble(ch: u8) -> Option<u8> {
    match ch {
        b'0'..=b'9' => Some(ch - b'0'),
        b'a'..=b'f' => Some(ch - b'a' + 10),
        b'A'..=b'F' => Some(ch - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn hmac_matches_the_rfc_4231_vectors() {
        // 1: key = 20 × 0x0b, "Hi There".
        assert_eq!(
            auth::hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // 2: "Jefe", "what do ya want for nothing?".
        assert_eq!(
            auth::hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // 6: a key longer than the 64-byte block is hashed first.
        let key = [0xaa; 131];
        assert_eq!(
            auth::hex(&hmac_sha256(
                &key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn signatures_are_accepted_for_all_three_forges() {
        let secret = "ein-sehr-langes-geheimnis";
        let body = br#"{"ref":"refs/heads/main"}"#;
        let digest = auth::hex(&hmac_sha256(secret.as_bytes(), body));

        assert!(signature_ok(
            secret,
            &headers(&[("x-hub-signature-256", &format!("sha256={digest}"))]),
            body
        ));
        // Upper-case hex and prefix are fine: proxies rewrite headers.
        assert!(signature_ok(
            secret,
            &headers(&[(
                "x-hub-signature-256",
                &format!("SHA256={}", digest.to_uppercase())
            )]),
            body
        ));
        assert!(signature_ok(
            secret,
            &headers(&[("x-gitea-signature", &digest)]),
            body
        ));
        assert!(signature_ok(
            secret,
            &headers(&[("x-gitlab-token", secret)]),
            body
        ));
    }

    #[test]
    fn wrong_or_malformed_signatures_are_refused() {
        let secret = "ein-sehr-langes-geheimnis";
        let body = b"{}";
        let digest = auth::hex(&hmac_sha256(secret.as_bytes(), body));

        // No proof at all.
        assert!(!signature_ok(secret, &HeaderMap::new(), body));
        // Right shape, wrong body.
        assert!(!signature_ok(
            secret,
            &headers(&[("x-hub-signature-256", &format!("sha256={digest}"))]),
            b"{\"ref\":\"refs/heads/other\"}"
        ));
        // Wrong secret.
        assert!(!signature_ok(
            "ein-anderes-geheimnis!",
            &headers(&[("x-hub-signature-256", &format!("sha256={digest}"))]),
            body
        ));
        // Unknown scheme, truncated digest, non-hex characters.
        assert!(!signature_ok(
            secret,
            &headers(&[("x-hub-signature-256", &format!("sha1={digest}"))]),
            body
        ));
        assert!(!signature_ok(
            secret,
            &headers(&[("x-hub-signature-256", "sha256=abc")]),
            body
        ));
        assert!(!signature_ok(
            secret,
            &headers(&[("x-hub-signature-256", &format!("sha256={}", "z".repeat(64)))]),
            body
        ));
    }

    #[test]
    fn secret_validation_bounds_length_and_characters() {
        assert!(validate_secret("kurz").is_err());
        assert!(validate_secret(&"a".repeat(MIN_SECRET_LEN)).is_ok());
        assert!(validate_secret(&"a".repeat(MAX_SECRET_LEN)).is_ok());
        assert!(validate_secret(&"a".repeat(MAX_SECRET_LEN + 1)).is_err());
        assert!(validate_secret("mit leerzeichen im wert").is_err());
        assert!(validate_secret("mit-umlaut-ä-und-länge").is_err());
        assert!(validate_secret(&auth::new_token()).is_ok());
    }

    #[test]
    fn verdict_skips_pings_tags_and_foreign_branches() {
        let push = headers(&[("x-github-event", "push")]);
        let deploy = |body: &[u8]| verdict(&push, body, "main");

        assert_eq!(
            verdict(&headers(&[("x-github-event", "ping")]), b"", "main"),
            Verdict::Skip("Ping der Forge — es gibt nichts zu deployen".into())
        );
        assert!(matches!(
            verdict(&headers(&[("x-github-event", "issues")]), b"{}", "main"),
            Verdict::Skip(reason) if reason.contains("issues")
        ));
        assert!(matches!(
            verdict(
                &headers(&[("x-gitlab-event", "Merge Request Hook")]),
                b"",
                "main"
            ),
            Verdict::Skip(_)
        ));

        assert_eq!(deploy(br#"{"ref":"refs/heads/main"}"#), Verdict::Deploy);
        assert!(matches!(
            deploy(br#"{"ref":"refs/heads/dev"}"#),
            Verdict::Skip(reason) if reason.contains("refs/heads/dev")
        ));
        assert!(matches!(
            deploy(br#"{"ref":"refs/tags/v1.0.0"}"#),
            Verdict::Skip(_)
        ));
        assert!(matches!(
            deploy(br#"{"ref":"refs/heads/main","deleted":true}"#),
            Verdict::Skip(_)
        ));
    }

    #[test]
    fn verdict_deploys_without_an_event_header_or_ref() {
        // A manual `curl` sends neither a forge header nor a body.
        assert_eq!(verdict(&HeaderMap::new(), b"", "main"), Verdict::Deploy);
        // Form-encoded payloads (GitLab can send them) are not JSON.
        assert_eq!(
            verdict(&HeaderMap::new(), b"payload=%7B%7D", "main"),
            Verdict::Deploy
        );
        // A forge that announces a push but no `ref` is deployed anyway.
        assert_eq!(
            verdict(&headers(&[("x-gitea-event", "push")]), b"{}", "main"),
            Verdict::Deploy
        );
    }

    #[test]
    fn the_limiter_allows_one_deploy_per_interval_and_site() {
        let limiter = HookLimiter::with_interval(Duration::from_millis(40));

        assert_eq!(limiter.allow("demo"), None);
        let wait = limiter.allow("demo").expect("the second call is too early");
        assert!(wait <= Duration::from_millis(40));

        // Another site has its own slot.
        assert_eq!(limiter.allow("shop"), None);
        assert_eq!(limiter.tracked(), 2);

        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(limiter.allow("demo"), None);
    }

    #[test]
    fn a_zero_interval_never_throttles() {
        let limiter = HookLimiter::with_interval(Duration::ZERO);
        for _ in 0..5 {
            assert_eq!(limiter.allow("demo"), None);
        }
    }

    #[test]
    fn the_limiter_forgets_finished_cooldowns() {
        let limiter = HookLimiter::with_interval(Duration::from_millis(10));
        assert_eq!(limiter.allow("demo"), None);
        std::thread::sleep(Duration::from_millis(20));
        // The next allowed deploy prunes the stale entry first.
        assert_eq!(limiter.allow("demo"), None);
        assert_eq!(limiter.tracked(), 1);
    }
}
