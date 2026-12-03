//! Password hashing, session tokens, CSRF tokens and login throttling.
//!
//! Nothing here touches the filesystem or the network, which keeps the security
//! primitives unit-testable without a running panel.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use sha2::{Digest, Sha256};

/// Name of the session cookie.
pub const SESSION_COOKIE: &str = "rp_session";
/// Name of the CSRF cookie used before a session exists (setup / login).
pub const CSRF_COOKIE: &str = "rp_csrf";
/// Name of the short-lived cookie that carries a password-verified login
/// through the second factor.
pub const PENDING_COOKIE: &str = "rp_pending";
/// How long the second factor may take. Long enough to find a phone, short
/// enough that a stolen cookie is worthless.
pub const PENDING_TTL_SECS: i64 = 5 * 60;
/// Absolute session lifetime in seconds (12 h).
pub const SESSION_TTL_SECS: i64 = 12 * 60 * 60;
/// Lifetime of the pre-auth CSRF cookie in seconds (15 min).
pub const CSRF_TTL_SECS: i64 = 15 * 60;

/// The account rules live in `panel-core`, so `panelctl account password` checks
/// exactly what the forms check. Only the user name rule is re-exported here:
/// the password floor is configurable (`/settings`), so the handlers call
/// [`crate::state::AppState::validate_password`] instead.
pub use panel_core::validate_username;

/// Lowercase hex, used for tokens, hashes and CSRF values.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The OS CSPRNG; callers that need a raw secret (TOTP) use it directly.
pub(crate) fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    if getrandom::getrandom(&mut buf).is_err() {
        // The OS CSPRNG is unavailable: refuse to continue with weak secrets.
        panic!("no OS randomness available; refusing to generate tokens");
    }
    buf
}

/// 256 bits of entropy, hex encoded: session id, CSRF cookie, server secret.
pub fn new_token() -> String {
    hex(&random_bytes(32))
}

/// What actually goes into the `sessions.id` column.
pub fn session_id_for(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

/// Prefix of every API token. Visible on purpose: a token that turns up in a
/// log or a repository is recognisable, and a secret scanner can match it.
pub const API_TOKEN_PREFIX: &str = "kp_";

/// A fresh API token: `kp_` plus 256 bits, hex encoded.
pub fn new_api_token() -> String {
    format!("{API_TOKEN_PREFIX}{}", new_token())
}

/// What `api_tokens.hash` stores. Only the hash is kept, so a lost token is
/// replaced, never recovered.
pub fn api_token_hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

/// CSRF token bound to one session; derived from the server secret so it needs
/// no extra storage and stays valid across restarts.
pub fn csrf_token(secret: &str, session_id: &str) -> String {
    hex(&Sha256::digest(
        format!("{secret}|{session_id}|csrf").as_bytes(),
    ))
}

/// Constant-time comparison over fixed-length digests.
pub fn const_eq(a: &str, b: &str) -> bool {
    let left = Sha256::digest(a.as_bytes());
    let right = Sha256::digest(b.as_bytes());
    left.iter()
        .zip(right.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Argon2id with the crate defaults (m=19 MiB, t=2, p=1).
pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::encode_b64(&random_bytes(16)).map_err(|err| format!("Salz: {err}"))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| format!("Passwort konnte nicht gehasht werden: {err}"))
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Read one cookie value out of a `Cookie:` header.
pub fn cookie_value(header: Option<&str>, name: &str) -> Option<String> {
    let header = header?;
    header.split(';').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        (key.trim() == name).then(|| value.trim().to_string())
    })
}

/// `Set-Cookie` for a fresh session with the default lifetime. `secure` adds
/// `Secure`, which is required as soon as the browser talks TLS (directly or
/// via the reverse proxy).
#[cfg(test)]
pub fn session_cookie(token: &str, secure: bool) -> String {
    session_cookie_for(token, secure, SESSION_TTL_SECS)
}

/// Same cookie, with the lifetime the settings page configured.
pub fn session_cookie_for(token: &str, secure: bool, ttl: i64) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; \
         Max-Age={ttl}{secure}"
    )
}

pub fn clear_session_cookie(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}")
}

/// HMAC-SHA256 over the pending-login fields, keyed with the server secret.
///
/// The cookie is stateless on purpose: a table for five-minute rows would need
/// cleanup and would not be safer — the value is useless without the code.
fn pending_mac(secret: &str, user_id: i64, expires_at: i64) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = ring::hmac::sign(&key, format!("pending|{user_id}|{expires_at}").as_bytes());
    hex(tag.as_ref())
}

/// Cookie value proving that the password was correct: `<id>.<expiry>.<mac>`.
pub fn pending_value(secret: &str, user_id: i64, expires_at: i64) -> String {
    format!(
        "{user_id}.{expires_at}.{}",
        pending_mac(secret, user_id, expires_at)
    )
}

/// Verify a pending cookie and return the user id while it is valid.
pub fn pending_user(secret: &str, value: &str, now: i64) -> Option<i64> {
    let mut parts = value.split('.');
    let user_id: i64 = parts.next()?.parse().ok()?;
    let expires_at: i64 = parts.next()?.parse().ok()?;
    let mac = parts.next()?;
    // A fourth field means somebody appended something; refuse instead of
    // interpreting the prefix.
    if parts.next().is_some() || expires_at <= now {
        return None;
    }
    const_eq(&pending_mac(secret, user_id, expires_at), mac).then_some(user_id)
}

pub fn pending_cookie(value: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{PENDING_COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; \
         Max-Age={PENDING_TTL_SECS}{secure}"
    )
}

pub fn clear_pending_cookie(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{PENDING_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}")
}

pub fn csrf_cookie(token: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{CSRF_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; \
         Max-Age={CSRF_TTL_SECS}{secure}"
    )
}

const FREE_ATTEMPTS: u32 = 5;
const BASE_LOCK_SECS: u64 = 30;
const MAX_LOCK_SECS: u64 = 300;

struct Attempts {
    failures: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

impl Default for Attempts {
    fn default() -> Self {
        Self {
            failures: 0,
            locked_until: None,
            last_seen: Instant::now(),
        }
    }
}

/// In-memory lockout for failed logins.
///
/// Argon2 already makes guessing expensive; the lockout additionally stops a
/// single client from hammering the same account. State is intentionally not
/// persisted: a restart is a legitimate operator action.
#[derive(Default)]
pub struct LoginThrottle {
    entries: Mutex<HashMap<String, Attempts>>,
}

/// Lockout bucket for one account seen from one client.
///
/// The username is part of the key on purpose: a wrong password for `admin` must
/// not lock out `ops`, and a client that mistypes its own name only locks itself
/// out. See [`client_key`] for the other direction.
pub fn account_key(username: &str, ip: &str) -> String {
    format!("{}@{ip}", username.trim().to_lowercase())
}

/// Lockout bucket for one client across *all* accounts.
///
/// Without it, rotating the username gives an attacker a fresh bucket per guess.
/// It is only meaningful when `ip` is a real client address: behind the reverse
/// proxy every request comes from loopback, so [`crate::state::ClientIp`] tells
/// the caller whether this bucket may be used at all.
pub fn client_key(ip: &str) -> String {
    format!("ip:{ip}")
}

impl LoginThrottle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remaining lock time, if the key is currently blocked.
    pub fn locked_for(&self, key: &str) -> Option<Duration> {
        let until = self.lock().get(key)?.locked_until?;
        let now = Instant::now();
        (until > now).then(|| until - now)
    }

    pub fn record_failure(&self, key: &str) {
        let mut map = self.lock();
        let entry = map.entry(key.to_string()).or_default();
        entry.failures = entry.failures.saturating_add(1);
        entry.last_seen = Instant::now();

        if entry.failures >= FREE_ATTEMPTS {
            // 30 s, 60 s, 120 s, 240 s, then capped at 5 min.
            let step = u64::from(entry.failures - FREE_ATTEMPTS).min(4);
            let secs = (BASE_LOCK_SECS << step).min(MAX_LOCK_SECS);
            entry.locked_until = Some(Instant::now() + Duration::from_secs(secs));
        }
    }

    pub fn record_success(&self, key: &str) {
        self.lock().remove(key);
    }

    /// Forget counters that have been idle, keeping the map bounded.
    pub fn prune(&self, max_idle: Duration) {
        let now = Instant::now();
        self.lock()
            .retain(|_, entry| now.duration_since(entry.last_seen) < max_idle);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Attempts>> {
        self.entries.lock().unwrap_or_else(|err| err.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_verifies_passwords() {
        let hash = hash_password("ein sehr langes Geheimnis").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(&hash, "ein sehr langes Geheimnis"));
        assert!(!verify_password(&hash, "ein sehr langes Geheimni"));
        assert!(!verify_password("kein hash", "egal"));
    }

    #[test]
    fn hashes_use_a_fresh_salt() {
        let a = hash_password("gleich und lang genug").unwrap();
        let b = hash_password("gleich und lang genug").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn tokens_are_hex_and_long_enough() {
        let token = new_token();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(token, new_token());
    }

    #[test]
    fn session_ids_are_stable_hashes_of_the_token() {
        let token = new_token();
        let id = session_id_for(&token);
        assert_eq!(id.len(), 64);
        assert_eq!(id, session_id_for(&token));
        assert_ne!(id, session_id_for(&new_token()));
        assert_ne!(id, token);
    }

    #[test]
    fn csrf_tokens_depend_on_secret_and_session() {
        let csrf = csrf_token("secret", "session");
        assert_eq!(csrf, csrf_token("secret", "session"));
        assert_ne!(csrf, csrf_token("other", "session"));
        assert_ne!(csrf, csrf_token("secret", "other"));
    }

    #[test]
    fn constant_time_comparison_is_correct() {
        assert!(const_eq("abc", "abc"));
        assert!(!const_eq("abc", "abd"));
        assert!(!const_eq("abc", "ab"));
        assert!(const_eq("", ""));
    }

    #[test]
    fn password_policy_rejects_weak_choices() {
        assert!(panel_core::validate_password("admin", "kurz", "kurz").is_err());
        assert!(
            panel_core::validate_password("admin", "lang genug aber anders", "abweichend").is_err()
        );
        assert!(panel_core::validate_password(
            "admin",
            "admin-ist-mein-passwort",
            "admin-ist-mein-passwort"
        )
        .is_err());
        assert!(
            panel_core::validate_password("admin", "mein-passwort-123", "mein-passwort-123")
                .is_err()
        );
        assert!(panel_core::validate_password(
            "admin",
            "Kodimans-Server-Panel-2024",
            "Kodimans-Server-Panel-2024"
        )
        .is_err());
        assert!(panel_core::validate_password(
            "admin",
            "Korrekt-Pferd-Batterie",
            "Korrekt-Pferd-Batterie"
        )
        .is_ok());
    }

    #[test]
    fn password_policy_enforces_bounds() {
        let long = "x".repeat(panel_core::password::MAX_PASSWORD_LEN + 1);
        assert!(panel_core::validate_password("admin", &long, &long).is_err());
    }

    #[test]
    fn username_policy_accepts_sane_names() {
        assert!(validate_username("admin").is_ok());
        assert!(validate_username("ops.team_1").is_ok());
        assert!(validate_username("ab").is_err());
        assert!(validate_username("mit leerzeichen").is_err());
        assert!(validate_username("böse").is_err());
        assert!(validate_username(&"x".repeat(33)).is_err());
    }

    #[test]
    fn cookies_are_parsed_from_a_header() {
        let header = "a=1; rp_session=deadbeef; other=2";
        assert_eq!(
            cookie_value(Some(header), SESSION_COOKIE).as_deref(),
            Some("deadbeef")
        );
        assert!(cookie_value(Some(header), "missing").is_none());
        assert!(cookie_value(None, SESSION_COOKIE).is_none());
        assert_eq!(
            cookie_value(Some("rp_session = x "), SESSION_COOKIE).as_deref(),
            Some("x")
        );
    }

    #[test]
    fn cookies_carry_security_attributes() {
        let cookie = session_cookie("abc", false);
        assert!(cookie.starts_with("rp_session=abc"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains(&format!("Max-Age={SESSION_TTL_SECS}")));
        assert!(!cookie.contains("Secure"));
        assert!(clear_session_cookie(false).contains("Max-Age=0"));
        assert!(csrf_cookie("t", false).contains("Max-Age=900"));
    }

    #[test]
    fn cookies_get_secure_behind_tls() {
        assert!(session_cookie("abc", true).ends_with("; Secure"));
        assert!(clear_session_cookie(true).ends_with("; Secure"));
        assert!(csrf_cookie("t", true).ends_with("; Secure"));
    }

    /// The password step hands out a signed five-minute proof, not a session.
    #[test]
    fn pending_values_are_signed_bound_and_expire() {
        let value = pending_value("secret", 7, 1_000);
        assert_eq!(pending_user("secret", &value, 999), Some(7));
        assert_eq!(pending_user("secret", &value, 1_000), None, "expired");
        assert_eq!(pending_user("other", &value, 999), None, "wrong key");
        assert_eq!(pending_user("secret", "7.1000", 999), None, "no mac");

        // Switching the user id invalidates the signature.
        let tampered = value.replacen("7.", "8.", 1);
        assert_eq!(pending_user("secret", &tampered, 999), None);

        let cookie = pending_cookie(&value, false);
        assert!(cookie.starts_with(&format!("{PENDING_COOKIE}={value}")));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains(&format!("Max-Age={PENDING_TTL_SECS}")));
        assert!(clear_pending_cookie(true).ends_with("; Secure"));
        assert!(clear_pending_cookie(false).contains("Max-Age=0"));
    }

    #[test]
    fn throttle_locks_after_repeated_failures() {
        let throttle = LoginThrottle::new();
        for _ in 0..FREE_ATTEMPTS - 1 {
            throttle.record_failure("admin@127.0.0.1");
        }
        assert!(throttle.locked_for("admin@127.0.0.1").is_none());

        throttle.record_failure("admin@127.0.0.1");
        let lock = throttle.locked_for("admin@127.0.0.1").unwrap();
        assert!(lock <= Duration::from_secs(BASE_LOCK_SECS));
        assert!(throttle.locked_for("someone-else").is_none());

        throttle.record_success("admin@127.0.0.1");
        assert!(throttle.locked_for("admin@127.0.0.1").is_none());
    }

    #[test]
    fn throttle_backoff_grows_and_is_capped() {
        let throttle = LoginThrottle::new();
        for _ in 0..(FREE_ATTEMPTS + 10) {
            throttle.record_failure("k");
        }
        let lock = throttle.locked_for("k").unwrap();
        assert!(lock <= Duration::from_secs(MAX_LOCK_SECS));
        assert!(lock > Duration::from_secs(BASE_LOCK_SECS));
    }

    #[test]
    fn throttle_prunes_idle_entries() {
        let throttle = LoginThrottle::new();
        throttle.record_failure("k");
        throttle.prune(Duration::from_secs(0));
        assert!(throttle.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn lockout_keys_separate_accounts_and_clients() {
        assert_eq!(account_key(" Admin ", "203.0.113.7"), "admin@203.0.113.7");
        assert_ne!(
            account_key("admin", "203.0.113.7"),
            account_key("admin", "198.51.100.9")
        );
        assert_ne!(
            account_key("admin", "203.0.113.7"),
            account_key("ops", "203.0.113.7")
        );
        assert_eq!(client_key("203.0.113.7"), "ip:203.0.113.7");
        // A username can never look like a client bucket.
        assert_ne!(
            client_key("203.0.113.7"),
            account_key("203.0.113.7", "127.0.0.1")
        );
    }
}
