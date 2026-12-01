//! RFC 6238 TOTP, compatible with Google Authenticator, Aegis and 1Password.
//!
//! SHA-1 is not a free choice here: `otpauth://totp` with SHA-1 is what every
//! authenticator app implements by default. The HMAC construction is what makes
//! a six-digit, 30-second value safe enough as a *second* factor; the password
//! remains the first one.
//!
//! `ring` provides the HMAC (no hand-written crypto), the rest is RFC 4648
//! base32 and the dynamic truncation from RFC 4226.

use ring::hmac;

/// Digits of one code, as every authenticator app shows them.
pub const DIGITS: u32 = 6;
/// Length of one TOTP step in seconds (RFC 6238 default).
pub const PERIOD: i64 = 30;
/// One step of tolerance in each direction: phone clocks drift, and a code the
/// user reads at second 29 is typically typed at second 31.
pub const SKEW_STEPS: i64 = 1;
/// 160 bit, the RFC 4226 recommendation and what Google Authenticator creates.
const SECRET_BYTES: usize = 20;
/// Number of single-use codes handed out when 2FA is enabled.
pub const RECOVERY_CODES: usize = 8;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// No `0`, `O`, `1` or `I`: 32 characters, so the modulo of a random byte is
/// uniform, and a code read from paper cannot be mistyped into its neighbour.
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// A fresh 160-bit secret, base32 encoded exactly as authenticator apps expect.
pub fn new_secret() -> String {
    base32_encode(&crate::auth::random_bytes(SECRET_BYTES))
}

/// RFC 4648 base32 without padding (the `otpauth` convention).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;

    for byte in data {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((buffer >> bits) & 0x1f) as usize] as char);
            buffer &= (1u32 << bits) - 1;
        }
    }
    if bits > 0 {
        out.push(BASE32[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decode a secret typed or pasted by a human: spaces, dashes and `=` padding
/// are accepted, everything else is refused instead of guessed at.
pub fn base32_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    let mut out = Vec::new();

    for ch in text.chars() {
        if ch.is_whitespace() || ch == '-' {
            continue;
        }
        if ch == '=' {
            break;
        }
        let upper = ch.to_ascii_uppercase();
        let Some(value) = BASE32.iter().position(|c| *c == upper as u8) else {
            return Err(format!("`{ch}` ist kein Base32-Zeichen."));
        };
        buffer = (buffer << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1u32 << bits) - 1;
        }
    }

    if out.is_empty() {
        return Err("Das Secret ist leer.".into());
    }
    Ok(out)
}

/// The code for one 30-second step (RFC 4226 HOTP).
pub fn code(secret: &[u8], counter: u64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let bytes = tag.as_ref();

    // Dynamic truncation: the low nibble of the last byte picks the offset.
    let offset = usize::from(bytes[bytes.len() - 1] & 0x0f);
    let value = (u32::from(bytes[offset] & 0x7f) << 24)
        | (u32::from(bytes[offset + 1]) << 16)
        | (u32::from(bytes[offset + 2]) << 8)
        | u32::from(bytes[offset + 3]);
    value % 10u32.pow(DIGITS)
}

/// The step a timestamp falls into.
pub fn counter_at(unix_secs: i64) -> u64 {
    (unix_secs.max(0) as u64) / PERIOD as u64
}

/// Check a code and return the accepted step.
///
/// `None` when the code is wrong *or* not newer than `last_step`: the second
/// rule is what stops a shoulder-surfed code from being replayed within its
/// 30-second window.
pub fn verify(secret: &[u8], code: u32, now: i64, last_step: Option<i64>) -> Option<i64> {
    let current = counter_at(now) as i64;
    for step in (current - SKEW_STEPS)..=(current + SKEW_STEPS) {
        if step < 0 || last_step.is_some_and(|last| step <= last) {
            continue;
        }
        if self::code(secret, step as u64) == code {
            return Some(step);
        }
    }
    None
}

/// Parse what the user typed into the code field. Exactly six digits, spaces
/// and dashes allowed (`123 456`).
pub fn parse_code(raw: &str) -> Option<u32> {
    let digits: String = raw
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-')
        .collect();
    if digits.len() != DIGITS as usize || !digits.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// `otpauth://` URI an authenticator app scans or imports by hand.
pub fn otpauth_uri(issuer: &str, account: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer_enc}\
         &algorithm=SHA1&digits={DIGITS}&period={PERIOD}",
        issuer = urlencode(issuer),
        issuer_enc = urlencode(issuer),
        account = urlencode(account),
    )
}

/// Percent-encode everything outside the unreserved set, as the `otpauth`
/// format requires for the label and the issuer.
fn urlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Eight fresh recovery codes in `XXXXX-XXXXX` form.
pub fn new_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let bytes = crate::auth::random_bytes(10);
            let mut code = String::with_capacity(11);
            for (index, byte) in bytes.iter().enumerate() {
                if index == 5 {
                    code.push('-');
                }
                code.push(RECOVERY_ALPHABET[usize::from(*byte) % RECOVERY_ALPHABET.len()] as char);
            }
            code
        })
        .collect()
}

/// Uppercase, without spaces and dashes: what the hash is computed over.
pub fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_uppercase())
        .collect()
}

/// Group a secret into blocks of four, because nobody types 32 characters in
/// one go without a mistake.
pub fn group(secret: &str) -> String {
    let mut out = String::with_capacity(secret.len() + secret.len() / 4);
    for (index, ch) in secret.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 test vectors, without the padding.
    #[test]
    fn base32_matches_the_reference_vectors() {
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");

        assert_eq!(base32_decode("MZXW6===").unwrap(), b"foo");
        assert_eq!(base32_decode("mzxw 6ytb oi").unwrap(), b"foobar");
        assert!(base32_decode("MZXW1").is_err());
        assert!(base32_decode("").is_err());
    }

    /// RFC 6238, appendix B: SHA-1, secret `12345678901234567890`, six digits.
    #[test]
    fn totp_matches_the_reference_vectors() {
        let secret = b"12345678901234567890";
        assert_eq!(code(secret, 1), 287_082); // T = 59 s
        assert_eq!(code(secret, 37_037_036), 81_804); // T = 1111111109
        assert_eq!(code(secret, 41_152_263), 5_924); // T = 1234567890
        assert_eq!(code(secret, 66_666_666), 279_037); // T = 2000000000
    }

    #[test]
    fn verify_accepts_the_current_and_adjacent_step_only() {
        let secret = b"12345678901234567890";
        // 59 s -> step 1; the code of step 1 must be accepted.
        assert_eq!(verify(secret, code(secret, 1), 59, None), Some(1));
        // A code from ten steps ahead is not.
        assert_eq!(verify(secret, code(secret, 11), 59, None), None);
        // The previous step is inside the clock-drift window ...
        assert_eq!(verify(secret, code(secret, 0), 59, None), Some(0));
        // ... but a replayed code is refused.
        assert_eq!(verify(secret, code(secret, 1), 59, Some(0)), Some(1));
        assert_eq!(verify(secret, code(secret, 1), 59, Some(1)), None);
    }

    #[test]
    fn codes_are_six_digits_and_parse_leniently() {
        for step in 0..5 {
            assert!(code(b"12345678901234567890", step) < 1_000_000);
        }
        assert_eq!(parse_code("123 456"), Some(123_456));
        assert_eq!(parse_code("123-456"), Some(123_456));
        assert_eq!(parse_code("12345"), None);
        assert_eq!(parse_code("abcdef"), None);
    }

    #[test]
    fn secrets_are_32_base32_characters() {
        let secret = new_secret();
        assert_eq!(secret.len(), 32);
        assert!(secret.chars().all(|ch| BASE32.contains(&(ch as u8))));
        assert_eq!(base32_decode(&secret).unwrap().len(), 20);
        assert_eq!(group("ABCDEFGH"), "ABCD EFGH");
    }

    #[test]
    fn recovery_codes_are_readable_and_normalised() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        for code in &codes {
            assert_eq!(code.len(), 11, "{code}");
            assert_eq!(code.as_bytes()[5], b'-');
            assert!(code
                .chars()
                .all(|ch| ch == '-' || RECOVERY_ALPHABET.contains(&(ch as u8))));
        }
        assert_eq!(normalize_recovery_code("abcde-fghjk"), "ABCDEFGHJK");
    }

    #[test]
    fn the_otpauth_uri_carries_the_issuer_and_the_secret() {
        let uri = otpauth_uri("Kodimans Server Panel", "admin", "MZXW6YTBOI");
        assert!(uri.starts_with("otpauth://totp/Kodimans%20Server%20Panel:admin?"));
        assert!(uri.contains("secret=MZXW6YTBOI"));
        assert!(uri.contains("issuer=Kodimans%20Server%20Panel"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("period=30"));
    }
}
