//! Account rules shared by the web UI and `panelctl`.
//!
//! These are reviewable policy checks, not IO: the UI calls them before it
//! writes a hash, and `panelctl account password` calls the same functions
//! before it touches the database. One implementation means a reset on the shell
//! can never accept something the login form would have refused.
//!
//! The hashing itself stays where argon2 lives (`panel-web` for verification,
//! `panelctl` for writes); the PHC string carries its own parameters, so the two
//! sides stay compatible even if one of them changes the cost settings.

/// Shortest accepted password.
pub const MIN_PASSWORD_LEN: usize = 12;

/// Absolute floor for a policy that comes from the settings page. Enforced
/// inside [`validate_password_with`], so no configuration can undercut it.
pub const MIN_PASSWORD_MIN_FLOOR: usize = 8;

/// Longest accepted password (argon2 hashes it as-is; a cap keeps a pasted
/// novel out of the request body).
pub const MAX_PASSWORD_LEN: usize = 256;

/// Fragments that show up in every wordlist; a password containing one is
/// refused regardless of its length.
const WEAK_FRAGMENTS: [&str; 10] = [
    "password", "passwort", "123456", "qwertz", "qwerty", "letmein", "kodimans", "iloveyou",
    "admin123", "000000",
];

/// Username rules: 3–32 characters, letters/digits/`.`/`_`/`-`.
pub fn validate_username(username: &str) -> Result<(), String> {
    let len = username.chars().count();
    if !(3..=32).contains(&len) {
        return Err("Der Benutzername muss zwischen 3 und 32 Zeichen lang sein.".into());
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err(
            "Der Benutzername darf nur Buchstaben, Ziffern, Punkt, Unterstrich und Bindestrich enthalten."
                .into(),
        );
    }
    Ok(())
}

/// Password policy: both entries match, length within the limits, it does not
/// contain the username and none of [`WEAK_FRAGMENTS`].
pub fn validate_password(username: &str, password: &str, confirm: &str) -> Result<(), String> {
    validate_password_with(username, password, confirm, MIN_PASSWORD_LEN)
}

/// Same rules, but with the minimum length the caller decides.
///
/// The web UI passes the value from `/settings`, so an operator on a host with
/// a different policy can raise or lower the floor; the hard ceiling, the
/// username rule and the wordlist stay in force either way. A value below
/// [`MIN_PASSWORD_MIN_FLOOR`] is raised to it — a policy of "1 character" would
/// make every other rule pointless.
pub fn validate_password_with(
    username: &str,
    password: &str,
    confirm: &str,
    min_len: usize,
) -> Result<(), String> {
    let min_len = min_len.max(MIN_PASSWORD_MIN_FLOOR);
    if password != confirm {
        return Err("Die beiden Passwörter stimmen nicht überein.".into());
    }
    let len = password.chars().count();
    if len < min_len {
        return Err(format!(
            "Das Passwort muss mindestens {min_len} Zeichen lang sein."
        ));
    }
    if len > MAX_PASSWORD_LEN {
        return Err(format!(
            "Das Passwort darf höchstens {MAX_PASSWORD_LEN} Zeichen lang sein."
        ));
    }

    let lowered = password.to_lowercase();
    if !username.is_empty() && lowered.contains(&username.to_lowercase()) {
        return Err("Das Passwort darf den Benutzernamen nicht enthalten.".into());
    }
    if let Some(fragment) = WEAK_FRAGMENTS.iter().find(|f| lowered.contains(*f)) {
        return Err(format!(
            "Das Passwort enthält den zu erratenden Teil `{fragment}`."
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strong_password_passes() {
        assert!(
            validate_password("admin", "Korrekt-Pferd-Batterie", "Korrekt-Pferd-Batterie").is_ok()
        );
    }

    #[test]
    fn the_two_entries_have_to_match() {
        assert!(validate_password("admin", "lang genug aber anders", "abweichend").is_err());
    }

    #[test]
    fn short_and_overlong_passwords_are_refused() {
        assert!(validate_password("admin", "kurz", "kurz").is_err());
        let long = "a".repeat(MAX_PASSWORD_LEN + 1);
        assert!(validate_password("admin", &long, &long).is_err());
        let edge = "b".repeat(MAX_PASSWORD_LEN);
        assert!(validate_password("admin", &edge, &edge).is_ok());
    }

    #[test]
    fn the_username_and_weak_fragments_are_refused() {
        assert!(validate_password("admin", "mein-admin-1234", "mein-admin-1234").is_err());
        assert!(validate_password("admin", "mein-passwort-123", "mein-passwort-123").is_err());
    }

    #[test]
    fn the_check_is_case_insensitive_and_counts_characters() {
        assert!(validate_password("Admin", "x-ADMIN-xyz-1", "x-ADMIN-xyz-1").is_err());
        // Twelve characters, not twelve bytes: an umlaut counts once.
        assert!(validate_password("admin", "äääääääääää", "äääääääääää").is_err());
    }

    #[test]
    fn usernames_are_restricted() {
        assert!(validate_username("ab").is_err());
        assert!(validate_username("admin").is_ok());
        assert!(validate_username("a.b_c-d").is_ok());
        assert!(validate_username("admin space").is_err());
    }
}
