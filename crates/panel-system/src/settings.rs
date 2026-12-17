//! Reading and editing `panel.toml` from the settings page.
//!
//! The page edits a handful of keys, never the whole file: an operator's
//! comments and every key this module does not know stay untouched, because
//! `toml_edit` rewrites only the values it is asked to change. That is the
//! difference between "the panel manages six settings" and "the panel owns your
//! configuration".
//!
//! Two classes of keys live here:
//!
//! * keys that take effect on the next start of `panel-web` (`listen`,
//!   `audit_keep_days`, `timezone`),
//! * keys the running UI picks up immediately, because `panel-web` keeps them in
//!   an in-memory policy (session lifetime, password length, address filter).
//!
//! Every value is validated before it is written *and* when the file is loaded
//! again (`Config::validate`), so a hand-edited file cannot smuggle in a
//! half-broken value.

use std::net::IpAddr;
use std::path::Path;

use crate::config::Config;
use crate::error::{Result, SystemError};

/// How many hours a session stays valid; the same default as the constant in
/// `panel-web/src/auth.rs`.
pub const MIN_SESSION_HOURS: u32 = 1;
pub const MAX_SESSION_HOURS: u32 = 24 * 30;
/// Shortest password the form accepts. The CLI keeps the stricter
/// `panel_core::MIN_PASSWORD_LEN`; lowering this is a deliberate decision.
pub const MIN_PASSWORD_FLOOR: usize = panel_core::MIN_PASSWORD_MIN_FLOOR;
pub const MAX_PASSWORD_FLOOR: usize = 64;
/// Oldest audit entry the retention may remove in one go.
pub const MAX_AUDIT_KEEP_DAYS: u32 = 3650;

/// One address or range the UI may be limited to.
///
/// `203.0.113.0/24` and `10.1.2.3` are both accepted; the bare address is the
/// range with the longest prefix. IPv4 and IPv6 never match each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.is_empty() {
            return Err(SystemError::Invalid(
                "Ein Adressbereich darf nicht leer sein.".into(),
            ));
        }

        let (addr, prefix) = match text.rsplit_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };

        let addr: IpAddr = addr.parse().map_err(|_| {
            SystemError::Invalid(format!(
                "`{text}` ist keine IP-Adresse. Erlaubt sind Adressen und Bereiche wie 203.0.113.0/24."
            ))
        })?;

        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(raw) => raw.trim().parse::<u8>().map_err(|_| {
                SystemError::Invalid(format!(
                    "`{text}`: die Präfixlänge muss eine Zahl zwischen 0 und {max} sein."
                ))
            })?,
            None => max,
        };
        if prefix > max {
            return Err(SystemError::Invalid(format!(
                "`{text}`: die Präfixlänge muss zwischen 0 und {max} liegen."
            )));
        }

        Ok(Self { addr, prefix })
    }

    /// Canonical text: the address as parsed, plus `/prefix` when it is not a
    /// single host.
    pub fn as_str(&self) -> String {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == max {
            self.addr.to_string()
        } else {
            format!("{}/{}", self.addr, self.prefix)
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => masked(
                u32::from(net) as u128,
                u32::from(ip) as u128,
                self.prefix,
                32,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                masked(u128::from(net), u128::from(ip), self.prefix, 128)
            }
            _ => false,
        }
    }
}

/// Compare the top `prefix` bits of two values that are `width` bits wide.
fn masked(net: u128, ip: u128, prefix: u8, width: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix >= width {
        return net == ip;
    }
    let shift = u32::from(width - prefix);
    (net >> shift) == (ip >> shift)
}

/// The values the settings page edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub listen: String,
    pub session_hours: u32,
    pub password_min_len: usize,
    /// Empty means "no restriction": every address may reach the UI.
    pub allowed_networks: Vec<String>,
    pub audit_keep_days: Option<u32>,
    /// IANA name such as `Europe/Berlin`; empty keeps the host's zone.
    pub timezone: String,
    /// Contact address of the ACME account; empty disables Let's Encrypt.
    ///
    /// The daemon registers the CA account with this address, so it is the
    /// one value an operator has to fill in before `tls = "acme"` works.
    pub acme_email: String,
    /// CA directory URL; empty means Let's Encrypt production.
    pub acme_directory: String,
}

impl Settings {
    /// Current values of a loaded configuration.
    pub fn from_config(config: &Config) -> Self {
        Self {
            listen: config.listen.clone(),
            session_hours: config.session_hours,
            password_min_len: config.password_min_len,
            allowed_networks: config.allowed_networks.clone(),
            audit_keep_days: config.audit_keep_days,
            timezone: config.timezone.clone(),
            acme_email: config.acme_email.clone().unwrap_or_default(),
            acme_directory: config.acme_directory.clone().unwrap_or_default(),
        }
    }

    /// Reject values that would lock the operator out or produce a broken file.
    pub fn validate(&self) -> Result<()> {
        let listen = self.listen.trim();
        if listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(SystemError::Invalid(format!(
                "`{listen}` ist keine gültige Adresse. Erwartet wird `ADRESSE:PORT`, z. B. 127.0.0.1:8444."
            )));
        }
        if !(MIN_SESSION_HOURS..=MAX_SESSION_HOURS).contains(&self.session_hours) {
            return Err(SystemError::Invalid(format!(
                "Die Sitzungsdauer muss zwischen {MIN_SESSION_HOURS} und {MAX_SESSION_HOURS} Stunden liegen."
            )));
        }
        if !(MIN_PASSWORD_FLOOR..=MAX_PASSWORD_FLOOR).contains(&self.password_min_len) {
            return Err(SystemError::Invalid(format!(
                "Die Mindestlänge des Passworts muss zwischen {MIN_PASSWORD_FLOOR} und {MAX_PASSWORD_FLOOR} Zeichen liegen."
            )));
        }
        if let Some(days) = self.audit_keep_days {
            if !(1..=MAX_AUDIT_KEEP_DAYS).contains(&days) {
                return Err(SystemError::Invalid(format!(
                    "Die Aufbewahrung des Audit-Logs muss zwischen 1 und {MAX_AUDIT_KEEP_DAYS} Tagen liegen."
                )));
            }
        }
        if !self.timezone.trim().is_empty() && !valid_zone(&self.timezone) {
            return Err(SystemError::Invalid(format!(
                "`{}` ist keine Zeitzone. Erwartet wird ein IANA-Name wie Europe/Berlin oder UTC.",
                self.timezone.trim()
            )));
        }
        for raw in &self.allowed_networks {
            Net::parse(raw)?;
        }

        // ACME: the address ends up in a `mailto:` the CA stores, so it is
        // checked with the same rule the loader uses. A directory without an
        // address is allowed but pointless — the page says so instead of
        // refusing a half-configured file the operator may still be editing.
        let email = self.acme_email.trim();
        if !email.is_empty() && !crate::config::valid_acme_contacts(email) {
            return Err(SystemError::Invalid(format!(
                "`{email}` ist keine gültige E-Mail-Adresse. Erwartet wird etwas wie admin@example.com."
            )));
        }
        let directory = self.acme_directory.trim();
        if !directory.is_empty() {
            if !directory.starts_with("https://") {
                return Err(SystemError::Invalid(
                    "Die ACME-Directory-URL muss mit https:// beginnen; Let's Encrypt stellt \
                     https://acme-v02.api.letsencrypt.org/directory bereit."
                        .into(),
                ));
            }
            if directory
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(SystemError::Invalid(
                    "Die ACME-Directory-URL darf keine Leerzeichen enthalten.".into(),
                ));
            }
        }
        Ok(())
    }

    /// Parsed address filter; empty means "every address".
    pub fn networks(&self) -> Result<Vec<Net>> {
        self.allowed_networks
            .iter()
            .map(|raw| Net::parse(raw))
            .collect()
    }
}

/// `Europe/Berlin`, `UTC`, `Etc/GMT+1` — but never `..` or a shell fragment.
fn valid_zone(zone: &str) -> bool {
    let zone = zone.trim();
    !zone.is_empty()
        && zone.len() <= 64
        && !zone.contains("..")
        && !zone.starts_with('/')
        && zone
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
}

impl Settings {
    /// Write the managed keys into `path`, keeping everything else.
    ///
    /// `profile` is only used when the file does not exist yet: a fresh file
    /// without a profile would silently fall back to `local-nginx` and change
    /// paths under the operator's feet. The write is atomic (`<path>.tmp` then
    /// `rename`) and the file stays `0640` — it may hold an ACME key id.
    pub fn write(&self, path: &Path, profile: Option<&str>) -> Result<()> {
        let body = self.render(path, profile)?;
        write_atomic(path, &body)
    }

    /// The file as it would be written, without touching the disk.
    ///
    /// `panel-web` renders here and lets `paneld` write (see
    /// [`write_config`]): the UI runs unprivileged and may not write below
    /// `/etc`, while the daemon owns that directory anyway.
    pub fn render(&self, path: &Path, profile: Option<&str>) -> Result<String> {
        self.validate()?;
        let mut doc = open_document(path, profile)?;

        doc["listen"] = toml_edit::value(self.listen.trim());
        doc["session_hours"] = toml_edit::value(i64::from(self.session_hours));
        doc["password_min_len"] = toml_edit::value(self.password_min_len as i64);

        match self.audit_keep_days {
            Some(days) => doc["audit_keep_days"] = toml_edit::value(i64::from(days)),
            None => {
                doc.remove("audit_keep_days");
            }
        }

        let zone = self.timezone.trim();
        if zone.is_empty() {
            doc.remove("timezone");
        } else {
            doc["timezone"] = toml_edit::value(zone);
        }

        let mut ranges = toml_edit::Array::new();
        for raw in &self.allowed_networks {
            ranges.push(raw.trim());
        }
        if ranges.is_empty() {
            doc.remove("allowed_networks");
        } else {
            doc["allowed_networks"] = toml_edit::value(ranges);
        }

        // An empty field removes the key: `acme()` treats a missing address as
        // "Let's Encrypt is off", and a blank string would be refused on the
        // next start. The EAB pair stays untouched — its HMAC is a secret and
        // never travels through this form.
        let email = self.acme_email.trim();
        if email.is_empty() {
            doc.remove("acme_email");
        } else {
            doc["acme_email"] = toml_edit::value(email);
        }
        let directory = self.acme_directory.trim();
        if directory.is_empty() {
            doc.remove("acme_directory");
        } else {
            doc["acme_directory"] = toml_edit::value(directory);
        }

        Ok(doc.to_string())
    }
}

/// The values `/notifications` edits.
///
/// Separate from [`Settings`] so the two pages cannot overwrite each other's
/// fields by accident — both go through `open_document`, which only touches
/// the keys it is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifySettings {
    pub mail: String,
    pub from: String,
    pub webhook: String,
    /// Empty removes the channel; both halves are set or cleared together.
    pub telegram_token: String,
    pub telegram_chat: String,
    pub min_level: crate::notify::Level,
    /// Empty means "every class".
    pub events: Vec<String>,
}

impl NotifySettings {
    pub fn from_config(config: &Config) -> Self {
        Self {
            mail: config.notify_mail.clone().unwrap_or_default(),
            from: config.notify_from.clone().unwrap_or_default(),
            webhook: config.notify_webhook.clone().unwrap_or_default(),
            telegram_token: config.notify_telegram_token.clone().unwrap_or_default(),
            telegram_chat: config.notify_telegram_chat.clone().unwrap_or_default(),
            min_level: config.notify_min_level,
            events: config.notify_events.clone(),
        }
    }

    /// Empty channel strings are allowed (they switch the channel off); a
    /// non-empty one has to be usable.
    pub fn validate(&self) -> Result<()> {
        let mail = self.mail.trim();
        if !mail.is_empty()
            && (!mail.contains('@') || mail.chars().any(|c| c.is_whitespace() || c == ','))
        {
            return Err(SystemError::Invalid(format!(
                "`{mail}` ist keine einzelne E-Mail-Adresse."
            )));
        }
        let from = self.from.trim();
        if !from.is_empty() && (!from.contains('@') || from.chars().any(char::is_whitespace)) {
            return Err(SystemError::Invalid(format!(
                "`{from}` ist keine gültige Absenderadresse."
            )));
        }
        let webhook = self.webhook.trim();
        if !webhook.is_empty()
            && !(webhook.starts_with("https://") || webhook.starts_with("http://"))
        {
            return Err(SystemError::Invalid(
                "Die Webhook-URL muss mit http:// oder https:// beginnen.".into(),
            ));
        }

        let token = self.telegram_token.trim();
        let chat = self.telegram_chat.trim();
        if token.is_empty() != chat.is_empty() {
            return Err(SystemError::Invalid(
                "Telegram braucht Bot-Token und Chat-ID — beide oder keine.".into(),
            ));
        }
        if !token.is_empty() && token.chars().any(char::is_whitespace) {
            return Err(SystemError::Invalid(
                "Der Bot-Token darf keine Leerzeichen enthalten.".into(),
            ));
        }

        for raw in &self.events {
            if crate::notify::EventClass::parse(raw).is_none() {
                return Err(SystemError::Invalid(format!(
                    "`{raw}` ist keine Ereignisklasse (certificate, backup, monitor, site, access)."
                )));
            }
        }
        Ok(())
    }

    /// Write the notification keys, keeping everything else in the file.
    pub fn write(&self, path: &Path, profile: Option<&str>) -> Result<()> {
        let body = self.render(path, profile)?;
        write_atomic(path, &body)
    }

    /// The file as it would be written, without touching the disk.
    pub fn render(&self, path: &Path, profile: Option<&str>) -> Result<String> {
        self.validate()?;
        let mut doc = open_document(path, profile)?;

        set_or_remove(&mut doc, "notify_mail", self.mail.trim());
        set_or_remove(&mut doc, "notify_from", self.from.trim());
        set_or_remove(&mut doc, "notify_webhook", self.webhook.trim());
        set_or_remove(
            &mut doc,
            "notify_telegram_token",
            self.telegram_token.trim(),
        );
        set_or_remove(&mut doc, "notify_telegram_chat", self.telegram_chat.trim());
        doc["notify_min_level"] = toml_edit::value(self.min_level.as_str());

        let mut events = toml_edit::Array::new();
        for raw in &self.events {
            events.push(raw.trim());
        }
        if events.is_empty() {
            doc.remove("notify_events");
        } else {
            doc["notify_events"] = toml_edit::value(events);
        }

        Ok(doc.to_string())
    }
}

/// `Some(value)` when not blank, otherwise remove the key.
fn set_or_remove(doc: &mut toml_edit::DocumentMut, key: &str, value: &str) {
    if value.is_empty() {
        doc.remove(key);
    } else {
        doc[key] = toml_edit::value(value);
    }
}

/// Read the file (or start an empty document) and make sure a fresh file keeps
/// its profile.
fn open_document(path: &Path, profile: Option<&str>) -> Result<toml_edit::DocumentMut> {
    let existing = std::fs::read_to_string(path).ok();
    let mut doc: toml_edit::DocumentMut = match existing.as_deref() {
        Some(raw) if !raw.trim().is_empty() => raw.parse().map_err(|err| {
            SystemError::Config(format!(
                "{} lässt sich nicht bearbeiten: {err}",
                path.display()
            ))
        })?,
        _ => toml_edit::DocumentMut::new(),
    };
    if doc.get("profile").is_none() {
        if let Some(profile) = profile {
            doc["profile"] = toml_edit::value(profile);
        }
    }
    Ok(doc)
}

/// Render only the ACME contacts. Never replace an unreadable configuration.
pub fn render_acme_contacts(path: &Path, contacts: &str) -> Result<String> {
    if !crate::config::valid_acme_contacts(contacts) {
        return Err(SystemError::Invalid(
            "Bitte gültige E-Mail-Adressen durch Kommas trennen.".into(),
        ));
    }
    let raw = std::fs::read_to_string(path).map_err(|_| {
        SystemError::Config("Die Konfigurationsdatei konnte nicht gelesen werden.".into())
    })?;
    let mut doc: toml_edit::DocumentMut = raw.parse().map_err(|_| {
        SystemError::Config("Die Konfigurationsdatei enthält ungültiges TOML.".into())
    })?;
    doc["acme_email"] = toml_edit::value(contacts.trim());
    Ok(doc.to_string())
}

/// Write a body that was rendered elsewhere — the daemon's half of `/settings`.
///
/// `panel-web` cannot write `/etc/kodimans/panel.toml` (unprivileged user,
/// `ProtectSystem=strict`), so it renders with [`Settings::render`] and sends
/// the text over the socket. The body is parsed before it replaces anything:
/// a truncated or broken document must not become the file the daemon starts
/// from. `profile` has to be in it for the same reason `open_document` sets it
/// — a file without a profile silently falls back to `local-nginx` and points
/// at other paths.
pub fn write_config(path: &Path, body: &str) -> Result<()> {
    let doc: toml_edit::DocumentMut = body
        .parse()
        .map_err(|err| SystemError::Invalid(format!("Das ist kein TOML-Dokument: {err}")))?;
    if doc.get("profile").is_none() {
        return Err(SystemError::Invalid(
            "Dem Dokument fehlt `profile` — so geschrieben fiele das Panel auf `local-nginx` \
             zurück und zeigte auf andere Pfade."
                .into(),
        ));
    }
    write_atomic(path, body)
}

/// Write via a temporary file in the same directory and a rename, so a crash
/// cannot leave half a configuration behind.
fn write_atomic(path: &Path, body: &str) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| SystemError::io(parent, e))?;

    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, body).map_err(|e| SystemError::io(&tmp, e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640))
            .map_err(|e| SystemError::io(&tmp, e))?;
    }

    std::fs::rename(&tmp, path).map_err(|e| SystemError::io(path, e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            listen: "127.0.0.1:8444".into(),
            session_hours: 12,
            password_min_len: 12,
            allowed_networks: vec!["203.0.113.0/24".into(), "10.1.2.3".into()],
            audit_keep_days: Some(90),
            timezone: "Europe/Berlin".into(),
            acme_email: String::new(),
            acme_directory: String::new(),
        }
    }

    #[test]
    fn parses_addresses_and_ranges() {
        let net = Net::parse("203.0.113.0/24").unwrap();
        assert!(net.contains("203.0.113.7".parse().unwrap()));
        assert!(!net.contains("203.0.114.7".parse().unwrap()));

        let host = Net::parse("10.1.2.3").unwrap();
        assert!(host.contains("10.1.2.3".parse().unwrap()));
        assert!(!host.contains("10.1.2.4".parse().unwrap()));
        assert_eq!(host.as_str(), "10.1.2.3");

        let v6 = Net::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        // A v4 range never matches a v6 address.
        assert!(!v6.contains("10.1.2.3".parse().unwrap()));
    }

    #[test]
    fn rejects_broken_ranges() {
        for bad in ["", " ", "1.2.3.4/33", "2001:db8::/129", "1.2.3/24", "x.y.z"] {
            assert!(Net::parse(bad).is_err(), "`{bad}` must be rejected");
        }
    }

    #[test]
    fn zero_prefix_matches_everything() {
        let any = Net::parse("0.0.0.0/0").unwrap();
        assert!(any.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn round_trips_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        std::fs::write(
            &path,
            "# my settings\nprofile = \"production\"\nroot = \"/var/lib/paneld\"\n",
        )
        .unwrap();

        let wanted = settings();
        wanted.write(&path, Some("production")).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("# my settings"), "comments survive: {raw}");
        assert!(raw.contains("root = \"/var/lib/paneld\""), "{raw}");

        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.listen, "127.0.0.1:8444");
        assert_eq!(loaded.session_hours, 12);
        assert_eq!(loaded.password_min_len, 12);
        assert_eq!(loaded.allowed_networks, wanted.allowed_networks);
        assert_eq!(loaded.audit_keep_days, Some(90));
        assert_eq!(loaded.timezone, "Europe/Berlin");
    }

    #[test]
    fn clears_optional_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        settings().write(&path, Some("production")).unwrap();

        let mut cleared = settings();
        cleared.audit_keep_days = None;
        cleared.timezone = String::new();
        cleared.allowed_networks.clear();
        cleared.write(&path, Some("production")).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("audit_keep_days"), "{raw}");
        assert!(!raw.contains("timezone"), "{raw}");
        assert!(!raw.contains("allowed_networks"), "{raw}");

        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.audit_keep_days, None);
        assert!(loaded.allowed_networks.is_empty());
    }

    #[test]
    fn a_new_file_keeps_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");

        settings().write(&path, Some("production")).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("profile = \"production\""), "{raw}");
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.profile, crate::config::ProfileKind::Production);
    }

    #[test]
    fn refuses_values_the_page_must_not_store() {
        let mut bad = settings();
        bad.listen = "nirgendwo".into();
        assert!(bad.validate().is_err());

        let mut bad = settings();
        bad.session_hours = 0;
        assert!(bad.validate().is_err());

        let mut bad = settings();
        bad.password_min_len = 4;
        assert!(bad.validate().is_err());

        let mut bad = settings();
        bad.audit_keep_days = Some(0);
        assert!(bad.validate().is_err());

        let mut bad = settings();
        bad.timezone = "../etc/passwd".into();
        assert!(bad.validate().is_err());

        let mut bad = settings();
        bad.allowed_networks = vec!["keine-ip".into()];
        assert!(bad.validate().is_err());
    }

    /// The ACME fields go through the form, so the page has to refuse what the
    /// loader would refuse on the next start — a broken address would otherwise
    /// only surface when the first certificate order fails.
    #[test]
    fn refuses_broken_acme_values() {
        let mut bad = settings();
        bad.acme_email = "admin".into();
        assert!(bad.validate().is_err());

        let mut bad = settings();
        bad.acme_email = "admin@".into();
        assert!(bad.validate().is_err());

        let mut bad = settings();
        bad.acme_email = "a@b.example\nroot".into();
        assert!(bad.validate().is_err());

        let mut bad = settings();
        bad.acme_email = "admin@example.com".into();
        bad.acme_directory = "http://acme.example/directory".into();
        assert!(bad.validate().is_err(), "plain http is not an ACME CA");

        let mut bad = settings();
        bad.acme_directory = "https://acme.example/dir ectory".into();
        assert!(bad.validate().is_err());

        // An empty address is the documented way to switch Let's Encrypt off.
        let mut off = settings();
        off.acme_email = String::new();
        assert!(off.validate().is_ok());
    }

    /// The values the operator types on `/settings` have to end up in the file
    /// in the shape `Config::load` + `Config::acme()` expect: trimmed, and gone
    /// again when the field is cleared.
    #[test]
    fn acme_settings_survive_the_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");

        let mut wanted = settings();
        wanted.acme_email = " ops@example.com ".into();
        wanted.acme_directory = format!(" {} ", crate::acme::LETS_ENCRYPT_STAGING);
        wanted.write(&path, Some("production")).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("acme_email = \"ops@example.com\""), "{raw}");

        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.acme_email.as_deref(), Some("ops@example.com"));
        let acme = loaded.acme().expect("an address enables ACME");
        assert_eq!(acme.email.as_deref(), Some("ops@example.com"));
        assert_eq!(acme.directory, crate::acme::LETS_ENCRYPT_STAGING);

        let mut cleared = wanted.clone();
        cleared.acme_email = String::new();
        cleared.acme_directory = String::new();
        cleared.write(&path, Some("production")).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("acme_email"), "{raw}");
        assert!(!raw.contains("acme_directory"), "{raw}");
        let loaded = Config::load(&path).unwrap();
        assert!(loaded.acme().is_none(), "no address, no ACME");
    }

    /// The EAB HMAC key is a secret and never part of the form; a save must not
    /// drop it just because the page only knows about the address.
    #[test]
    fn a_save_keeps_the_external_account_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        std::fs::write(
            &path,
            "profile = \"production\"\nacme_eab_kid = \"kid-42\"\n\
             acme_eab_hmac = \"c2VjcmV0LXNlY3JldC1zZWNyZXQ\"\n",
        )
        .unwrap();

        let mut wanted = settings();
        wanted.acme_email = "ops@example.com".into();
        wanted.write(&path, Some("production")).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("acme_eab_kid = \"kid-42\""), "{raw}");
        assert!(
            raw.contains("acme_eab_hmac = \"c2VjcmV0LXNlY3JldC1zZWNyZXQ\""),
            "{raw}"
        );
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.acme_eab_kid.as_deref(), Some("kid-42"));
    }

    #[test]
    fn an_invalid_value_never_reaches_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        let mut bad = settings();
        bad.listen = "nirgendwo".into();
        assert!(bad.write(&path, None).is_err());
        assert!(!path.exists(), "a rejected write must not create a file");
    }

    #[test]
    fn empty_filter_allows_everything() {
        let mut open = settings();
        open.allowed_networks.clear();
        assert!(open.networks().unwrap().is_empty());
    }

    #[test]
    fn render_returns_the_file_without_writing_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        assert!(!path.exists());

        let body = settings().render(&path, Some("production")).unwrap();
        assert!(body.contains("listen = \"127.0.0.1:8444\""), "{body}");
        assert!(body.contains("profile = \"production\""), "{body}");
        assert!(!path.exists(), "render must not touch the disk");
    }

    #[test]
    fn a_rendered_body_written_by_someone_else_is_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        std::fs::write(
            &path,
            "# my settings\nprofile = \"production\"\nroot = \"/var/lib/paneld\"\n",
        )
        .unwrap();

        let body = settings().render(&path, Some("production")).unwrap();
        write_config(&path, &body).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("# my settings"), "comments survive: {raw}");
        assert!(raw.contains("root = \"/var/lib/paneld\""), "{raw}");
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.listen, "127.0.0.1:8444");
        assert_eq!(loaded.allowed_networks, settings().allowed_networks);
    }

    #[test]
    fn write_config_refuses_broken_documents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        std::fs::write(
            &path,
            "profile = \"production\"\nlisten = \"127.0.0.1:8444\"\n",
        )
        .unwrap();

        // Not TOML at all.
        assert!(write_config(&path, "listen = ").is_err());
        // Valid TOML, but without the profile the panel would fall back to
        // `local-nginx` and point at other paths.
        assert!(write_config(&path, "listen = \"127.0.0.1:8444\"\n").is_err());

        let raw = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            raw,
            "profile = \"production\"\nlisten = \"127.0.0.1:8444\"\n"
        );
    }
}
