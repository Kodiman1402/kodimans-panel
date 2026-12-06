//! `Request::SecurityAudit`: the read-only hardening check behind `/security`.
//!
//! Every verdict comes from a source the daemon already reads: `sshd -T`, the
//! `panel.toml` that was loaded at startup, `ufw`, `fail2ban-client`, the
//! certificate directories, the update report, the backup directory and the
//! installed PHP trees. The one thing the daemon cannot see — the accounts in
//! `panel.db` — arrives as a list of `SecurityAdmin` from the web layer; the
//! daemon only judges what it is told, it never reads the database.
//!
//! Three rules shape this module:
//! * **The audit writes nothing.** No file is created, no service touched, no
//!   configuration repaired. The page lists decisions; the operator makes them.
//! * **A check that cannot run is a warning, not a pass.** A host where
//!   `sshd -T` fails is not proven hardened, and the report says so instead of
//!   painting a green line.
//! * **Every check is a pure function** over the facts it needs, so each one
//!   has its own test with a fixture string instead of a machine underneath.

use std::path::Path;

use panel_core::Slug;
use panel_ipc::{
    FirewallReport, JailReport, Response, SecurityAdmin, SecurityCheck, SecurityLevel,
    SecurityReport,
};
use panel_system::{backup, Layout, UpdateTarget};

use crate::DaemonState;

/// Date the EOL table was last compared against php.net. Bump both together.
const PHP_EOL_DATE: &str = "2026-12-03";

/// Maintenance ends of the PHP branches the panel can serve.
///
/// Deliberately a table in the code: an audit that asks the network on every
/// page load would be a hidden dependency and an outbound connection the
/// operator did not ask for. A branch that is missing here is reported as
/// unknown rather than as fine.
const PHP_EOL: [(&str, &str); 6] = [
    ("7.4", "2022-11-28"),
    ("8.0", "2023-11-26"),
    ("8.1", "2025-12-31"),
    ("8.2", "2026-12-31"),
    ("8.3", "2027-12-31"),
    ("8.4", "2028-12-31"),
];

/// Days before the end of maintenance at which the check starts to warn.
const EOL_WARN_DAYS: i64 = 90;

/// How old the newest backup may be before the report warns.
const BACKUP_MAX_DAYS: i64 = 7;

/// Days of certificate validity the check wants to see left.
const TLS_MIN_DAYS: i64 = 14;

/// TCP ports a database must not answer on for the whole internet.
///
/// MariaDB's `3306` is the only one the panel installs; `33060` is listed
/// because a MySQL 8 host would otherwise pass while its X protocol is open.
const DATABASE_PORTS: [u16; 2] = [3306, 33060];

/// How long the host checks are reused, in seconds.
///
/// The dashboard shows a counter and `/security` the full list; both come from
/// the same snapshot, so opening the status page does not start `openssl` per
/// site again. A minute is short enough that a fix shows up after a reload and
/// long enough that refreshing the page does not hammer the host.
const CACHE_SECS: i64 = 60;

/// Run every check and return the report, worst first.
///
/// The host checks are cached (see [`CACHE_SECS`]); the account check is always
/// fresh because it depends on the request, not on the host.
pub fn audit(state: &DaemonState, admins: &[SecurityAdmin]) -> SecurityReport {
    let mut report = SecurityReport {
        checks: host_checks(state),
    };
    report.checks.push(admin_2fa(admins));
    report.sort();
    report
}

/// The eleven host checks, from the cache or freshly collected.
fn host_checks(state: &DaemonState) -> Vec<SecurityCheck> {
    let now = unix_now();
    if let Ok(cache) = state.security_cache.lock() {
        if let Some((at, checks)) = cache.as_ref() {
            if now - at < CACHE_SECS {
                return checks.clone();
            }
        }
    }

    let checks = collect(state, now);
    if let Ok(mut cache) = state.security_cache.lock() {
        *cache = Some((now, checks.clone()));
    }
    checks
}

/// Read every source once and turn it into verdicts.
fn collect(state: &DaemonState, now: i64) -> Vec<SecurityCheck> {
    let sshd = sshd_effective();
    if sshd.is_none() {
        tracing::warn!("`sshd -T` did not answer; SSH checks are reported as unknown");
    }

    let firewall = match crate::firewall::status(
        state.firewall.as_ref(),
        state.ufw_files.as_ref(),
        &state.ufw_paths,
        state.config.ssh_port,
    ) {
        Response::Firewall(report) => Some(report),
        _ => None,
    };
    let jails = match crate::fail2ban::status(state.jails.as_ref(), &state.config.fail2ban_etc) {
        Response::Jails(report) => Some(report),
        _ => None,
    };
    let updates = state.updater.report();
    let versions: Vec<String> = state
        .php
        .installed_versions()
        .iter()
        .map(|version| version.as_str().to_string())
        .collect();
    let db_path = state.config.db_path();

    vec![
        ssh_password_auth(sshd.as_deref()),
        ssh_root_login(sshd.as_deref()),
        panel_listen(&state.config.listen),
        toml_perms(
            state.config_path.as_deref(),
            file_perms(state.config_path.as_deref()),
        ),
        db_perms(&db_path, file_perms(Some(&db_path))),
        tls_every_site(&site_tls(&state.layout)),
        fail2ban_active(jails.as_ref()),
        firewall_active(firewall.as_ref()),
        updates_pending(updates.package(UpdateTarget::Panel)),
        backup_age(newest_backup(), now),
        php_eol(&versions, now),
    ]
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// Effective sshd configuration (`sshd -T`), once per audit.
///
/// `sshd -T` needs root, which is exactly the process that runs this. On a host
/// without OpenSSH (a container, the macOS development box) the call fails and
/// the SSH checks report "unknown".
fn sshd_effective() -> Option<String> {
    for bin in ["/usr/sbin/sshd", "/usr/bin/sshd", "sshd"] {
        let output = match std::process::Command::new(bin)
            .arg("-T")
            .stdin(std::process::Stdio::null())
            .output()
        {
            Ok(output) => output,
            Err(_) => continue,
        };
        if output.status.success() {
            return Some(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        // The binary exists but refused (no host key, no root): no point in
        // trying another path for the same program.
        tracing::debug!(bin, status = ?output.status.code(), "`sshd -T` failed");
        return None;
    }
    None
}

/// Mode and owner of one file, the two facts the permission checks need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FilePerms {
    mode: u32,
    uid: u32,
}

#[cfg(unix)]
fn file_perms(path: Option<&Path>) -> Option<FilePerms> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::symlink_metadata(path?).ok()?;
    Some(FilePerms {
        mode: meta.mode() & 0o777,
        uid: meta.uid(),
    })
}

#[cfg(not(unix))]
fn file_perms(_path: Option<&Path>) -> Option<FilePerms> {
    None
}

/// One vhost's TLS state, as the certificate module reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SiteTls {
    slug: String,
    /// The vhost carries an `ssl_certificate` directive.
    tls: bool,
    /// `None` when the certificate could not be read.
    days_left: Option<i64>,
    /// Why the certificate is unusable, if it is.
    error: Option<String>,
}

/// TLS state of every site nginx currently serves.
///
/// The set comes from `sites-enabled`, not from a database: whatever file is
/// linked there is a site the host answers for right now. A vhost without
/// `ssl_certificate` is a plain HTTP site and is reported as one.
fn site_tls(layout: &Layout) -> Vec<SiteTls> {
    let mut sites = Vec::new();
    let Ok(entries) = std::fs::read_dir(&layout.sites_enabled) else {
        return sites;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(stem) = name.to_str().and_then(|name| name.strip_suffix(".conf")) else {
            continue;
        };
        let Ok(slug) = Slug::parse(stem) else {
            continue;
        };
        let conf = std::fs::read_to_string(entry.path()).unwrap_or_default();
        if !conf.contains("ssl_certificate") {
            sites.push(SiteTls {
                slug: slug.to_string(),
                tls: false,
                days_left: None,
                error: None,
            });
            continue;
        }

        let (days_left, error) = match crate::certificates::status(layout, None, slug.as_str()) {
            Response::Certificate(report) => (report.days_left, report.error),
            _ => (None, Some("Zertifikat nicht lesbar".to_string())),
        };
        sites.push(SiteTls {
            slug: slug.to_string(),
            tls: true,
            days_left,
            error,
        });
    }

    sites.sort_by(|a, b| a.slug.cmp(&b.slug));
    sites
}

/// Newest modification time in the backup directory, in Unix seconds.
fn newest_backup() -> Option<i64> {
    let files = backup::list(&backup::dir()).ok()?;
    files.iter().map(|file| file.modified).max()
}

/// Compress a list of names into one sentence fragment, capped.
///
/// A host with forty sites must not push forty names into one table cell; the
/// page is a verdict, and the first few names are enough to start looking.
fn names(list: &[String]) -> String {
    const MAX: usize = 3;
    if list.len() <= MAX {
        return list.join(", ");
    }
    format!(
        "{}, und {} weitere",
        list[..MAX].join(", "),
        list.len() - MAX
    )
}

/// `true` when `mode` is `0600` or stricter: nobody but the owner reads it.
fn root_only(mode: u32) -> bool {
    mode & 0o077 == 0
}

// ---------------------------------------------------------------- SSH ----

/// Password logins are the attack surface every botnet scans for.
fn ssh_password_auth(sshd: Option<&str>) -> SecurityCheck {
    let Some(sshd) = sshd else {
        return SecurityCheck::new(
            "ssh-password-auth",
            SecurityLevel::Warn,
            "SSH: Passwort-Anmeldung",
            "`sshd -T` lieferte keine Auskunft — die Einstellung ist ungeprüft.",
            "Auf dem Host `sshd -T | grep -i passwordauthentication` prüfen; der \
             Daemon braucht dafür root und eine laufende sshd-Konfiguration.",
        );
    };

    match sshd_value(sshd, "passwordauthentication") {
        Some(value) if value.eq_ignore_ascii_case("yes") => SecurityCheck::new(
            "ssh-password-auth",
            SecurityLevel::Warn,
            "SSH: Passwort-Anmeldung",
            "`sshd -T` meldet `passwordauthentication yes` — Passwörter sind per \
             Brute Force angreifbar.",
            "In `/etc/ssh/sshd_config` (oder `/etc/ssh/sshd_config.d/*.conf`) \
             `PasswordAuthentication no` setzen, mit `sshd -t` prüfen und \
             `systemctl reload ssh` ausführen. Vorher die Schlüssel-Anmeldung testen.",
        ),
        Some(value) => SecurityCheck::new(
            "ssh-password-auth",
            SecurityLevel::Ok,
            "SSH: Passwort-Anmeldung",
            format!(
                "`sshd -T` meldet `passwordauthentication {value}` — nur Schlüssel \
                 werden akzeptiert."
            ),
            "Nichts zu tun.",
        ),
        None => SecurityCheck::new(
            "ssh-password-auth",
            SecurityLevel::Warn,
            "SSH: Passwort-Anmeldung",
            "Die Ausgabe von `sshd -T` enthält kein `passwordauthentication`.",
            "Die sshd-Konfiguration prüfen; ohne diese Zeile ist die Vorgabe der \
             Distribution unbekannt.",
        ),
    }
}

/// One value out of `sshd -T` for a case-insensitive key.
fn sshd_value<'a>(sshd: &'a str, key: &str) -> Option<&'a str> {
    sshd.lines().find_map(|line| {
        let (name, value) = line.trim().split_once(char::is_whitespace)?;
        name.eq_ignore_ascii_case(key)
            .then(|| value.trim())
            .filter(|value| !value.is_empty())
    })
}

/// Root over SSH is the most valuable credential on the host.
///
/// `prohibit-password` and `forced-commands-only` are fine: they need a key or
/// a forced command, not a password.
fn ssh_root_login(sshd: Option<&str>) -> SecurityCheck {
    let Some(sshd) = sshd else {
        return SecurityCheck::new(
            "ssh-root-login",
            SecurityLevel::Warn,
            "SSH: Root-Anmeldung",
            "`sshd -T` lieferte keine Auskunft — die Einstellung ist ungeprüft.",
            "Auf dem Host `sshd -T | grep -i permitrootlogin` prüfen.",
        );
    };

    match sshd_value(sshd, "permitrootlogin") {
        Some(value) if value.eq_ignore_ascii_case("yes") => SecurityCheck::new(
            "ssh-root-login",
            SecurityLevel::Warn,
            "SSH: Root-Anmeldung",
            "`sshd -T` meldet `permitrootlogin yes` — root darf sich mit Passwort \
             oder Schlüssel anmelden.",
            "`PermitRootLogin prohibit-password` setzen und die Arbeit über ein \
             normales Konto mit `sudo` erledigen.",
        ),
        Some(value) => SecurityCheck::new(
            "ssh-root-login",
            SecurityLevel::Ok,
            "SSH: Root-Anmeldung",
            format!("`sshd -T` meldet `permitrootlogin {value}`."),
            "Nichts zu tun.",
        ),
        None => SecurityCheck::new(
            "ssh-root-login",
            SecurityLevel::Warn,
            "SSH: Root-Anmeldung",
            "Die Ausgabe von `sshd -T` enthält kein `permitrootlogin`.",
            "Die sshd-Konfiguration prüfen; ohne diese Zeile ist die Vorgabe der \
             Distribution unbekannt.",
        ),
    }
}

// -------------------------------------------------------------- Panel ----

/// The panel itself must not be reachable from the internet.
///
/// Without a reverse proxy in front of it, the login page would answer on
/// whatever address `listen` names — and the session cookie is not `Secure`.
fn panel_listen(listen: &str) -> SecurityCheck {
    let host = listen_host(listen);
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);

    if loopback {
        return SecurityCheck::new(
            "panel-listen",
            SecurityLevel::Ok,
            "Panel: Bindeadresse",
            format!("`listen = \"{listen}\"` — nur die Loopback-Adresse."),
            "Nichts zu tun.",
        );
    }

    let what = if host.is_empty() || host == "0.0.0.0" || host == "::" {
        "alle Adressen"
    } else {
        host
    };
    SecurityCheck::new(
        "panel-listen",
        SecurityLevel::Warn,
        "Panel: Bindeadresse",
        format!("`listen = \"{listen}\"` — das Panel hört auf {what}."),
        "In `panel.toml` `listen = \"127.0.0.1:8080\"` setzen und das Panel über \
         nginx (HTTPS) veröffentlichen; sonst ist die Anmeldung ohne TLS erreichbar.",
    )
}

/// Host part of a listen address: `[::1]:8080`, `127.0.0.1:80`, `8080`.
fn listen_host(listen: &str) -> &str {
    let listen = listen.trim();
    if let Some(rest) = listen.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host;
        }
    }
    match listen.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => listen,
    }
}

/// `panel.toml` carries paths and the mail password of the notifier — it is a
/// secret file, not a configuration sample.
fn toml_perms(path: Option<&Path>, perms: Option<FilePerms>) -> SecurityCheck {
    let Some(path) = path else {
        return SecurityCheck::new(
            "panel-toml-perms",
            SecurityLevel::Ok,
            "Rechte: panel.toml",
            "Der Daemon läuft auf Profil-Vorgaben; es gibt keine `panel.toml`.",
            "Nichts zu tun. Sobald eine Datei angelegt wird, gilt 0640 root:root.",
        );
    };

    let Some(perms) = perms else {
        return SecurityCheck::new(
            "panel-toml-perms",
            SecurityLevel::Warn,
            "Rechte: panel.toml",
            format!("{} ist nicht lesbar.", path.display()),
            "Prüfen, ob der Pfad aus `--config` stimmt und die Datei existiert.",
        );
    };

    // 0640 is the documented mode: group `panel` may read (the UI needs the
    // token path), everybody else must not.
    let too_open = perms.mode & 0o137 != 0;
    let root_owned = perms.uid == 0;
    let level = if too_open || !root_owned {
        SecurityLevel::Warn
    } else {
        SecurityLevel::Ok
    };
    let finding = format!(
        "{}: Rechte {:04o}, Eigentümer {}.",
        path.display(),
        perms.mode,
        if root_owned { "root" } else { "nicht root" }
    );
    let action = if level == SecurityLevel::Ok {
        "Nichts zu tun."
    } else {
        "`chown root:panel /etc/kodimans/panel.toml && chmod 0640 \
         /etc/kodimans/panel.toml` ausführen — die Datei enthält Zugangsdaten."
    };

    SecurityCheck::new(
        "panel-toml-perms",
        level,
        "Rechte: panel.toml",
        finding,
        action,
    )
}

/// `panel.db` holds the session table and the Argon2id hashes.
fn db_perms(path: &Path, perms: Option<FilePerms>) -> SecurityCheck {
    let Some(perms) = perms else {
        // No database yet: a host before `/setup` has nothing to protect.
        return SecurityCheck::new(
            "panel-db-perms",
            SecurityLevel::Ok,
            "Rechte: panel.db",
            format!("{} gibt es noch nicht.", path.display()),
            "Nichts zu tun.",
        );
    };

    if root_only(perms.mode) {
        SecurityCheck::new(
            "panel-db-perms",
            SecurityLevel::Ok,
            "Rechte: panel.db",
            format!(
                "{}: Rechte {:04o} — nur der Eigentümer liest.",
                path.display(),
                perms.mode
            ),
            "Nichts zu tun.",
        )
    } else {
        SecurityCheck::new(
            "panel-db-perms",
            SecurityLevel::Warn,
            "Rechte: panel.db",
            format!(
                "{}: Rechte {:04o} — Gruppe oder andere dürfen die Datei lesen.",
                path.display(),
                perms.mode
            ),
            "`chmod 0600 /etc/kodimans/panel.db` ausführen; die Datei enthält \
             Sitzungen und Passwort-Hashes.",
        )
    }
}

// ----------------------------------------------------------------- TLS ----

/// Every site the host serves must have a certificate that lasts.
///
/// A missing or expired certificate is `critical`: the site answers with a
/// browser warning, which is worse than no TLS at all. A site without TLS and a
/// certificate inside the renewal window are warnings — the first is a
/// decision, the second is a deadline.
fn tls_every_site(sites: &[SiteTls]) -> SecurityCheck {
    let id = "tls-every-site";
    let title = "TLS: Zertifikate aller Sites";

    if sites.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Ok,
            title,
            "Noch keine Site aktiv — es gibt nichts zu schützen.",
            "Nichts zu tun.",
        );
    }

    let mut broken: Vec<String> = Vec::new();
    let mut soon: Vec<String> = Vec::new();
    let mut plain: Vec<String> = Vec::new();
    let mut least = i64::MAX;

    for site in sites {
        if !site.tls {
            plain.push(site.slug.clone());
            continue;
        }
        match (site.days_left, &site.error) {
            (Some(days), _) if days > TLS_MIN_DAYS => least = least.min(days),
            (Some(days), _) if days > 0 => {
                least = least.min(days);
                soon.push(format!("{} ({days} Tage)", site.slug));
            }
            (Some(days), _) => {
                broken.push(format!("{} (abgelaufen vor {} Tagen)", site.slug, -days))
            }
            (None, Some(error)) => broken.push(format!("{} ({error})", site.slug)),
            (None, None) => broken.push(site.slug.clone()),
        }
    }

    if !broken.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Critical,
            title,
            format!("Ohne gültiges Zertifikat: {}.", names(&broken)),
            "Unter `/certificates` neu ausstellen; bei einer ACME-Site die Erneuerung \
             im Journal (`journalctl -u paneld`) prüfen.",
        );
    }

    if !soon.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!(
                "Läuft in höchstens {TLS_MIN_DAYS} Tagen ab: {}.",
                names(&soon)
            ),
            "Erneuerung anstoßen: unter `/certificates` neu ausstellen oder die \
             ACME-Erneuerung abwarten und danach erneut prüfen.",
        );
    }

    if !plain.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!("Ohne TLS ausgeliefert: {}.", names(&plain)),
            "Unter `/sites/<slug>` TLS aktivieren und ein Zertifikat ausstellen — \
             sonst gehen Zugangsdaten im Klartext über die Leitung.",
        );
    }

    let least = if least == i64::MAX {
        TLS_MIN_DAYS
    } else {
        least
    };
    SecurityCheck::new(
        id,
        SecurityLevel::Ok,
        title,
        format!(
            "{} Site(s) mit gültigem Zertifikat; das nächste läuft in {least} Tagen ab.",
            sites.len()
        ),
        "Nichts zu tun.",
    )
}

// ------------------------------------------------------------ fail2ban ----

/// fail2ban is what turns a brute-force run into a blocked address.
fn fail2ban_active(report: Option<&JailReport>) -> SecurityCheck {
    let id = "fail2ban-active";
    let title = "fail2ban: sshd-Jail";
    let install = "fail2ban installieren (`apt-get install fail2ban`), in \
                   `/etc/fail2ban/jail.local` `[sshd] enabled = true` eintragen und \
                   `systemctl enable --now fail2ban` ausführen.";

    let Some(report) = report else {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            "Der Jail-Status konnte nicht gelesen werden (IPC-Antwort unerwartet).",
            install,
        );
    };

    if !report.available {
        let why = report.note.as_deref().unwrap_or("kein Grund angegeben");
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!("fail2ban antwortet nicht: {why}"),
            install,
        );
    }

    let running = report.jails.iter().filter(|jail| jail.on).count();
    let banned: u64 = report.jails.iter().map(|jail| jail.currently_banned).sum();

    match report.jails.iter().find(|jail| jail.name == "sshd") {
        None => SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!(
                "Keine `sshd`-Jail eingerichtet; {running} andere Jail(s) laufen, \
                 {banned} Adresse(n) gesperrt."
            ),
            install,
        ),
        Some(jail) if !jail.on => SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!(
                "Die `sshd`-Jail ist gestoppt ({running} andere laufen, {banned} Adressen gesperrt)."
            ),
            "Auf `/fail2ban` die `sshd`-Jail einschalten; nach einem Neustart von \
             fail2ban gilt wieder `jail.local`.",
        ),
        Some(jail) => SecurityCheck::new(
            id,
            SecurityLevel::Ok,
            title,
            format!(
                "`sshd`-Jail aktiv; {running} Jail(s) laufen, {} Adresse(n) gerade gesperrt.",
                jail.currently_banned
            ),
            "Nichts zu tun.",
        ),
    }
}

// ------------------------------------------------------------ firewall ----

/// A database that answers on `0.0.0.0/0` is reachable by every scanner.
fn firewall_active(report: Option<&FirewallReport>) -> SecurityCheck {
    let id = "firewall-active";
    let title = "Firewall: ufw";

    let Some(report) = report else {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            "Der `ufw`-Status konnte nicht gelesen werden.",
            "Auf dem Host `ufw status verbose` prüfen; der Daemon braucht dafür root.",
        );
    };

    if !report.available {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            "`ufw` ist auf diesem Host nicht installiert — es gibt keine Paketfilter-Regeln.",
            "`apt-get install ufw` ausführen, auf `/firewall` den SSH-Port erlauben und \
             die Firewall einschalten. Die Seite verhindert, dass du dich aussperrst.",
        );
    }

    // Only `allow` and `limit` open a port; `deny` rules are what we want.
    let exposed: Vec<String> = report
        .rules
        .iter()
        .filter(|rule| rule.action == "allow" || rule.action == "limit")
        // A portless rule (`deny from <ip>`) opens nothing at all.
        .filter(|rule| rule.port.is_some_and(|port| DATABASE_PORTS.contains(&port)))
        .filter(|rule| match rule.from.as_deref() {
            None => true,
            Some(from) => {
                let from = from.trim();
                from == "Anywhere" || from == "0.0.0.0/0" || from == "::/0"
            }
        })
        .map(|rule| format!("{}/{}", rule.port.unwrap_or_default(), rule.proto))
        .collect();

    if !exposed.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!(
                "Datenbank-Port von überall erreichbar: {} ({} Regeln insgesamt).",
                names(&exposed),
                report.rules.len()
            ),
            "Auf `/firewall` die Regel entfernen oder auf `127.0.0.1` begrenzen — \
             das Panel spricht MariaDB über den Unix-Socket.",
        );
    }

    if !report.enabled {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!(
                "`ufw` ist installiert, aber inaktiv ({} gespeicherte Regeln).",
                report.rules.len()
            ),
            "Auf `/firewall` die Firewall einschalten; die Seite prüft vorher, dass der \
             SSH-Port erlaubt bleibt.",
        );
    }

    SecurityCheck::new(
        id,
        SecurityLevel::Ok,
        title,
        format!(
            "`ufw` aktiv (`{}` eingehend), {} Regel(n); kein Datenbank-Port offen.",
            report.default_incoming,
            report.rules.len()
        ),
        "Nichts zu tun.",
    )
}

// ------------------------------------------------------------- updates ----

/// An old panel on a public host is a known vulnerability with a URL.
fn updates_pending(package: Option<&panel_system::UpdatePackage>) -> SecurityCheck {
    let id = "updates-pending";
    let title = "Updates: Panel-Paket";

    let Some(package) = package else {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            "Der Update-Bericht enthält kein Panel-Paket — die Version ist unbekannt.",
            "Auf `/update` den Index erneuern (`apt-get update`) und den Bericht neu laden.",
        );
    };

    if !package.known() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!(
                "`{}` ist keiner apt-Quelle bekannt — es kommen keine Updates an.",
                package.package
            ),
            "Das signierte Repository `kodimans-panel-archive` eintragen (siehe \
             `docs/INSTALL-UBUNTU.md`); erst danach meldet `/update` neue Versionen.",
        );
    }

    if package.upgradable() {
        let installed = package.installed.as_deref().unwrap_or("nicht installiert");
        let candidate = package.candidate.as_deref().unwrap_or("unbekannt");
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!(
                "`{}`: installiert {installed}, verfügbar {candidate}.",
                package.package
            ),
            "Auf `/update` das Panel aktualisieren; der Lauf läuft als eigener Dienst \
             und ist im Journal nachvollziehbar.",
        );
    }

    SecurityCheck::new(
        id,
        SecurityLevel::Ok,
        title,
        format!(
            "`{}` ist aktuell ({}).",
            package.package,
            package.installed.as_deref().unwrap_or("Version unbekannt")
        ),
        "Nichts zu tun.",
    )
}

// ------------------------------------------------------------- backups ----

/// A backup older than a week is not a backup, it is a memory.
fn backup_age(newest: Option<i64>, now: i64) -> SecurityCheck {
    let id = "backup-age";
    let title = "Backups: Alter";

    let Some(newest) = newest else {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            "Im Sicherungsverzeichnis liegt keine Kopie.",
            "Auf `/backups` eine Sicherung starten und prüfen, ob \
             `panel-backup.timer` aktiv ist (`systemctl list-timers panel-backup.timer`).",
        );
    };

    let days = (now - newest).div_euclid(86_400);
    if days > BACKUP_MAX_DAYS {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!("Die jüngste Sicherung ist {days} Tage alt (Grenze: {BACKUP_MAX_DAYS})."),
            "Auf `/backups` eine Sicherung starten; bleibt sie die einzige, läuft der \
             Timer nicht (`systemctl status panel-backup.timer`).",
        );
    }

    SecurityCheck::new(
        id,
        SecurityLevel::Ok,
        title,
        format!("Die jüngste Sicherung ist {days} Tag(e) alt."),
        "Nichts zu tun.",
    )
}

// ------------------------------------------------------------ accounts ----

/// The admin account can change everything; a second factor is the only thing
/// between a stolen password and the host.
fn admin_2fa(admins: &[SecurityAdmin]) -> SecurityCheck {
    let id = "admin-2fa";
    let title = "Konten: zweiter Faktor";

    if admins.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            "Es wurden keine Admin-Konten gemeldet — die Prüfung konnte nicht laufen.",
            "Auf `/users` prüfen, ob ein `admin`-Konto existiert; die Seite meldet \
             ihre Konten selbst.",
        );
    }

    let open: Vec<String> = admins
        .iter()
        .filter(|admin| !admin.two_factor)
        .map(|admin| admin.username.clone())
        .collect();

    if open.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Ok,
            title,
            format!(
                "Alle {} Admin-Konto/Konten haben einen bestätigten zweiten Faktor.",
                admins.len()
            ),
            "Nichts zu tun.",
        );
    }

    SecurityCheck::new(
        id,
        SecurityLevel::Warn,
        title,
        format!(
            "Ohne zweiten Faktor: {} (von {} Admin-Konto/Konten).",
            names(&open),
            admins.len()
        ),
        "Unter `/account/2fa` ein TOTP-Geheimnis einrichten; erst der bestätigte \
         Code zählt hier als Schutz. Wer den Faktor erzwingen will, setzt \
         `require_2fa_for_admins = true` in `panel.toml` — dann führt ein \
         Admin-Konto ohne bestätigten Faktor nur noch auf `/account`.",
    )
}

// ----------------------------------------------------------------- PHP ----

/// An EOL PHP branch gets no security fixes, whatever the site runs on it.
fn php_eol(versions: &[String], now: i64) -> SecurityCheck {
    let id = "php-eol";
    let title = "PHP: Wartungsende";

    if versions.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Ok,
            title,
            "Keine PHP-Version installiert — es gibt nichts zu bewerten.",
            "Nichts zu tun.",
        );
    }

    let today = now.div_euclid(86_400);
    let mut expired: Vec<String> = Vec::new();
    let mut soon: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    let mut fine: Vec<String> = Vec::new();

    for version in versions {
        let Some((_, eol)) = PHP_EOL.iter().find(|(branch, _)| branch == version) else {
            unknown.push(version.clone());
            continue;
        };
        let Some(end) = parse_day(eol) else {
            unknown.push(version.clone());
            continue;
        };
        let left = end - today;
        if left < 0 {
            expired.push(format!("{version} seit {eol}"));
        } else if left <= EOL_WARN_DAYS {
            soon.push(format!("{version} bis {eol}"));
        } else {
            fine.push(format!("{version} bis {eol}"));
        }
    }

    let action = "Auf eine noch unterstützte Version wechseln: neue Version per apt \
                  installieren, im Site-Formular die PHP-Version umstellen und die \
                  alte FPM-Version erst danach entfernen.";

    if !expired.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!("Ohne Sicherheitsupdates: {}.", names(&expired)),
            action,
        );
    }

    if !soon.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!(
                "Wartung endet in höchstens {EOL_WARN_DAYS} Tagen: {}.",
                names(&soon)
            ),
            action,
        );
    }

    if !unknown.is_empty() {
        return SecurityCheck::new(
            id,
            SecurityLevel::Warn,
            title,
            format!(
                "Kein Eintrag in der Tabelle (Stand {PHP_EOL_DATE}): {}.",
                names(&unknown)
            ),
            "Die Tabelle im Daemon ergänzen und die Version auf php.net gegen das \
             Wartungsende prüfen.",
        );
    }

    SecurityCheck::new(
        id,
        SecurityLevel::Ok,
        title,
        format!("Innerhalb der Wartung: {}.", names(&fine)),
        "Nichts zu tun.",
    )
}

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
///
/// Howard Hinnant's `days_from_civil`; the panel needs it only to compare a
/// `YYYY-MM-DD` table entry with "today", so no date crate is pulled in.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Parse `YYYY-MM-DD` into days since the epoch.
fn parse_day(text: &str) -> Option<i64> {
    let mut parts = text.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_ipc::{FirewallRuleReport, JailStatusReport};

    /// Unix seconds of a `YYYY-MM-DD` day, for the checks that need "today".
    fn day(text: &str) -> i64 {
        parse_day(text).expect("valid date") * 86_400
    }

    fn sshd(password: &str, root: &str) -> String {
        format!(
            "port 22\npasswordauthentication {password}\npermitrootlogin {root}\n\
             pubkeyauthentication yes\n"
        )
    }

    #[test]
    fn ssh_password_auth_warns_only_on_yes() {
        assert_eq!(
            ssh_password_auth(Some(&sshd("yes", "no"))).level,
            SecurityLevel::Warn
        );
        let check = ssh_password_auth(Some(&sshd("no", "no")));
        assert_eq!(check.level, SecurityLevel::Ok);
        assert_eq!(check.id, "ssh-password-auth");

        // Case of the value does not matter: sshd prints what it parsed.
        assert_eq!(
            ssh_password_auth(Some(&sshd("NO", "no"))).level,
            SecurityLevel::Ok
        );
        // A check that could not run is never a pass.
        assert_eq!(ssh_password_auth(None).level, SecurityLevel::Warn);
        assert_eq!(
            ssh_password_auth(Some("port 22\n")).level,
            SecurityLevel::Warn,
            "a missing key is unknown, not fine"
        );
    }

    #[test]
    fn ssh_root_login_accepts_prohibit_password() {
        assert_eq!(
            ssh_root_login(Some(&sshd("no", "yes"))).level,
            SecurityLevel::Warn
        );
        for value in ["prohibit-password", "no", "forced-commands-only"] {
            assert_eq!(
                ssh_root_login(Some(&sshd("no", value))).level,
                SecurityLevel::Ok,
                "{value}"
            );
        }
        assert_eq!(ssh_root_login(None).level, SecurityLevel::Warn);
    }

    #[test]
    fn panel_listen_accepts_only_loopback() {
        for listen in ["127.0.0.1:8080", "[::1]:8080", "localhost:8080"] {
            assert_eq!(panel_listen(listen).level, SecurityLevel::Ok, "{listen}");
        }
        for listen in ["0.0.0.0:8080", ":::8080", "192.0.2.10:8080", "8080"] {
            assert_eq!(panel_listen(listen).level, SecurityLevel::Warn, "{listen}");
        }
        assert!(panel_listen("0.0.0.0:8080")
            .finding
            .contains("alle Adressen"));
    }

    #[test]
    fn listen_host_strips_ports_and_brackets() {
        assert_eq!(listen_host("127.0.0.1:8080"), "127.0.0.1");
        assert_eq!(listen_host("[::1]:8080"), "::1");
        // A bare port has no host part; nginx would read it as "all addresses",
        // and `panel_listen` warns for it because it is not loopback.
        assert_eq!(listen_host(" 8080 "), "8080");
        assert_eq!(panel_listen("8080").level, SecurityLevel::Warn);
        assert_eq!(listen_host("example.com:443"), "example.com");
    }

    #[test]
    fn toml_perms_wants_0640_root() {
        let path = Path::new("/etc/kodimans/panel.toml");
        let root = FilePerms {
            mode: 0o640,
            uid: 0,
        };
        assert_eq!(toml_perms(Some(path), Some(root)).level, SecurityLevel::Ok);

        let world = FilePerms {
            mode: 0o644,
            uid: 0,
        };
        assert_eq!(
            toml_perms(Some(path), Some(world)).level,
            SecurityLevel::Warn
        );

        let other_user = FilePerms {
            mode: 0o600,
            uid: 1000,
        };
        assert_eq!(
            toml_perms(Some(path), Some(other_user)).level,
            SecurityLevel::Warn,
            "the owner must be root"
        );

        // Profile defaults: no file to protect.
        assert_eq!(toml_perms(None, None).level, SecurityLevel::Ok);
        // A path that cannot be read is a warning, not a pass.
        assert_eq!(toml_perms(Some(path), None).level, SecurityLevel::Warn);
    }

    #[test]
    fn db_perms_wants_root_only() {
        let path = Path::new("/etc/kodimans/panel.db");
        assert_eq!(
            db_perms(
                path,
                Some(FilePerms {
                    mode: 0o600,
                    uid: 0
                })
            )
            .level,
            SecurityLevel::Ok
        );
        let group = db_perms(
            path,
            Some(FilePerms {
                mode: 0o640,
                uid: 0,
            }),
        );
        assert_eq!(group.level, SecurityLevel::Warn);
        assert!(group.finding.contains("0640"));
        // A fresh host has no database yet.
        assert_eq!(db_perms(path, None).level, SecurityLevel::Ok);
    }

    #[test]
    fn root_only_compares_the_low_bits() {
        assert!(root_only(0o600));
        assert!(root_only(0o400));
        assert!(!root_only(0o640));
        assert!(!root_only(0o604));
    }

    fn site(slug: &str, tls: bool, days_left: Option<i64>) -> SiteTls {
        SiteTls {
            slug: slug.to_string(),
            tls,
            days_left,
            error: None,
        }
    }

    #[test]
    fn tls_every_site_ranks_expired_as_critical() {
        let check = tls_every_site(&[site("demo", true, Some(90))]);
        assert_eq!(check.level, SecurityLevel::Ok);

        let soon = tls_every_site(&[site("demo", true, Some(5))]);
        assert_eq!(soon.level, SecurityLevel::Warn);
        assert!(soon.finding.contains("5 Tage"));

        let expired = tls_every_site(&[site("demo", true, Some(-3))]);
        assert_eq!(expired.level, SecurityLevel::Critical);
        assert!(expired.finding.contains("abgelaufen vor 3 Tagen"));

        // A TLS vhost without a readable certificate is critical, too.
        let broken = tls_every_site(&[SiteTls {
            slug: "demo".into(),
            tls: true,
            days_left: None,
            error: Some("fullchain.pem fehlt".into()),
        }]);
        assert_eq!(broken.level, SecurityLevel::Critical);
    }

    #[test]
    fn tls_every_site_reports_plain_sites_and_an_empty_host() {
        let plain = tls_every_site(&[site("blog", false, None)]);
        assert_eq!(plain.level, SecurityLevel::Warn);
        assert!(plain.finding.contains("Ohne TLS"));

        // No site at all is fine: there is nothing to protect yet.
        assert_eq!(tls_every_site(&[]).level, SecurityLevel::Ok);

        // A broken certificate wins over a soon-to-expire one.
        let mixed = tls_every_site(&[site("a", true, Some(5)), site("b", true, Some(-1))]);
        assert_eq!(mixed.level, SecurityLevel::Critical);
    }

    fn jail(name: &str, on: bool, banned: u64) -> JailStatusReport {
        JailStatusReport {
            name: name.to_string(),
            on,
            configured: true,
            currently_failed: 0,
            total_failed: 0,
            currently_banned: banned,
            total_banned: banned,
            banned_ips: Vec::new(),
            banned_truncated: false,
            note: None,
        }
    }

    #[test]
    fn fail2ban_needs_a_running_sshd_jail() {
        let ok = JailReport {
            available: true,
            note: None,
            jails: vec![jail("sshd", true, 4)],
        };
        let check = fail2ban_active(Some(&ok));
        assert_eq!(check.level, SecurityLevel::Ok);
        assert!(check.finding.contains("4 Adresse"));

        let stopped = JailReport {
            available: true,
            note: None,
            jails: vec![jail("sshd", false, 0)],
        };
        assert_eq!(fail2ban_active(Some(&stopped)).level, SecurityLevel::Warn);

        let other = JailReport {
            available: true,
            note: None,
            jails: vec![jail("nginx-http-auth", true, 1)],
        };
        assert_eq!(fail2ban_active(Some(&other)).level, SecurityLevel::Warn);

        let missing = JailReport {
            available: false,
            note: Some("`fail2ban-client` ist nicht installiert".into()),
            jails: Vec::new(),
        };
        let check = fail2ban_active(Some(&missing));
        assert_eq!(check.level, SecurityLevel::Warn);
        assert!(check.finding.contains("nicht installiert"));

        // No report at all is a warning: nothing was proven.
        assert_eq!(fail2ban_active(None).level, SecurityLevel::Warn);
    }

    fn rule(action: &str, port: Option<u16>, from: Option<&str>) -> FirewallRuleReport {
        FirewallRuleReport {
            action: action.to_string(),
            port,
            proto: "tcp".into(),
            from: from.map(str::to_string),
            ipv6: false,
        }
    }

    fn firewall(rules: Vec<FirewallRuleReport>, enabled: bool) -> FirewallReport {
        FirewallReport {
            available: true,
            enabled,
            default_incoming: "deny".into(),
            default_outgoing: "allow".into(),
            ssh_port: 22,
            rules,
            unmanaged: Vec::new(),
            icmp_echo_request: true,
            before_rules: true,
            forwards: Vec::new(),
        }
    }

    #[test]
    fn firewall_flags_an_open_database_port() {
        let open = firewall(
            vec![
                rule("allow", Some(22), None),
                rule("allow", Some(3306), None),
            ],
            true,
        );
        let check = firewall_active(Some(&open));
        assert_eq!(check.level, SecurityLevel::Warn);
        assert!(check.finding.contains("3306/tcp"));

        // An explicit `0.0.0.0/0` is the same exposure.
        let cidr = firewall(vec![rule("allow", Some(3306), Some("0.0.0.0/0"))], true);
        assert_eq!(firewall_active(Some(&cidr)).level, SecurityLevel::Warn);

        // A rule for one address is fine.
        let limited = firewall(
            vec![
                rule("allow", Some(22), None),
                rule("allow", Some(3306), Some("127.0.0.1")),
            ],
            true,
        );
        assert_eq!(firewall_active(Some(&limited)).level, SecurityLevel::Ok);
    }

    #[test]
    fn firewall_reports_inactive_and_missing_ufw() {
        let off = firewall(vec![rule("allow", Some(22), None)], false);
        assert_eq!(firewall_active(Some(&off)).level, SecurityLevel::Warn);

        let mut absent = firewall(Vec::new(), false);
        absent.available = false;
        let check = firewall_active(Some(&absent));
        assert_eq!(check.level, SecurityLevel::Warn);
        assert!(check.finding.contains("nicht installiert"));

        assert_eq!(firewall_active(None).level, SecurityLevel::Warn);
    }

    fn package(installed: Option<&str>, candidate: Option<&str>) -> panel_system::UpdatePackage {
        panel_system::UpdatePackage {
            target: UpdateTarget::Panel,
            package: "kodimans-panel".into(),
            installed: installed.map(str::to_string),
            candidate: candidate.map(str::to_string),
            service: None,
        }
    }

    #[test]
    fn updates_pending_ranks_unknown_and_upgradable_as_warnings() {
        let current = updates_pending(Some(&package(Some("0.2.2"), Some("0.2.2"))));
        assert_eq!(current.level, SecurityLevel::Ok);
        assert!(current.finding.contains("0.2.2"));

        let old = updates_pending(Some(&package(Some("0.2.1"), Some("0.2.2"))));
        assert_eq!(old.level, SecurityLevel::Warn);
        assert!(old.finding.contains("verfügbar 0.2.2"));

        let unknown = updates_pending(Some(&package(None, None)));
        assert_eq!(unknown.level, SecurityLevel::Warn);
        assert!(unknown.finding.contains("keiner apt-Quelle"));

        assert_eq!(updates_pending(None).level, SecurityLevel::Warn);
    }

    #[test]
    fn backup_age_warns_after_a_week_and_without_files() {
        let now = day("2026-12-03");
        let fresh = backup_age(Some(now - 2 * 86_400), now);
        assert_eq!(fresh.level, SecurityLevel::Ok);
        assert!(fresh.finding.contains("2 Tag"));

        let stale = backup_age(Some(now - 10 * 86_400), now);
        assert_eq!(stale.level, SecurityLevel::Warn);
        assert!(stale.finding.contains("10 Tage alt"));

        let none = backup_age(None, now);
        assert_eq!(none.level, SecurityLevel::Warn);
        assert!(none.finding.contains("keine Kopie"));
    }

    #[test]
    fn admin_2fa_needs_a_confirmed_second_factor() {
        let ok = admin_2fa(&[SecurityAdmin {
            username: "root".into(),
            two_factor: true,
        }]);
        assert_eq!(ok.level, SecurityLevel::Ok);

        let open = admin_2fa(&[
            SecurityAdmin {
                username: "root".into(),
                two_factor: true,
            },
            SecurityAdmin {
                username: "ops".into(),
                two_factor: false,
            },
        ]);
        assert_eq!(open.level, SecurityLevel::Warn);
        assert!(open.finding.contains("ops"));
        // The way to enforce the factor is named, so nobody has to search the
        // documentation for it.
        assert!(
            open.action.contains("require_2fa_for_admins"),
            "{}",
            open.action
        );
        assert!(
            !open.finding.contains("root"),
            "a protected account is not named: {}",
            open.finding
        );

        // No account facts at all is a warning, never a pass.
        assert_eq!(admin_2fa(&[]).level, SecurityLevel::Warn);
    }

    #[test]
    fn php_eol_compares_the_branch_against_the_table() {
        let now = day("2026-12-03");

        let fine = php_eol(&["8.3".to_string()], now);
        assert_eq!(fine.level, SecurityLevel::Ok);

        // 8.2 ends 2026-12-31: inside the 90-day window.
        let soon = php_eol(&["8.2".to_string()], now);
        assert_eq!(soon.level, SecurityLevel::Warn);
        assert!(soon.finding.contains("2026-12-31"));

        let expired = php_eol(&["7.4".to_string()], now);
        assert_eq!(expired.level, SecurityLevel::Warn);
        assert!(expired.finding.contains("Ohne Sicherheitsupdates"));

        let unknown = php_eol(&["5.6".to_string()], now);
        assert_eq!(unknown.level, SecurityLevel::Warn);
        assert!(unknown.finding.contains("Kein Eintrag"));

        // Nothing installed is nothing to judge.
        assert_eq!(php_eol(&[], now).level, SecurityLevel::Ok);
    }

    #[test]
    fn civil_dates_count_from_the_epoch() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1970, 1, 2), 1);
        // 2000-03-01 is the reference value of the algorithm.
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        // A leap day exists.
        assert_eq!(
            days_from_civil(2024, 3, 1) - days_from_civil(2024, 2, 29),
            1
        );

        assert_eq!(parse_day("1970-01-01"), Some(0));
        assert_eq!(parse_day("2026-12-03"), Some(days_from_civil(2026, 12, 3)));
        assert_eq!(parse_day("2026-13-01"), None);
        assert_eq!(parse_day("2026-12"), None);
        assert_eq!(parse_day("2026-12-03-01"), None);
    }

    #[test]
    fn names_caps_long_lists() {
        assert_eq!(names(&[]), "");
        assert_eq!(names(&["a".into(), "b".into()]), "a, b");
        assert_eq!(
            names(&["a".into(), "b".into(), "c".into(), "d".into(), "e".into()]),
            "a, b, c, und 2 weitere"
        );
    }

    /// The audit is read-only. This test proves it for the one check that walks
    /// the filesystem: nothing is created, changed or removed.
    #[cfg(unix)]
    #[test]
    fn reading_the_sites_leaves_the_layout_untouched() {
        use std::os::unix::fs::MetadataExt;

        fn snapshot(root: &Path) -> Vec<(String, u64, i64)> {
            fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, u64, i64)>) {
                let Ok(entries) = std::fs::read_dir(dir) else {
                    return;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Ok(meta) = std::fs::symlink_metadata(&path) else {
                        continue;
                    };
                    let rel = path
                        .strip_prefix(base)
                        .unwrap_or(&path)
                        .display()
                        .to_string();
                    out.push((rel, meta.len(), meta.mtime()));
                    if meta.is_dir() {
                        walk(&path, base, out);
                    }
                }
            }

            let mut files = Vec::new();
            walk(root, root, &mut files);
            files.sort();
            files
        }

        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), panel_system::ProfileKind::Dev);
        layout.ensure_dirs().unwrap();
        std::fs::write(
            layout.sites_enabled.join("demo.conf"),
            "server {\n    listen 80;\n    server_name demo.example.com;\n}\n",
        )
        .unwrap();

        let before = snapshot(dir.path());
        let sites = site_tls(&layout);
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].slug, "demo");
        assert!(!sites[0].tls, "the vhost has no ssl_certificate");
        assert_eq!(
            snapshot(dir.path()),
            before,
            "the audit created, changed or removed a file"
        );
    }
}
