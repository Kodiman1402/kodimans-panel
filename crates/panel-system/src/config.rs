use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::acme::{AcmeConfig, EabKey, LETS_ENCRYPT_PRODUCTION};
use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::notify::Level;

/// The three supported deployment profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileKind {
    /// Fakes only: no nginx, no real files outside the sandbox.
    Dev,
    /// Real nginx in a sandbox prefix, unprivileged ports (macOS default).
    LocalNginx,
    /// System nginx, port 80/443, systemd reload (Ubuntu 24.04).
    Production,
}

impl ProfileKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProfileKind::Dev => "dev",
            ProfileKind::LocalNginx => "local-nginx",
            ProfileKind::Production => "production",
        }
    }
}

/// How nginx is told to pick up new configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReloadStyle {
    /// `nginx -p <prefix> -c <conf> -s reload` (sandbox / macOS)
    NginxSignal,
    /// `systemctl reload nginx` (Ubuntu 24.04)
    Systemd,
}

impl ReloadStyle {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReloadStyle::NginxSignal => "nginx-signal",
            ReloadStyle::Systemd => "systemd",
        }
    }
}

/// Effective configuration, merged from defaults and `panel.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub profile: ProfileKind,
    pub root: PathBuf,
    pub nginx_bin: PathBuf,
    pub reload: ReloadStyle,
    /// User that nginx workers run as; `None` keeps the nginx default.
    pub web_user: Option<String>,
    /// Root of the distribution's PHP tree, `/etc/php` on Debian. The panel
    /// writes `<php_etc>/<version>/fpm/pool.d/<slug>.conf` and never touches
    /// anything outside it, so a distribution that ships PHP elsewhere only
    /// needs this one path.
    pub php_etc: PathBuf,
    pub http_port: u16,
    pub https_port: u16,
    /// Listen address of `panel-web` (the UI), never of nginx.
    pub listen: String,
    /// Contact address of the ACME account. `None` disables Let's Encrypt,
    /// because a CA account without a reachable admin address is usually a
    /// configuration mistake.
    pub acme_email: Option<String>,
    /// ACME directory URL; `None` means Let's Encrypt production.
    pub acme_directory: Option<String>,
    /// External Account Binding (EAB): key id and base64url HMAC key, both as
    /// the CA prints them. Either both are set or neither; CAs that do not
    /// require EAB ignore them.
    pub acme_eab_kid: Option<String>,
    pub acme_eab_hmac: Option<String>,
    /// Group that may read the IPC socket and token. `None` keeps both
    /// root-only (`0600`), which is fine as long as the UI runs as root too.
    /// A packaged install sets this to the group of the `panel-web` user.
    pub group: Option<String>,
    /// SQLite database of the web UI; `None` means `<root>/panel.db`. A
    /// packaged install points this at the UI's own state directory so that
    /// `/var/lib/paneld` stays closed to the unprivileged UI user.
    pub db: Option<PathBuf>,
    /// Believe the reverse proxy's headers. Only enable this when the UI is
    /// reachable *exclusively* through that proxy: with it the cookies get
    /// `Secure` as soon as the proxy reports HTTPS, and the client address for
    /// the audit log and the per-client login lockout comes from `X-Real-IP`
    /// (or the last `X-Forwarded-For` hop) instead of the loopback peer.
    pub trust_proxy: bool,
    /// Delete audit log entries older than this many days. `None` keeps the log
    /// forever, which is the default: the log is the only record of who did
    /// what, so throwing parts of it away is an operational decision. The UI
    /// prunes itself (no root, no timer), writes one `audit_prune` entry with
    /// the number of removed rows and needs a restart to pick up a change.
    pub audit_keep_days: Option<u32>,
    /// Binary the firewall adapter calls. A path (or a name on `PATH`) so that
    /// the sandbox can point at a stub and the VM at `/usr/sbin/ufw`.
    pub firewall_bin: PathBuf,
    /// Port the firewall refuses to lock out; must match the SSH port of the
    /// host, otherwise enabling the firewall cuts the connection.
    pub ssh_port: u16,
    /// Recipient of the mail channel; `None` disables mail notifications.
    pub notify_mail: Option<String>,
    /// Envelope sender. `None` means `panel@<hostname>`.
    pub notify_from: Option<String>,
    /// Webhook URL, POSTed as JSON by `curl`; `None` disables the webhook.
    pub notify_webhook: Option<String>,
    /// Lowest level that leaves the host. `info` sends everything, `critical`
    /// only outages. The dashboard always shows all open topics.
    pub notify_min_level: Level,
    /// `sendmail`-compatible binary and the `curl` used for the webhook. Paths
    /// so a test can point them at stubs, like `firewall_bin`.
    pub notify_mail_bin: PathBuf,
    pub notify_webhook_bin: PathBuf,
    /// `mysql` client the daemon calls for per-site databases.
    pub database_bin: PathBuf,
    /// MariaDB unix socket; `None` leaves the client's compiled-in default.
    pub database_socket: Option<PathBuf>,
    /// Releases kept per site after a deploy, active one included. Raising it
    /// keeps more rollback targets; lowering it frees disk on the next deploy.
    pub release_keep: usize,
    /// Hosts an `ssh://` deploy may talk to, e.g. `github.com` or
    /// `git.example.com:2222`.
    ///
    /// Empty — the default — means SSH deploys are off. The panel never trusts
    /// a host just because a URL names it: a deploy key in
    /// `<root>/git/keys/<slug>` plus a pinned `<root>/git/known_hosts` are
    /// required as well. See [`Config::git_ssh`].
    pub git_ssh_allowed_hosts: Vec<String>,
}

/// On-disk representation. Every field is optional so that a minimal
/// `profile = "local-nginx"` file works.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    profile: Option<ProfileKind>,
    root: Option<PathBuf>,
    nginx_bin: Option<PathBuf>,
    reload: Option<ReloadStyle>,
    web_user: Option<String>,
    php_etc: Option<PathBuf>,
    http_port: Option<u16>,
    https_port: Option<u16>,
    listen: Option<String>,
    acme_email: Option<String>,
    acme_directory: Option<String>,
    acme_eab_kid: Option<String>,
    acme_eab_hmac: Option<String>,
    group: Option<String>,
    db: Option<PathBuf>,
    trust_proxy: Option<bool>,
    audit_keep_days: Option<u32>,
    firewall_bin: Option<PathBuf>,
    ssh_port: Option<u16>,
    notify_mail: Option<String>,
    notify_from: Option<String>,
    notify_webhook: Option<String>,
    notify_min_level: Option<Level>,
    notify_mail_bin: Option<PathBuf>,
    notify_webhook_bin: Option<PathBuf>,
    database_bin: Option<PathBuf>,
    database_socket: Option<PathBuf>,
    release_keep: Option<usize>,
    git_ssh_allowed_hosts: Option<Vec<String>>,
}

impl Config {
    pub fn for_profile(profile: ProfileKind) -> Result<Self> {
        let (root, nginx_bin, reload, http_port, https_port, web_user) = match profile {
            ProfileKind::Dev => (
                PathBuf::from(".sandbox"),
                PathBuf::from("nginx"),
                ReloadStyle::NginxSignal,
                8080,
                8443,
                None,
            ),
            ProfileKind::LocalNginx => (
                home_dir()?
                    .join("Library")
                    .join("Application Support")
                    .join("kodimans-server-panel"),
                detect_nginx_bin(),
                ReloadStyle::NginxSignal,
                8080,
                8443,
                None,
            ),
            ProfileKind::Production => (
                PathBuf::from("/var/lib/paneld"),
                PathBuf::from("/usr/sbin/nginx"),
                ReloadStyle::Systemd,
                80,
                443,
                Some("www-data".to_string()),
            ),
        };

        Ok(Self {
            profile,
            root,
            nginx_bin,
            reload,
            web_user,
            php_etc: PathBuf::from("/etc/php"),
            http_port,
            https_port,
            // The UI must not collide with the nginx HTTPS port in the sandbox.
            listen: match profile {
                ProfileKind::Dev | ProfileKind::LocalNginx => "127.0.0.1:8444".to_string(),
                ProfileKind::Production => "127.0.0.1:8443".to_string(),
            },
            // ACME stays off until an admin configures a contact address.
            acme_email: None,
            acme_directory: None,
            acme_eab_kid: None,
            acme_eab_hmac: None,
            group: None,
            db: None,
            trust_proxy: false,
            audit_keep_days: None,
            firewall_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/sbin/ufw"),
                _ => PathBuf::from("ufw"),
            },
            ssh_port: crate::firewall::DEFAULT_SSH_PORT,
            // Notifications stay off until an address or a webhook is set:
            // there is no sensible default recipient.
            notify_mail: None,
            notify_from: None,
            notify_webhook: None,
            notify_min_level: Level::Warning,
            notify_mail_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/sbin/sendmail"),
                _ => PathBuf::from("sendmail"),
            },
            notify_webhook_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/curl"),
                _ => PathBuf::from("curl"),
            },
            database_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/mysql"),
                _ => PathBuf::from("mysql"),
            },
            // Debian's MariaDB listens here; the socket is the only credential
            // the client needs as root.
            database_socket: match profile {
                ProfileKind::Production => Some(PathBuf::from("/run/mysqld/mysqld.sock")),
                _ => None,
            },
            release_keep: crate::deploy::KEEP_RELEASES,
            // SSH deploys stay off until an admin lists a host.
            git_ssh_allowed_hosts: Vec::new(),
        })
    }

    /// Load `path` and merge it with the profile defaults.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| SystemError::io(path, e))?;
        let file: FileConfig = toml::from_str(&raw)
            .map_err(|e| SystemError::Config(format!("{}: {e}", path.display())))?;

        let profile = file.profile.unwrap_or(ProfileKind::LocalNginx);
        let mut config = Self::for_profile(profile)?;

        if let Some(root) = file.root {
            config.root = root;
        }
        if let Some(bin) = file.nginx_bin {
            config.nginx_bin = bin;
        }
        if let Some(reload) = file.reload {
            config.reload = reload;
        }
        if let Some(dir) = file.php_etc {
            config.php_etc = dir;
        }
        if let Some(user) = file.web_user {
            config.web_user = if user.trim().is_empty() {
                None
            } else {
                Some(user)
            };
        }
        if let Some(port) = file.http_port {
            config.http_port = port;
        }
        if let Some(port) = file.https_port {
            config.https_port = port;
        }
        if let Some(listen) = file.listen {
            config.listen = listen;
        }
        if let Some(email) = file.acme_email {
            config.acme_email = non_empty(email);
        }
        if let Some(directory) = file.acme_directory {
            config.acme_directory = non_empty(directory);
        }
        if let Some(kid) = file.acme_eab_kid {
            config.acme_eab_kid = non_empty(kid);
        }
        if let Some(hmac) = file.acme_eab_hmac {
            config.acme_eab_hmac = non_empty(hmac);
        }
        if let Some(group) = file.group {
            config.group = non_empty(group);
        }
        if let Some(db) = file.db {
            config.db = Some(db);
        }
        if let Some(trust) = file.trust_proxy {
            config.trust_proxy = trust;
        }
        if let Some(days) = file.audit_keep_days {
            config.audit_keep_days = Some(days);
        }
        if let Some(bin) = file.firewall_bin {
            config.firewall_bin = bin;
        }
        if let Some(port) = file.ssh_port {
            config.ssh_port = port;
        }
        if let Some(mail) = file.notify_mail {
            config.notify_mail = non_empty(mail);
        }
        if let Some(from) = file.notify_from {
            config.notify_from = non_empty(from);
        }
        if let Some(webhook) = file.notify_webhook {
            config.notify_webhook = non_empty(webhook);
        }
        if let Some(level) = file.notify_min_level {
            config.notify_min_level = level;
        }
        if let Some(bin) = file.notify_mail_bin {
            config.notify_mail_bin = bin;
        }
        if let Some(bin) = file.notify_webhook_bin {
            config.notify_webhook_bin = bin;
        }
        if let Some(bin) = file.database_bin {
            config.database_bin = bin;
        }
        if let Some(socket) = file.database_socket {
            config.database_socket = non_empty_path(socket);
        }
        if let Some(keep) = file.release_keep {
            config.release_keep = keep;
        }
        if let Some(hosts) = file.git_ssh_allowed_hosts {
            config.git_ssh_allowed_hosts = hosts;
        }

        config.validate()?;
        Ok(config)
    }

    /// `PANEL_CONFIG` env var, `./panel.toml`, the packaged config, or profile
    /// defaults — in that order.
    pub fn load_env() -> Result<Self> {
        let explicit = std::env::var_os("PANEL_CONFIG").map(PathBuf::from);
        Self::resolve(
            explicit.as_deref(),
            Path::new(LOCAL_CONFIG),
            Path::new(PACKAGED_CONFIG),
        )
    }

    /// Resolution order of [`Self::load_env`]. The candidate paths are passed
    /// in so that the order is testable without touching `/etc`.
    fn resolve(explicit: Option<&Path>, local: &Path, packaged: &Path) -> Result<Self> {
        if let Some(path) = explicit {
            return Self::load(path);
        }

        if local.exists() {
            return Self::load(local);
        }

        // A packaged install keeps its config outside the CWD. Falling back to
        // profile defaults here would make `panelctl doctor` report
        // `<root>/panel.db` while the UI uses the configured `db` — and
        // `panelctl site apply` would reset `/run/paneld` to 0700 and cut
        // `panel-web` off from the socket.
        if packaged.is_file() {
            return Self::load(packaged);
        }

        Self::for_profile(default_profile())
    }

    pub fn validate(&self) -> Result<()> {
        if self.http_port == 0 || self.https_port == 0 {
            return Err(SystemError::Config(
                "http_port and https_port must not be 0".into(),
            ));
        }
        if self.http_port == self.https_port {
            return Err(SystemError::Config(
                "http_port and https_port must differ".into(),
            ));
        }
        if self.root.as_os_str().is_empty() {
            return Err(SystemError::Config("root must not be empty".into()));
        }
        if !self.php_etc.is_absolute() {
            // The daemon runs as root; a relative path would put a root-owned
            // FPM pool into whatever directory it was started from.
            return Err(SystemError::Config(format!(
                "php_etc `{}` must be an absolute path",
                self.php_etc.display()
            )));
        }
        if self.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(SystemError::Config(format!(
                "listen `{}` is not a socket address",
                self.listen
            )));
        }
        if let Some(email) = &self.acme_email {
            if !valid_mail_address(email) {
                return Err(SystemError::Config(format!(
                    "acme_email `{email}` is not a valid mail address"
                )));
            }
        }
        if let Some(directory) = &self.acme_directory {
            if !directory.starts_with("https://") {
                return Err(SystemError::Config(
                    "acme_directory must be an https:// URL".into(),
                ));
            }
        }
        if let Some(group) = &self.group {
            if !valid_group_name(group) {
                return Err(SystemError::Config(format!(
                    "group `{group}` is not a valid group name"
                )));
            }
        }
        // EAB is a pair; half of it fails only when an order is placed, i.e.
        // long after the config was written.
        match (&self.acme_eab_kid, &self.acme_eab_hmac) {
            (Some(_), Some(_)) | (None, None) => {}
            _ => {
                return Err(SystemError::Config(
                    "acme_eab_kid and acme_eab_hmac must be set together".into(),
                ))
            }
        }
        if let Some(db) = &self.db {
            if !db.is_absolute() {
                return Err(SystemError::Config(format!(
                    "db `{}` must be an absolute path",
                    db.display()
                )));
            }
        }
        // `0` would mean "delete everything, including the row this prune is
        // about to write". Refusing is clearer than silently disabling it.
        if self.audit_keep_days == Some(0) {
            return Err(SystemError::Config(
                "audit_keep_days must be at least 1; omit it to keep the log forever".into(),
            ));
        }
        if self.firewall_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "firewall_bin must not be empty; use `ufw` to look it up on PATH".into(),
            ));
        }
        if self.ssh_port == 0 {
            // A zero here would disable the lockout guard without saying so.
            return Err(SystemError::Config(
                "ssh_port must not be 0; the firewall needs it to keep SSH reachable".into(),
            ));
        }
        if let Some(mail) = &self.notify_mail {
            if !valid_mail_address(mail) {
                return Err(SystemError::Config(format!(
                    "notify_mail `{mail}` is not a valid mail address"
                )));
            }
        }
        if let Some(from) = &self.notify_from {
            // A newline in a header would let a config file inject a `Bcc:`.
            if !valid_mail_address(from) {
                return Err(SystemError::Config(format!(
                    "notify_from `{from}` is not a valid mail address"
                )));
            }
        }
        if let Some(url) = &self.notify_webhook {
            if !valid_webhook_url(url) {
                return Err(SystemError::Config(format!(
                    "notify_webhook `{url}` is not an http(s):// URL"
                )));
            }
        }
        if self.notify_mail_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "notify_mail_bin must not be empty; use `sendmail` to look it up on PATH".into(),
            ));
        }
        if self.notify_webhook_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "notify_webhook_bin must not be empty; use `curl` to look it up on PATH".into(),
            ));
        }
        if self.database_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "database_bin must not be empty; use `mysql` to look it up on PATH".into(),
            ));
        }
        // Zero would delete the release that is being deployed; one is the
        // smallest history that still allows the active release to exist.
        if self.release_keep == 0 {
            return Err(SystemError::Config(
                "release_keep must be at least 1 (the active release is always kept)".into(),
            ));
        }
        // A malformed entry would silently never match, so an `ssh://` deploy
        // to that host would fail with "not allowed" long after the typo.
        for host in &self.git_ssh_allowed_hosts {
            if !crate::git::valid_ssh_host(host.trim()) {
                return Err(SystemError::Config(format!(
                    "git_ssh_allowed_hosts contains `{host}` — use `host` or `host:port`"
                )));
            }
        }
        Ok(())
    }

    /// Deploy key, pinned `known_hosts` and allowlist for one site.
    ///
    /// Fails for every reason that would otherwise turn into a confusing `git`
    /// error: SSH off, key missing or world-readable, no host pinned yet.
    pub fn git_ssh(&self, layout: &Layout, slug: &panel_core::Slug) -> Result<crate::git::SshKey> {
        crate::git::SshKey::new(
            &layout.git_key(slug),
            &layout.git_known_hosts(),
            &self.git_ssh_allowed_hosts,
        )
        .map_err(|err| SystemError::Other(err.to_string()))
    }

    /// SQLite database of the web UI: explicit `db` or `<root>/panel.db`.
    pub fn db_path(&self) -> PathBuf {
        self.db.clone().unwrap_or_else(|| self.layout().db)
    }

    pub fn layout(&self) -> Layout {
        Layout::new(self.root.clone(), self.profile)
    }

    /// ACME settings, or `None` when no contact address is configured.
    pub fn acme(&self) -> Option<AcmeConfig> {
        self.acme_email.as_ref().map(|email| {
            let eab = match (&self.acme_eab_kid, &self.acme_eab_hmac) {
                (Some(kid), Some(hmac)) => Some(EabKey::new(kid.clone(), hmac.clone())),
                _ => None,
            };
            AcmeConfig::new(
                self.acme_directory
                    .clone()
                    .unwrap_or_else(|| LETS_ENCRYPT_PRODUCTION.to_string()),
                Some(email.clone()),
            )
            .with_eab(eab)
        })
    }
}

fn non_empty(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// An empty path in `panel.toml` means "not set", like an empty string.
fn non_empty_path(value: PathBuf) -> Option<PathBuf> {
    (!value.as_os_str().is_empty()).then_some(value)
}

/// A single address without whitespace or control characters. Not RFC 5322 —
/// just enough to catch `admin`, `admin@` and a header injection through a
/// newline.
fn valid_mail_address(value: &str) -> bool {
    value.contains('@')
        && !value.starts_with('@')
        && !value.ends_with('@')
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `http://` or `https://` with a host; the webhook is called by `curl`, so a
/// scheme it does not speak would only fail at delivery time.
fn valid_webhook_url(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    matches!(scheme, "http" | "https")
        && !rest.is_empty()
        && !rest.starts_with('/')
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Config file a Debian install ships; both units set `PANEL_CONFIG` to it.
pub const PACKAGED_CONFIG: &str = "/etc/kodimans/panel.toml";

/// Config file picked up from the working directory (dev / local runs).
const LOCAL_CONFIG: &str = "panel.toml";

/// Profile used when no config file exists at all.
fn default_profile() -> ProfileKind {
    if cfg!(target_os = "macos") {
        ProfileKind::LocalNginx
    } else {
        ProfileKind::Production
    }
}

/// POSIX-ish group name: no leading `-`, no `:` or whitespace (both would
/// break `/etc/group` and `chown`), at most 32 characters. A purely numeric
/// value is accepted as a gid, which also works where `/etc/group` has no entry.
pub(crate) fn valid_group_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 32 {
        return false;
    }
    if name.chars().all(|c| c.is_ascii_digit()) {
        return name.parse::<u32>().is_ok();
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| SystemError::Config("HOME is not set; set `root` explicitly".into()))
}

/// Prefer the Homebrew locations, fall back to whatever is on PATH.
fn detect_nginx_bin() -> PathBuf {
    for candidate in [
        "/opt/homebrew/bin/nginx",
        "/usr/local/bin/nginx",
        "/usr/sbin/nginx",
        "/usr/bin/nginx",
    ] {
        if Path::new(candidate).exists() {
            return PathBuf::from(candidate);
        }
    }
    PathBuf::from("nginx")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_config(body: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        std::fs::write(&path, body).unwrap();
        (dir, path)
    }

    /// Order: `PANEL_CONFIG`, `./panel.toml`, the packaged config, defaults.
    #[test]
    fn config_resolution_order_is_explicit_local_packaged_default() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, root: &str| {
            let path = dir.path().join(name);
            std::fs::write(
                &path,
                format!("profile = \"production\"\nroot = \"{root}\"\n"),
            )
            .unwrap();
            path
        };

        let explicit = write("explicit.toml", "/srv/explicit");
        let local = write("local.toml", "/srv/local");
        let packaged = write("packaged.toml", "/srv/packaged");

        let pick = |explicit: Option<&Path>, local: &Path, packaged: &Path| {
            Config::resolve(explicit, local, packaged).unwrap().root
        };

        assert_eq!(
            pick(Some(&explicit), &local, &packaged),
            PathBuf::from("/srv/explicit")
        );
        assert_eq!(pick(None, &local, &packaged), PathBuf::from("/srv/local"));

        std::fs::remove_file(&local).unwrap();
        assert_eq!(
            pick(None, &local, &packaged),
            PathBuf::from("/srv/packaged")
        );

        std::fs::remove_file(&packaged).unwrap();
        assert_eq!(
            pick(None, &local, &packaged),
            Config::for_profile(default_profile()).unwrap().root
        );
    }

    #[test]
    fn profile_defaults_are_sane() {
        let dev = Config::for_profile(ProfileKind::Dev).unwrap();
        assert_eq!(dev.http_port, 8080);
        assert_eq!(dev.https_port, 8443);
        assert_eq!(dev.reload, ReloadStyle::NginxSignal);
        dev.validate().unwrap();

        let prod = Config::for_profile(ProfileKind::Production).unwrap();
        assert_eq!(prod.http_port, 80);
        assert_eq!(prod.https_port, 443);
        assert_eq!(prod.reload, ReloadStyle::Systemd);
        assert_eq!(prod.web_user.as_deref(), Some("www-data"));
    }

    #[test]
    fn minimal_profile_file_works() {
        let (_dir, path) = write_config("profile = \"dev\"\n");
        let config = Config::load(&path).unwrap();
        assert_eq!(config.profile, ProfileKind::Dev);
        assert_eq!(config.http_port, 8080);
    }

    #[test]
    fn file_values_override_defaults() {
        let (_dir, path) = write_config(
            "profile = \"local-nginx\"\nroot = \"/tmp/panel-sandbox\"\n\
             nginx_bin = \"/opt/homebrew/bin/nginx\"\nreload = \"systemd\"\n\
             http_port = 8888\nhttps_port = 8443\nlisten = \"127.0.0.1:9443\"\n",
        );
        let config = Config::load(&path).unwrap();
        assert_eq!(config.root, PathBuf::from("/tmp/panel-sandbox"));
        assert_eq!(config.reload, ReloadStyle::Systemd);
        assert_eq!(config.http_port, 8888);
        assert_eq!(config.listen, "127.0.0.1:9443");
    }

    #[test]
    fn rejects_unknown_keys() {
        let (_dir, path) = write_config("profile = \"dev\"\nproxy_pass = \"evil\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(matches!(err, SystemError::Config(_)));
    }

    #[test]
    fn rejects_invalid_ports() {
        let (_dir, path) = write_config("profile = \"dev\"\nhttp_port = 0\n");
        assert!(Config::load(&path).is_err());

        let (_dir, path) = write_config("profile = \"dev\"\nhttp_port = 8080\nhttps_port = 8080\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("differ"));
    }

    #[test]
    fn rejects_bad_listen_address() {
        let (_dir, path) = write_config("profile = \"dev\"\nlisten = \"0.0.0.0\"\n");
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn acme_is_off_until_configured() {
        let dev = Config::for_profile(ProfileKind::Dev).unwrap();
        assert!(dev.acme().is_none());
        assert!(dev.acme_email.is_none());
    }

    #[test]
    fn acme_settings_come_from_the_file() {
        let (_dir, path) = write_config(
            "profile = \"dev\"\nacme_email = \" ops@example.com \"\n\
             acme_directory = \"https://acme-staging-v02.api.letsencrypt.org/directory\"\n",
        );
        let config = Config::load(&path).unwrap();
        let acme = config.acme().unwrap();
        assert_eq!(acme.email.as_deref(), Some("ops@example.com"));
        assert_eq!(acme.directory, crate::acme::LETS_ENCRYPT_STAGING);
        acme.validate().unwrap();
    }

    #[test]
    fn acme_defaults_to_production_and_rejects_http() {
        let (_dir, path) = write_config("profile = \"dev\"\nacme_email = \"ops@example.com\"\n");
        let config = Config::load(&path).unwrap();
        assert_eq!(config.acme().unwrap().directory, LETS_ENCRYPT_PRODUCTION);

        let (_dir, path) = write_config(
            "profile = \"dev\"\nacme_email = \"ops@example.com\"\n\
             acme_directory = \"http://localhost:14000/dir\"\n",
        );
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("https://"), "got: {err}");

        let (_dir, path) = write_config("profile = \"dev\"\nacme_email = \"kein-at\"\n");
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn blank_acme_email_disables_acme() {
        let (_dir, path) = write_config("profile = \"dev\"\nacme_email = \"  \"\n");
        let config = Config::load(&path).unwrap();
        assert!(config.acme().is_none());
    }

    #[test]
    fn acme_eab_comes_as_a_pair_from_the_file() {
        let (_dir, path) = write_config(
            "profile = \"dev\"\nacme_email = \"ops@example.com\"\n\
             acme_eab_kid = \" kid-42 \"\n\
             acme_eab_hmac = \"c2VjcmV0LXNlY3JldC0xMjM0NTY3OA\"\n",
        );
        let config = Config::load(&path).unwrap();
        let acme = config.acme().unwrap();
        let eab = acme.eab.as_ref().expect("EAB reached the issuer");
        assert_eq!(eab.kid, "kid-42");
        assert_eq!(eab.decoded().unwrap().len(), 22);
        acme.validate().unwrap();

        // Half of a pair is a configuration error, not a silent no-op: the CA
        // would reject the registration long after the file was written.
        let (_dir, path) = write_config(
            "profile = \"dev\"\nacme_email = \"ops@example.com\"\nacme_eab_kid = \"kid-42\"\n",
        );
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("together"), "got: {err}");
    }

    #[test]
    fn group_and_db_come_from_the_file() {
        let (_dir, path) = write_config(
            "profile = \"production\"\nroot = \"/tmp/rp\"\n\
             group = \"kodimans\"\ndb = \"/var/lib/kodimans-web/panel.db\"\n",
        );
        let config = Config::load(&path).unwrap();
        assert_eq!(config.group.as_deref(), Some("kodimans"));
        assert_eq!(
            config.db_path(),
            PathBuf::from("/var/lib/kodimans-web/panel.db")
        );
    }

    #[test]
    fn db_defaults_to_the_root_and_must_be_absolute() {
        let (_dir, path) = write_config("profile = \"dev\"\nroot = \"/tmp/rp\"\n");
        let config = Config::load(&path).unwrap();
        assert_eq!(config.db_path(), PathBuf::from("/tmp/rp/panel.db"));

        let (_dir, path) = write_config("profile = \"dev\"\ndb = \"panel.db\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("absolute"), "got: {err}");
    }

    #[test]
    fn blank_group_means_root_only() {
        let (_dir, path) = write_config("profile = \"dev\"\ngroup = \"  \"\n");
        let config = Config::load(&path).unwrap();
        assert!(config.group.is_none());
    }

    #[test]
    fn group_names_are_validated() {
        for name in ["kodimans", "_panel", "panel-web", "a1", "20"] {
            assert!(valid_group_name(name), "{name} should be valid");
        }
        for name in [
            "",
            "-rf",
            "panel web",
            "panel:web",
            "root/x",
            "4294967296",
            &"g".repeat(33),
        ] {
            assert!(!valid_group_name(name), "{name} should be invalid");
        }

        let (_dir, path) = write_config("profile = \"dev\"\ngroup = \"panel web\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("group"), "got: {err}");
    }

    #[test]
    fn trust_proxy_is_off_by_default() {
        let dev = Config::for_profile(ProfileKind::Dev).unwrap();
        assert!(!dev.trust_proxy);

        let (_dir, path) = write_config("profile = \"production\"\ntrust_proxy = true\n");
        assert!(Config::load(&path).unwrap().trust_proxy);
    }

    #[test]
    fn audit_retention_is_opt_in_and_rejects_zero() {
        // Default: the log stays, which is what every install had before.
        for profile in [
            ProfileKind::Dev,
            ProfileKind::LocalNginx,
            ProfileKind::Production,
        ] {
            assert_eq!(Config::for_profile(profile).unwrap().audit_keep_days, None);
        }

        let (_dir, path) = write_config("profile = \"production\"\naudit_keep_days = 90\n");
        assert_eq!(Config::load(&path).unwrap().audit_keep_days, Some(90));

        // `0` is a mistake, not "off": it would delete the whole log.
        let (_dir, path) = write_config("profile = \"production\"\naudit_keep_days = 0\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("audit_keep_days"), "got: {err}");
    }

    #[test]
    fn ssh_deploys_are_opt_in_and_their_allowlist_is_validated() {
        // Default: SSH is off, so every `ssh://` URL is refused.
        for profile in [
            ProfileKind::Dev,
            ProfileKind::LocalNginx,
            ProfileKind::Production,
        ] {
            assert!(Config::for_profile(profile)
                .unwrap()
                .git_ssh_allowed_hosts
                .is_empty());
        }

        let (_dir, path) = write_config(
            "profile = \"production\"\n\
             git_ssh_allowed_hosts = [\"github.com\", \"git.example.com:2222\"]\n",
        );
        let config = Config::load(&path).unwrap();
        assert_eq!(
            config.git_ssh_allowed_hosts,
            ["github.com", "git.example.com:2222"]
        );
        // The key lives below the root and is derived from the slug, so the web
        // layer and the daemon always agree on the path.
        let layout = config.layout();
        let slug = panel_core::Slug::parse("demo").unwrap();
        assert_eq!(layout.git_key(&slug), config.root.join("git/keys/demo"));
        assert_eq!(
            layout.git_key_public(&slug),
            config.root.join("git/keys/demo.pub")
        );
        assert_eq!(
            layout.git_known_hosts(),
            config.root.join("git/known_hosts")
        );

        // A scheme or a path in the entry would never match a URL host.
        for entry in ["https://github.com", "github.com/repo", "github.com:0"] {
            let (_dir, path) = write_config(&format!(
                "profile = \"production\"\ngit_ssh_allowed_hosts = [\"{entry}\"]\n"
            ));
            let err = Config::load(&path).unwrap_err();
            assert!(
                err.to_string().contains("git_ssh_allowed_hosts"),
                "entry {entry}: {err}"
            );
        }
    }

    #[test]
    fn notifications_are_opt_in_and_parse_their_level() {
        let dev = Config::for_profile(ProfileKind::Dev).unwrap();
        assert_eq!(dev.notify_mail, None);
        assert_eq!(dev.notify_webhook, None);
        assert_eq!(dev.notify_min_level, Level::Warning);

        let (_dir, path) = write_config(
            "profile = \"production\"\n\
             notify_mail = \"admin@example.com\"\n\
             notify_webhook = \"https://hooks.example.com/services/abc\"\n\
             notify_min_level = \"critical\"\n",
        );
        let config = Config::load(&path).unwrap();
        assert_eq!(config.notify_mail.as_deref(), Some("admin@example.com"));
        assert_eq!(config.notify_min_level, Level::Critical);
        assert_eq!(
            config.notify_webhook.as_deref(),
            Some("https://hooks.example.com/services/abc")
        );

        // An empty value means "off", not "send to nowhere".
        let (_dir, path) = write_config("profile = \"dev\"\nnotify_mail = \"\"\n");
        assert_eq!(Config::load(&path).unwrap().notify_mail, None);
    }

    #[test]
    fn release_keep_is_configurable_but_never_zero() {
        let dev = Config::for_profile(ProfileKind::Dev).unwrap();
        assert_eq!(dev.release_keep, crate::deploy::KEEP_RELEASES);

        let (_dir, path) = write_config("profile = \"dev\"\nrelease_keep = 2\n");
        assert_eq!(Config::load(&path).unwrap().release_keep, 2);

        let (_dir, path) = write_config("profile = \"dev\"\nrelease_keep = 0\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("release_keep"), "got: {err}");
    }

    #[test]
    fn rejects_a_broken_notification_target() {
        let (_dir, path) = write_config("profile = \"dev\"\nnotify_mail = \"admin\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("notify_mail"), "got: {err}");

        let (_dir, path) = write_config("profile = \"dev\"\nnotify_from = \"a@b\\nc@d\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("notify_from"), "got: {err}");

        for url in ["hooks.example.com/x", "ftp://example.com", "https:///x"] {
            let (_dir, path) =
                write_config(&format!("profile = \"dev\"\nnotify_webhook = \"{url}\"\n"));
            let err = Config::load(&path).unwrap_err();
            assert!(err.to_string().contains("notify_webhook"), "{url}: {err}");
        }

        let (_dir, path) = write_config("profile = \"dev\"\nnotify_mail_bin = \"\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("notify_mail_bin"), "got: {err}");
    }
}
