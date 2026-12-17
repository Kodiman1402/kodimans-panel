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

/// One container template `/docker` may create.
///
/// Written by the operator in `panel.toml`, never by the browser: the page can
/// only pick a template, a container name and a tag. That is the whole point —
/// a form that accepts an image, ports or a host path is a form that hands out
/// root, because `paneld` speaks `/var/run/docker.sock`.
///
/// Two consequences follow from that and are enforced in
/// [`Config::validate`](Config::validate):
/// * `ports` must bind to `127.0.0.1`. Docker writes published ports into its
///   own iptables chain, past `ufw`; a `0.0.0.0` mapping would be invisible to
///   the firewall page.
/// * `volumes` names **container** paths only. The host side is derived as
///   `<root>/docker/<container-name>/<n>`, so a template cannot bind `/`,
///   `/etc` or the docker socket even by accident.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerTemplate {
    /// Label in the form and the audit entry (`nginx`).
    pub name: String,
    /// Image without a tag (`nginx`, `ghcr.io/example/app`).
    pub image: String,
    /// Tag used when the form leaves its field empty (`alpine`).
    #[serde(default)]
    pub tag: Option<String>,
    /// Published ports, each bound to `127.0.0.1` (`127.0.0.1:8080:8080`).
    #[serde(default)]
    pub ports: Vec<String>,
    /// Container paths that get a writable directory on the host.
    #[serde(default)]
    pub volumes: Vec<String>,
    /// `KEY=value` pairs passed as `-e`.
    #[serde(default)]
    pub env: Vec<String>,
}

/// One service of a [`DockerStack`].
///
/// Same shape as a [`DockerTemplate`] minus the label: inside a stack the
/// service name is the label, and it becomes part of the container name
/// (`<stack>-<service>-1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerStackService {
    /// Service name inside the stack (`web`, `db`).
    pub name: String,
    /// Image without a tag (`nginx`).
    pub image: String,
    #[serde(default)]
    pub tag: Option<String>,
    /// Published ports, each bound to `127.0.0.1`.
    #[serde(default)]
    pub ports: Vec<String>,
    /// Container paths that get a directory on the host.
    #[serde(default)]
    pub volumes: Vec<String>,
    /// `KEY=value` pairs.
    #[serde(default)]
    pub env: Vec<String>,
}

/// A compose stack the panel writes and starts.
///
/// Compose files are **generated**, never accepted: the browser picks a stack
/// name and a verb, everything in the file comes from `panel.toml`. A panel
/// that parses a YAML document from a form has to reason about `privileged`,
/// `network_mode: host`, `cap_add` and bind mounts — one missed key and the
/// form hands out root, because `paneld` speaks `/var/run/docker.sock`. Here
/// the same validators as for [`DockerTemplate`] apply, and the host side of
/// every volume is derived (`<root>/compose/<stack>/<service>/<n>`), so no
/// value from the browser ever becomes a path or an argument.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerStack {
    /// Stack and compose project name (`shop`); container names start with it.
    pub name: String,
    /// Services, in start order (`depends_on` follows this list).
    pub services: Vec<DockerStackService>,
}

impl DockerStack {
    /// Image reference of one service, `repo:tag`, as compose gets it.
    pub fn image_ref(service: &DockerStackService) -> String {
        match &service.tag {
            Some(tag) if !tag.is_empty() => format!("{}:{}", service.image, tag),
            _ => format!("{}:latest", service.image),
        }
    }
}

/// Checks the fields a template and a stack service share.
///
/// Both end up as arguments of `docker run` / `docker compose`, so both have to
/// pass the same door: a value docker would reject is a button that always
/// fails, and a port or path that escapes the panel's own directory is worse
/// than that.
fn check_service(
    fail: &dyn Fn(&str) -> Result<()>,
    image: &str,
    tag: Option<&String>,
    ports: &[String],
    volumes: &[String],
    env: &[String],
) -> Result<()> {
    if !crate::docker::valid_image(image) {
        return fail(&format!(
            "`{image}` is not an image reference (lowercase, no tag; `nginx`, `ghcr.io/x/y`)"
        ));
    }
    if let Some(tag) = tag {
        if !crate::docker::valid_tag(tag) {
            return fail(&format!(
                "`{tag}` is not a tag (letters, digits, `_`, `.`, `-`)"
            ));
        }
    }
    for port in ports {
        if !crate::docker::valid_publish(port) {
            return fail(&format!(
                "`{port}` must be `127.0.0.1:HOST:CONTAINER[/tcp|udp]` — docker \
                 publishes ports past ufw, so only localhost is allowed"
            ));
        }
    }
    for path in volumes {
        if !crate::docker::valid_container_path(path) {
            return fail(&format!(
                "`{path}` is not an absolute container path (no `..`) — the host side \
                 is created below `<root>/docker/<container>`, never named in the file"
            ));
        }
    }
    for pair in env {
        if !crate::docker::valid_env(pair) {
            return fail(&format!("`{pair}` is not `KEY=value`"));
        }
    }
    Ok(())
}

impl DockerTemplate {
    /// Reject everything docker would reject, at `paneld` start.
    ///
    /// The browser can only pick from a template, so a bad template would be a
    /// button that always fails — with a docker error in a language nobody can
    /// act on. The messages name the template.
    pub(crate) fn validate(&self) -> Result<()> {
        let fail = |what: &str| {
            Err(SystemError::Config(format!(
                "docker_templates `{}`: {what}",
                self.name.trim()
            )))
        };
        if !crate::docker::valid_name(self.name.trim()) {
            return fail("a template name is made of letters, digits, `_`, `.` and `-`");
        }
        check_service(
            &fail,
            &self.image,
            self.tag.as_ref(),
            &self.ports,
            &self.volumes,
            &self.env,
        )
    }
}

impl DockerStack {
    /// The same door as [`DockerTemplate::validate`], plus the two names a
    /// compose project needs: the stack name (it becomes the project, the
    /// directory and the container prefix) and the service names.
    ///
    /// Compose project names are lowercase — `docker compose -p Shop up` fails,
    /// and a stack that cannot start is a button that always fails.
    fn validate(&self) -> Result<()> {
        let fail = |what: &str| {
            Err(SystemError::Config(format!(
                "docker_stacks `{}`: {what}",
                self.name.trim()
            )))
        };

        let name = self.name.trim();
        if !crate::docker::valid_slug(name, 40) {
            return fail(
                "a stack name is lowercase letters, digits, `_` and `-` (it becomes the \
                 compose project, the directory below `<root>/compose` and the container prefix)",
            );
        }
        if self.services.is_empty() {
            return fail("a stack needs at least one service");
        }

        for (index, service) in self.services.iter().enumerate() {
            let service_name = service.name.trim();
            if !crate::docker::valid_slug(service_name, 40) {
                return fail(&format!(
                    "service {}: `{service_name}` is not a service name (lowercase letters, \
                     digits, `_`, `-`)",
                    index + 1
                ));
            }
            if self.services[..index]
                .iter()
                .any(|earlier| earlier.name.trim() == service_name)
            {
                return fail(&format!("service `{service_name}` is listed twice"));
            }
            check_service(
                &fail,
                &service.image,
                service.tag.as_ref(),
                &service.ports,
                &service.volumes,
                &service.env,
            )?;
        }
        Ok(())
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
    /// DNS provider for dns-01 (`[dns]` in `panel.toml`). `None` means the
    /// operator publishes the TXT records by hand — the default, because a
    /// token would be one more secret on every host.
    pub dns: Option<crate::dns::ProviderConfig>,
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
    /// Lifetime of a UI session in hours. Read by `panel-web` on start *and*
    /// whenever `/settings` changes it, so a change does not need a restart.
    pub session_hours: u32,
    /// Shortest password the forms accept. The CLI keeps the stricter
    /// `panel_core::MIN_PASSWORD_LEN`; this only moves the UI's own floor.
    pub password_min_len: usize,
    /// Refuse everything but the account pages to an `admin` without a
    /// confirmed second factor.
    ///
    /// Off by default: the panel cannot know whether the operator has an
    /// authenticator app at hand, and a wrong system clock makes every TOTP
    /// code invalid — a default that locks the only admin out of his own panel
    /// would be worse than the risk it removes. Switched on, it is enforced by
    /// a middleware (`panel_web::routes`), so *every* page is covered and not
    /// just the ones with a role guard; only `/account*` (where the setup
    /// lives), the login/logout routes, `/setup` and `/healthz` stay open.
    /// Read at start, so a change needs `systemctl restart panel-web` — and
    /// that restart is also the documented way back out if a device is lost.
    pub require_2fa_for_admins: bool,
    /// Ask `crt.sh` once a day whether a certificate exists for any of the
    /// panel's domains that the panel did not order.
    ///
    /// On by default: the query is read-only, the answer is cached in
    /// `<root>/ct.json`, and a name that turns up in a CT log without its own
    /// order is the earliest sign of a domain delegated to the wrong host. The
    /// only thing that leaves the host is the domain name itself, which is
    /// already public in those logs. `false` turns every query off — the page
    /// then shows no CT card at all.
    pub ct_monitor: bool,
    /// Addresses and ranges (`203.0.113.0/24`) that may reach the UI at all.
    ///
    /// Empty — the default — allows every address; the process still binds
    /// loopback unless `listen` says otherwise. A non-empty list is checked
    /// against the *client* address (after `trust_proxy`), and a value that
    /// does not parse is a configuration error rather than a silent "allow
    /// all".
    pub allowed_networks: Vec<String>,
    /// IANA zone (`Europe/Berlin`) used for the timestamps the panel shows.
    /// Empty keeps the host's `/etc/localtime`.
    pub timezone: String,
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
    /// Telegram bot token and chat id (a numeric id or `@channelname`). Both
    /// are needed; one half alone is ignored instead of failing on every
    /// message. The token is a credential: the page shows only its bot id.
    pub notify_telegram_token: Option<String>,
    pub notify_telegram_chat: Option<String>,
    /// Event classes the operator subscribed to. Empty sends everything; a
    /// non-empty list drops the classes it does not name (except unclassified
    /// topics, which are always sent).
    pub notify_events: Vec<String>,
    /// Lowest level that leaves the host. `info` sends everything, `critical`
    /// only outages. The dashboard always shows all open topics.
    pub notify_min_level: Level,
    /// `sendmail`-compatible binary and the `curl` used for the webhook. Paths
    /// so a test can point them at stubs, like `firewall_bin`.
    pub notify_mail_bin: PathBuf,
    pub notify_webhook_bin: PathBuf,
    /// `curl` used for the Telegram Bot API; separate so a test can point it at
    /// a stub, like the webhook binary.
    pub notify_telegram_bin: PathBuf,
    /// `msmtp` and the account block of `/etc/msmtprc`.
    ///
    /// Both `None` (the default) sends mail through [`Config::notify_mail_bin`]
    /// (`sendmail -t`). Both set sends `msmtp -a <account> -t`: the credentials
    /// (host, user, password) live in `msmtprc` with mode `0600 root`, so
    /// `panel.toml` — which is world-readable by design — never carries a
    /// password. One half alone is a configuration error: it would look
    /// configured and fail on every message.
    pub notify_smtp_bin: Option<PathBuf>,
    pub notify_smtp_account: Option<String>,
    /// `mysql` client the daemon calls for per-site databases.
    pub database_bin: PathBuf,
    /// `mysqldump` for the download button on the database page.
    pub database_dump_bin: PathBuf,
    /// MariaDB unix socket; `None` leaves the client's compiled-in default.
    pub database_socket: Option<PathBuf>,
    /// MariaDB's configuration tree (`/etc/mysql` on Debian/Ubuntu).
    ///
    /// The panel only *reads* `my.cnf` from here (to see whether it includes
    /// `conf.d`) and writes exactly one file of its own,
    /// `conf.d/kodimans-slow.cnf`. Everything else in the tree belongs to the
    /// distribution.
    pub database_etc: PathBuf,
    /// Where the slow-query log goes (`slow_query_log_file`).
    pub database_slow_log: PathBuf,
    /// `wp` binary for the WordPress toolkit. `None` disables it: running
    /// wp-cli executes PHP from the site's docroot as root, so it is opt-in.
    pub wordpress_wp_bin: Option<PathBuf>,
    /// `fail2ban-client` the daemon calls for jails and bans. A path (or a name
    /// on `PATH`) so the sandbox can point it at a stub.
    pub fail2ban_bin: PathBuf,
    /// fail2ban's configuration directory (`/etc/fail2ban`). Only read: jail
    /// names come from `jail.conf`, `jail.local` and `jail.d/*.conf`, so a jail
    /// that is currently stopped still appears on the page.
    pub fail2ban_etc: PathBuf,
    /// Releases kept per site after a deploy, active one included. Raising it
    /// keeps more rollback targets; lowering it frees disk on the next deploy.
    pub release_keep: usize,
    /// `rclone` target for the remote backup copies (`s3:bucket/path`,
    /// `sftp:host:/path`). `None` disables the feature.
    pub remote_backup_target: Option<String>,
    /// Copies kept on the remote side.
    pub remote_backup_keep: u32,
    /// `rclone` binary the daemon calls.
    pub remote_backup_rclone_bin: PathBuf,
    /// `age` recipient for the remote copies (`[backup] age_recipient`).
    ///
    /// `None` — the default — uploads plaintext, exactly as before. A native
    /// `age1…` public key encrypts every upload first: the copy lands as
    /// `<name>.age`, and the private key never touches this host. See
    /// [`crate::backupage`].
    pub backup_age_recipient: Option<String>,
    /// `age` private key for decrypting a download.
    ///
    /// `None` leaves a downloaded copy encrypted — the operator decrypts it
    /// where the key lives. Set, the panel turns `<name>.age` back into
    /// `<name>` in the local directory, where the restore path finds it.
    pub backup_age_identity: Option<PathBuf>,
    /// `age` binary the daemon calls.
    pub backup_age_bin: PathBuf,
    /// `docker` binary the daemon calls for `/docker`.
    pub docker_bin: PathBuf,
    /// Container name prefixes that may be started, stopped or restarted.
    /// Empty keeps the page read-only.
    pub docker_allowed_prefixes: Vec<String>,
    /// Templates `/docker` may create a container from.
    ///
    /// The operator writes them; the page only picks template, name and tag.
    /// Empty leaves the form off (and the page read-only for creation).
    pub docker_templates: Vec<DockerTemplate>,
    /// Compose stacks the panel writes and starts (`up`, `down`, `restart`).
    ///
    /// The file `<root>/compose/<name>/docker-compose.yml` is generated from
    /// these entries; a YAML document from the browser is never parsed, because
    /// every key of that document (`privileged`, `network_mode: host`,
    /// `cap_add`, bind mounts) is a way to hand out root. Empty — the default —
    /// keeps the compose section off the page.
    pub docker_stacks: Vec<DockerStack>,
    /// Hosts an `ssh://` deploy may talk to, e.g. `github.com` or
    /// `git.example.com:2222`.
    ///
    /// Empty — the default — means SSH deploys are off. The panel never trusts
    /// a host just because a URL names it: a deploy key in
    /// `<root>/git/keys/<slug>` plus a pinned `<root>/git/known_hosts` are
    /// required as well. See [`Config::git_ssh`].
    pub git_ssh_allowed_hosts: Vec<String>,
    /// CPU usage in percent above which `paneld` opens the `cpu-high` alarm.
    ///
    /// The alarm needs the value in three consecutive one-minute samples, so a
    /// single backup does not page anyone. See [`crate::monitor`].
    pub monitor_cpu_percent: u8,
    /// Memory usage in percent for the `memory-high` alarm.
    pub monitor_memory_percent: u8,
    /// Load average 1 m per core, in hundredths (`200` = `2.00`) for the
    /// `load-high` alarm. A limit in percent would be meaningless here: 4.0 is
    /// idle on sixteen cores and overloaded on one.
    pub monitor_load_per_core_hundredths: u16,
}

/// `[dns]` in `panel.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsFile {
    /// Only `cloudflare` today; `None` means `cloudflare`.
    provider: Option<String>,
    token: Option<String>,
    /// Zone holding the records; `None` looks it up from the record name.
    zone: Option<String>,
}

/// `[backup]` in `panel.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupFile {
    /// Native `age1…` public key; `None` uploads plaintext.
    age_recipient: Option<String>,
    /// Private key file for downloads; the panel hands the path to `age`.
    age_identity: Option<PathBuf>,
    /// `age` binary when it is not on `PATH`.
    age_bin: Option<PathBuf>,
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
    dns: Option<DnsFile>,
    backup: Option<BackupFile>,
    group: Option<String>,
    db: Option<PathBuf>,
    trust_proxy: Option<bool>,
    audit_keep_days: Option<u32>,
    session_hours: Option<u32>,
    password_min_len: Option<usize>,
    require_2fa_for_admins: Option<bool>,
    ct_monitor: Option<bool>,
    allowed_networks: Option<Vec<String>>,
    timezone: Option<String>,
    firewall_bin: Option<PathBuf>,
    ssh_port: Option<u16>,
    notify_mail: Option<String>,
    notify_from: Option<String>,
    notify_webhook: Option<String>,
    notify_telegram_token: Option<String>,
    notify_telegram_chat: Option<String>,
    notify_telegram_bin: Option<PathBuf>,
    notify_smtp_bin: Option<PathBuf>,
    notify_smtp_account: Option<String>,
    notify_events: Option<Vec<String>>,
    notify_min_level: Option<Level>,
    notify_mail_bin: Option<PathBuf>,
    notify_webhook_bin: Option<PathBuf>,
    database_bin: Option<PathBuf>,
    database_dump_bin: Option<PathBuf>,
    database_socket: Option<PathBuf>,
    database_etc: Option<PathBuf>,
    database_slow_log: Option<PathBuf>,
    /// `wp` binary for the WordPress toolkit (opt-in, see [`Config`]).
    wordpress_wp_bin: Option<PathBuf>,
    fail2ban_bin: Option<PathBuf>,
    fail2ban_etc: Option<PathBuf>,
    release_keep: Option<usize>,
    remote_backup_target: Option<String>,
    remote_backup_keep: Option<u32>,
    remote_backup_rclone_bin: Option<PathBuf>,
    docker_bin: Option<PathBuf>,
    docker_allowed_prefixes: Option<Vec<String>>,
    docker_templates: Option<Vec<DockerTemplate>>,
    docker_stacks: Option<Vec<DockerStack>>,
    git_ssh_allowed_hosts: Option<Vec<String>>,
    monitor_cpu_percent: Option<u8>,
    monitor_memory_percent: Option<u8>,
    monitor_load_per_core_hundredths: Option<u16>,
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

        // The alarm limits are the same numbers the page displays as "Grenze";
        // `monitor::Thresholds` owns them, the config only makes them editable.
        let thresholds = crate::monitor::Thresholds::default();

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
            dns: None,
            group: None,
            db: None,
            trust_proxy: false,
            audit_keep_days: None,
            // 12 hours, matching `panel_web::auth::SESSION_TTL_SECS`; a longer
            // value is a deliberate decision, not the default.
            session_hours: 12,
            password_min_len: panel_core::MIN_PASSWORD_LEN,
            // A second factor stays a recommendation until the operator says
            // otherwise; see the field documentation for why.
            require_2fa_for_admins: false,
            // The CT check reads public logs and is cheap; a name in a CT log
            // that the panel did not order is worth a look, so it runs until an
            // operator says otherwise.
            ct_monitor: true,
            allowed_networks: Vec::new(),
            timezone: String::new(),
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
            notify_telegram_token: None,
            notify_telegram_chat: None,
            notify_min_level: Level::Warning,
            // No subscriptions means "everything"; the page offers the five
            // classes once an operator wants to narrow it down.
            notify_events: Vec::new(),
            notify_mail_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/sbin/sendmail"),
                _ => PathBuf::from("sendmail"),
            },
            notify_webhook_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/curl"),
                _ => PathBuf::from("curl"),
            },
            // Telegram goes through the same `curl` as the webhook; the two
            // fields are filled in later so the two paths cannot drift apart.
            notify_telegram_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/curl"),
                _ => PathBuf::from("curl"),
            },
            // SMTP through `msmtp` is opt-in: without it the mail channel keeps
            // using `sendmail`, which every MTA package provides.
            notify_smtp_bin: None,
            notify_smtp_account: None,
            database_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/mysql"),
                _ => PathBuf::from("mysql"),
            },
            database_dump_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/mysqldump"),
                _ => PathBuf::from("mysqldump"),
            },
            // Debian's MariaDB listens here; the socket is the only credential
            // the client needs as root.
            database_socket: match profile {
                ProfileKind::Production => Some(PathBuf::from("/run/mysqld/mysqld.sock")),
                _ => None,
            },
            // Debian's MariaDB keeps its configuration here; only read, except
            // for the one drop-in the slow-query page owns.
            database_etc: PathBuf::from("/etc/mysql"),
            database_slow_log: PathBuf::from("/var/log/mysql/kodimans-slow.log"),
            // wp-cli stays off until an operator points at it: it runs PHP from
            // the site's docroot as root.
            wordpress_wp_bin: None,
            // fail2ban is optional; the path is only used when the page is
            // opened. Debian installs the client in `/usr/bin`.
            fail2ban_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/fail2ban-client"),
                _ => PathBuf::from("fail2ban-client"),
            },
            fail2ban_etc: PathBuf::from("/etc/fail2ban"),
            release_keep: crate::deploy::KEEP_RELEASES,
            // Remote copies stay off until an operator configures a target;
            // `rclone.conf` holds the credentials, not `panel.toml`.
            remote_backup_target: None,
            remote_backup_keep: crate::remote::DEFAULT_KEEP,
            remote_backup_rclone_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/rclone"),
                _ => PathBuf::from("rclone"),
            },
            // Encryption of the remote copies stays off until an operator
            // supplies a public key: a key that the panel invented would lock
            // the operator out of their own backups.
            backup_age_recipient: None,
            backup_age_identity: None,
            backup_age_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/age"),
                _ => PathBuf::from("age"),
            },
            // Docker is read-only until an operator lists a prefix: a container
            // can hold anything, and "stop" on the wrong one is an outage.
            docker_bin: match profile {
                ProfileKind::Production => PathBuf::from("/usr/bin/docker"),
                _ => PathBuf::from("docker"),
            },
            docker_allowed_prefixes: Vec::new(),
            // Templates are opt-in: an empty list keeps the create form off.
            docker_templates: Vec::new(),
            docker_stacks: Vec::new(),
            // SSH deploys stay off until an admin lists a host.
            git_ssh_allowed_hosts: Vec::new(),
            monitor_cpu_percent: thresholds.cpu_percent,
            monitor_memory_percent: thresholds.memory_percent,
            monitor_load_per_core_hundredths: thresholds.load_per_core_hundredths,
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
        if let Some(dns) = file.dns {
            // `provider` is optional so that a token alone is enough for
            // the only provider that exists today.
            let raw = dns.provider.as_deref().unwrap_or("cloudflare");
            let kind = crate::dns::ProviderKind::parse(raw)
                .map_err(|err| SystemError::Config(err.to_string()))?;
            let token = dns.token.and_then(non_empty).ok_or_else(|| {
                SystemError::Config(
                    "[dns] braucht `token` — ohne Token kann das Panel den \
                     TXT-Record nicht setzen"
                        .into(),
                )
            })?;
            config.dns = Some(crate::dns::ProviderConfig::new(
                kind,
                token,
                dns.zone.and_then(non_empty),
            ));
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
        if let Some(hours) = file.session_hours {
            config.session_hours = hours;
        }
        if let Some(len) = file.password_min_len {
            config.password_min_len = len;
        }
        if let Some(require) = file.require_2fa_for_admins {
            config.require_2fa_for_admins = require;
        }
        if let Some(ct) = file.ct_monitor {
            config.ct_monitor = ct;
        }
        if let Some(networks) = file.allowed_networks {
            config.allowed_networks = networks;
        }
        if let Some(zone) = file.timezone {
            config.timezone = zone.trim().to_string();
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
        if let Some(token) = file.notify_telegram_token {
            config.notify_telegram_token = non_empty(token);
        }
        if let Some(chat) = file.notify_telegram_chat {
            config.notify_telegram_chat = non_empty(chat);
        }
        if let Some(bin) = file.notify_telegram_bin {
            config.notify_telegram_bin = bin;
        }
        if let Some(bin) = file.notify_smtp_bin {
            config.notify_smtp_bin = non_empty_path(bin);
        }
        if let Some(account) = file.notify_smtp_account {
            config.notify_smtp_account = non_empty(account);
        }
        if let Some(events) = file.notify_events {
            config.notify_events = events
                .into_iter()
                .map(|raw| raw.trim().to_string())
                .filter(|raw| !raw.is_empty())
                .collect();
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
        if let Some(bin) = file.database_dump_bin {
            config.database_dump_bin = bin;
        }
        if let Some(socket) = file.database_socket {
            config.database_socket = non_empty_path(socket);
        }
        if let Some(etc) = file.database_etc {
            config.database_etc = etc;
        }
        if let Some(log) = file.database_slow_log {
            config.database_slow_log = log;
        }
        if let Some(bin) = file.wordpress_wp_bin {
            config.wordpress_wp_bin = non_empty_path(bin);
        }
        if let Some(bin) = file.fail2ban_bin {
            config.fail2ban_bin = bin;
        }
        if let Some(dir) = file.fail2ban_etc {
            config.fail2ban_etc = dir;
        }
        if let Some(keep) = file.release_keep {
            config.release_keep = keep;
        }
        if let Some(target) = file.remote_backup_target {
            config.remote_backup_target = non_empty(target);
        }
        if let Some(keep) = file.remote_backup_keep {
            config.remote_backup_keep = keep;
        }
        if let Some(bin) = file.remote_backup_rclone_bin {
            config.remote_backup_rclone_bin = bin;
        }
        if let Some(backup) = file.backup {
            if let Some(recipient) = backup.age_recipient {
                config.backup_age_recipient = non_empty(recipient);
            }
            if let Some(identity) = backup.age_identity {
                config.backup_age_identity = non_empty_path(identity);
            }
            if let Some(bin) = backup.age_bin {
                config.backup_age_bin = bin;
            }
        }
        if let Some(bin) = file.docker_bin {
            config.docker_bin = bin;
        }
        if let Some(prefixes) = file.docker_allowed_prefixes {
            config.docker_allowed_prefixes = prefixes
                .into_iter()
                .map(|raw| raw.trim().to_string())
                .filter(|raw| !raw.is_empty())
                .collect();
        }
        if let Some(templates) = file.docker_templates {
            config.docker_templates = templates;
        }
        if let Some(stacks) = file.docker_stacks {
            config.docker_stacks = stacks;
        }
        if let Some(hosts) = file.git_ssh_allowed_hosts {
            config.git_ssh_allowed_hosts = hosts;
        }
        if let Some(limit) = file.monitor_cpu_percent {
            config.monitor_cpu_percent = limit;
        }
        if let Some(limit) = file.monitor_memory_percent {
            config.monitor_memory_percent = limit;
        }
        if let Some(limit) = file.monitor_load_per_core_hundredths {
            config.monitor_load_per_core_hundredths = limit;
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

    /// The file [`Self::load_env`] would read, if there is one.
    ///
    /// `/settings` writes exactly this path; `None` means the UI runs on
    /// profile defaults and the page must not invent a file to write.
    pub fn path_env() -> Option<PathBuf> {
        let explicit = std::env::var_os("PANEL_CONFIG").map(PathBuf::from);
        Self::path_of(
            explicit.as_deref(),
            Path::new(LOCAL_CONFIG),
            Path::new(PACKAGED_CONFIG),
        )
    }

    /// Resolution order of [`Self::path_env`], with the candidates passed in so
    /// the order is testable without touching the real filesystem.
    fn path_of(explicit: Option<&Path>, local: &Path, packaged: &Path) -> Option<PathBuf> {
        if let Some(path) = explicit {
            return Some(path.to_path_buf());
        }
        if local.exists() {
            return Some(local.to_path_buf());
        }
        if packaged.is_file() {
            return Some(packaged.to_path_buf());
        }
        None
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
        // An alarm limit of 0 % or 0.00 load would fire on every host, and one
        // above 100 % never fires: both are configuration mistakes, not limits.
        if self.monitor_cpu_percent == 0 || self.monitor_cpu_percent > 100 {
            return Err(SystemError::Config(format!(
                "monitor_cpu_percent `{}` must be between 1 and 100",
                self.monitor_cpu_percent
            )));
        }
        if self.monitor_memory_percent == 0 || self.monitor_memory_percent > 100 {
            return Err(SystemError::Config(format!(
                "monitor_memory_percent `{}` must be between 1 and 100",
                self.monitor_memory_percent
            )));
        }
        if self.monitor_load_per_core_hundredths == 0 {
            return Err(SystemError::Config(
                "monitor_load_per_core_hundredths must be greater than 0".into(),
            ));
        }
        if let Some(email) = &self.acme_email {
            // Keep existing single-address configurations loadable on upgrade.
            if !valid_acme_contacts(email) && (email.contains(',') || !valid_mail_address(email)) {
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
        if let Some(dns) = &self.dns {
            if let Some(zone) = &dns.zone {
                let looks_like_a_name = !zone.starts_with('.')
                    && !zone.ends_with('.')
                    && !zone.contains("..")
                    && zone.split('.').count() >= 2
                    && zone
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
                if !looks_like_a_name {
                    return Err(SystemError::Config(format!(
                        "dns.zone `{zone}` is not a zone name (example: example.com)"
                    )));
                }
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
        if !(crate::settings::MIN_SESSION_HOURS..=crate::settings::MAX_SESSION_HOURS)
            .contains(&self.session_hours)
        {
            return Err(SystemError::Config(format!(
                "session_hours must be between {} and {}",
                crate::settings::MIN_SESSION_HOURS,
                crate::settings::MAX_SESSION_HOURS
            )));
        }
        if !(crate::settings::MIN_PASSWORD_FLOOR..=crate::settings::MAX_PASSWORD_FLOOR)
            .contains(&self.password_min_len)
        {
            return Err(SystemError::Config(format!(
                "password_min_len must be between {} and {}",
                crate::settings::MIN_PASSWORD_FLOOR,
                crate::settings::MAX_PASSWORD_FLOOR
            )));
        }
        // A typo in a range must not silently turn into "allow every address":
        // the parse error is the only safe answer.
        for raw in &self.allowed_networks {
            crate::settings::Net::parse(raw)?;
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
        if self.notify_telegram_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "notify_telegram_bin must not be empty; use `curl` to look it up on PATH".into(),
            ));
        }
        // A token without a chat (or the other way round) would look configured
        // and fail on every message; refusing is clearer.
        if self.notify_telegram_token.is_some() != self.notify_telegram_chat.is_some() {
            return Err(SystemError::Config(
                "notify_telegram_token and notify_telegram_chat must be set together".into(),
            ));
        }
        // Same rule for SMTP: `msmtp -a` needs an account that exists in
        // `msmtprc`, and a binary without an account (or the other way round)
        // would look configured and fail on the first message.
        if self.notify_smtp_bin.is_some() != self.notify_smtp_account.is_some() {
            return Err(SystemError::Config(
                "notify_smtp_bin and notify_smtp_account must be set together".into(),
            ));
        }
        if let Some(account) = &self.notify_smtp_account {
            if !valid_smtp_account(account) {
                return Err(SystemError::Config(format!(
                    "notify_smtp_account `{account}` must be an account from msmtprc: \
                     letters, digits, `.`, `_` and `-`, not starting with `-`"
                )));
            }
        }
        // An unknown class name would silently narrow the subscriptions to
        // nothing; the operator's typo has to be visible instead.
        for raw in &self.notify_events {
            if crate::notify::EventClass::parse(raw).is_none() {
                return Err(SystemError::Config(format!(
                    "notify_events: `{raw}` is not one of certificate, backup, monitor, site, access"
                )));
            }
        }
        if self.database_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "database_bin must not be empty; use `mysql` to look it up on PATH".into(),
            ));
        }
        if self.database_dump_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "database_dump_bin must not be empty; use `mysqldump` to look it up on PATH".into(),
            ));
        }
        // Both paths are used by `paneld` (root) and one of them is written:
        // a relative path would resolve against the daemon's working directory.
        if !self.database_etc.is_absolute() {
            return Err(SystemError::Config(format!(
                "database_etc `{}` must be an absolute path",
                self.database_etc.display()
            )));
        }
        if !self.database_slow_log.is_absolute() {
            return Err(SystemError::Config(format!(
                "database_slow_log `{}` must be an absolute path",
                self.database_slow_log.display()
            )));
        }
        // A path that is only whitespace would turn into a lookup of an empty
        // program name, which fails at the first page instead of at load.
        if let Some(bin) = &self.wordpress_wp_bin {
            if bin.as_os_str().is_empty() {
                return Err(SystemError::Config(
                    "wordpress_wp_bin must not be empty; omit it to disable wp-cli".into(),
                ));
            }
        }
        if self.fail2ban_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "fail2ban_bin must not be empty; use `fail2ban-client` to look it up on PATH"
                    .into(),
            ));
        }
        if !self.fail2ban_etc.is_absolute() {
            // The directory is only read, but a relative path would depend on
            // the working directory of the daemon, which is `/`.
            return Err(SystemError::Config(format!(
                "fail2ban_etc `{}` must be an absolute path",
                self.fail2ban_etc.display()
            )));
        }
        // Zero would delete the release that is being deployed; one is the
        // smallest history that still allows the active release to exist.
        if self.release_keep == 0 {
            return Err(SystemError::Config(
                "release_keep must be at least 1 (the active release is always kept)".into(),
            ));
        }
        // A broken target would fail only when the backup runs, which is the
        // wrong moment to learn about a typo.
        if let Some(target) = &self.remote_backup_target {
            crate::remote::RemoteConfig::valid_target(target).map_err(|message| {
                SystemError::Config(format!("remote_backup_target: {message}"))
            })?;
        }
        if !(1..=365).contains(&self.remote_backup_keep) {
            return Err(SystemError::Config(format!(
                "remote_backup_keep `{}` must be between 1 and 365",
                self.remote_backup_keep
            )));
        }
        if self.remote_backup_rclone_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "remote_backup_rclone_bin must not be empty; use `rclone` to look it up on PATH"
                    .into(),
            ));
        }
        // A recipient that is only nearly right encrypts into a key nobody
        // holds. Learning that at 03:15, with the copy already written, is too
        // late; `paneld` refuses to start instead.
        if let Some(recipient) = &self.backup_age_recipient {
            crate::backupage::valid_recipient(recipient).map_err(|message| {
                SystemError::Config(format!("backup.age_recipient: {message}"))
            })?;
        }
        // One half alone would look configured and do nothing: without a
        // recipient nothing is encrypted, so an identity could never decrypt.
        if self.backup_age_identity.is_some() && self.backup_age_recipient.is_none() {
            return Err(SystemError::Config(
                "backup.age_identity needs `backup.age_recipient`: without a recipient nothing \
                 is encrypted"
                    .into(),
            ));
        }
        if let Some(identity) = &self.backup_age_identity {
            // `age` opens the file in the daemon's working directory; a
            // relative path would silently point somewhere else.
            if !identity.is_absolute() {
                return Err(SystemError::Config(format!(
                    "backup.age_identity `{}` must be an absolute path",
                    identity.display()
                )));
            }
        }
        if self.backup_age_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "backup.age_bin must not be empty; use `age` to look it up on PATH".into(),
            ));
        }
        if self.docker_bin.as_os_str().is_empty() {
            return Err(SystemError::Config(
                "docker_bin must not be empty; use `docker` to look it up on PATH".into(),
            ));
        }
        // A prefix that can never match is a silent "read-only" the operator
        // did not ask for; a name with a slash could never be a container.
        for prefix in &self.docker_allowed_prefixes {
            if !crate::docker::valid_name(prefix) {
                return Err(SystemError::Config(format!(
                    "docker_allowed_prefixes contains `{prefix}` — a prefix is made of \
                     letters, digits, `_`, `.` and `-`"
                )));
            }
        }
        // A template that docker would reject fails at `paneld` start, not in
        // the browser: the form only picks what is already valid.
        let mut seen = std::collections::BTreeSet::new();
        for template in &self.docker_templates {
            if !seen.insert(template.name.as_str()) {
                return Err(SystemError::Config(format!(
                    "docker_templates contains `{}` twice — names must be unique",
                    template.name
                )));
            }
            template.validate()?;
            // A template nobody may act on is a button that always errors: the
            // name of the created container has to start with a prefix.
            if self.docker_allowed_prefixes.is_empty() {
                return Err(SystemError::Config(format!(
                    "docker_templates `{}` needs a `docker_allowed_prefixes` entry — \
                     without one the panel may not start or stop the container it creates",
                    template.name
                )));
            }
        }
        // The same rule for stacks: the file the panel writes is built from
        // these entries, so a value compose would reject must fail here and not
        // in a container that half-started. A stack name is also a directory
        // name below `<root>/compose`, hence the lowercase slug rule.
        let mut seen_stacks = std::collections::BTreeSet::new();
        for stack in &self.docker_stacks {
            if !seen_stacks.insert(stack.name.trim()) {
                return Err(SystemError::Config(format!(
                    "docker_stacks contains `{}` twice — names must be unique",
                    stack.name.trim()
                )));
            }
            stack.validate()?;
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
///
/// `pub(crate)` because `/settings` writes `acme_email` through
/// [`crate::settings::Settings`] and must reject the same values the loader
/// would refuse on the next start.
pub(crate) fn valid_mail_address(value: &str) -> bool {
    value.contains('@')
        && !value.starts_with('@')
        && !value.ends_with('@')
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Each ACME contact becomes a separate mailto URI without URI parameters.
pub(crate) fn valid_acme_contacts(value: &str) -> bool {
    value.split(',').all(|part| {
        let address = part.trim();
        let Some((local, domain)) = address.split_once('@') else {
            return false;
        };
        address.len() <= 254
            && !local.is_empty()
            && local
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".!$%&'*+-=^_~".contains(&c))
            && !local.starts_with('.')
            && !local.ends_with('.')
            && !local.contains("..")
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
    })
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

/// An account name `msmtp -a` accepts as an argument.
///
/// `msmtp` reads `-a <account>` from argv, so a leading `-` would turn the name
/// into an option, and whitespace or control characters could split it. The
/// characters left are the ones `msmtprc` writes as a `[account]` heading.
fn valid_smtp_account(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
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

    /// A template is checked at load: a bad one would be a button that always
    /// errors, and the browser never sends an image or a port.
    #[test]
    fn docker_templates_are_checked_at_load() {
        let mut config = Config::for_profile(ProfileKind::Dev).unwrap();
        config.docker_allowed_prefixes = vec!["shop-".into()];
        config.docker_templates = vec![DockerTemplate {
            name: "nginx".into(),
            image: "nginx".into(),
            tag: Some("alpine".into()),
            ports: vec!["127.0.0.1:8080:80".into()],
            volumes: vec!["/usr/share/nginx/html".into()],
            env: vec!["TZ=Europe/Berlin".into()],
        }];
        config.validate().unwrap();

        // A tag in the image field would become `nginx:1.27:alpine`.
        config.docker_templates[0].image = "nginx:1.27".into();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("not an image reference"), "{err}");

        // Published ports go past ufw; only localhost is allowed.
        config.docker_templates[0].image = "nginx".into();
        config.docker_templates[0].ports = vec!["0.0.0.0:8080:80".into()];
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("127.0.0.1"), "{err}");

        // The host side of a volume is derived, so only container paths are
        // accepted — `/../etc` would escape `<root>/docker/<name>`.
        config.docker_templates[0].ports.clear();
        config.docker_templates[0].volumes = vec!["/../etc".into()];
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("container path"), "{err}");

        // A name that appears twice cannot be addressed by the form.
        config.docker_templates[0].volumes.clear();
        config
            .docker_templates
            .push(config.docker_templates[0].clone());
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("twice"), "{err}");
        config.docker_templates.truncate(1);

        // Without an allowlist the panel may not start what it creates.
        config.docker_allowed_prefixes.clear();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("docker_allowed_prefixes"), "{err}");
    }

    /// A stack becomes a generated compose file, so the same values a template
    /// is checked for are checked here — plus the two names compose insists on.
    #[test]
    fn docker_stacks_are_checked_at_load() {
        let service = |name: &str| DockerStackService {
            name: name.into(),
            image: "nginx".into(),
            tag: Some("alpine".into()),
            ports: vec!["127.0.0.1:8080:80".into()],
            volumes: vec!["/usr/share/nginx/html".into()],
            env: vec!["TZ=Europe/Berlin".into()],
        };
        let mut config = Config::for_profile(ProfileKind::Dev).unwrap();
        config.docker_stacks = vec![DockerStack {
            name: "shop".into(),
            services: vec![service("web"), service("db")],
        }];
        config.validate().unwrap();

        // Compose project names are lowercase: `-p Shop` fails.
        config.docker_stacks[0].name = "Shop".into();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("lowercase"), "{err}");

        // A stack name is a directory name and a container prefix.
        config.docker_stacks[0].name = "../../etc".into();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("stack name"), "{err}");

        // Two services with one name would overwrite each other in the file.
        config.docker_stacks[0].name = "shop".into();
        config.docker_stacks[0].services[1].name = "web".into();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("twice"), "{err}");

        // The same door as a template: ports past ufw and escaping paths.
        config.docker_stacks[0].services[1].name = "db".into();
        config.docker_stacks[0].services[1].ports = vec!["0.0.0.0:3306:3306".into()];
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("127.0.0.1"), "{err}");

        config.docker_stacks[0].services[1].ports.clear();
        config.docker_stacks[0].services[1].volumes = vec!["/../etc".into()];
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("container path"), "{err}");

        config.docker_stacks[0].services[1].volumes.clear();
        config.docker_stacks[0].services[1].image = "Nginx".into();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("not an image reference"), "{err}");

        // A stack without a service is a file without a `services:` entry.
        config.docker_stacks[0].services[1].image = "nginx".into();
        config.docker_stacks[0].services.truncate(1);
        config.docker_stacks[0].services.clear();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("at least one service"), "{err}");

        // Two stacks with one name would share the directory.
        config.docker_stacks[0].services.push(service("web"));
        let second = config.docker_stacks[0].clone();
        config.docker_stacks.push(second);
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("docker_stacks contains"), "{err}");
    }

    /// `[[docker_stacks]]` and its `[[docker_stacks.services]]` survive the file
    /// round trip; unknown keys are refused like everywhere else.
    #[test]
    fn docker_stacks_are_read_from_the_file() {
        let (_dir, path) = write_config(
            "profile = \"dev\"\n\
             [[docker_stacks]]\n\
             name = \"shop\"\n\
             [[docker_stacks.services]]\n\
             name = \"web\"\n\
             image = \"nginx\"\n\
             tag = \"alpine\"\n\
             ports = [\"127.0.0.1:8080:80\"]\n",
        );
        let config = Config::load(&path).unwrap();
        assert_eq!(config.docker_stacks.len(), 1);
        assert_eq!(config.docker_stacks[0].name, "shop");
        assert_eq!(config.docker_stacks[0].services.len(), 1);
        assert_eq!(
            DockerStack::image_ref(&config.docker_stacks[0].services[0]),
            "nginx:alpine"
        );

        let (_dir, path) = write_config(
            "profile = \"dev\"\n\
             [[docker_stacks]]\n\
             name = \"shop\"\n\
             privileged = true\n",
        );
        assert!(Config::load(&path).is_err(), "unknown keys are refused");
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
    fn the_second_factor_is_only_required_when_the_operator_says_so() {
        // Default: a recommendation. A wrong clock or a lost phone must not
        // lock the only admin out of a freshly installed panel.
        let dev = Config::for_profile(ProfileKind::Dev).unwrap();
        assert!(!dev.require_2fa_for_admins);

        let (_dir, path) = write_config(
            r#"profile = "production"
require_2fa_for_admins = true
"#,
        );
        assert!(Config::load(&path).unwrap().require_2fa_for_admins);

        // And it can be turned off again, which is the documented way back in
        // for an admin whose device is gone.
        let (_dir, path) = write_config(
            r#"profile = "production"
require_2fa_for_admins = false
"#,
        );
        assert!(!Config::load(&path).unwrap().require_2fa_for_admins);
    }

    #[test]
    fn the_ct_monitor_runs_until_the_operator_turns_it_off() {
        // On by default: it reads public logs, writes a cached file and asks
        // nothing of the operator.
        let dev = Config::for_profile(ProfileKind::Dev).unwrap();
        assert!(dev.ct_monitor);

        // Off is the answer for a host whose outgoing traffic is audited.
        let (_dir, path) = write_config(
            r#"profile = "production"
ct_monitor = false
"#,
        );
        assert!(!Config::load(&path).unwrap().ct_monitor);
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
    fn smtp_is_opt_in_and_needs_both_halves() {
        let dev = Config::for_profile(ProfileKind::Dev).unwrap();
        assert_eq!(dev.notify_smtp_bin, None);
        assert_eq!(dev.notify_smtp_account, None);

        let (_dir, path) = write_config(
            "profile = \"dev\"\n\
             notify_smtp_bin = \"/usr/bin/msmtp\"\n\
             notify_smtp_account = \"kodimans\"\n",
        );
        let config = Config::load(&path).unwrap();
        assert_eq!(
            config.notify_smtp_bin.as_deref(),
            Some(Path::new("/usr/bin/msmtp"))
        );
        assert_eq!(config.notify_smtp_account.as_deref(), Some("kodimans"));

        // One half alone would look configured and fail on every message.
        for body in [
            "profile = \"dev\"\nnotify_smtp_account = \"kodimans\"\n",
            "profile = \"dev\"\nnotify_smtp_bin = \"/usr/bin/msmtp\"\n",
        ] {
            let (_dir, path) = write_config(body);
            let err = Config::load(&path).unwrap_err();
            assert!(err.to_string().contains("notify_smtp"), "got: {err}");
        }

        // The account is an argv value for `msmtp -a`: no leading dash, no
        // whitespace, nothing that could become a second option.
        for account in ["-t", "kodimans panel", "a;b", ""] {
            let (_dir, path) = write_config(&format!(
                "profile = \"dev\"\nnotify_smtp_bin = \"/usr/bin/msmtp\"\n\
                 notify_smtp_account = \"{account}\"\n"
            ));
            let err = Config::load(&path).unwrap_err();
            assert!(
                err.to_string().contains("notify_smtp_account"),
                "account `{account}`: {err}"
            );
        }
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

    #[test]
    fn the_dns_section_configures_a_provider() {
        let (_dir, path) = write_config(
            "profile = \"dev\"\n\
             [dns]\n\
             provider = \"cloudflare\"\n\
             token = \"tok\"\n\
             zone = \"example.com\"\n",
        );
        let config = Config::load(&path).unwrap();
        let dns = config.dns.expect("provider");
        assert_eq!(dns.kind, crate::dns::ProviderKind::Cloudflare);
        assert_eq!(dns.token, "tok");
        assert_eq!(dns.zone.as_deref(), Some("example.com"));
    }

    #[test]
    fn a_dns_section_without_a_token_is_refused() {
        let (_dir, path) = write_config("profile = \"dev\"\n[dns]\nprovider = \"cloudflare\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("token"), "got: {err}");
    }

    #[test]
    fn an_unknown_dns_provider_is_refused() {
        let (_dir, path) =
            write_config("profile = \"dev\"\n[dns]\ntoken = \"tok\"\nprovider = \"route53\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("route53"), "got: {err}");
    }

    #[test]
    fn a_nonsense_zone_is_refused() {
        let (_dir, path) =
            write_config("profile = \"dev\"\n[dns]\ntoken = \"tok\"\nzone = \"example\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("dns.zone"), "got: {err}");
    }

    #[test]
    fn without_a_dns_section_nothing_changes() {
        let (_dir, path) = write_config("profile = \"dev\"\n");
        assert!(Config::load(&path).unwrap().dns.is_none());
    }

    #[test]
    fn the_backup_section_configures_encryption() {
        let (_dir, path) = write_config(
            "profile = \"dev\"\n\
             [backup]\n\
             age_recipient = \"age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\"\n\
             age_identity = \"/root/backup-identity.txt\"\n\
             age_bin = \"/usr/local/bin/age\"\n",
        );
        let config = Config::load(&path).unwrap();
        assert_eq!(
            config.backup_age_recipient.as_deref(),
            Some("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
        );
        assert_eq!(
            config.backup_age_identity.as_deref(),
            Some(std::path::Path::new("/root/backup-identity.txt"))
        );
        assert_eq!(config.backup_age_bin, PathBuf::from("/usr/local/bin/age"));
    }

    #[test]
    fn without_a_backup_section_the_uploads_stay_plain() {
        let (_dir, path) = write_config("profile = \"dev\"\n");
        let config = Config::load(&path).unwrap();
        assert!(config.backup_age_recipient.is_none());
        assert!(config.backup_age_identity.is_none());
        assert_eq!(config.backup_age_bin, PathBuf::from("age"));
    }

    #[test]
    fn a_recipient_that_cannot_be_a_key_is_refused() {
        for bad in [
            "age1kb3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
            "alice@example.com",
        ] {
            let (_dir, path) = write_config(&format!(
                "profile = \"dev\"\n[backup]\nage_recipient = \"{bad}\"\n"
            ));
            let err = Config::load(&path).unwrap_err();
            assert!(
                err.to_string().contains("backup.age_recipient"),
                "{bad}: {err}"
            );
        }

        // An empty value means "off", not a typo to shout about.
        let (_dir, path) = write_config("profile = \"dev\"\n[backup]\nage_recipient = \"\"\n");
        assert!(Config::load(&path).unwrap().backup_age_recipient.is_none());
    }

    #[test]
    fn an_identity_without_a_recipient_is_refused() {
        let (_dir, path) = write_config(
            "profile = \"dev\"\n[backup]\nage_identity = \"/root/backup-identity.txt\"\n",
        );
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("age_recipient"), "got: {err}");
    }

    #[test]
    fn a_relative_identity_is_refused() {
        let (_dir, path) = write_config(
            "profile = \"dev\"\n[backup]\n\
             age_recipient = \"age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\"\n\
             age_identity = \"backup-identity.txt\"\n",
        );
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("absolute"), "got: {err}");
    }

    #[test]
    fn an_empty_age_binary_is_refused() {
        let (_dir, path) = write_config("profile = \"dev\"\n[backup]\nage_bin = \"\"\n");
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("backup.age_bin"), "got: {err}");
    }
}
