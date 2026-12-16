//! Wire protocol between `panel-web` (unprivileged) and `paneld` (root).
//!
//! Framing: one JSON document per line, UTF-8, maximum [`MAX_FRAME_LEN`] bytes.
//! Every request carries an explicit method tag so the daemon can dispatch on
//! an allowlist instead of parsing ad-hoc strings.

use panel_core::{AppProject, SiteSpec, ValidationError};
use serde::{Deserialize, Serialize};

/// Hard limit for a single request line (1 MiB).
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// Largest archive `DeployBegin`/`DeployChunk` accept (64 MiB).
///
/// This matches `client_max_body_size 64m` in the generated nginx root config,
/// so the limit enforced by nginx, the web layer and the daemon is the same.
pub const MAX_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// Raw bytes per upload chunk before base64 encoding.
///
/// 512 KiB becomes ~683 KiB of base64 plus JSON overhead, comfortably below
/// [`MAX_FRAME_LEN`].
pub const UPLOAD_CHUNK_BYTES: usize = 512 * 1024;

/// Lines a log request returns when the client does not ask for a count.
pub const DEFAULT_LOG_LINES: u32 = 100;

/// Upper bound for `lines` in [`Request::SiteLogs`].
///
/// The web layer offers 100/200/500; the cap keeps a single frame well below
/// [`MAX_FRAME_LEN`] even with long access-log lines.
pub const MAX_LOG_LINES: u32 = 500;

/// Which nginx log of a site to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogKind {
    /// `<logs>/<slug>.access.log`
    Access,
    /// `<logs>/<slug>.error.log`
    Error,
}

impl LogKind {
    /// File-name segment, e.g. `access` for `<slug>.access.log`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Error => "error",
        }
    }

    /// Parse the query-string/CLI spelling (`access`, `error`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "access" => Some(Self::Access),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    /// The other log, for the link that switches the view.
    pub fn other(self) -> Self {
        match self {
            Self::Access => Self::Error,
            Self::Error => Self::Access,
        }
    }
}

/// Only configuration values, never a command, mount path or image reference.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppSettings {
    pub app: String,
    pub port: u16,
    pub bind: String,
    #[serde(default)]
    pub lan_ip: String,
    pub provider: String,
    pub model: String,
    pub api_key: String,
    pub password: String,
    pub socket: bool,
    pub origin: String,
    pub telegram_token: String,
    pub telegram_user: String,
}

impl std::fmt::Debug for AppSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppSettings [redacted]")
    }
}

/// Separate read model. Secrets never travel back to the browser.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppReport {
    pub pairing: Vec<String>,
    pub lan_ip: String,
    pub lan_ips: Vec<String>,
    pub fingerprint: String,
    pub configured: bool,
    pub busy: bool,
    pub message: String,
    pub port: u16,
    pub bind: String,
    pub provider: String,
    pub model: String,
    pub socket: bool,
    pub origin: String,
    pub telegram_user: String,
}

/// Requests the daemon accepts. Anything else is rejected before touching the
/// system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Request {
    /// Must be the first message on every connection.
    Authenticate {
        token: String,
    },
    Ping,
    /// Read-only system report, used by `panelctl doctor`.
    Diagnose,
    /// Read-only hardening check behind the `/security` page.
    ///
    /// `admins` carries the account facts that only the web layer knows: the
    /// accounts live in `panel.db`, which `paneld` does not open. Every other
    /// check reads the host, so the daemon stays the only process that touches
    /// sshd, `ufw`, fail2ban, the certificates and the backup directory.
    ///
    /// The audit writes nothing and returns no secret — only verdicts.
    SecurityAudit {
        #[serde(default)]
        admins: Vec<SecurityAdmin>,
    },
    /// Render, test and activate a vhost (with rollback on failure).
    SiteApply {
        spec: SiteSpec,
    },
    /// Deactivate and delete a vhost.
    SiteRemove {
        slug: String,
    },
    /// Validate the nginx configuration without changing anything.
    NginxTest,
    /// Open a staging file for a ZIP deploy of `slug`.
    ///
    /// The response is [`Response::DeployStarted`] with an opaque upload id.
    /// At most one upload per site is expected at a time, but the daemon keys
    /// uploads by id, so parallel deploys never share a file.
    DeployBegin {
        slug: String,
    },
    /// Append one base64 chunk (see [`crate::encode_upload_chunk`]).
    DeployChunk {
        upload: String,
        data: String,
    },
    /// Unpack the archive into a new release, activate it and prune old ones.
    DeployCommit {
        upload: String,
    },
    /// Throw an upload away (user cancelled, connection broke, wrong file).
    DeployAbort {
        upload: String,
    },
    /// Open a staging file that belongs to **no** site.
    ///
    /// [`Request::DeployBegin`] needs a slug because a ZIP becomes a release
    /// *of* that site. A SQL dump has no site — restoring a panel-owned
    /// PostgreSQL database is the first consumer. The staging area, the size
    /// limit and the purge are the same; only the ownership check is missing,
    /// which is why [`Request::PostgresRestore`] refuses an upload that was
    /// opened for a site.
    ///
    /// The response is [`Response::UploadStarted`] with an opaque upload id.
    UploadBegin,
    /// Append one base64 chunk to a site-free staging file
    /// (see [`crate::encode_upload_chunk`]).
    UploadChunk {
        upload: String,
        data: String,
    },
    /// Clone a Git repository and deploy its working tree as a new release.
    ///
    /// The daemon validates `url`/`branch` again (the web layer only pre-checks
    /// the form), clones into a staging directory below `uploads/`, copies the
    /// tree into a release and activates it. `branch` empty means `main`.
    ///
    /// `token` is the access token for a private repository (`None` for public
    /// ones) and `token_user` the user name that goes with it (`None` means
    /// `x-access-token`). The daemon never logs either: like
    /// [`Request::Authenticate`]`::token`, they are credentials in the request.
    GitPull {
        slug: String,
        url: String,
        branch: String,
        #[serde(default)]
        token: Option<String>,
        #[serde(default)]
        token_user: Option<String>,
    },
    /// Point `current` at an existing release again (rollback).
    ///
    /// `release` is the directory name from [`DeployReport::release`]; the
    /// daemon looks it up below `www/<slug>/releases` instead of joining a
    /// path, so a client cannot address anything else. The archive is not
    /// touched: only the symlink moves.
    ReleaseActivate {
        slug: String,
        release: String,
    },
    /// Delete one release directory that is not the active one.
    ///
    /// `release` is resolved like in [`Request::ReleaseActivate`]. The active
    /// release is refused with `release_active`, so the docroot keeps pointing
    /// at files that exist.
    ReleaseRemove {
        slug: String,
        release: String,
    },
    /// List the release directories of a site, newest first.
    ///
    /// Only directory names travel: a client displays them and passes one back
    /// to [`Request::ReleaseActivate`] or [`Request::ReleaseRemove`], it never
    /// builds a path from them.
    ReleaseList {
        slug: String,
    },
    /// Compare the active release with its SHA-256 manifest.
    ///
    /// Read-only. The daemon hashes the release through the same jail as
    /// [`Request::SiteFiles`] and answers what appeared (`added`), changed or
    /// vanished since the deploy wrote the manifest. A site without a release
    /// or without a manifest answers `available: false` with a reason instead
    /// of an error; a release above 20 000 files or 512 MiB is reported the
    /// same way instead of hashing for minutes.
    SiteIntegrity {
        slug: String,
    },
    /// Accept the current state of the active release as the new reference.
    ///
    /// Writes `<site_root>/manifests/<release>.json` again. Admin only in the
    /// web layer and audited there: without this the comparison would be
    /// worthless, because every change would be "the new normal".
    IntegrityAccept {
        slug: String,
    },
    /// Read the last lines of one nginx log of a site.
    ///
    /// Read-only. `lines` is clamped to `1..=MAX_LOG_LINES`, and the daemon
    /// only reads the tail of the file (`MAX_TAIL_BYTES`), so a large log
    /// cannot be pulled through the socket. A site whose log does not exist
    /// yet answers with an empty, `missing` report instead of an error.
    SiteLogs {
        slug: String,
        which: LogKind,
        lines: u32,
    },
    /// Inspect the certificate of one site.
    ///
    /// Read-only. The certificate lives below `<ssl>/<slug>` with mode 0700 and
    /// belongs to root, so the unprivileged UI cannot read it; the daemon reads
    /// the facts (subject, issuer, validity, SANs) once and sends them.
    CertificateStatus {
        slug: String,
    },
    /// Inspect every certificate below `<ssl>`.
    ///
    /// Used by the overview page: one request instead of one per site. Only
    /// directories that hold a `fullchain.pem` are reported, because those are
    /// the ones nginx serves.
    CertificateList,
    /// Install a certificate pair the operator uploaded.
    ///
    /// Write. The daemon checks the chain, the key/certificate match and the
    /// expiry in a staging directory first and only then replaces
    /// `<ssl>/<slug>/{fullchain,privkey}.pem`; until that point the pair nginx
    /// serves today stays untouched. The site row switches to
    /// `tls = "imported"` in the web layer, which also re-renders the vhost.
    ///
    /// The pair is capped at `MAX_IMPORTED_PEM_BYTES` per field.
    CertificateImport {
        slug: String,
        fullchain: String,
        privkey: String,
    },
    /// Re-send the panel's contact address to the ACME account that exists.
    ///
    /// Write (network). `/settings` writes `acme_email` into `panel.toml` and the
    /// daemon swaps its issuer, but an account the CA has already seen keeps the
    /// address it was registered with: RFC 8555 §7.3.2 replaces `contact` with a
    /// `POST` to the account URL. That call stays out of the save path — a save
    /// must not depend on the CA being reachable — and behind its own button.
    ///
    /// An account file whose recorded directory differs from the configured
    /// `acme_directory` is refused: the stored credentials address the CA that
    /// issued them, so the update would edit the other endpoint's record.
    AcmeAccountUpdate,
    /// Start a dns-01 order and hand out the TXT records it needs.
    ///
    /// Write (network). Used for wildcard domains, which no CA can validate
    /// over HTTP. The daemon creates the order, stores it below
    /// `<ssl>/<slug>/acme-pending.json` and answers with the names and values
    /// an operator has to publish; nothing is confirmed to the CA yet, because
    /// a failed validation costs a rate-limited attempt.
    ///
    /// The order stays open across page loads: [`Request::CertificateStatus`]
    /// reports the records until [`Request::AcmeDnsFinish`] completes or a new
    /// start replaces it.
    AcmeDnsStart {
        slug: String,
        /// Domains to certify; the daemon re-validates every one of them.
        domains: Vec<String>,
    },
    /// The TXT records are published: validate and install the pair.
    ///
    /// Write (network). The order is resumed by its stored URL, the TXT values
    /// are recomputed and compared with the ones that were handed out (they
    /// depend on the account key and the order's tokens), then the daemon asks
    /// the CA to validate, finalises and writes
    /// `<ssl>/<slug>/{fullchain,privkey}.pem`.
    ///
    /// Rendering the vhost stays with the caller: `panel-web` re-applies the
    /// site afterwards, which also records the new TLS state in the row.
    AcmeDnsFinish {
        slug: String,
    },
    /// List the files in the backup directory.
    ///
    /// Read-only. `/var/backups/kodimans-panel` is `0700 root`, so the
    /// unprivileged UI cannot list it; the daemon sends names, sizes and
    /// modification times, never contents — the copies hold the session table
    /// and the password hashes.
    BackupList,
    /// Start one backup run through `panel-backup.service`.
    ///
    /// The daemon does not run the helper itself: the unit carries the sandbox
    /// (read-only `/etc`, write access only below `/var/backups`), so a manual
    /// run produces the same copy as the nightly timer. The call returns once
    /// systemd accepted the job, not when the copy is complete.
    BackupRun,
    /// Delete one file from the backup directory.
    ///
    /// `file` is a **name**, not a path — the same gate as [`Request::SiteRestore`]:
    /// no path separator, and `.`/`..` are rejected outright. The daemon resolves
    /// it inside its own backup directory and removes it as root. Only regular
    /// files are accepted; a symlink or a directory is refused. Deletion is
    /// permanent: the next run of `panel-backup` writes the *current* state, not
    /// the deleted copy.
    BackupRemove {
        file: String,
    },
    /// The last restore probe (see [`crate::BackupProbeReport`]).
    ///
    /// Read-only. The report lives in `<root>/backup-probe.json` (`0600`), so
    /// the unprivileged UI cannot read it itself; the daemon sends the verdict,
    /// the counters and the problem lines, never file contents.
    BackupProbe,
    /// Start one restore probe in the background.
    ///
    /// Returns as soon as the job is accepted ([`Response::BackupProbeStarted`]):
    /// the probe decompresses the website archive and must not hold the IPC
    /// connection for that. A second request while one is running is refused
    /// with a `busy` error instead of queueing another pass over the same files.
    BackupProbeRun,
    /// Restore one site from a `www-YYYY-MM-DD[_HHMMSS].tgz` backup.
    ///
    /// `file` is a **name**, not a path: the daemon only accepts a plain file
    /// name from [`Request::BackupList`] (prefix `www-`, suffix `.tgz`, no
    /// separators) and resolves it inside the backup directory. The archive's
    /// active release is unpacked into a staging directory and copied into a
    /// **new** release, so the live one is never written in place and the
    /// previous one stays available for a rollback.
    SiteRestore {
        slug: String,
        file: String,
    },
    /// Load, CPU, memory, uptime and disk usage of the host.
    ///
    /// Read-only and cheap: `/proc` files and one `statvfs`. The CPU percentage
    /// is the delta to the previous call, so the first call after a daemon
    /// restart reports the average since boot (`cpu_percent: None`).
    SystemStats,
    /// The recorded history of the host metrics.
    ///
    /// Read-only. `paneld` samples `/proc` once a minute and keeps thirty days
    /// in `<root>/metrics.log`; the answer is aggregated into at most 360
    /// points per graph, so a month costs the same as an hour on the wire.
    /// `hours` is clamped to the retention window.
    MetricsHistory {
        hours: u32,
    },
    /// Reachability of the sites and the state of the catalogue units.
    ///
    /// Read-only and cheap: the daemon probes once a minute in a background
    /// task and answers from that cache, so a page never waits for a timeout.
    /// A host whose sampler has not run yet answers with an empty report — the
    /// page says "noch nicht geprüft" instead of guessing.
    Uptime,
    /// List the cron jobs of one site.
    ///
    /// Read-only: `<cron_dir>/kodimans-<slug>` is `0644 root`, the UI only reads
    /// it through the daemon. A site without jobs answers with an empty list.
    CronList {
        slug: String,
    },
    /// Store one cron job of a site (add or replace by name).
    ///
    /// The daemon validates name, five-field schedule and command again, then
    /// rewrites the whole file atomically. Jobs run as the site's user in
    /// `current`, so a deploy is picked up without touching the job.
    CronSave {
        slug: String,
        name: String,
        schedule: String,
        command: String,
    },
    /// Remove one cron job by name; an unknown name is not an error.
    CronRemove {
        slug: String,
        name: String,
    },
    /// The host-wide job file (`<cron_dir>/kodimans-system`) plus the last runs.
    ///
    /// These jobs run as root, so the web layer shows them to admins only. A
    /// missing file is an empty list, not an error.
    SystemCronList,
    /// Add or replace one system job and answer with the fresh report.
    ///
    /// `kind` is `shell`, `dump` or `backup`; `target` is the validated shell
    /// command, the site slug of a dump, or empty for the backup unit.
    SystemCronSave {
        job: SystemCronJobReport,
    },
    /// Remove one system job by name; an unknown name is not an error.
    SystemCronRemove {
        name: String,
    },
    /// The last recorded runs of one site's jobs.
    ///
    /// The rendered cron line appends a `kodimans-exit=…` line per run, so the
    /// page can show whether a job worked without asking cron (which only
    /// mails output).
    CronRuns {
        slug: String,
        limit: u32,
    },
    /// Live state of the host firewall (`ufw status verbose`).
    ///
    /// Read-only and never an error for a missing `ufw`: the report says
    /// `available: false` and the page explains what to install. Rules the
    /// panel cannot express (application profiles, port lists, forwards) come
    /// back as `unmanaged` so that nothing the host does is invisible.
    FirewallStatus,
    /// Add one firewall rule.
    ///
    /// `action` is `allow`, `deny` or `limit`, `proto` is `tcp`, `udp` or
    /// `any`, and `from` is `None` (Anywhere) or a literal address/CIDR block.
    /// `port` may be `None` — then the rule covers every port and `from` is
    /// required, which is how one address gets blocked everywhere.
    /// The daemon validates all four again; the web layer only pre-checks.
    /// The answer is the fresh [`Response::Firewall`] report.
    FirewallAdd {
        action: String,
        #[serde(default)]
        port: Option<u16>,
        proto: String,
        #[serde(default)]
        from: Option<String>,
    },
    /// Delete one rule previously added through [`Request::FirewallAdd`].
    ///
    /// An unknown rule is an error, not a silent success: a stale page must
    /// not claim it removed something. While the firewall is active the last
    /// rule that opens the SSH port is protected.
    FirewallRemove {
        action: String,
        #[serde(default)]
        port: Option<u16>,
        proto: String,
        #[serde(default)]
        from: Option<String>,
    },
    /// Activate or deactivate the firewall.
    ///
    /// Activating is refused while no rule opens the SSH port, because the
    /// request itself runs over that connection. Deactivating always works.
    FirewallToggle {
        enabled: bool,
    },
    /// PostgreSQL: is the server there, which version, which databases?
    ///
    /// Read-only and never an error: a missing `psql` is `available: false`, a
    /// server that does not answer is `reachable: false` with the reason in
    /// `note`. The page keeps working either way — MariaDB is the engine the
    /// panel manages, PostgreSQL is shown so an operator does not have to
    /// guess whether it is running.
    PostgresStatus,
    /// Create a PostgreSQL database and its role.
    ///
    /// `name` is the **short** name the operator typed (`shop`); the daemon
    /// derives `site_shop` and `s_shop` with the same convention as MariaDB, so
    /// the panel can tell its own databases from `postgres` and anything else
    /// on the cluster. The generated password comes back once — the page stores
    /// it in `pg_databases`.
    PostgresCreate {
        name: String,
    },
    /// Create the PostgreSQL database of **one site** and its role.
    ///
    /// The difference to [`Request::PostgresCreate`] is where the name comes
    /// from: the site's slug. The daemon derives `site_<stamm>` and `s_<stamm>`
    /// with the same convention as MariaDB (`pgsql::names_for`) and refuses a
    /// slug without a site directory — a rolled-out site is the only thing that
    /// can own a database. The web layer stores the returned password in
    /// `pg_databases` together with the site's id (migration 0016).
    ///
    /// This is the request behind „Datenbank anlegen“ for a site whose engine
    /// is `postgres`; the MariaDB path keeps using [`Request::DatabaseCreate`].
    PostgresCreateForSite {
        site: String,
    },
    /// A new password for a panel-owned PostgreSQL role.
    ///
    /// Both names are sent and checked against each other: the database must be
    /// `site_<stem>` and the role `s_<stem>`. A request therefore cannot give a
    /// foreign role a new password.
    PostgresRotate {
        database: String,
        role: String,
    },
    /// Drop a panel-owned database **and** its role.
    ///
    /// `DROP DATABASE` leaves the role behind; dropping the role first fails
    /// while it still owns objects. The daemon runs the order that works.
    PostgresDrop {
        database: String,
        role: String,
    },
    /// Tables and sizes of one panel-owned database.
    PostgresTables {
        database: String,
    },
    /// Connections of the whole PostgreSQL cluster (read-only).
    PostgresActivity,
    /// `pg_dump` of one panel-owned database, for the download button.
    PostgresDump {
        database: String,
    },
    /// Restore one panel-owned database from an upload.
    ///
    /// The script travels the same way a site-free upload does
    /// ([`Request::UploadBegin`], [`Request::UploadChunk`]; abort with
    /// [`Request::DeployAbort`]) and this request commits it as SQL. The
    /// upload must have been opened *without* a site — a dump staged for a
    /// deploy belongs to a site and is refused here, and vice versa
    /// [`Request::DatabaseRestore`] refuses a site-free upload.
    ///
    /// The daemon takes a `pg_dump` safety copy **before** it imports and
    /// refuses the restore when that copy fails: a restore without the
    /// previous state is a data loss waiting to happen. The upload is
    /// consumed either way — a failed import leaves the backup name in the
    /// error message, which is the only handle the operator has left.
    PostgresRestore {
        database: String,
        upload: String,
    },
    /// Answer ping requests from outside, or stop answering them.
    ///
    /// `ufw deny icmp` cannot do this: the rule would land in `ufw-user-input`,
    /// which runs *after* `ufw-before-input`, where ufw's own ACCEPT for
    /// `echo-request` sits. The daemon therefore maintains a managed block in
    /// `/etc/ufw/before.rules` (`panel_system::ufwfiles`) and reloads ufw.
    ///
    /// `available: false` in the report means the host has no
    /// `/etc/ufw/before.rules`; the page then explains it and offers nothing.
    FirewallIcmp {
        echo_request: bool,
    },
    /// Forward one public port to an address in the internal network (DNAT).
    ///
    /// `proto` is `tcp` or `udp` — a port needs a protocol. `to` is an IPv4
    /// address; the daemon refuses loopback, multicast and link-local targets.
    /// `masquerade` rewrites the source address for the target, which is
    /// needed when the target cannot reach the client itself.
    FirewallForwardAdd {
        proto: String,
        port: u16,
        to: String,
        to_port: u16,
        #[serde(default)]
        masquerade: bool,
        #[serde(default)]
        iface: Option<String>,
    },
    /// Delete one forwarding rule previously added.
    ///
    /// Identified by public port, protocol and target port; an unknown rule is
    /// an error, so a stale page cannot claim it removed something.
    FirewallForwardRemove {
        proto: String,
        port: u16,
        to_port: u16,
    },
    /// Jails, their counters and the banned addresses (`fail2ban-client`).
    ///
    /// Read-only and never an error for a missing client: the report says
    /// `available: false` and the page explains what to install. Jails that
    /// fail2ban has configured but not started are listed with `on: false`.
    JailStatus,
    /// Ban one address in one jail.
    ///
    /// `jail` has to be a jail this host knows (configuration or live status)
    /// and `ip` a single address, not a range — both are checked again in the
    /// daemon. The answer is the fresh [`Response::Jails`] report.
    JailBan {
        jail: String,
        ip: String,
    },
    /// Lift one ban.
    ///
    /// An address that is not banned is not an error: the goal state is what
    /// counts. The answer is the fresh [`Response::Jails`] report.
    JailUnban {
        jail: String,
        ip: String,
    },
    /// Start or stop one jail for the lifetime of the running instance.
    ///
    /// This changes no file: `fail2ban-client start|stop <jail>` lasts until
    /// fail2ban restarts. `enabled` says which direction to go.
    JailToggle {
        jail: String,
        enabled: bool,
    },
    /// Notification channels and the topics they currently hold open.
    NotifyStatus,
    /// Send a test message through every configured channel.
    NotifyTest,
    /// Re-read the notification settings from `panel.toml`.
    ///
    /// Only the notifier is rebuilt, not the whole `Config`: the rest of the
    /// daemon (nginx paths, ports, sockets) is not safe to swap at runtime, but
    /// a new channel or subscription should apply without a restart.
    NotifyReload,
    /// Replace `panel.toml` with a document the UI rendered.
    ///
    /// `/settings` and `/notifications` edit the panel's own configuration, but
    /// `panel-web` may not write it: the UI runs unprivileged and
    /// `ProtectSystem=strict` makes everything below `/etc` read-only for it.
    /// Only this write also keeps `/etc/kodimans` owned by root — handing the
    /// directory to `panelweb` would let a compromised UI rewrite `profile`,
    /// `sites_enabled` or `php_etc`, paths the daemon resolves as root later.
    ///
    /// The body is the complete file (comments and foreign keys included), as
    /// `panel_system::Settings::render` produced it; the daemon parses it
    /// before it replaces anything.
    ConfigWrite {
        body: String,
    },
    /// Give the active release of a site back to `web_user`.
    ///
    /// Uploads, git deploys and restores unpack as root; PHP-FPM runs as the
    /// site user. The request is idempotent and refuses when `web_user` is
    /// unset (`profile = "dev"` has no account to hand the files to).
    SiteChown {
        slug: String,
    },
    /// Is the MariaDB client available?
    DatabaseStatus,
    /// Create (or repair) the database and account of one site.
    ///
    /// Both names are derived from the slug inside the daemon, so a request
    /// cannot name an arbitrary database; the password is generated there too.
    DatabaseCreate {
        site: String,
    },
    /// Give the site's database account a fresh password.
    DatabaseRotate {
        site: String,
    },
    /// Drop the site's database and account.
    DatabaseDrop {
        site: String,
    },
    /// Tables and sizes of the site's database.
    ///
    /// Read-only, and one request rather than two: the page shows both halves
    /// (tables and the server's connections) and a single round trip keeps them
    /// from describing different moments.
    DatabaseTables {
        site: String,
    },
    /// Run one read-only statement against the site's database.
    ///
    /// The console, not a client: `sql` must be a single reading statement
    /// (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, `TABLE`, `WITH … SELECT`). The
    /// daemon checks it again with
    /// `panel_system::database::check_read_only_query` — the web layer only
    /// pre-checks the form — limits the rows and kills the client after a
    /// wall-clock timeout. A comment, a second statement or a backslash is
    /// refused, because the `mysql` client would treat `\!` as a shell command.
    DatabaseQuery {
        site: String,
        sql: String,
    },
    /// Every connection of the database server, longest running first.
    DatabaseProcesses,
    /// `mysqldump` output of the site's database, for the download button.
    DatabaseDump {
        site: String,
    },
    /// Restore the site's database from an upload.
    ///
    /// The script is *not* part of this request: it is staged with the same
    /// chunk mechanism a ZIP deploy uses ([`Request::DeployBegin`],
    /// [`Request::DeployChunk`], abort with [`Request::DeployAbort`]), and this
    /// request commits that upload as SQL instead of unpacking it.
    ///
    /// The daemon takes a safety dump **before** it imports and refuses the
    /// restore when that dump fails — a restore without a copy of the previous
    /// state is a data loss waiting to happen. `upload` must belong to `site`;
    /// a mismatch is rejected and the upload discarded.
    DatabaseRestore {
        site: String,
        upload: String,
    },
    /// Privileges of the site's database account, from `SHOW GRANTS`.
    DatabaseGrants {
        site: String,
    },
    /// Replace the account's privileges on the site database.
    ///
    /// The list is closed and comes from a form; an unknown word is refused
    /// before MariaDB sees it, and an empty list is refused too — no privilege
    /// would take the site offline. The daemon revokes and grants in one run,
    /// scoped to `` `<db>`.* ``; a host-wide grant is never touched.
    DatabaseGrantSave {
        site: String,
        privileges: Vec<String>,
    },
    /// End one connection of the database server (`KILL CONNECTION`).
    ///
    /// Only a connection whose `db` is a panel database may be ended: `mysql`,
    /// `information_schema` and whatever an operator runs by hand are none of
    /// the panel's, and ending them could take down something the panel does
    /// not even know about. The id is a number MariaDB handed out; the daemon
    /// reads the process list *again* before it kills, because the page's list
    /// can be seconds old.
    DatabaseKill {
        id: u64,
    },
    /// Slow-query log: state of the panel's drop-in and the last entries.
    ///
    /// Read-only. The daemon reads `my.cnf` (only to see whether it includes
    /// `conf.d`), its own drop-in and the tail of the log file; nothing else in
    /// MariaDB's configuration tree is touched.
    DatabaseSlow,
    /// Switch the slow-query log on or off and set the time window.
    ///
    /// Writes the panel's drop-in (`conf.d/kodimans-slow.cnf`) **and** applies
    /// the same values with `SET GLOBAL` in one run: the file is what survives a
    /// restart, the script is what makes the change visible now. No reload —
    /// that would drop every connection of every site.
    DatabaseSlowSave {
        enabled: bool,
        /// `long_query_time` in hundredths of a second (10..=6000).
        long_query_time_hundredths: u16,
    },
    /// List site directories below `<www>` that may be missing from the panel.
    ///
    /// Read-only. The daemon reads what it wrote itself (vhost, releases,
    /// certificate pair) and reports it; the web layer decides which hits to
    /// import into its inventory. Nothing is rendered or deployed, because a
    /// hit is by definition a site that is already serving.
    SiteScan,
    /// State of the systemd units the panel tracks on this host.
    ///
    /// Read-only: the host's busiest processes.
    ///
    /// `limit` is clamped to `1..=MAX_PROCESSES`. A host without `/proc`
    /// (macOS) answers with `available: false` and a note instead of an error,
    /// so the page can say why the table is empty.
    ProcessList {
        limit: u32,
    },
    /// Send `SIGTERM` (`SIGKILL` when `force`) to one process.
    ///
    /// The daemon refuses PID 1, itself and a closed list of names (init,
    /// sshd, the panel's own units, MySQL/MariaDB) — a kill there ends in data
    /// loss or a lockout, not in a freed resource. The answer is the fresh
    /// [`Response::Processes`].
    ProcessKill {
        pid: u32,
        force: bool,
    },
    /// Read-only: mounted filesystems with total and available bytes.
    DiskList,
    /// Resolve `target`, or open a TCP connection to `target:port`.
    ///
    /// Without `port` the answer lists the resolved addresses; with a port it
    /// reports whether something accepts a connection (a refused connection is
    /// an answer, not an error). The target is checked against a narrow
    /// hostname/IP charset and never reaches a shell.
    NetProbe {
        target: String,
        #[serde(default)]
        port: Option<u16>,
    },
    /// Read-only. Units that this host does not have are left out (`mariadb`
    /// on a MySQL host, `fail2ban` where it is not installed), so the page
    /// shows what exists instead of a column of "not-found".
    ServiceList,
    /// Start, stop, restart or reload one unit.
    ///
    /// `unit` has to be one of the units [`Request::ServiceList`] reports; the
    /// daemon checks the name against its own catalog again. `paneld` and
    /// `panel-web` are refused: their answer would not survive the action.
    /// The answer is the fresh [`Response::Services`] report.
    ServiceAction {
        unit: String,
        action: ServiceAction,
    },
    /// Read the tail of one host log (journald or `/var/log`).
    ///
    /// Read-only. `source` is one of [`HostLogReport::sources`] — an unknown
    /// name is an error, never a fallback to another file. An empty `source` is
    /// the page asking for its default: the answer comes from the first entry
    /// of that list, which is also the first link the switcher shows. `lines`
    /// is clamped to `1..=MAX_HOST_LOG_LINES`, and the daemon reads at most the
    /// last 256 KiB, so a large log cannot be pulled through the socket.
    HostLog {
        source: String,
        lines: u32,
    },
    /// Count the access log of one site (requests per day, 4xx/5xx, top URLs).
    ///
    /// Read-only and bounded: the daemon analyses the last 8 MiB of
    /// `<slug>.access.log` and never stores anything. The answer says whether
    /// the window covered the whole file, so the page cannot claim more than it
    /// knows.
    SiteStats {
        slug: String,
        /// `30` (default), `7` or `1`: only days inside the window are listed.
        days: u32,
    },
    /// The stored day-by-day history of one site's traffic.
    ///
    /// Read-only. Unlike [`Request::SiteStats`] this does not count a log
    /// window but reads the panel's own file (`<root>/stats/<slug>.log`), which
    /// the daemon fills every ten minutes and which survives a log rotation.
    /// The answer carries counts only — no address, no hash — so ninety days of
    /// traffic can be shown without keeping personal data.
    ///
    /// `days` is matched against [`SITE_HISTORY_WINDOWS`] and clamped to
    /// `1..=MAX_SITE_HISTORY_DAYS`.
    SiteStatsHistory {
        slug: String,
        days: u32,
    },
    /// Read the host's SSH settings (what the panel wrote and what `sshd -T`
    /// applies) plus root's authorized keys.
    ///
    /// Read-only. A host without `sshd` answers `available: false` with a note
    /// instead of an error — the dev profile has no service to ask.
    SshStatus,
    /// Write the four global SSH settings and reload sshd.
    ///
    /// The daemon validates the numbers (port not 80/443, 1–10 tries), writes
    /// `<sshd_dir>/kodimans-ssh.conf`, runs `sshd -t` **before** the reload and
    /// restores the previous file byte for byte when sshd refuses it. An
    /// unchanged setting writes nothing and reloads nothing.
    SshSave {
        port: u16,
        password_auth: bool,
        root_login: bool,
        max_auth_tries: u8,
    },
    ///
    /// Read-only and jailed: `path` is relative to the docroot, `..` and
    /// control characters are refused instead of resolved, symlinks are listed
    /// but never followed, and the walk starts at the canonicalised release so
    /// a tampered `current` link cannot redirect it. A site without an active
    /// release answers with `missing: true` instead of an error.
    SiteFiles {
        slug: String,
        #[serde(default)]
        path: String,
    },
    /// Read the beginning of one file (`MAX_PREVIEW_BYTES`).
    ///
    /// Text comes back as `text`, everything else as base64 in `data`. The same
    /// jail as [`Request::SiteFiles`] applies.
    SiteFilePreview {
        slug: String,
        path: String,
    },
    /// Read one raw block of a file, base64 encoded (`MAX_CHUNK_BYTES`).
    ///
    /// A download is a loop of these calls: the answer says whether `eof` is
    /// reached, so the caller never has to guess a size. The jail of
    /// [`Request::SiteFiles`] applies.
    SiteFileChunk {
        slug: String,
        path: String,
        #[serde(default)]
        offset: u64,
        #[serde(default)]
        length: u32,
    },
    /// Create one directory below the docroot (one level, `mkdir`).
    ///
    /// The same jail as [`Request::SiteFiles`] applies: `..` is refused, no
    /// symlink is followed, and the parent has to exist. Refused when the name
    /// is taken. The answer is [`Response::FileChanged`].
    SiteFileMkdir {
        slug: String,
        path: String,
    },
    /// Create or replace one text file (`MAX_WRITE_BYTES`).
    ///
    /// Refused for a symlink target (writing through it would leave the
    /// release), for a directory, and above the size limit. The answer is
    /// [`Response::FileChanged`].
    SiteFileWrite {
        slug: String,
        path: String,
        text: String,
    },
    /// Rename or move one entry inside the release.
    ///
    /// `to` must not exist: the panel never overwrites silently. Both paths are
    /// jailed like every other file request.
    SiteFileRename {
        slug: String,
        from: String,
        to: String,
    },
    /// Move one file, link or *empty* directory into the site's trash.
    ///
    /// The entry leaves the docroot, so the website stops serving it, but it
    /// stays on disk for `TRASH_KEEP_DAYS` days: [`Request::SiteFileTrashList`]
    /// lists it, [`Request::SiteFileRestore`] puts it back. Not recursive — a
    /// non-empty directory is refused, and a link is trashed as a link, never
    /// as its target. The answer is [`Response::FileChanged`].
    SiteFileTrash {
        slug: String,
        path: String,
    },
    /// The trash of one site, newest first.
    ///
    /// The answer is [`Response::FileTrash`]. A site that never deleted
    /// anything answers with an empty list.
    SiteFileTrashList {
        slug: String,
    },
    /// Put one trashed entry back into the active release.
    ///
    /// `id` is the opaque value from [`FileTrashEntryReport::id`]; the path comes from
    /// the trash's own record, so a hand-written form cannot name another file.
    /// Refused when the original path is occupied again. The answer is
    /// [`Response::FileChanged`] with the restored path.
    SiteFileRestore {
        slug: String,
        id: String,
    },
    /// Set the permission bits of one file or directory.
    ///
    /// `mode` is the octal number the operator typed (`644` = `0o644`), limited
    /// to `0o000`–`0o777`: `setuid`, `setgid` and `sticky` are refused — a
    /// `4755` binary in a docroot is a privilege escalation, not a permission
    /// fix. The jail of [`Request::SiteFiles`] applies, and a symlink is
    /// refused instead of followed (its target belongs to somebody else).
    /// The answer is [`Response::FileChanged`] with the applied mode.
    SiteFileMode {
        slug: String,
        path: String,
        mode: u32,
    },
    /// Open a staging file for a binary upload into the active release.
    ///
    /// The answer is [`Response::FileUploadStarted`] with an opaque upload id
    /// and the byte limit. The target is validated here, *before* a staging file
    /// exists: the same jail as [`Request::SiteFiles`] applies, and a name that
    /// already exists is refused (the panel never overwrites silently).
    SiteFileUploadBegin {
        slug: String,
        path: String,
    },
    /// Append one base64 chunk to a staged file upload.
    SiteFileUploadChunk {
        upload: String,
        data: String,
    },
    /// Move the staged bytes into the release (`0o644`, owner of the directory)
    /// and answer with [`Response::FileChanged`].
    ///
    /// Never replaces an existing file: the daemon hard-links the finished file
    /// under its name, which fails instead of overwriting.
    SiteFileUploadCommit {
        upload: String,
    },
    /// Throw a staged upload away (browser cancelled, connection broke, limit
    /// hit). Idempotent, so a retried abort still succeeds.
    SiteFileUploadAbort {
        upload: String,
    },
    /// The PHP settings the site's pool currently carries.
    ///
    /// Read back from the rendered pool file, not from a database: the pool is
    /// what `php-fpm` uses. `version` empty means "whichever installed version
    /// has a pool for this site".
    PhpSettings {
        slug: String,
        #[serde(default)]
        version: String,
    },
    /// Replace the pool of `version` with `settings`.
    ///
    /// Only the values in [`PhpSettingsReport`] are writable; `open_basedir`,
    /// `disable_functions` and the socket stay generated. The pool is written
    /// atomically and restored when `php-fpm` rejects it.
    PhpSave {
        slug: String,
        version: String,
        settings: PhpSettingsReport,
    },
    /// The modules of every installed PHP version (`/php`).
    ///
    /// Read from `dpkg-query`, so the page shows what the package manager has.
    /// A host without apt answers `available: false` with no versions.
    PhpExtensions,
    /// Install one module from the panel's allowlist and reload `php<v>-fpm`.
    ///
    /// `module` is validated against `panel_system::phpext::MODULES`; a name
    /// outside that list is a validation error, never a package to install.
    PhpExtensionInstall {
        version: String,
        module: String,
    },
    /// Run `ping` or `traceroute` against one target (`/net`).
    ///
    /// `kind` is `ping` or `traceroute`; `target` is an address or a host name.
    /// The daemon validates both and never passes a form value as a flag. A
    /// probe that hits its timeout answers with `timed_out: true` — that is a
    /// result, not an error. Distinguished from [`Request::NetProbe`], which
    /// resolves a name or opens one TCP connection.
    NetDiagnose {
        kind: String,
        target: String,
    },
    /// Read-only DNS preflight for one or more names (`/sites/<slug>/check`).
    ///
    /// Answers what `A`, `AAAA`, `CAA` and `MX` say, plus a traffic light:
    /// `ok` when the name resolves and no `CAA` record forbids the CA, `warn`
    /// when nothing could be asked, `blocked` when the order would fail. A name
    /// is validated with the same grammar as a site domain; at most
    /// `panel_system::domaincheck::MAX_DOMAINS` names per request.
    DomainCheck {
        domains: Vec<String>,
    },
    /// Directory protection of one site (realm and user names, never hashes).
    ProtectStatus {
        slug: String,
    },
    /// Switch protection on, or change its realm.
    ///
    /// Refused without at least one user: an `auth_basic` nobody can pass looks
    /// like a broken site.
    ProtectEnable {
        slug: String,
        realm: String,
    },
    /// Switch protection off; the users are kept for the next click.
    ProtectDisable {
        slug: String,
    },
    /// Add a user, or reset the password of an existing one.
    ProtectUser {
        slug: String,
        name: String,
        password: String,
    },
    /// Remove one user; the last one also switches protection off.
    ProtectRemoveUser {
        slug: String,
        name: String,
    },
    /// State of the site's project unit (`kodimans-<slug>.service`).
    ///
    /// Read-only. The project itself lives in `panel.db` (the web layer owns
    /// the row); this report answers what the host does with it: unit state,
    /// PID, restarts and whether the port accepts a connection.
    ProjectStatus {
        slug: String,
    },
    /// Write the unit, reload systemd and (re)start the program.
    ///
    /// The daemon validates the project again, writes the file atomically and
    /// restores the previous one when `systemctl` refuses it. The web layer
    /// wires the vhost afterwards with the usual `SiteApply`.
    ProjectApply {
        slug: String,
        project: AppProject,
    },
    /// Stop, disable and delete the unit.
    ProjectRemove {
        slug: String,
    },
    /// Start, stop or restart the unit.
    ProjectAction {
        slug: String,
        action: ServiceAction,
    },
    /// The tail of the unit's journal (at most `MAX_PROJECT_LOG_LINES`).
    ProjectLogs {
        slug: String,
        lines: u32,
    },
    /// Is this site a WordPress installation, which version, which plugins —
    /// and what is outdated?
    ///
    /// Read-only. Without `wordpress_wp_bin` in `panel.toml` the answer comes
    /// from the files alone (version, config, plugin and theme names); updates
    /// and the checksum check need wp-cli, which the daemon only runs when an
    /// operator configured it.
    WordPressStatus {
        slug: String,
    },
    /// SFTP accounts of one site (system user + chroot + sshd `Match` block).
    ///
    /// Read-only; the four mutations below answer with the fresh report.
    SftpList {
        slug: String,
    },
    /// Create an account with its first public key.
    SftpAdd {
        slug: String,
        name: String,
        key: String,
    },
    /// Add one more key to an existing account.
    SftpKeyAdd {
        slug: String,
        name: String,
        key: String,
    },
    /// Remove the key at `index` (1-based, as the page lists it).
    SftpKeyRemove {
        slug: String,
        name: String,
        index: u32,
    },
    /// Delete the account; its files stay.
    SftpRemove {
        slug: String,
        name: String,
    },
    /// Remote copies of the backup directory (see [`RemoteBackupReport`]).
    ///
    /// Read-only; an unreachable target is a state with a note, not an error.
    RemoteBackupStatus,
    /// Upload the newest local copy and prune what is beyond the retention.
    RemoteBackupUpload,
    /// Prune only: keep the newest `keep` copies on the remote side.
    RemoteBackupPrune,
    /// Copy one file from the remote side into the local backup directory.
    ///
    /// From there the regular `SiteRestore` path applies.
    RemoteBackupDownload {
        file: String,
    },
    /// Delete one file on the remote side.
    RemoteBackupDelete {
        file: String,
    },
    /// Containers of the host (`docker ps`).
    ///
    /// Without a working `docker` the answer is a state with a note, not an
    /// error — most panel hosts run no daemon. `templates` carries what the
    /// create form may offer; an empty list keeps the form off.
    DockerStatus,
    AppStatus {
        app: String,
    },
    AppApprove {
        request_id: String,
    },
    AppInstall(Box<AppSettings>),
    /// Private registries docker holds credentials for
    /// (`<docker config dir>/config.json`).
    ///
    /// A state, not an error: a host that never logged in has no file. The
    /// report never carries the `auth` field — it is `base64(user:password)`,
    /// and the panel has no business decoding it.
    DockerRegistries,
    /// Log in to one registry (`docker login --password-stdin`).
    ///
    /// The password reaches the daemon but is **not** stored by it: docker
    /// writes it into its own `config.json` (`0600`), and the panel keeps no
    /// copy — there is nothing to rotate here, and nothing to leak later.
    DockerRegistryLogin {
        server: String,
        username: String,
        password: String,
    },
    /// Forget one registry (`docker logout <server>`).
    DockerRegistryLogout {
        server: String,
    },
    /// `/etc/docker/daemon.json` as the panel models it.
    ///
    /// A state, not an error: a host that never wrote the file uses docker's
    /// defaults. Keys the panel does not model are reported by name, so nobody
    /// believes a save dropped them.
    DockerDaemonSettings,
    /// Rewrite the modelled keys and restart the daemon.
    ///
    /// This is the one operation in the panel that restarts a service which
    /// every container of the host depends on. The daemon:
    /// merges instead of replacing (foreign keys survive), restarts, then asks
    /// `docker version` — and restores the previous file when the daemon does
    /// not come back. An empty change list means: nothing to do.
    DockerDaemonSave {
        /// One URL per line; empty clears `registry-mirrors`.
        #[serde(default)]
        registry_mirrors: String,
        /// `json-file`, `local` or empty (docker's default).
        #[serde(default)]
        log_driver: String,
        /// `10m`, `100k`, … — empty clears `log-opts.max-size`.
        #[serde(default)]
        log_max_size: String,
        /// 1–50; empty clears `log-opts.max-file`.
        #[serde(default)]
        log_max_file: String,
        /// `systemd`, `cgroupfs` or empty.
        #[serde(default)]
        cgroup_driver: String,
        /// `None` removes the key (docker's default is `true`).
        #[serde(default)]
        iptables: Option<bool>,
        /// `None` removes the key (docker's default is `false`).
        #[serde(default)]
        ipv6: Option<bool>,
    },
    /// The tail of one container's log (`docker logs --tail`).
    DockerLogs {
        id: String,
        lines: u32,
    },
    /// Start, stop or restart one container.
    ///
    /// Only containers whose name starts with a prefix from
    /// `docker_allowed_prefixes` may be addressed; `reload` does not exist for
    /// a container.
    DockerAction {
        id: String,
        action: ServiceAction,
    },
    /// Create one container from a configured template.
    ///
    /// The page picks the template, the container name and the tag; image,
    /// ports, environment and container paths come from `panel.toml`. The name
    /// has to start with a prefix from `docker_allowed_prefixes`, otherwise the
    /// panel could not start what it just created.
    DockerCreate {
        /// `name` of an entry in `docker_templates`.
        template: String,
        /// Container name, prefix included (`shop-web-2`).
        name: String,
        /// Image tag; empty uses the template's tag, then `latest`.
        tag: String,
    },
    /// Remove one container (`docker rm`).
    ///
    /// Only a container from the allowlist that is already *stopped*: the panel
    /// does not offer `--force`, so a running container has to be stopped
    /// first.
    DockerRemove {
        id: String,
    },
    /// Pull one image in its own systemd unit.
    ///
    /// A pull waits for a registry; the request does not. The daemon derives
    /// the unit name from the reference (`kodimans-docker-pull-<slug>`), so a
    /// second pull of the same image is refused while the first one runs. The
    /// answer carries the fresh report, whose `pull` field is the job.
    DockerImagePull {
        reference: String,
    },
    /// Remove one image (`docker rmi`).
    ///
    /// Refused while a container uses it, and never with `--force`: a container
    /// whose image vanished from under it is a page that lies about what it
    /// runs.
    DockerImageRemove {
        reference: String,
    },
    /// `up`, `down` or `restart` for one compose stack from `docker_stacks`.
    ///
    /// The stack name is checked against that list in `panel.toml`; the compose
    /// file is generated there (`<root>/compose/<name>/docker-compose.yml`) and
    /// the run is detached (`kodimans-compose-<name>`), because `up` may pull
    /// images.
    DockerStackAction {
        name: String,
        action: StackVerb,
    },
    /// Versions of the panel package and of docker, plus the state of the last
    /// detached upgrade run.
    ///
    /// A host without `apt-get` is a state (`available: false` plus a note),
    /// not an error.
    UpdateStatus,
    /// Start one detached upgrade.
    ///
    /// `target` is `panel` or `docker` — a closed set the daemon checks; the
    /// package names and apt arguments are constants there. The command runs in
    /// its own systemd unit (`kodimans-update-<target>`), so an upgrade that
    /// restarts `paneld` cannot kill the job that reports its result.
    UpdateStart {
        target: String,
    },
    /// Refresh the package index (`apt-get update`) in its own unit.
    ///
    /// No arguments: there is nothing to choose. The page needs it because
    /// [`Self::UpdateStatus`] reports the versions of the *last* refresh, so on
    /// a host whose lists are old nothing is offered at all.
    UpdateRefresh,
}

/// The four `systemctl` verbs the panel offers.
///
/// `reload` is separate from `restart` because nginx and PHP-FPM reload
/// gracefully: no request is dropped, which is what a site owner expects from a
/// configuration change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
}

impl ServiceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
        }
    }

    /// German label for the button that triggers the action.
    pub fn label(self) -> &'static str {
        match self {
            Self::Start => "Starten",
            Self::Stop => "Stoppen",
            Self::Restart => "Neu starten",
            Self::Reload => "Neu laden",
        }
    }

    /// The pattern code [`ServiceAction::as_str`] parses back.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "start" => Some(Self::Start),
            "stop" => Some(Self::Stop),
            "restart" => Some(Self::Restart),
            "reload" => Some(Self::Reload),
            _ => None,
        }
    }
}

/// The three verbs a compose stack has.
///
/// `reload` and `rm` are missing on purpose: compose has neither, and a stack
/// is removed by taking it down and deleting `docker_stacks` — the file below
/// `<root>/compose` is generated, not owned by the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackVerb {
    Up,
    Down,
    Restart,
}

impl StackVerb {
    /// The `docker compose` verb.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Restart => "restart",
        }
    }

    /// German label for the button that triggers the action.
    pub fn label(self) -> &'static str {
        match self {
            Self::Up => "Starten",
            Self::Down => "Herunterfahren",
            Self::Restart => "Neu starten",
        }
    }

    /// The pattern code [`StackVerb::as_str`] parses back.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "up" => Some(Self::Up),
            "down" => Some(Self::Down),
            "restart" => Some(Self::Restart),
            _ => None,
        }
    }
}

/// Responses are tagged so that clients never have to guess.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Pong {
        version: String,
    },
    Authenticated,
    Diagnose(DiagnoseReport),
    /// Verdicts of the hardening check (see [`Request::SecurityAudit`]).
    Security(SecurityReport),
    SiteApplied(SiteAppliedReport),
    NginxTested {
        output: String,
    },
    DeployStarted {
        upload: String,
        max_bytes: u64,
    },
    /// A site-free staging file was opened (see [`Request::UploadBegin`]).
    UploadStarted {
        upload: String,
        max_bytes: u64,
    },
    Deployed(DeployReport),
    GitDeployed(GitReport),
    Releases(ReleaseListReport),
    /// The active release compared with its manifest, after a read or an
    /// accepted state (see [`Request::SiteIntegrity`]).
    Integrity(IntegrityReport),
    Logs(SiteLogsReport),
    Certificate(CertificateReport),
    Certificates(CertificateListReport),
    /// The CA accepted the contact set of the panel-wide account (see
    /// [`Request::AcmeAccountUpdate`]).
    AcmeAccountUpdated {
        /// `false` when no account exists yet: the next order registers one with
        /// the current address, so there was nothing to update.
        registered: bool,
        /// Addresses now registered, as `mailto:` URIs; empty without an account.
        contacts: Vec<String>,
        /// CA directory the update went to (the configured one).
        directory: String,
    },
    /// A dns-01 order is open (see [`Request::AcmeDnsStart`]).
    AcmeDnsChallenge {
        slug: String,
        /// Names and values to publish; empty when the CA reused a recent
        /// validation and has nothing to ask for.
        records: Vec<DnsTxtRecord>,
    },
    Backups(BackupListReport),
    /// `panel-backup.service` accepted the job.
    BackupStarted {
        unit: String,
    },
    /// The daemon removed one file from the backup directory.
    BackupRemoved {
        file: String,
    },
    /// The restore probe was started; the report appears later.
    BackupProbeStarted,
    /// The last restore probe (see [`Request::BackupProbe`]).
    BackupProbe(BackupProbeReport),
    /// A site was restored from a backup into a new release.
    SiteRestored(SiteRestoredReport),
    /// Host metrics for the dashboard.
    SystemStats(SystemStatsReport),
    /// The recorded metrics history (see [`Request::MetricsHistory`]).
    Metrics(MetricsReport),
    /// Site reachability and unit health (see [`Request::Uptime`]).
    Uptime(UptimeReport),
    /// The site's cron jobs, as stored in `<cron_dir>/kodimans-<slug>`.
    CronJobs(CronListReport),
    /// One job was added or replaced; the file was rewritten.
    CronSaved {
        slug: String,
        name: String,
    },
    /// One job was removed (or did not exist).
    CronRemoved {
        slug: String,
        name: String,
    },
    /// The host-wide job file and its last runs (see [`Request::SystemCronList`]).
    SystemCron(SystemCronReport),
    /// The last recorded runs of a site's jobs, oldest first.
    CronRuns(Vec<CronRunReport>),
    /// The firewall after a read or a mutation.
    Firewall(FirewallReport),
    /// PostgreSQL state (see [`Request::PostgresStatus`]).
    Postgres(PostgresReport),
    /// A PostgreSQL database and its role were created (or repaired).
    PostgresCreated(PostgresAccessReport),
    /// The PostgreSQL role has a new password.
    PostgresRotated(PostgresAccessReport),
    /// Database and role are gone (or never existed).
    PostgresDropped {
        database: String,
    },
    /// Tables of one panel-owned PostgreSQL database.
    PostgresTables(PostgresTablesReport),
    /// Connections of the PostgreSQL cluster (see [`Request::PostgresActivity`]).
    PostgresActivity(PostgresActivityReport),
    /// The `pg_dump` script of one panel-owned database.
    PostgresDump(PostgresDumpReport),
    /// A panel-owned database was restored from an upload (see
    /// [`Request::PostgresRestore`]).
    PostgresRestored(PostgresRestoreReport),
    /// The jails after a read or a mutation (see [`Request::JailStatus`]).
    Jails(JailReport),
    /// Notification settings and the topics that are currently announced.
    Notify(NotifyReport),
    /// A test message was accepted by at least one channel.
    NotifyTested {
        /// Number of channels that accepted it.
        delivered: u32,
        /// One line per channel that failed; empty on full success.
        failures: Vec<String>,
    },
    /// `panel.toml` was replaced by the document the UI sent
    /// (see [`Request::ConfigWrite`]).
    ConfigWritten {
        /// Length of the file that is now on disk.
        bytes: u64,
    },
    /// Ownership of a site's active release was repaired.
    SiteChowned(OwnershipReport),
    /// Availability of the MariaDB client.
    Database(DatabaseStatusReport),
    /// Directories below `<www>` that look like a site (see [`Request::SiteScan`]).
    SiteScan(Vec<ScannedSite>),
    /// A database and account were created (or repaired).
    DatabaseCreated(DatabaseAccessReport),
    /// The account has a new password.
    DatabaseRotated(DatabaseAccessReport),
    /// Database and account are gone (or never existed).
    DatabaseDropped {
        site: String,
    },
    /// Tables of one site database (see [`Request::DatabaseTables`]).
    DatabaseTables(DatabaseTablesReport),
    /// Rows of one console statement (see [`Request::DatabaseQuery`]).
    DatabaseQuery(DatabaseQueryReport),
    /// Connections of the database server.
    DatabaseProcesses(DatabaseProcessesReport),
    /// The dump script of one site database.
    DatabaseDump(DatabaseDumpReport),
    /// A database was restored from an upload (see [`Request::DatabaseRestore`]).
    DatabaseRestored(DatabaseRestoreReport),
    /// Privileges of one site account, after a read or a save.
    DatabaseGrants(DatabaseGrantsReport),
    /// One database connection was ended (see [`Request::DatabaseKill`]).
    DatabaseKilled(DatabaseKilledReport),
    /// Slow-query log, after a read or a save (see [`Request::DatabaseSlow`]).
    DatabaseSlow(DatabaseSlowReport),
    /// The host's systemd units, after a read or a mutation.
    Services(ServiceListReport),
    /// Processes of the host, after a read or a kill (see [`Request::ProcessList`]).
    Processes(ProcessReport),
    /// Mounted filesystems (see [`Request::DiskList`]).
    Disks(DiskReport),
    /// Result of a DNS lookup or a port probe (see [`Request::NetProbe`]).
    Net(NetReport),
    /// The tail of one host log (see [`Request::HostLog`]).
    HostLog(HostLogReport),
    /// Access-log statistics of one site (see [`Request::SiteStats`]).
    SiteStats(SiteStatsReport),
    /// The stored day-by-day history of one site (see
    /// [`Request::SiteStatsHistory`]).
    SiteStatsHistory(SiteStatsHistoryReport),
    /// The host's SSH settings and root's keys (see [`Request::SshStatus`]).
    Ssh(SshReport),
    /// One directory of a site's active release (see [`Request::SiteFiles`]).
    Files(FileListingReport),
    /// The beginning of one file (see [`Request::SiteFilePreview`]).
    FilePreview(FilePreviewReport),
    /// One raw block of a file, base64 encoded (see [`Request::SiteFileChunk`]).
    FileChunk(FileChunkReport),
    /// The trash of one site (see [`Request::SiteFileTrashList`]).
    FileTrash(FileTrashReport),
    /// A file or directory was written, renamed, trashed or restored; `path` is
    /// the affected path relative to the docroot (see the `SiteFile*`
    /// mutations).
    FileChanged {
        path: String,
    },
    /// A staged file upload is open (see [`Request::SiteFileUploadBegin`]).
    FileUploadStarted {
        upload: String,
        max_bytes: u64,
    },
    /// The PHP pool values of one site (see [`Request::PhpSettings`]).
    Php(PhpReport),
    /// The PHP modules of every installed version (see
    /// [`Request::PhpExtensions`]).
    PhpExtensions(PhpExtensionsReport),
    /// The output of one `ping`/`traceroute` (see [`Request::NetDiagnose`]).
    NetDiagnose(NetProbeReport),
    /// The DNS preflight of a site's domains (see [`Request::DomainCheck`]).
    DomainCheck(DomainCheckReport),
    /// Directory protection of one site, after a read or a mutation.
    Protect(ProtectReport),
    /// The project unit of one site (see [`Request::ProjectStatus`]).
    Project(ProjectReport),
    /// The tail of a project's journal (see [`Request::ProjectLogs`]), oldest
    /// first. Empty when the host has no journald to read.
    ProjectLogs {
        lines: Vec<String>,
    },
    /// The WordPress installation of one site (see [`Request::WordPressStatus`]).
    WordPress(WordPressReport),
    /// SFTP accounts of one site (see [`Request::SftpList`]).
    Sftp(SftpReport),
    /// Remote copies of the backup directory (see [`Request::RemoteBackupStatus`]).
    RemoteBackup(RemoteBackupReport),
    /// Containers of the host (see [`Request::DockerStatus`]).
    Docker(DockerReport),
    AppStatus(AppReport),
    /// Registries docker is logged in to (see [`Request::DockerRegistries`]).
    DockerRegistries(DockerRegistryReport),
    /// `/etc/docker/daemon.json` (see [`Request::DockerDaemonSettings`]).
    DockerDaemon(DockerDaemonReport),
    /// Package versions and upgrade jobs (see [`Request::UpdateStatus`]).
    Update(UpdateReport),
    /// The tail of a container's log, oldest first.
    DockerLogs {
        lines: Vec<String>,
    },
    Error(RpcError),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[error("{code}: {message}")]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

impl RpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn unauthorized() -> Self {
        Self::new("unauthorized", "missing or invalid daemon token")
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_request", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", message)
    }

    pub fn from_validation(err: &ValidationError) -> Self {
        Self::new("validation", err.to_string())
    }
}

/// Result of `SiteApply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteAppliedReport {
    pub slug: String,
    pub config_path: String,
    pub docroot: String,
    pub reloaded: bool,
    pub nginx_output: String,
}

/// Result of `Request::SiteLogs`.
///
/// `path` is the absolute file the daemon read, so the operator can find it on
/// the shell (`tail -f`); the lines themselves are already the selected tail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteLogsReport {
    pub slug: String,
    pub which: LogKind,
    pub path: String,
    /// Lines, oldest first. Empty when the file is missing or empty.
    pub lines: Vec<String>,
    /// Size of the whole file when it was read (0 when missing).
    pub bytes: u64,
    /// True when older lines were dropped (long file or more lines than asked).
    pub truncated: bool,
    /// True when nginx has not written this log yet.
    pub missing: bool,
}

/// One unit in [`ServiceListReport`].
///
/// The states are systemd's own words (`active`, `running`, `failed`, …) rather
/// than an enum of the panel's: a unit in a state this version does not know
/// still renders sensibly, and the operator can compare it with `systemctl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceUnitReport {
    /// `nginx.service` — the name systemd uses.
    pub unit: String,
    pub description: String,
    pub active_state: String,
    pub sub_state: String,
    /// Main process; `None` when the unit is not running.
    pub main_pid: Option<u32>,
    /// `MemoryCurrent` in bytes; `None` when systemd reports `[not set]`.
    pub memory_bytes: Option<u64>,
    /// `NRestarts`: how often systemd had to restart the unit.
    pub restarts: Option<u32>,
    /// `ExecMainStartTimestamp`, as systemd prints it.
    pub since: Option<String>,
    /// False for `paneld` and `panel-web`: shown, but not controllable.
    pub controllable: bool,
}

impl ServiceUnitReport {
    /// `active`, `reloading` and `activating` are "up" for an operator.
    pub fn running(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "active" | "reloading" | "activating"
        )
    }

    pub fn failed(&self) -> bool {
        self.active_state == "failed"
    }

    /// `nginx` for `nginx.service` — the name a `systemctl` call takes.
    pub fn short_name(&self) -> &str {
        self.unit.strip_suffix(".service").unwrap_or(&self.unit)
    }
}

/// Result of `Request::ServiceList` and of every `Request::ServiceAction`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceListReport {
    pub units: Vec<ServiceUnitReport>,
}

/// One selectable log source in [`HostLogReport::sources`].
///
/// The menu is built from the answer, not from a constant in the web layer:
/// a source the daemon cannot read (or does not know) never appears as a link
/// that leads to an error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLogSource {
    /// The value for `Request::HostLog::source`.
    pub id: String,
    pub label: String,
}

/// Result of `Request::HostLog`.
///
/// `lines` are the tail of the source, oldest first. A `missing` answer is a
/// state, not an error: a fresh host has no `/var/log/fail2ban.log`, and a
/// container has no journald at all. `origin` names what was read (a path or a
/// `journalctl` call), so the operator can repeat it on the shell.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLogReport {
    /// Which source this answer belongs to.
    pub source: String,
    /// German label of that source.
    pub label: String,
    /// File path or command the lines came from.
    pub origin: String,
    /// The tail, oldest first.
    pub lines: Vec<String>,
    /// True when older lines were dropped by the read window or the line cap.
    pub truncated: bool,
    /// True when the source has nothing to read yet.
    pub missing: bool,
    /// The line count that was actually applied (after clamping).
    pub lines_applied: u32,
    /// Everything the page may offer, in display order.
    pub sources: Vec<HostLogSource>,
}

/// Default and maximum for `Request::HostLog::lines`.
pub const DEFAULT_HOST_LOG_LINES: u32 = 200;
pub const MAX_HOST_LOG_LINES: u32 = 2000;

/// Day windows the statistics page offers; anything else is replaced by
/// [`DEFAULT_SITE_STATS_DAYS`], so a hand-written `days=99999` cannot widen the
/// daemon's scan.
pub const SITE_STATS_WINDOWS: [u32; 3] = [1, 7, 30];
pub const DEFAULT_SITE_STATS_DAYS: u32 = 30;

/// Requests of one day in [`SiteStatsReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteDayStat {
    /// `YYYY-MM-DD` as written in the access log.
    pub day: String,
    pub requests: u64,
    pub client_errors: u64,
    pub server_errors: u64,
    pub bytes: u64,
}

/// One counted URL in [`SiteStatsReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitePathStat {
    pub path: String,
    pub hits: u64,
}

/// One counted referrer host in [`SiteStatsReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteSourceStat {
    /// Host of the `Referer`, or [`DIRECT_REFERRER`].
    pub source: String,
    pub hits: u64,
}

/// One counted user agent in [`SiteStatsReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteAgentStat {
    /// Short name (`Chrome`, `curl`, `Googlebot`, …).
    pub label: String,
    pub hits: u64,
    /// True when the label is a crawler.
    pub crawler: bool,
}

/// Distinct visitors of one day in [`SiteStatsReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteDayVisitors {
    /// `YYYY-MM-DD`, the same label as in [`SiteDayStat::day`].
    pub day: String,
    pub visitors: u64,
}

/// What a request without a `Referer` is counted as.
pub const DIRECT_REFERRER: &str = "(direkt)";

/// Result of `Request::SiteStats`.
///
/// Every number comes from the access log nginx wrote; the panel keeps no
/// counter of its own. `truncated` is the honest part: when the read window did
/// not reach the beginning of the file, older requests are not in the sums.
///
/// The visitor column is a count of distinct address **hashes**, never of
/// addresses: the daemon hashes address + site + day with FNV-1a and keeps only
/// the number. The lists carry hosts and agent names, not full URLs or
/// `User-Agent` strings, so the answer stays small enough for one page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteStatsReport {
    pub slug: String,
    /// The file that was counted.
    pub path: String,
    /// Size of the whole file at read time.
    pub file_bytes: u64,
    /// Requests inside the window (and inside `days`).
    pub requests: u64,
    /// Body bytes inside the window.
    pub bytes: u64,
    pub client_errors: u64,
    pub server_errors: u64,
    /// Lines that were not in the combined format and were skipped.
    pub skipped: u64,
    /// Oldest first, only days with requests.
    pub days: Vec<SiteDayStat>,
    /// Most requested first.
    pub top_paths: Vec<SitePathStat>,
    /// Requests per status class: index 0 is 1xx … index 4 is 5xx.
    #[serde(default)]
    pub status_classes: [u64; 5],
    /// Referrer hosts, most frequent first.
    #[serde(default)]
    pub top_referrers: Vec<SiteSourceStat>,
    /// User agents, most frequent first.
    #[serde(default)]
    pub top_agents: Vec<SiteAgentStat>,
    /// Share of the requests made by a recognised crawler, in percent.
    #[serde(default)]
    pub crawler_share: u8,
    /// The URLs that answered 404 most often.
    #[serde(default)]
    pub top_not_found: Vec<SitePathStat>,
    /// Distinct visitors per day, oldest first.
    #[serde(default)]
    pub unique_visitors: Vec<SiteDayVisitors>,
    /// True when older lines were outside the read window or the day filter.
    pub truncated: bool,
    /// True when nginx has not written a log for this site yet.
    pub missing: bool,
    /// The window the answer covers, for the switch on the page.
    pub window_days: u32,
}

/// Day windows the history page offers.
pub const SITE_HISTORY_WINDOWS: [u32; 3] = [7, 30, 90];

/// Window used when the page asks for nothing or for something unknown.
pub const DEFAULT_SITE_HISTORY_DAYS: u32 = 30;

/// Longest window the daemon will answer for. It is also the retention of the
/// stored history, so a hand-written `days=3650` cannot promise more than exists.
pub const MAX_SITE_HISTORY_DAYS: u32 = 90;

/// One stored day in [`SiteStatsHistoryReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteHistoryDay {
    /// `YYYY-MM-DD`.
    pub day: String,
    pub requests: u64,
    pub bytes: u64,
    pub client_errors: u64,
    pub server_errors: u64,
    /// Distinct visitors of the day — a count, never an address.
    #[serde(default)]
    pub visitors: u64,
    /// Requests of the day made by a recognised crawler.
    #[serde(default)]
    pub crawler_hits: u64,
}

/// Result of `Request::SiteStatsHistory`.
///
/// `days` holds only days with traffic, oldest first; the page draws gaps as
/// gaps instead of inventing a zero row. `missing` means the daemon has not
/// written a history for this site yet (a fresh site, or a daemon started after
/// the log was already rotated).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteStatsHistoryReport {
    pub slug: String,
    /// The history file that was read.
    pub path: String,
    /// The window that was asked for, after clamping.
    pub window_days: u32,
    /// Retention of the stored history in days.
    pub retention_days: u32,
    /// How often the sampler merges a recount, in seconds.
    pub interval_secs: u64,
    /// Days inside the window, oldest first.
    pub days: Vec<SiteHistoryDay>,
    /// Lines the file holds in total — more than `days` when an older window
    /// was asked for.
    pub stored_days: usize,
    /// True when the file does not exist (yet).
    pub missing: bool,
    /// Bytes the site served in the calendar month the daemon is in, summed
    /// over the stored days of that month.
    ///
    /// Deliberately not summed from `days`: the window hangs off the newest
    /// stored day, a quota off the calendar. A `days=7` view of a site that
    /// was quiet since November would otherwise report November's traffic as
    /// this month's. `0` when the answer comes from a daemon that predates
    /// the field.
    #[serde(default)]
    pub month_bytes: u64,
    /// `YYYY-MM` of [`SiteStatsHistoryReport::month_bytes`].
    #[serde(default)]
    pub month: String,
    /// Stored days the month covers — `1` on the first of the month.
    #[serde(default)]
    pub month_days: u32,
    /// Monthly allowance the daemon has on file for the site, in bytes.
    ///
    /// `None` is unlimited. It is the daemon's copy (`<stats>/<slug>.quota`),
    /// not the database row: the page compares them and shows a hint when they
    /// drifted apart, which is what a failed apply looks like.
    #[serde(default)]
    pub quota_bytes: Option<u64>,
}

/// One SSH directive set in [`SshReport`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSettingsReport {
    pub port: u16,
    /// `PasswordAuthentication`.
    pub password_auth: bool,
    /// `PermitRootLogin yes` (false = `prohibit-password`).
    pub root_login: bool,
    pub max_auth_tries: u8,
}

/// One authorized key in [`SshReport`].
///
/// Type and comment only: the page has to answer "which key is this", and the
/// comment is what a human recognises. The key body is never sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyReport {
    /// `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, …
    pub key_type: String,
    /// Trailing comment of the line, empty when the key has none.
    pub comment: String,
}

/// Result of `Request::SshStatus` and `Request::SshSave`.
///
/// `settings` is what the panel wrote (empty for a host the panel has not
/// touched) and `effective` is what `sshd -T` reports. Both are shown: a
/// distribution drop-in with a later `Port` wins over the panel's file, and the
/// operator has to see that instead of trusting the form.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshReport {
    /// `sshd` exists on this host.
    pub available: bool,
    /// The file the panel writes (`kodimans-ssh.conf`).
    pub fragment: String,
    /// True when that file exists.
    pub managed: bool,
    /// What the panel wrote.
    #[serde(default)]
    pub settings: Option<SshSettingsReport>,
    /// What sshd applies (`sshd -T`); `None` when there is nothing to ask.
    #[serde(default)]
    pub effective: Option<SshSettingsReport>,
    /// Root's keys, as types and comments.
    #[serde(default)]
    pub keys: Vec<SshKeyReport>,
    /// The reload ran after this save (false for a read or an unchanged save).
    #[serde(default)]
    pub reloaded: bool,
    /// Why something is not available, if it is not.
    #[serde(default)]
    pub note: Option<String>,
}

/// Default and maximum for `Request::ProcessList::limit`.
pub const DEFAULT_PROCESSES: u32 = 25;
pub const MAX_PROCESSES: u32 = 200;

/// One row of the process table (`/system`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    /// Login name of the real uid.
    pub owner: String,
    /// `/proc/<pid>/stat` state letter (`R`, `S`, `D`, `Z`).
    pub state: String,
    /// Cumulative `utime + stime` in milliseconds.
    pub cpu_ms: u64,
    /// Resident set size in bytes.
    pub rss_bytes: u64,
    pub command: String,
    /// The daemon refuses a signal for this process.
    pub protected: bool,
    /// Hard `Max open files` limit; `u64::MAX` is the kernel's `unlimited`,
    /// `None` means the file was not readable (a process that exited).
    ///
    /// `serde(default)` so a frame from a daemon of the previous version — the
    /// window during an upgrade — still deserializes.
    #[serde(default)]
    pub nofile: Option<u64>,
    /// Hard `Max processes` limit, encoded like [`ProcessEntry::nofile`].
    #[serde(default)]
    pub nproc: Option<u64>,
    /// `/proc/<pid>/oom_score` (`0`–`1000`, higher dies first).
    #[serde(default)]
    pub oom_score: Option<u32>,
}

/// Result of `Request::ProcessList` and `ProcessKill`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessReport {
    /// `/proc` could be read (Linux); otherwise false plus `note`.
    pub available: bool,
    pub note: Option<String>,
    /// Number of processes on the host, even when only some are listed.
    pub total: usize,
    pub processes: Vec<ProcessEntry>,
    /// `MemTotal` of the host, for the share column.
    pub memory_total: Option<u64>,
}

/// One mounted filesystem in a [`DiskReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskEntry {
    pub device: String,
    pub mount: String,
    /// Filesystem type (`ext4`, `xfs`, …).
    pub fs: String,
    pub total: u64,
    pub available: u64,
}

impl DiskEntry {
    pub fn used(&self) -> u64 {
        self.total.saturating_sub(self.available)
    }

    /// Share in use, rounded down to whole percent; 0 when unknown.
    pub fn used_percent(&self) -> u64 {
        self.used()
            .saturating_mul(100)
            .checked_div(self.total)
            .unwrap_or(0)
    }
}

/// Result of `Request::DiskList`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskReport {
    pub available: bool,
    pub note: Option<String>,
    /// Largest first.
    pub disks: Vec<DiskEntry>,
}

/// Result of `Request::NetProbe`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetReport {
    /// What was asked (`example.com`, `example.com:443`).
    pub target: String,
    /// `dns` or `port`.
    pub kind: String,
    pub ok: bool,
    /// One line per address, or the resolver's/connect's complaint.
    pub lines: Vec<String>,
    pub elapsed_ms: u64,
}

/// Health of one certificate directory.
///
/// The first two states describe the filesystem, the other three the
/// One entry of a [`FileListingReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntryReport {
    /// Name only, never a path — the client joins it to the listing's `path`.
    pub name: String,
    /// `file`, `dir`, `link` or `other`.
    pub kind: String,
    /// Bytes; `0` for a directory.
    pub size: u64,
    /// Unix timestamp of the last change, when the filesystem has one.
    pub modified: Option<i64>,
    /// Symlink target as stored. Never followed, never dereferenced.
    pub target: Option<String>,
}

/// Result of [`Request::SiteFiles`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileListingReport {
    pub slug: String,
    /// Relative to the docroot; `""` is the root itself.
    pub path: String,
    /// Absolute path on the host, so an operator can `ls` it.
    pub absolute: String,
    /// Sorted: directories first, then by name.
    pub entries: Vec<FileEntryReport>,
    /// The directory holds more entries than one answer may carry.
    pub truncated: bool,
    /// The site has no active release yet.
    pub missing: bool,
}

/// One entry of a [`FileTrashReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTrashEntryReport {
    /// `<day>/<seq>` — opaque; [`Request::SiteFileRestore`] takes it back.
    pub id: String,
    /// Day the entry was deleted (`2026-12-06`, host time).
    pub day: String,
    /// Path the entry had inside the release.
    pub path: String,
    /// `file`, `dir`, `link` or `other`.
    pub kind: String,
    /// Bytes of a file; `0` for a directory.
    pub size: u64,
}

/// Result of [`Request::SiteFileTrashList`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTrashReport {
    pub slug: String,
    /// Days an entry stays restorable.
    pub keep_days: i64,
    /// Newest first.
    pub entries: Vec<FileTrashEntryReport>,
}

/// Result of [`Request::SiteFilePreview`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePreviewReport {
    pub slug: String,
    pub path: String,
    pub absolute: String,
    /// Size of the whole file, not only of what was read.
    pub size: u64,
    /// Valid UTF-8 content; `None` for a binary file.
    pub text: Option<String>,
    /// Base64 of the bytes; `None` when `text` is set.
    pub data: Option<String>,
    /// Only the beginning of the file is shown.
    pub truncated: bool,
}

/// Result of [`Request::SiteFileChunk`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChunkReport {
    pub slug: String,
    pub path: String,
    pub absolute: String,
    /// Size of the whole file.
    pub size: u64,
    /// Offset of this block inside the file.
    pub offset: u64,
    /// Raw bytes, base64 encoded (see `panel_ipc::encode_bytes`).
    pub data: String,
    /// This block reaches the end of the file.
    pub eof: bool,
}

impl FileChunkReport {
    /// Number of raw bytes in [`FileChunkReport::data`].
    pub fn len(&self) -> usize {
        crate::decode_bytes(&self.data)
            .map(|b| b.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The PHP pool values a site may change.
///
/// Sizes are MiB and not strings because the form has one number field per
/// value. Isolation (`open_basedir`, `disable_functions`, the socket) is not
/// part of this struct on purpose: it stays generated by the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpSettingsReport {
    pub memory_mb: u32,
    /// `upload_max_filesize`.
    pub upload_mb: u32,
    /// `post_max_size`; at least `upload_mb`.
    pub post_mb: u32,
    pub max_execution_secs: u32,
    /// `pm.max_children`.
    pub max_children: u32,
    /// `display_errors` — off by default.
    pub display_errors: bool,
}

impl Default for PhpSettingsReport {
    fn default() -> Self {
        Self {
            memory_mb: 128,
            upload_mb: 8,
            post_mb: 8,
            max_execution_secs: 60,
            max_children: 5,
            display_errors: false,
        }
    }
}

/// Result of [`Request::PhpSettings`] and [`Request::PhpSave`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpReport {
    pub slug: String,
    /// Installed version whose pool was read; `None` when PHP is off.
    pub version: Option<String>,
    /// Absolute path of the pool file, for the operator.
    pub pool: Option<String>,
    pub settings: PhpSettingsReport,
    /// `false` when the answer is the default because no pool exists (yet).
    pub active: bool,
    /// `true` when `php-fpm` was reloaded after a write (production only).
    pub reloaded: bool,
}

/// Result of [`Request::NetDiagnose`].
///
/// The text is stdout and stderr of the tool, capped by the daemon; the page
/// escapes it and shows it in a `<pre>`. `timed_out` is a result, not an error:
/// "the target does not answer" is what the operator asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetProbeReport {
    /// `ping` or `traceroute`.
    pub kind: String,
    /// The target as the daemon accepted it.
    pub target: String,
    /// `false` when the tool is not installed on this host.
    pub available: bool,
    pub output: String,
    pub exit: Option<i32>,
    pub timed_out: bool,
    /// The output was longer than the daemon's cap and was cut.
    pub truncated: bool,
}

/// Result of [`Request::DomainCheck`].
///
/// One report per name, in the order the names were asked for. `available` is
/// `false` when the host has no resolver at all — the page then explains that
/// nothing could be checked instead of painting every domain red.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCheckReport {
    /// CA identity the `CAA` records were compared against
    /// (`letsencrypt.org`).
    pub caa_identity: String,
    pub available: bool,
    /// Why nothing could be checked, when `available` is `false`.
    pub note: Option<String>,
    pub domains: Vec<DomainStatusReport>,
}

/// What the DNS preflight found out about one name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainStatusReport {
    /// The name as checked, without `*.` and without the final dot.
    pub domain: String,
    /// `ok`, `warn` or `blocked`.
    pub light: String,
    /// Why it is red, in words the page shows as-is.
    pub reason: Option<String>,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    /// Zone-file spelling (`0 issue "letsencrypt.org"`), already from the zone
    /// that owns the records.
    pub caa: Vec<String>,
    /// Zone the `CAA` lookup stopped at, when it found a record.
    pub caa_zone: Option<String>,
    /// `10 mail.example.com`, sorted by preference.
    pub mx: Vec<String>,
    /// Everything else worth knowing, in the order it was found.
    pub notes: Vec<String>,
}

/// Result of [`Request::PhpExtensions`] and [`Request::PhpExtensionInstall`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpExtensionsReport {
    /// `false` when `apt-get`/`dpkg-query` are missing: the page then explains
    /// that modules cannot be read or installed on this host.
    pub available: bool,
    /// One entry per installed PHP version, ascending.
    pub versions: Vec<PhpVersionModulesReport>,
    /// Module the call installed. `None` for a read and for a module that was
    /// already there — the page must not claim it did something.
    pub installed_now: Option<String>,
    /// `false` after an install means `php-fpm` did not reload, so the workers
    /// still run without the module.
    pub reloaded: bool,
}

/// The modules of one installed version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpVersionModulesReport {
    pub version: String,
    pub modules: Vec<PhpModuleReport>,
}

/// One module the panel offers, and whether the package manager has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpModuleReport {
    pub name: String,
    /// The Debian package (`php8.3-gd`), so the page can name what it installs.
    pub package: String,
    pub installed: bool,
}

/// Result of the `Request::Protect*` calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectReport {
    pub slug: String,
    /// `auth_basic` is active for the site.
    pub enabled: bool,
    /// Realm shown by the browser's login dialog.
    pub realm: String,
    /// User names only — hashes never leave the host.
    pub users: Vec<String>,
    /// `true` when nginx was reloaded after a write (production only).
    pub reloaded: bool,
}

/// One container in a [`DockerReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerContainerReport {
    /// Short id (twelve hex characters).
    pub id: String,
    pub name: String,
    pub image: String,
    /// `running`, `exited`, `paused`, …
    pub state: String,
    /// Docker's own sentence (`Up 3 hours`).
    pub status: String,
    pub ports: String,
    /// The name starts with a configured prefix, so the page may offer buttons.
    pub actionable: bool,
    /// `0.15%` from `docker stats --no-stream`; `None` while stopped, or when
    /// the host refused the sample.
    #[serde(default)]
    pub cpu: Option<String>,
    /// `120.5MiB / 1.944GiB` — usage and limit as docker prints them.
    #[serde(default)]
    pub mem: Option<String>,
}

impl DockerContainerReport {
    pub fn running(&self) -> bool {
        self.state == "running"
    }

    /// `docker rm` works without `--force`: the container is neither running
    /// nor paused.
    pub fn removable(&self) -> bool {
        matches!(self.state.as_str(), "exited" | "created" | "dead")
    }
}

/// Where a creatable template comes from.
///
/// The page renders both sources with one card and one form; this is what it
/// shows as the origin, and it keeps "the operator wrote this" apart from "the
/// panel ships this" without a second list on the wire.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TemplateSource {
    /// A `[[docker_templates]]` entry in `panel.toml`.
    #[default]
    Panel,
    /// An app from the panel's own catalog (`panel-system::catalog`).
    Catalog,
}

/// One template `/docker` may create a container from.
///
/// The daemon hands these over so the page can render a fixed form; the
/// browser never sends an image, a port or a path back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerTemplateReport {
    /// Label in the form (`nginx`).
    pub name: String,
    /// Image without a tag (`nginx`).
    pub image: String,
    /// Tag used when the form leaves its field empty.
    pub tag: Option<String>,
    /// Published ports, all bound to `127.0.0.1`.
    pub ports: Vec<String>,
    /// Container paths that get a directory below `<root>/docker/<name>`.
    pub volumes: Vec<String>,
    /// `KEY=value` pairs.
    pub env: Vec<String>,
    /// `panel.toml` or the panel's catalog.
    #[serde(default)]
    pub source: TemplateSource,
    /// Heading of the card (`Redis`); empty for a configured template, which
    /// is shown under its name.
    #[serde(default)]
    pub title: String,
    /// One sentence about what the container is for; empty for a configured
    /// template — there the name is the whole story.
    #[serde(default)]
    pub summary: String,
}

impl DockerTemplateReport {
    /// `nginx:alpine`, as the form shows it.
    pub fn image_with_tag(&self) -> String {
        match &self.tag {
            Some(tag) if !tag.is_empty() => format!("{}:{}", self.image, tag),
            _ => format!("{}:latest", self.image),
        }
    }

    /// Shipped by the panel instead of written down in `panel.toml`.
    pub fn from_catalog(&self) -> bool {
        self.source == TemplateSource::Catalog
    }

    /// The heading of the card: the shipped title, or the template's name.
    pub fn heading(&self) -> &str {
        if self.title.trim().is_empty() {
            self.name.trim()
        } else {
            self.title.trim()
        }
    }
}

/// One installed image in a [`DockerReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerImageReport {
    /// Twelve hex characters (`docker images` prints them that way).
    pub id: String,
    /// `nginx`, `ghcr.io/example/app` or `<none>`.
    pub repository: String,
    /// `alpine`, `1.27` or `<none>`.
    pub tag: String,
    /// `142MB`.
    pub size: String,
    /// `2 weeks ago`.
    pub created: String,
}

impl DockerImageReport {
    /// Neither a name nor a tag: only an id can address it.
    pub fn dangling(&self) -> bool {
        self.repository == "<none>"
    }

    /// `nginx:alpine` — what the page shows and what `docker rmi` takes.
    pub fn reference(&self) -> Option<String> {
        if self.dangling() {
            return None;
        }
        if self.tag == "<none>" {
            return Some(self.repository.clone());
        }
        Some(format!("{}:{}", self.repository, self.tag))
    }
}

/// State and journal tail of one detached unit (`docker pull`, `docker compose`).
///
/// `active_state` is systemd's `ActiveState`; `unknown` means systemd could not
/// be asked (no journald, no unit, not a systemd host). The page shows it as-is
/// instead of guessing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerJobReport {
    /// `kodimans-docker-pull-nginx-alpine`, `kodimans-compose-shop`.
    pub unit: String,
    /// What the run was for (`nginx:alpine`, `shop`).
    pub label: String,
    pub active_state: String,
    /// Oldest first; the daemon clamps the count.
    #[serde(default)]
    pub log: Vec<String>,
}

impl DockerJobReport {
    /// `systemd-run` answers before the unit starts: `activating` counts.
    pub fn running(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "active" | "activating" | "reloading" | "deactivating"
        )
    }

    /// Nothing to show: no unit ran (or it ended without saying anything).
    /// `failed` is **not** empty — the state itself is the message.
    pub fn empty(&self) -> bool {
        self.log.is_empty() && matches!(self.active_state.as_str(), "unknown" | "inactive")
    }
}

/// One compose stack from `docker_stacks`, as `/docker` shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerStackReport {
    /// Stack and compose project name.
    pub name: String,
    /// Services the stack has in `panel.toml`.
    pub services: u32,
    /// The generated file the daemon hands to `docker compose -f`.
    pub file: String,
    /// The file exists on disk (it is written on the first action).
    pub written: bool,
    /// Its content, or what the daemon would write — capped by the daemon.
    pub yaml: String,
    /// Containers on the host whose name starts with `<name>-`.
    pub containers: u32,
    /// How many of them are running.
    pub running: u32,
    /// State and log of the last `docker compose` run for this stack.
    #[serde(default)]
    pub job: Option<DockerJobReport>,
}

/// Result of `Request::DockerStatus`, `DockerAction` and `DockerCreate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerReport {
    /// `docker version` answered.
    pub available: bool,
    /// Why not, or what else to know.
    pub note: Option<String>,
    /// Prefixes whose containers may be started or stopped.
    pub allowed_prefixes: Vec<String>,
    /// Templates the page may create a container from (empty: no form).
    #[serde(default)]
    pub templates: Vec<DockerTemplateReport>,
    /// Apps the panel ships (`catalog`), minus the ones `panel.toml` already
    /// defines. Without `docker_allowed_prefixes` the page shows them without a
    /// button — a container nobody may start is not a one-click install.
    #[serde(default)]
    pub catalog: Vec<DockerTemplateReport>,
    pub containers: Vec<DockerContainerReport>,
    /// Installed images (`docker images`).
    #[serde(default)]
    pub images: Vec<DockerImageReport>,
    /// Stacks from `docker_stacks`.
    #[serde(default)]
    pub stacks: Vec<DockerStackReport>,
    /// `docker compose` answered — without it the stack cards offer no buttons.
    #[serde(default)]
    pub compose_available: bool,
    /// The compose version, or why compose cannot be used on this host.
    #[serde(default)]
    pub compose_note: Option<String>,
    /// The last `docker pull` this daemon started.
    #[serde(default)]
    pub pull: Option<DockerJobReport>,
    /// Volumes of the host, capped by the daemon (see the note).
    #[serde(default)]
    pub volumes: Vec<DockerVolumeReport>,
    /// Networks of the host, capped by the daemon.
    #[serde(default)]
    pub networks: Vec<DockerNetworkReport>,
    /// `docker system df`: size per object type. Capped by nothing — docker
    /// prints at most four rows, and a fifth would still be worth showing.
    #[serde(default)]
    pub disk: Vec<DockerDiskReport>,
    /// Why the inventory is missing or shorter than the host.
    #[serde(default)]
    pub inventory_note: Option<String>,
}

/// One row of `docker system df` in a [`DockerReport`].
///
/// The numbers are docker's own strings (`1.2GB`), only the share is parsed to
/// a number so the page can draw a bar in CSS. There is deliberately no
/// `prune` verb behind this card: deleting images is a separate decision with
/// its own verb, not a button next to a statistic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerDiskReport {
    /// `Images`, `Containers`, `Local Volumes`, `Build Cache`.
    pub kind: String,
    /// How many objects of that kind exist.
    pub total: u32,
    /// How many of them are in use.
    pub active: u32,
    /// `1.2GB` — docker's own size string.
    pub size: String,
    /// `800MB` — what a prune could free.
    pub reclaimable: String,
    /// `66` from `800MB (66%)`; `None` when docker prints no share.
    #[serde(default)]
    pub percent: Option<u8>,
}

/// One volume in a [`DockerReport`] (`docker volume ls`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerVolumeReport {
    /// `shop_html`, or a hash for an anonymous volume.
    pub name: String,
    /// `local`, or a plugin driver.
    pub driver: String,
    /// Where the host keeps the data; empty for a plugin volume without one.
    #[serde(default)]
    pub mountpoint: String,
}

/// One network in a [`DockerReport`] (`docker network ls`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerNetworkReport {
    /// `bridge`, `host`, `none` or a compose network.
    pub name: String,
    /// `bridge`, `overlay`, `macvlan`, …
    pub driver: String,
    /// `local` or `swarm`.
    pub scope: String,
}

/// Result of `Request::DockerRegistries` and of both registry mutations.
///
/// The report never carries a password or an `auth` field: docker's config
/// holds `base64(user:password)`, and the panel only needs to know *whether*
/// there are credentials for a server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerRegistryReport {
    /// Absolute path of docker's client config the daemon read.
    pub path: String,
    /// The file exists (a host that never logged in has none).
    pub configured: bool,
    /// One entry per registry; sorted by server.
    #[serde(default)]
    pub entries: Vec<DockerRegistryEntryReport>,
    /// `credsStore: pass` — docker keeps the passwords in a helper instead of
    /// this file, so the list cannot show them.
    #[serde(default)]
    pub helper: Option<String>,
}

/// One registry in a [`DockerRegistryReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerRegistryEntryReport {
    /// `registry.example.com`, `registry.example.com:5000`, …
    pub server: String,
    /// An `auth`/`identitytoken` field is present — the login is usable.
    pub has_credentials: bool,
}

/// Result of `Request::DockerDaemonSettings` and `DockerDaemonSave`.
///
/// Only the modelled keys travel; `otherKeys` names what else stands in the
/// file, so a save is visibly not a rewrite.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerDaemonReport {
    /// `/etc/docker/daemon.json`.
    pub path: String,
    /// The file exists (a fresh host uses docker's defaults).
    pub configured: bool,
    #[serde(default)]
    pub registry_mirrors: Vec<String>,
    /// `json-file`, `local` or empty.
    #[serde(default)]
    pub log_driver: String,
    #[serde(default)]
    pub log_max_size: String,
    #[serde(default)]
    pub log_max_file: String,
    /// `systemd`, `cgroupfs` or empty.
    #[serde(default)]
    pub cgroup_driver: String,
    /// `None` means the key is not in the file (docker's default applies).
    #[serde(default)]
    pub iptables: Option<bool>,
    /// `None` means the key is not in the file (docker's default applies).
    #[serde(default)]
    pub ipv6: Option<bool>,
    /// Keys the panel does not model and therefore never touches.
    #[serde(default)]
    pub other_keys: Vec<String>,
    /// `log-opts` members other than `max-size`/`max-file`; the merge keeps
    /// them, so the page names them as well.
    #[serde(default)]
    pub other_log_opts: Vec<String>,
    /// What the last save changed, so the page can name it. Empty after a read.
    #[serde(default)]
    pub changed: Vec<String>,
}

/// One package row on `/update`.
///
/// `id` is what a form sends back (`panel`, `docker`); the daemon checks it
/// against its closed target list before any apt argument is built.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePackageReport {
    /// `panel` or `docker`.
    pub id: String,
    /// German label for the page.
    pub label: String,
    /// The apt package that applies on this host: `kodimans-panel`,
    /// `docker-ce` or `docker.io`.
    pub package: String,
    /// `Installed:` from apt; `None` when the package is not installed.
    pub installed: Option<String>,
    /// `Candidate:` — what `apt-get install` would put on the host.
    pub candidate: Option<String>,
    /// `ActiveState` of the program's unit (`active`, `inactive`, `failed`),
    /// `None` for a target without a service.
    pub service: Option<String>,
}

impl UpdatePackageReport {
    /// apt knows the package at all — `false` means no repository carries it.
    pub fn known(&self) -> bool {
        self.installed.is_some() || self.candidate.is_some()
    }

    pub fn installed_now(&self) -> bool {
        self.installed.is_some()
    }

    /// A different version than the installed one. Strings are compared, not
    /// ordered: apt decides what the difference means, and its output is in the
    /// job log.
    pub fn upgradable(&self) -> bool {
        match (&self.installed, &self.candidate) {
            (Some(installed), Some(candidate)) => installed != candidate,
            (None, Some(_)) => true,
            _ => false,
        }
    }

    /// `Update verfügbar`, `aktuell`, `nicht installiert`, `unbekannt`.
    pub fn status_text(&self) -> &'static str {
        match (&self.installed, &self.candidate) {
            (Some(_), Some(_)) if self.upgradable() => "Update verfügbar",
            (Some(_), _) => "aktuell",
            (None, Some(_)) => "nicht installiert",
            (None, None) => "unbekannt",
        }
    }

    pub fn service_running(&self) -> bool {
        matches!(
            self.service.as_deref(),
            Some("active" | "activating" | "reloading")
        )
    }
}

/// The last (or running) detached upgrade unit of one target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateJobReport {
    /// `panel`, `docker`, or `index` for the `apt-get update` run, which
    /// belongs to no target.
    pub id: String,
    /// Transient unit name (`kodimans-update-panel`,
    /// `kodimans-update-index`).
    pub unit: String,
    /// systemd's `ActiveState`: `inactive`, `activating`, `active`, `failed`.
    pub active_state: String,
    /// Journal tail, oldest first. Empty when the unit never ran.
    pub log: Vec<String>,
}

impl UpdateJobReport {
    pub fn running(&self) -> bool {
        matches!(self.active_state.as_str(), "active" | "activating")
    }

    pub fn failed(&self) -> bool {
        self.active_state == "failed"
    }

    /// Nothing to show: no unit, no log, no state worth a card.
    pub fn empty(&self) -> bool {
        self.unit.is_empty() || (self.log.is_empty() && !self.running() && !self.failed())
    }
}

/// Result of `Request::UpdateStatus` and `Request::UpdateStart`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReport {
    /// `apt-get` answered `--version`.
    pub available: bool,
    /// Why not, or what else to know.
    pub note: Option<String>,
    pub packages: Vec<UpdatePackageReport>,
    pub jobs: Vec<UpdateJobReport>,
}

impl UpdateReport {
    pub fn package(&self, id: &str) -> Option<&UpdatePackageReport> {
        self.packages.iter().find(|package| package.id == id)
    }

    pub fn job(&self, id: &str) -> Option<&UpdateJobReport> {
        self.jobs.iter().find(|job| job.id == id)
    }

    /// True while any detached unit of this report is still running.
    pub fn busy(&self) -> bool {
        self.jobs.iter().any(UpdateJobReport::running)
    }
}

/// One remote backup copy in a [`RemoteBackupReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteBackupFileReport {
    pub name: String,
    pub bytes: u64,
    /// `modtime` as `rclone` prints it (RFC 3339 with most backends).
    pub modified: Option<String>,
}

/// Result of every `Request::RemoteBackup*`.
///
/// `configured: false` means `remote_backup_target` is not set — a state, not
/// an error. `available` says whether `rclone` answered at all; `note` carries
/// the reason when it did not.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteBackupReport {
    pub configured: bool,
    pub available: bool,
    /// The configured target. Not a secret: the credentials live in
    /// `rclone.conf`, not here.
    pub target: Option<String>,
    /// Copies that stay after a prune.
    pub keep: u32,
    pub note: Option<String>,
    /// Files on the remote side, newest first.
    pub files: Vec<RemoteBackupFileReport>,
    /// Local copies that are not on the remote side yet.
    pub missing: Vec<String>,
    /// The file the last call uploaded.
    pub uploaded: Option<String>,
    /// The file the last call downloaded into the local directory. An
    /// encrypted copy that was decrypted on the way in appears with its plain
    /// name — that is the name the restore path knows.
    pub downloaded: Option<String>,
    /// `true` when that download is still encrypted: the local directory then
    /// holds `<name>.age`, which no restore path reads.
    pub downloaded_encrypted: bool,
    /// The `age` recipient every upload is encrypted for. `None` means the
    /// copies travel plaintext. A public key, not a secret.
    pub encrypted: Option<String>,
}

/// One SFTP account in a [`SftpReport`].
///
/// `keys` are labels (`ssh-ed25519 — laptop`), never the key body: the page
/// only needs to show which key is which, and removing it takes an index.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpAccountReport {
    /// Name without the site prefix (`anna`).
    pub name: String,
    /// System user (`kd_demo_anna`).
    pub user: String,
    /// `<site_root>/sftp/<name>` — the directory the account owns.
    pub home: String,
    pub keys: Vec<String>,
}

/// Result of `Request::SftpList` and of every SFTP mutation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpReport {
    pub slug: String,
    /// `sshd` includes the block directory *and* `useradd` exists.
    pub available: bool,
    /// Why it is not available, or what else to know.
    pub note: Option<String>,
    /// Root-owned chroot directory.
    pub chroot: String,
    /// The generated `Match` file.
    pub config: String,
    pub accounts: Vec<SftpAccountReport>,
}

/// One pending update in a [`WordPressReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WordPressUpdateReport {
    /// `plugin` or `theme` (core updates live in
    /// [`WordPressReport::core_update`]).
    pub kind: String,
    pub name: String,
    /// Version the update would install.
    pub version: String,
}

/// Result of `Request::WordPressStatus`.
///
/// `installed: false` is a normal answer for every site that is not WordPress;
/// `notes` says what could not be read and why. Nothing here is an error unless
/// the daemon could not look at the release at all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WordPressReport {
    pub slug: String,
    /// Canonical path of the active release.
    pub root: String,
    pub installed: bool,
    /// Version from `wp-includes/version.php`, or wp-cli when it runs.
    pub version: Option<String>,
    /// `wp-config.php` exists (the installation is set up, not just unpacked).
    pub config_present: bool,
    /// Plugin directory names, sorted, at most `MAX_WORDPRESS_LISTED`.
    pub plugins: Vec<String>,
    pub plugins_total: u32,
    pub themes: Vec<String>,
    pub themes_total: u32,
    /// wp-cli is configured and runnable.
    pub wp_cli: bool,
    /// Version a core update would install.
    pub core_update: Option<String>,
    pub updates: Vec<WordPressUpdateReport>,
    /// `Some(true)` when `wp core verify-checksums` matched.
    pub checksums_ok: Option<bool>,
    pub notes: Vec<String>,
}

/// How many plugin or theme names one [`WordPressReport`] lists.
pub const MAX_WORDPRESS_LISTED: usize = 50;

impl WordPressReport {
    /// Pending updates across core, plugins and themes.
    pub fn update_count(&self) -> usize {
        self.updates.len() + usize::from(self.core_update.is_some())
    }
}

/// Result of `Request::ProjectStatus`, `ProjectApply`, `ProjectAction` and
/// `ProjectRemove`.
///
/// Everything here describes the *host*: the unit file, what systemd says about
/// it and whether the port answers. The project values themselves are not part
/// of the report — the web layer owns them in `sites.project` and would only be
/// echoing its own data back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectReport {
    pub slug: String,
    /// `kodimans-<slug>.service`
    pub unit: String,
    /// Absolute path of the unit file.
    pub unit_path: String,
    /// The unit file exists (the site has a project).
    pub exists: bool,
    /// `active`, `failed`, `inactive`, `written` (sandbox) or `absent`.
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: Option<u32>,
    pub restarts: Option<u32>,
    /// `ExecMainStartTimestamp`, as systemd prints it.
    pub since: Option<String>,
    /// The program accepted a TCP connection on its port.
    pub reachable: bool,
    /// Port from the rendered unit; `None` when it cannot be read.
    pub port: Option<u16>,
}

impl ProjectReport {
    /// `active`, `reloading` and `activating` are "up" for an operator.
    pub fn running(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "active" | "reloading" | "activating"
        )
    }

    pub fn failed(&self) -> bool {
        self.active_state == "failed"
    }
}

/// certificate itself; the web layer colours them and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertState {
    /// No `fullchain.pem`: a TLS vhost for this site cannot work.
    Missing,
    /// The file exists, but `openssl` cannot read a certificate out of it.
    Unreadable,
    /// `notAfter` is in the past.
    Expired,
    /// Fewer than 30 days left — the renewal window of `paneld`.
    Expiring,
    Valid,
}

/// One TXT record an operator has to publish for a dns-01 order.
///
/// Two records can share a name: `example.com` and `*.example.com` both ask for
/// `_acme-challenge.example.com`, with different values. A zone that already has
/// a TXT record at that name must keep it and add the second one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsTxtRecord {
    pub name: String,
    pub value: String,
}

/// Result of `Request::CertificateStatus` / one row of `CertificateList`.
///
/// `days_left` is `None` when the file could not be read; `error` then says
/// why. Everything else is `None`/empty for a certificate that does not carry
/// the field (a self-signed pair without SANs, for example).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateReport {
    pub slug: String,
    /// Directory the daemon inspected, so the operator can `ls` it.
    pub dir: String,
    /// `<dir>/fullchain.pem`.
    pub fullchain: String,
    pub state: CertState,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    /// Whole days until `not_after`, negative once expired.
    pub days_left: Option<i64>,
    /// DNS names from the certificate's subject alternative name extension.
    pub names: Vec<String>,
    /// Subject and issuer in RFC 2253 form; equal for a self-signed pair.
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub self_signed: bool,
    /// True when `acme.json` sits next to the certificate: `paneld` renews it
    /// automatically. Self-signed pairs are only replaced when the site is
    /// saved again.
    pub managed: bool,
    /// Why the certificate could not be read (`state == unreadable`).
    pub error: Option<String>,
    /// `true` when the pair was obtained over dns-01: the background renewer
    /// leaves it alone, because nobody would publish the TXT record. `false`
    /// for http-01 pairs, imported and self-signed ones.
    #[serde(default)]
    pub dns01: bool,
    /// Records of an unfinished dns-01 order; empty when none is running.
    ///
    /// Sending them with every status keeps the page honest after a reload:
    /// the values an operator already pasted into their zone are still there.
    #[serde(default)]
    pub pending_dns: Vec<DnsTxtRecord>,
}

/// Result of `Request::CertificateList`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateListReport {
    /// Report of every site certificate, the most urgent first.
    pub certs: Vec<CertificateReport>,
    /// The last Certificate-Transparency round (`crt.sh`).
    ///
    /// `None` when the monitor is switched off (`ct_monitor = false` in
    /// `panel.toml`) or when the daemon has no certificate to ask about yet.
    /// Sending "never ran" as `Some` with an empty list keeps the two apart on
    /// the page: an empty list is a checked host, `None` is a host that does
    /// not check.
    #[serde(default)]
    pub ct: Option<CtReport>,
}

/// Verdict of one domain in the Certificate-Transparency report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CtState {
    /// Entries exist and every host they name is one the panel serves.
    #[default]
    Ok,
    /// At least one entry names a host the panel's own pair does not cover.
    Foreign,
    /// The query failed; `detail` says why.
    Error,
}

/// What the CT monitor found for one domain.
///
/// A record of a third-party mirror: `entries` counts the certificates
/// `crt.sh` lists for the name (after the substring filter), `foreign` names up
/// to five hosts from those entries that the panel's own certificate does not
/// serve. Nothing here blocks anything — it is a hint for a human.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtDomain {
    /// The name that was queried (no `*.`, no `www.`).
    pub domain: String,
    /// Slugs whose certificate covers this name.
    pub slugs: Vec<String>,
    pub state: CtState,
    /// Certificates the mirror lists for this name.
    pub entries: usize,
    /// Distinct issuers, at most three.
    pub issuers: Vec<String>,
    /// `notAfter` of the newest entry, as the mirror sends it.
    pub newest: Option<String>,
    /// Hosts from CT entries that the panel's own pair does not cover.
    pub foreign: Vec<String>,
    /// One sentence: what was found, or why the query failed.
    pub detail: String,
}

/// The last Certificate-Transparency round.
///
/// `at` is `None` when the monitor never completed a round, which is a state
/// and not an error. `stale` is computed by the daemon against the report's own
/// age, so the page does not have to own the threshold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtReport {
    /// Unix seconds of the last round, `None` when there was none.
    pub at: Option<i64>,
    /// The last round is older than `stale_secs`.
    #[serde(default)]
    pub stale: bool,
    /// Age at which a report stops counting as evidence.
    pub stale_secs: i64,
    /// How often a round is due.
    pub interval_secs: i64,
    /// One entry per queried domain, alphabetically.
    pub domains: Vec<CtDomain>,
    /// Set when no domain could be queried (no network, mirror down).
    pub error: Option<String>,
}

/// Which part of the panel a backup file holds.
///
/// The variants mirror the four files `panel-backup` writes per run; `Other`
/// keeps an operator's own copy visible instead of hiding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    /// `panel-YYYY-MM-DD[_HHMMSS].db`
    Database,
    /// `paneld-etc-YYYY-MM-DD[_HHMMSS].tgz` — `/etc/paneld` and `/etc/kodimans`
    PaneldEtc,
    /// `nginx-sites-YYYY-MM-DD[_HHMMSS].tgz`
    NginxSites,
    /// `www-YYYY-MM-DD[_HHMMSS].tgz`
    Www,
    /// Not one of the patterns above.
    Other,
}

/// One file in the backup directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEntry {
    /// File name only; `BackupListReport::dir` says where it lives.
    pub file: String,
    pub kind: BackupKind,
    /// The day (`YYYY-MM-DD`) from the file name, `None` for unknown files.
    pub date: Option<String>,
    pub bytes: u64,
    /// Modification time in Unix seconds.
    pub modified: i64,
}

/// Result of `Request::BackupList`.
///
/// `missing` means the directory does not exist yet: a fresh install has no
/// backups, which is a state and not an error. `keep_days` is the retention the
/// helper applies, so the page can explain why old copies disappear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupListReport {
    pub dir: String,
    pub keep_days: u32,
    pub missing: bool,
    /// Newest first.
    pub entries: Vec<BackupEntry>,
}

/// Verdict on one part of the backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupProbeStatus {
    /// Read completely and consistent.
    Ok,
    /// Present, but something is wrong with it.
    Failed,
    /// No file of this kind is in the directory.
    Missing,
}

/// One part of the backup and what the probe made of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupProbePart {
    pub kind: BackupKind,
    /// File name that was read, `None` when the part is missing.
    pub file: Option<String>,
    pub status: BackupProbeStatus,
    /// One sentence: what was checked, or why it failed.
    pub detail: String,
}

/// Result of `Request::BackupProbe`.
///
/// `at` is `None` when the probe never ran — a fresh install has no backup to
/// probe, which is a state and not an error. `stale_secs` travels with the
/// report so the page can say "older than eight days" without owning the
/// threshold, and `running` is set while a probe holds the lock.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupProbeReport {
    /// Unix seconds of the last run, `None` when there was none.
    pub at: Option<i64>,
    /// True when the last run found nothing to complain about.
    pub ok: bool,
    pub duration_secs: u64,
    /// Directory that was probed.
    pub dir: String,
    /// A probe is running right now.
    #[serde(default)]
    pub running: bool,
    /// Age at which the last run stops counting as evidence.
    #[serde(default)]
    pub stale_secs: i64,
    /// One entry per part, in the order of the page.
    pub parts: Vec<BackupProbePart>,
    /// Sites with an active release in the website archive.
    pub sites: usize,
    /// Sites whose active release was compared with a manifest.
    pub releases: usize,
    /// Files whose SHA-256 matched.
    pub files: usize,
    /// Bytes of those files.
    pub bytes: u64,
    /// Sites skipped on purpose (no manifest, no `current`).
    pub skipped: usize,
    /// What went wrong, up to the daemon's own cap.
    pub problems: Vec<String>,
}

/// Result of `Request::SystemStats`.
///
/// Flat and all-optional: a macOS sandbox has no `/proc`, and a dashboard must
/// render "nicht verfügbar" instead of failing. Byte values are bytes, not KiB,
/// so the view can format them without guessing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemStatsReport {
    /// Load average in hundredths (`52` = `0.52`); integers keep the report
    /// `Eq`, which `Response` requires, without losing two decimal places.
    pub load1_hundredths: Option<u16>,
    pub load5_hundredths: Option<u16>,
    pub load15_hundredths: Option<u16>,
    pub cores: Option<u32>,
    /// Percentage since the previous request; `None` on the first request.
    pub cpu_percent: Option<u8>,
    pub memory_total: Option<u64>,
    pub memory_available: Option<u64>,
    pub uptime_secs: Option<u64>,
    /// Filesystem of the panel root (where releases and the database live).
    pub disk_path: String,
    pub disk_total: Option<u64>,
    pub disk_available: Option<u64>,
}

/// Result of `Request::MetricsHistory`.
///
/// `buckets` are the graph points (oldest first), `recent` the last few raw
/// minutes for the table. Every value is an integer for the same reason
/// [`SystemStatsReport`] uses integers: `Response` needs `Eq`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsReport {
    /// Unix seconds when the daemon answered.
    pub now: i64,
    /// Window that was asked for (after clamping).
    pub hours: u32,
    /// Days `paneld` keeps before pruning.
    pub retention_days: u32,
    /// Width of one bucket in seconds: the window, divided into at most 360
    /// points. The view positions the points with it.
    pub bucket_secs: i64,
    /// Number of raw samples in the window. `0` means the sampler has not run
    /// yet (a fresh install) — an empty graph, not an error.
    pub samples: u32,
    pub buckets: Vec<MetricsBucket>,
    /// The newest raw sample, for the cards at the top of the page.
    pub latest: Option<MetricsPoint>,
    /// The last [`RECENT_POINTS`] raw samples, newest first.
    pub recent: Vec<MetricsPoint>,
    pub cores: Option<u32>,
    pub thresholds: MetricsThresholds,
    /// Alarm topics that are currently open (`cpu-high`, `memory-high`,
    /// `load-high`). The page marks the matching graph instead of guessing.
    pub active: Vec<String>,
}

/// How many raw minutes [`MetricsReport::recent`] carries.
pub const RECENT_POINTS: usize = 30;

/// One raw minute of [`MetricsReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsPoint {
    /// Unix seconds.
    pub at: i64,
    pub cpu_percent: Option<u8>,
    /// Load average 1 m in hundredths (`52` = `0.52`).
    pub load1_hundredths: Option<u16>,
    pub memory_percent: Option<u8>,
    pub memory_used: Option<u64>,
    pub memory_total: Option<u64>,
    pub disk_percent: Option<u8>,
    pub disk_used: Option<u64>,
    pub disk_total: Option<u64>,
}

/// One averaged slice of the graph (see [`MetricsReport::bucket_secs`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsBucket {
    /// Unix seconds at the start of the slice.
    pub at: i64,
    pub cpu_percent: Option<u8>,
    pub load1_hundredths: Option<u16>,
    pub memory_percent: Option<u8>,
    pub disk_percent: Option<u8>,
}

/// Limits behind the alarms, so the page can draw them as a line and name them
/// in the legend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsThresholds {
    pub cpu_percent: u8,
    pub memory_percent: u8,
    /// Per core, in hundredths.
    pub load_per_core_hundredths: u16,
}

impl Default for MetricsThresholds {
    fn default() -> Self {
        Self {
            cpu_percent: 90,
            memory_percent: 92,
            load_per_core_hundredths: 200,
        }
    }
}

/// Result of `Request::Uptime`.
///
/// Two sources, both read from a cache: the site probe (a `GET /` against
/// `127.0.0.1:<http_port>` with the site's own `Host`, once a minute) and the
/// service catalogue (`systemctl show`, the same `ActiveState` the service page
/// paints). The cache is what makes the page instant — a hanging site never
/// blocks a request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UptimeReport {
    /// Seconds between two rounds; `0` while the sampler is off (a host
    /// without sites and without `systemctl`).
    pub interval_secs: u64,
    /// Unix seconds of the last completed round; `None` before the first one.
    pub checked_at: Option<i64>,
    /// One entry per site directory, sorted by slug.
    pub sites: Vec<SiteUptime>,
    /// The catalogue units with their live state.
    pub units: Vec<UnitHealth>,
}

impl UptimeReport {
    /// The entry of `slug`, for a page that lists one row per site.
    pub fn site(&self, slug: &str) -> Option<&SiteUptime> {
        self.sites.iter().find(|site| site.slug == slug)
    }

    /// Units that are `failed` right now — what the page shows first.
    pub fn failed_units(&self) -> impl Iterator<Item = &UnitHealth> {
        self.units.iter().filter(|unit| unit.failed)
    }
}

/// Reachability of one site, as the probe recorded it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteUptime {
    pub slug: String,
    /// First `server_name` of the vhost — what the probe sends as `Host`.
    pub domain: String,
    /// Failed attempts since the last answer; reset to `0` by any answer.
    pub failures: u32,
    /// Unix seconds of the last answer; `None` until the first one.
    pub last_ok: Option<i64>,
    /// Round trip of the last answer in milliseconds.
    pub last_ms: Option<u64>,
    /// Unix seconds of the last attempt, successful or not.
    pub checked_at: Option<i64>,
}

impl SiteUptime {
    /// The badge, derived from the failure streak.
    ///
    /// One lost packet is not an outage: `Down` needs
    /// [`UPTIME_FAILURE_THRESHOLD`] failures in a row (three rounds, so about
    /// three minutes).
    pub fn state(&self) -> UptimeState {
        if self.failures >= UPTIME_FAILURE_THRESHOLD {
            UptimeState::Down
        } else if self.last_ok.is_none() {
            UptimeState::Pending
        } else {
            UptimeState::Up
        }
    }
}

/// How many failures in a row paint a site red and raise the alarm.
pub const UPTIME_FAILURE_THRESHOLD: u32 = 3;

/// The three verdicts of [`SiteUptime::state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UptimeState {
    /// The last probe was answered.
    Up,
    /// The probe has not run yet (fresh install, daemon just restarted).
    Pending,
    /// [`UPTIME_FAILURE_THRESHOLD`] rounds without an answer.
    Down,
}

impl UptimeState {
    /// German label for the table cell.
    pub fn label(self) -> &'static str {
        match self {
            Self::Up => "erreichbar",
            Self::Pending => "noch nicht geprüft",
            Self::Down => "nicht erreichbar",
        }
    }

    /// CSS class of the badge (`ok`, `warn`, `muted`).
    pub fn css(self) -> &'static str {
        match self {
            Self::Up => "ok",
            Self::Pending => "muted",
            Self::Down => "warn",
        }
    }
}

/// One unit of the service catalogue with its live state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitHealth {
    /// Unit name as systemd reports it (`nginx.service`).
    pub unit: String,
    pub description: String,
    /// `ActiveState=failed` — the same verdict the service page shows.
    pub failed: bool,
    /// `true` for the units the panel needs itself (`nginx`, `paneld`,
    /// `panel-web`, `mariadb`). Only those raise a critical alarm; a failed
    /// `docker` is a warning.
    pub critical: bool,
}

/// Units whose failure means the panel or its sites are broken, not just a
/// missing optional service.
pub const CRITICAL_UNITS: [&str; 4] = [
    "nginx.service",
    "paneld.service",
    "panel-web.service",
    "mariadb.service",
];

/// Result of `Request::SiteRestore`.
///
/// `release` is the new release directory the daemon created (not the one from
/// the archive), so the page can link to the history. `source_release` says
/// which release inside the backup was restored, which is what an operator
/// recognises when the backup is older than the live site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteRestoredReport {
    pub slug: String,
    /// Backup file name the data came from.
    pub file: String,
    pub source_release: String,
    /// Name of the new release below `www/<slug>/releases`.
    pub release: String,
    pub files: u64,
    pub bytes: u64,
    /// Entries skipped on purpose (symlinks, hardlinks, …).
    pub skipped: u64,
}

/// Result of `DeployCommit`.
///
/// `release` is the directory name below `www/<slug>/releases`, not a path: the
/// web layer only stores and displays it, the daemon owns the filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployReport {
    pub slug: String,
    pub release: String,
    /// Number of regular files written.
    pub files: u64,
    /// Number of bytes written (uncompressed).
    pub bytes: u64,
}

/// Result of `GitPull`.
///
/// `release` is the directory name below `www/<slug>/releases`; `commit` is the
/// full hash of the deployed revision, which the web layer stores in its deploy
/// history so a release can be traced back to a commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitReport {
    pub slug: String,
    pub release: String,
    /// Number of regular files written.
    pub files: u64,
    /// Number of bytes written.
    pub bytes: u64,
    /// Commit `HEAD` pointed at after the clone.
    pub commit: String,
}

/// Result of `ReleaseList`.
///
/// `active` is the release `current` points at, so a client can mark the row
/// that is currently served without a second request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseListReport {
    pub slug: String,
    /// Directory names below `www/<slug>/releases`, newest first.
    pub releases: Vec<String>,
    #[serde(default)]
    pub active: Option<String>,
}

/// Result of `SiteIntegrity` and `IntegrityAccept`.
///
/// `available: false` is not an error: a fresh site has no release, a site
/// deployed before this feature has no manifest, and a release above the limits
/// (20 000 files / 512 MiB) is not hashed at all. `reason` carries the sentence
/// the page shows in each of those cases.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub slug: String,
    /// Active release directory name; empty when there is none.
    pub release: String,
    /// False when there was nothing to compare.
    pub available: bool,
    pub reason: Option<String>,
    /// Files the manifest covers.
    pub manifest_files: u64,
    pub manifest_bytes: u64,
    /// Unix timestamp of the manifest.
    pub manifest_created: Option<i64>,
    /// Files the manifest does not know, up to 200 entries.
    pub added: Vec<String>,
    /// Files whose content differs, up to 200 entries.
    pub modified: Vec<String>,
    /// Files the manifest knows that are gone, up to 200 entries.
    pub missing: Vec<String>,
    /// Complete counts, also when a list was cut.
    pub added_count: u64,
    pub modified_count: u64,
    pub missing_count: u64,
    /// At least one list was cut at 200 entries.
    pub truncated: bool,
}

/// Snapshot of the daemon's view of the system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnoseReport {
    pub version: String,
    pub profile: String,
    pub root: String,
    pub nginx_bin: String,
    pub nginx_version: String,
    pub reload_style: String,
    pub socket: String,
    /// ACME directory URL, or `None` when Let's Encrypt is not configured.
    #[serde(default)]
    pub acme: Option<String>,
    pub paths: Vec<PathCheck>,
    pub warnings: Vec<String>,
    /// Slugs of currently enabled vhosts.
    #[serde(default)]
    pub sites: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathCheck {
    pub path: String,
    pub exists: bool,
    pub writable: bool,
}

/// One cron job, as shown on the site's cron page.
///
/// Only the three fields the page needs: the user and the redirect are added
/// by the daemon when it renders the file, never typed by a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronJobReport {
    pub name: String,
    /// Normalised five-field expression, e.g. `0 3 * * *`.
    pub schedule: String,
    /// Shell command, run in the site's `current` directory.
    pub command: String,
}

/// One job in [`SystemCronReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemCronJobReport {
    pub name: String,
    pub schedule: String,
    /// `shell`, `dump` or `backup`.
    pub kind: String,
    /// Shell: the command. Dump: the site slug. Backup: empty.
    pub target: String,
    /// The shell line the job runs (after the `kind` was applied), for the
    /// table — the page never builds it itself.
    pub command: String,
}

/// One recorded run, parsed from the `kodimans-exit=…` line a job appends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronRunReport {
    pub name: String,
    /// Exit code the command reported; `0` is success.
    pub code: i32,
    /// UTC timestamp (`2026-12-01T03:00:00Z`); empty for older log lines.
    pub at: String,
    /// Start stamp of the same run, when the wrapper recorded one.
    #[serde(default)]
    pub started: Option<String>,
    /// Seconds the run took, when start and end are both known.
    #[serde(default)]
    pub duration_secs: Option<i64>,
}

/// What the daemon knows about one job beyond the file: its newest run, how
/// often it failed in a row and whether it is running right now.
///
/// A list parallel to [`CronListReport::jobs`], not a field of
/// [`CronJobReport`]: the job list is the file, this is the observation, and a
/// page may show one without the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronJobStateReport {
    pub name: String,
    /// Newest finished run, if the log has one.
    #[serde(default)]
    pub last: Option<CronRunReport>,
    /// Runs in a row that ended with a non-zero code, counting from the newest.
    pub failures: u32,
    /// How many seconds the current run has been going; `None` means "not
    /// running". The daemon computes the age, the page only prints it.
    #[serde(default)]
    pub running_for_secs: Option<i64>,
    /// Age of the newest finished run in seconds; `None` when there is none or
    /// its stamp is unreadable.
    #[serde(default)]
    pub last_age_secs: Option<i64>,
    /// Stamp of the start whose end never came and whose lock is free: the
    /// process died mid-run.
    #[serde(default)]
    pub aborted: bool,
}

/// Result of `Request::SystemCronList` and of every system-cron mutation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemCronReport {
    /// Absolute path of the file (`/etc/cron.d/kodimans-system`).
    pub path: String,
    /// Absolute path of the run log.
    pub log: String,
    /// Jobs in file order.
    pub jobs: Vec<SystemCronJobReport>,
    /// The last runs, oldest first.
    pub runs: Vec<CronRunReport>,
}

/// Result of `Request::CronList`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronListReport {
    pub slug: String,
    /// Absolute path of the crontab file (`/etc/cron.d/kodimans-<slug>`).
    pub path: String,
    /// Absolute path of the log the jobs' output goes to.
    pub log: String,
    /// Account the jobs run as (`www-data`).
    pub user: String,
    /// Jobs in file order.
    pub jobs: Vec<CronJobReport>,
    /// The same jobs as the log and the locks see them, in the same order.
    /// Empty when the daemon could not read the log — the page then shows the
    /// jobs without a verdict instead of an error.
    #[serde(default)]
    pub states: Vec<CronJobStateReport>,
}

/// One rule the panel manages, as shown in the firewall table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleReport {
    /// `allow`, `deny` or `limit`.
    pub action: String,
    /// `None` is "every port" — a rule that blocks or allows one source
    /// everywhere (`ufw deny from 203.0.113.7`). Only possible with a source;
    /// the daemon refuses a portless rule without one.
    #[serde(default)]
    pub port: Option<u16>,
    /// `tcp`, `udp` or `any`.
    pub proto: String,
    /// `None` is "Anywhere"; otherwise an address or CIDR block.
    #[serde(default)]
    pub from: Option<String>,
    /// The host also has the IPv6 counterpart of this rule.
    pub ipv6: bool,
}

/// A rule the panel shows but does not manage (profile, port list, forward).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallUnmanagedReport {
    /// The `To` column, verbatim.
    pub target: String,
    /// The `Action` column, verbatim.
    pub action: String,
    /// The `From` column, verbatim.
    pub from: String,
}

/// Result of `Request::FirewallStatus` and of every firewall mutation.
///
/// `available: false` means `ufw` is not installed; all other fields are then
/// empty and `enabled` is false. `ssh_port` is the guard the daemon applies:
/// the page shows it, so the operator knows which port stays open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallReport {
    pub available: bool,
    pub enabled: bool,
    /// `deny`, `allow` or `reject`; empty while the firewall is inactive.
    pub default_incoming: String,
    pub default_outgoing: String,
    pub ssh_port: u16,
    pub rules: Vec<FirewallRuleReport>,
    pub unmanaged: Vec<FirewallUnmanagedReport>,
    /// Whether the server answers ping requests from outside.
    ///
    /// `true` is ufw's own default and needs no managed block; `false` is
    /// written into `/etc/ufw/before.rules`.
    #[serde(default = "yes")]
    pub icmp_echo_request: bool,
    /// `true` when `/etc/ufw/before.rules` exists — without it neither the
    /// ping switch nor a forwarding rule can be written.
    #[serde(default)]
    pub before_rules: bool,
    /// Port forwardings the panel manages (DNAT).
    #[serde(default)]
    pub forwards: Vec<FirewallForwardReport>,
}

/// One forwarding rule: one public port, one address in the internal network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallForwardReport {
    /// `tcp` or `udp`.
    pub proto: String,
    /// Port on the public side.
    pub port: u16,
    /// IPv4 address the traffic is rewritten to.
    pub to: String,
    /// Port on that address.
    pub to_port: u16,
    /// The source address is rewritten too (`MASQUERADE`).
    pub masquerade: bool,
    /// Incoming interface, or `None` for "any".
    #[serde(default)]
    pub iface: Option<String>,
}

/// `true` for a missing field: an older client that never heard of the ping
/// switch gets ufw's default instead of a locked-down host.
fn yes() -> bool {
    true
}

/// Result of `Request::PostgresStatus`.
///
/// Three states, not two: `available` is about the client (`psql`), `reachable`
/// about the server. A host without `psql` and a host whose cluster is down
/// need different advice, and both are a **state**, not an error — the page
/// keeps working while MariaDB stays the engine the panel manages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresReport {
    /// `psql` exists on this host.
    pub available: bool,
    /// The server answered a query.
    pub reachable: bool,
    /// `16.4` from `SELECT version()`, or `None` while unreachable.
    #[serde(default)]
    pub version: Option<String>,
    /// Databases on the cluster, sorted by name; empty while unreachable.
    #[serde(default)]
    pub databases: Vec<PostgresDatabaseReport>,
    /// Why the client is unavailable or the server did not answer.
    #[serde(default)]
    pub note: Option<String>,
}

/// One database on the PostgreSQL cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresDatabaseReport {
    pub name: String,
    pub owner: String,
    pub bytes: u64,
}

/// Result of `Request::PostgresCreate`, `Request::PostgresCreateForSite` and
/// `Request::PostgresRotate`.
///
/// The password is part of the answer exactly once: the page writes it into
/// `pg_databases` and shows it there, like the MariaDB credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresAccessReport {
    /// Full database name (`site_<stem>`).
    pub database: String,
    /// The role that owns it (`s_<stem>`).
    pub role: String,
    pub password: String,
}

/// One table of a panel-owned PostgreSQL database.
///
/// `rows` is the estimate from the last `ANALYZE` (`reltuples`), not a count:
/// `count(*)` on every table would block the page that is opened to find out
/// why something is slow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresTableReport {
    pub name: String,
    pub rows: u64,
    pub bytes: u64,
}

/// Result of `Request::PostgresTables`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresTablesReport {
    pub database: String,
    pub tables: Vec<PostgresTableReport>,
}

/// One connection of the PostgreSQL cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresProcessReport {
    /// Process id, as `pg_terminate_backend` needs it.
    pub pid: u32,
    pub user: String,
    pub database: String,
    pub state: String,
    /// Empty for a local connection over the Unix socket.
    pub client: String,
    /// Seconds the current statement has been running.
    pub seconds: u64,
    pub query: String,
}

/// Result of `Request::PostgresActivity`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresActivityReport {
    pub processes: Vec<PostgresProcessReport>,
}

/// Result of `Request::PostgresDump`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresDumpReport {
    pub database: String,
    /// The script `pg_dump` wrote (`--no-owner --no-acl`, so it fits a fresh
    /// database where the roles of that day may not exist any more).
    pub script: String,
}

/// Result of `Request::PostgresRestore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresRestoreReport {
    /// Database name (`site_<stem>`).
    pub database: String,
    /// File name of the safety copy in the daemon's dump directory, so the
    /// operator can put the previous state back if the dump was the wrong one.
    pub backup: String,
    /// Size of the imported script in bytes.
    pub bytes: u64,
}

/// Result of `Request::JailStatus` and of every fail2ban mutation.
///
/// `available: false` means `fail2ban-client` is missing or the server does not
/// answer; `note` then says which of the two. Jails that fail2ban merely has in
/// its configuration (`running: false`) are listed too, so a jail can be
/// switched on again from the page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JailReport {
    pub available: bool,
    /// Why the client is unavailable, or why one jail could not be read.
    #[serde(default)]
    pub note: Option<String>,
    /// Sorted by name.
    pub jails: Vec<JailStatusReport>,
}

/// One jail inside [`JailReport`].
///
/// `on` is what the switch on the page reflects; the counters come from
/// `fail2ban-client status <jail>` and are `0` for a jail that is not running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JailStatusReport {
    pub name: String,
    /// Listed in the live status: fail2ban counts for this jail right now.
    pub on: bool,
    /// Defined in `jail.conf`, `jail.local` or `jail.d/*.conf` with
    /// `enabled = true`. A running jail may be missing here (started by hand).
    pub configured: bool,
    pub currently_failed: u64,
    pub total_failed: u64,
    pub currently_banned: u64,
    pub total_banned: u64,
    /// `Banned IP list`, capped by the daemon.
    pub banned_ips: Vec<String>,
    /// More addresses are banned than the list shows.
    pub banned_truncated: bool,
    /// Why this jail could not be read; `None` for a clean read.
    #[serde(default)]
    pub note: Option<String>,
}

/// Result of `Request::NotifyStatus`.
///
/// `enabled: false` means neither `notify_mail` nor `notify_webhook` is set;
/// the dashboard then explains how to switch it on. `open` is what the daemon
/// has already announced: a topic stays listed until the condition clears or
/// the next scan fails to deliver it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyReport {
    pub enabled: bool,
    /// Mail recipient, if configured.
    pub mail: Option<String>,
    /// How the mail channel sends: `sendmail -t` or `msmtp -a <account>`.
    ///
    /// The account name is not a secret (the password lives in `msmtprc`), and
    /// which program leaves the host is part of what the operator configured.
    #[serde(default)]
    pub mail_via: Option<String>,
    /// Webhook host with the path replaced by `…`; the path is often a token.
    pub webhook: Option<String>,
    /// Telegram target as `bot<id>:… chat <id>`; `None` when not configured.
    #[serde(default)]
    pub telegram: Option<String>,
    /// `info`, `warning` or `critical`: the lowest level that is sent.
    pub min_level: String,
    /// Open topics, most severe first.
    pub open: Vec<NotifyTopicReport>,
    /// Last delivery error, cleared by a scan without failures.
    pub error: Option<String>,
}

/// One announced topic in [`NotifyReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyTopicReport {
    /// `info`, `warning` or `critical`.
    pub level: String,
    /// Stable identity (`backup-stale`, `cert:<slug>`, `disk`).
    pub topic: String,
    pub text: String,
}

/// Result of `Request::SiteChown`.
///
/// `failures` lists at most five paths the daemon could not change; an empty
/// list means the whole tree now belongs to `owner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipReport {
    pub slug: String,
    /// Account the files belong to (`www-data`).
    pub owner: String,
    /// Files, directories and symlinks visited.
    pub entries: u64,
    pub failures: Vec<String>,
}

/// Result of `Request::DatabaseStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseStatusReport {
    /// `true` when the `mysql` client is installed.
    pub available: bool,
    /// Client binary the daemon calls, for `panelctl doctor`.
    pub client: String,
}

/// One table of a site database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseTableReport {
    pub name: String,
    /// Estimated for InnoDB (`TABLE_ROWS`); the page says so.
    pub rows: i64,
    pub data_bytes: u64,
    pub index_bytes: u64,
}

/// Result of `Request::DatabaseTables`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseTablesReport {
    /// Database name (`site_<slug>`).
    pub database: String,
    pub tables: Vec<DatabaseTableReport>,
}

/// Result of `Request::DatabaseQuery` — one read-only statement.
///
/// `columns` is the header the client printed, so an empty result still shows
/// which columns were asked for. `rows` carries the cells as the client wrote
/// them (`NULL` for a SQL NULL); the page escapes them like every other foreign
/// string. `truncated` is set when the daemon cut the result at the row or byte
/// limit — the page then says so instead of quietly showing a partial table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseQueryReport {
    /// Site slug the statement ran for.
    pub site: String,
    /// Database name (`site_<slug>`).
    pub database: String,
    /// The statement as the daemon accepted it (normalised, no trailing `;`).
    pub sql: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub truncated: bool,
    /// Wall-clock milliseconds the client took.
    pub milliseconds: u64,
}

/// One connection of the database server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseProcessReport {
    pub id: u64,
    pub user: String,
    pub host: String,
    pub db: Option<String>,
    pub command: String,
    /// Seconds in this state.
    pub time: u64,
    pub state: Option<String>,
    /// The statement the connection is running, if any.
    pub info: Option<String>,
    /// `true` when `db` is a database the panel created, i.e. the one case in
    /// which the page may offer to end the connection.
    ///
    /// The daemon decides this, not the page: a list filter in the web layer
    /// would be a second opinion about what a panel database is, and the two
    /// could disagree after a change of the naming scheme.
    pub panel_database: bool,
}

/// Result of `Request::DatabaseKill`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseKilledReport {
    /// Connection id MariaDB gave the session.
    pub id: u64,
    /// Database the connection was attached to (`site_<slug>`).
    pub database: String,
    /// Seconds the connection had been open — the audit line says how long a
    /// query had been running when somebody ended it.
    pub seconds: u64,
}

/// One statement from the slow-query log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlowQueryReport {
    /// `# Time:` header as MariaDB wrote it (UTC, microseconds).
    pub at: Option<String>,
    pub user: Option<String>,
    pub host: Option<String>,
    /// `Query_time` in hundredths of a second: `123` is 1,23 s.
    pub query_time_hundredths: u32,
    pub lock_time_hundredths: u32,
    pub rows_sent: u64,
    pub rows_examined: u64,
    /// First line of the statement, capped by the daemon.
    pub statement: String,
}

/// Result of `Request::DatabaseSlow` and `Request::DatabaseSlowSave`.
///
/// The paths are part of the answer, not just the values: when the log does not
/// work, the reason usually *is* one of these files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseSlowReport {
    /// `false` when MariaDB cannot pick the panel's drop-in up (no
    /// `!includedir` in `my.cnf`) or `my.cnf` is unreadable; `reason` says
    /// which, in German.
    pub available: bool,
    pub reason: Option<String>,
    /// `<mysql_etc>/my.cnf`.
    pub my_cnf: String,
    /// `<mysql_etc>/conf.d` — where the drop-in belongs.
    pub conf_dir: String,
    /// The drop-in the panel owns.
    pub config: String,
    /// `slow_query_log_file`.
    pub log_file: String,
    /// Value of `slow_query_log` in the drop-in.
    pub enabled: bool,
    /// `long_query_time` in hundredths of a second.
    pub long_query_time_hundredths: u16,
    /// `false` when the log file does not exist (yet): nobody was slow so far,
    /// or the server has not been reloaded since the log was switched on.
    pub log_present: bool,
    /// Newest entry last, at most `MAX_ENTRIES`.
    pub entries: Vec<SlowQueryReport>,
}

/// Result of `Request::DatabaseProcesses`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseProcessesReport {
    pub processes: Vec<DatabaseProcessReport>,
}

/// Result of `Request::DatabaseDump`.
///
/// `script` is the `mysqldump` output as UTF-8; the daemon refuses anything
/// above 16 MiB with a message instead of a truncated file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseDumpReport {
    pub database: String,
    pub script: String,
}

/// Result of `Request::DatabaseRestore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseRestoreReport {
    /// Database name (`site_<slug>`).
    pub database: String,
    /// File name of the safety copy in the daemon's dump directory, so the
    /// operator can say "that restore was wrong, put the backup back".
    pub backup: String,
    /// Size of the imported script in bytes.
    pub bytes: u64,
}

/// Result of `Request::DatabaseGrants` and `Request::DatabaseGrantSave`.
///
/// `granted` and `available` carry the panel's own spellings (`select`,
/// `lock_tables`), never MariaDB's: the page ticks boxes by key, and a page
/// built after a save must show what the daemon actually set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseGrantsReport {
    /// Database name (`site_<slug>`).
    pub database: String,
    /// Account (`s_<slug>`).
    pub account: String,
    /// Privileges the account has on `database`, in the panel's order.
    pub granted: Vec<String>,
    /// Every privilege the panel can hand out, in display order.
    pub available: Vec<String>,
}

/// Result of `DatabaseCreate` and `DatabaseRotate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseAccessReport {
    pub site: String,
    /// Database name (`site_<slug>`).
    pub name: String,
    /// Account (`s_<slug>`).
    pub user: String,
    /// Generated password. Shown to the operator and stored by the UI; the
    /// daemon keeps no copy.
    pub password: String,
}
/// One site directory found by [`Request::SiteScan`].
///
/// Every field is derived from what `paneld` wrote when the site was applied:
/// the vhost in `sites-available`, the release directories and the certificate
/// directory. The web layer turns a hit into an inventory row, so the values
/// are shaped like the columns of `sites` (`kind`, `tls`, `upstream`, `php`).
///
/// Two limits are deliberate: `preset` cannot be recovered (a vhost does not
/// remember which rewrite preset produced it, so the import says `none`), and
/// `name` is the slug — both are editable in the site form afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedSite {
    pub slug: String,
    /// `server_name` entries of the first server block, primary first.
    /// Empty when the vhost is missing or unreadable.
    pub domains: Vec<String>,
    /// `static` or `reverse_proxy` (a `proxy_pass` in the vhost decides).
    pub kind: String,
    /// `proxy_pass` target for a reverse proxy; `None` otherwise.
    pub upstream: Option<String>,
    /// `acme`, `self_signed` or `plain` — `self_signed` only when the
    /// certificate on disk says so, `acme` as the fallback for a TLS vhost
    /// (both panel issuers share the same file pair).
    pub tls: String,
    /// PHP version from the FPM socket in the vhost.
    pub php: Option<String>,
    /// Number of release directories.
    pub releases: u32,
    /// Name of the release `current` points at; `None` if the link is broken.
    pub active: Option<String>,
}

/// Severity of one hardening check.
///
/// The order of the variants is the order of the page: a report is sorted
/// `Critical`, `Warn`, `Ok`, never the other way round. `Ok` is a verdict as
/// well — a check that could not run is `Warn`, not `Ok`, so a silent failure
/// never looks like a clean host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    Critical,
    Warn,
    Ok,
}

impl SecurityLevel {
    /// Lower-case code the web layer uses for the CSS class and the tests.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Warn => "warn",
            Self::Ok => "ok",
        }
    }

    /// German label for the page.
    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "kritisch",
            Self::Warn => "Warnung",
            Self::Ok => "in Ordnung",
        }
    }
}

/// One account as the web layer reports it to the audit.
///
/// `two_factor` is true only for a *confirmed* TOTP secret (`totp_confirmed_at`
/// set): a half-finished setup does not protect the account, so it must not
/// count as protected here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAdmin {
    pub username: String,
    pub two_factor: bool,
}

/// One verdict of the hardening check.
///
/// `id` is stable (`ssh-password-auth`), so tests and documentation can point
/// at a single check; `title` is the German heading, `finding` the observation
/// and `action` the concrete next step. A check never writes: the page is a
/// list of things to decide about, not a repair button.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityCheck {
    pub id: String,
    pub level: SecurityLevel,
    pub title: String,
    /// What was measured, including the value that failed.
    pub finding: String,
    /// What to do about it; a `critical` check always names a step.
    pub action: String,
}

impl SecurityCheck {
    pub fn new(
        id: impl Into<String>,
        level: SecurityLevel,
        title: impl Into<String>,
        finding: impl Into<String>,
        action: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            level,
            title: title.into(),
            finding: finding.into(),
            action: action.into(),
        }
    }
}

/// Result of [`Request::SecurityAudit`].
///
/// Sorted `critical` first, then `warn`, then `ok`; inside one level by `id`,
/// so two runs over an unchanged host produce the same page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityReport {
    pub checks: Vec<SecurityCheck>,
}

impl SecurityReport {
    /// Count the checks of one level — the number the dashboard card shows.
    pub fn count(&self, level: SecurityLevel) -> usize {
        self.checks
            .iter()
            .filter(|check| check.level == level)
            .count()
    }

    /// Worst level of the report; `None` for an empty report.
    pub fn worst(&self) -> Option<SecurityLevel> {
        self.checks.iter().map(|check| check.level).min()
    }

    /// Sort `critical` first, then by id; the page and the card rely on it.
    pub fn sort(&mut self) {
        self.checks
            .sort_by(|a, b| a.level.cmp(&b.level).then_with(|| a.id.cmp(&b.id)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_core::{RewritePreset, SiteKind, TlsState, Upstream};

    fn demo_spec() -> SiteSpec {
        SiteSpec::new(
            "Demo",
            "example.com",
            vec!["www.example.com".to_string()],
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
            },
            RewritePreset::None,
        )
        .unwrap()
        .with_tls(TlsState::SelfSigned)
    }

    #[test]
    fn ping_uses_adjacent_tags() {
        let json = serde_json::to_value(Request::Ping).unwrap();
        assert_eq!(json, serde_json::json!({ "method": "ping" }));

        let json = serde_json::to_value(Response::Pong {
            version: "0.1.0".into(),
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "status": "pong", "data": { "version": "0.1.0" } })
        );
    }

    #[test]
    fn cron_requests_roundtrip_through_json() {
        let list = Request::CronList {
            slug: "demo".into(),
        };
        let json = serde_json::to_value(&list).unwrap();
        assert_eq!(json["method"], "cron_list");
        assert_eq!(json["params"]["slug"], "demo");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), list);

        let save = Request::CronSave {
            slug: "demo".into(),
            name: "nightly".into(),
            schedule: "0 3 * * *".into(),
            command: "php artisan schedule:run".into(),
        };
        let json = serde_json::to_value(&save).unwrap();
        assert_eq!(json["method"], "cron_save");
        assert_eq!(json["params"]["schedule"], "0 3 * * *");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), save);

        let remove = Request::CronRemove {
            slug: "demo".into(),
            name: "nightly".into(),
        };
        let json = serde_json::to_value(&remove).unwrap();
        assert_eq!(json["method"], "cron_remove");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), remove);
    }

    #[test]
    fn cron_responses_roundtrip_through_json() {
        let jobs = Response::CronJobs(CronListReport {
            slug: "demo".into(),
            path: "/etc/cron.d/kodimans-demo".into(),
            log: "/var/log/kodimans/demo.cron.log".into(),
            user: "www-data".into(),
            jobs: vec![CronJobReport {
                name: "nightly".into(),
                schedule: "0 3 * * *".into(),
                command: "php artisan schedule:run".into(),
            }],
            states: vec![CronJobStateReport {
                name: "nightly".into(),
                last: Some(CronRunReport {
                    name: "nightly".into(),
                    code: 1,
                    at: "2026-12-01T03:00:00Z".into(),
                    started: Some("2026-12-01T02:59:48Z".into()),
                    duration_secs: Some(12),
                }),
                failures: 2,
                running_for_secs: None,
                last_age_secs: Some(3_600),
                aborted: false,
            }],
        });
        let json = serde_json::to_value(&jobs).unwrap();
        assert_eq!(json["status"], "cron_jobs");
        assert_eq!(json["data"]["jobs"][0]["name"], "nightly");
        assert_eq!(json["data"]["states"][0]["failures"], 2);
        assert_eq!(json["data"]["states"][0]["last"]["duration_secs"], 12);
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), jobs);

        let saved = Response::CronSaved {
            slug: "demo".into(),
            name: "nightly".into(),
        };
        let json = serde_json::to_value(&saved).unwrap();
        assert_eq!(json["status"], "cron_saved");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), saved);

        let removed = Response::CronRemoved {
            slug: "demo".into(),
            name: "nightly".into(),
        };
        let json = serde_json::to_value(&removed).unwrap();
        assert_eq!(json["status"], "cron_removed");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), removed);
    }

    #[test]
    fn a_site_without_jobs_roundtrips_as_an_empty_list() {
        let report = Response::CronJobs(CronListReport {
            slug: "frisch".into(),
            path: "/etc/cron.d/kodimans-frisch".into(),
            log: "/var/log/kodimans/frisch.cron.log".into(),
            user: "www-data".into(),
            jobs: Vec::new(),
            states: Vec::new(),
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["data"]["jobs"], serde_json::json!([]));
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), report);
    }

    fn firewall_report() -> FirewallReport {
        FirewallReport {
            available: true,
            enabled: true,
            default_incoming: "deny".into(),
            default_outgoing: "allow".into(),
            ssh_port: 22,
            rules: vec![FirewallRuleReport {
                action: "allow".into(),
                port: Some(22),
                proto: "tcp".into(),
                from: None,
                ipv6: true,
            }],
            unmanaged: vec![FirewallUnmanagedReport {
                target: "Apache Full".into(),
                action: "ALLOW IN".into(),
                from: "Anywhere".into(),
            }],
            icmp_echo_request: false,
            before_rules: true,
            forwards: vec![FirewallForwardReport {
                proto: "tcp".into(),
                port: 8080,
                to: "10.0.0.5".into(),
                to_port: 80,
                masquerade: true,
                iface: Some("eth0".into()),
            }],
        }
    }

    #[test]
    fn firewall_requests_roundtrip_through_json() {
        let json = serde_json::to_value(Request::FirewallStatus).unwrap();
        assert_eq!(json, serde_json::json!({ "method": "firewall_status" }));

        let add = Request::FirewallAdd {
            action: "limit".into(),
            port: Some(3306),
            proto: "tcp".into(),
            from: Some("203.0.113.0/24".into()),
        };
        let json = serde_json::to_value(&add).unwrap();
        assert_eq!(json["method"], "firewall_add");
        assert_eq!(json["params"]["port"], 3306);
        assert_eq!(json["params"]["from"], "203.0.113.0/24");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), add);

        // `from` is optional on the wire: an open rule omits it.
        let open: Request = serde_json::from_value(serde_json::json!({
            "method": "firewall_add",
            "params": { "action": "allow", "port": 443, "proto": "tcp" }
        }))
        .unwrap();
        assert_eq!(
            open,
            Request::FirewallAdd {
                action: "allow".into(),
                port: Some(443),
                proto: "tcp".into(),
                from: None,
            }
        );

        // A rule without a port blocks one source everywhere; the field is
        // simply absent, so an older client keeps working unchanged.
        let blocked: Request = serde_json::from_value(serde_json::json!({
            "method": "firewall_add",
            "params": { "action": "deny", "proto": "any", "from": "203.0.113.7" }
        }))
        .unwrap();
        assert_eq!(
            blocked,
            Request::FirewallAdd {
                action: "deny".into(),
                port: None,
                proto: "any".into(),
                from: Some("203.0.113.7".into()),
            }
        );

        let remove = Request::FirewallRemove {
            action: "allow".into(),
            port: Some(22),
            proto: "tcp".into(),
            from: None,
        };
        let json = serde_json::to_value(&remove).unwrap();
        assert_eq!(json["method"], "firewall_remove");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), remove);

        let toggle = Request::FirewallToggle { enabled: false };
        let json = serde_json::to_value(&toggle).unwrap();
        assert_eq!(json["method"], "firewall_toggle");
        assert_eq!(json["params"]["enabled"], false);
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), toggle);
    }

    #[test]
    fn database_requests_round_trip_by_site_only() {
        for (request, method) in [
            (Request::DatabaseStatus, "database_status"),
            (
                Request::DatabaseCreate {
                    site: "demo".into(),
                },
                "database_create",
            ),
            (
                Request::DatabaseRotate {
                    site: "demo".into(),
                },
                "database_rotate",
            ),
            (
                Request::DatabaseDrop {
                    site: "demo".into(),
                },
                "database_drop",
            ),
            (
                Request::DatabaseGrants {
                    site: "demo".into(),
                },
                "database_grants",
            ),
            (
                Request::DatabaseGrantSave {
                    site: "demo".into(),
                    privileges: vec!["select".into(), "lock_tables".into()],
                },
                "database_grant_save",
            ),
            (Request::DatabaseKill { id: 4711 }, "database_kill"),
            (Request::DatabaseSlow, "database_slow"),
            (
                Request::DatabaseSlowSave {
                    enabled: true,
                    long_query_time_hundredths: 50,
                },
                "database_slow_save",
            ),
        ] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(json["method"], method);
            assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
        }

        let report = DatabaseAccessReport {
            site: "demo".into(),
            name: "site_demo".into(),
            user: "s_demo".into(),
            password: "geheim".into(),
        };
        let json = serde_json::to_value(Response::DatabaseCreated(report.clone())).unwrap();
        assert_eq!(json["status"], "database_created");
        assert_eq!(
            serde_json::from_value::<Response>(json).unwrap(),
            Response::DatabaseCreated(report)
        );

        let grants = DatabaseGrantsReport {
            database: "site_demo".into(),
            account: "s_demo".into(),
            granted: vec!["select".into(), "lock_tables".into()],
            available: vec!["select".into()],
        };
        let json = serde_json::to_value(Response::DatabaseGrants(grants.clone())).unwrap();
        assert_eq!(json["status"], "database_grants");
        assert_eq!(
            serde_json::from_value::<Response>(json).unwrap(),
            Response::DatabaseGrants(grants)
        );

        let killed = DatabaseKilledReport {
            id: 4711,
            database: "site_demo".into(),
            seconds: 132,
        };
        let json = serde_json::to_value(Response::DatabaseKilled(killed.clone())).unwrap();
        assert_eq!(json["status"], "database_killed");
        assert_eq!(
            serde_json::from_value::<Response>(json).unwrap(),
            Response::DatabaseKilled(killed)
        );
    }

    #[test]
    fn config_write_carries_the_rendered_body_and_answers_with_its_size() {
        let body = "profile = \"production\"\nlisten = \"127.0.0.1:8443\"\n".to_string();
        let request = Request::ConfigWrite { body: body.clone() };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "config_write");
        assert_eq!(json["params"]["body"], body);
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // The body is the whole file, so the method has to keep its newlines
        // and comments intact — the daemon writes it byte for byte.
        let written = Response::ConfigWritten { bytes: 48 };
        let json = serde_json::to_value(&written).unwrap();
        assert_eq!(
            serde_json::from_value::<Response>(json).unwrap(),
            Response::ConfigWritten { bytes: 48 }
        );
    }

    #[test]
    fn notification_requests_round_trip_and_carry_no_arguments() {
        for (request, method) in [
            (Request::NotifyStatus, "notify_status"),
            (Request::NotifyTest, "notify_test"),
            (Request::NotifyReload, "notify_reload"),
        ] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(json["method"], method);
            assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
        }
        let report = NotifyReport {
            enabled: true,
            mail: Some("admin@example.com".into()),
            mail_via: Some("/usr/bin/msmtp -a kodimans".into()),
            webhook: Some("https://hooks.example.com/…".into()),
            telegram: Some("bot123456:… chat -100".into()),
            min_level: "warning".into(),
            open: vec![NotifyTopicReport {
                level: "critical".into(),
                topic: "disk".into(),
                text: "Nur 2 GiB frei.".into(),
            }],
            error: None,
        };
        let json = serde_json::to_value(Response::Notify(report.clone())).unwrap();
        assert_eq!(json["status"], "notify");
        assert_eq!(json["data"]["open"][0]["topic"], "disk");
        assert_eq!(
            serde_json::from_value::<Response>(json).unwrap(),
            Response::Notify(report)
        );

        let tested = Response::NotifyTested {
            delivered: 1,
            failures: vec!["webhook: curl: (7) refused".into()],
        };
        let json = serde_json::to_value(&tested).unwrap();
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), tested);
    }

    #[test]
    fn the_firewall_report_roundtrips_through_json() {
        let report = Response::Firewall(firewall_report());
        let json = serde_json::to_value(&report).unwrap();

        assert_eq!(json["status"], "firewall");
        assert_eq!(json["data"]["ssh_port"], 22);
        assert_eq!(json["data"]["rules"][0]["port"], 22);
        assert_eq!(json["data"]["rules"][0]["from"], serde_json::Value::Null);
        assert_eq!(json["data"]["unmanaged"][0]["target"], "Apache Full");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), report);
    }

    #[test]
    fn a_host_without_ufw_reports_an_empty_firewall() {
        let report = Response::Firewall(FirewallReport {
            available: false,
            enabled: false,
            default_incoming: String::new(),
            default_outgoing: String::new(),
            ssh_port: 22,
            rules: Vec::new(),
            unmanaged: Vec::new(),
            icmp_echo_request: true,
            before_rules: false,
            forwards: Vec::new(),
        });
        let json = serde_json::to_value(&report).unwrap();

        assert_eq!(json["data"]["available"], false);
        assert_eq!(json["data"]["rules"], serde_json::json!([]));
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), report);
    }

    #[test]
    fn site_apply_carries_the_spec() {
        let req = Request::SiteApply { spec: demo_spec() };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["method"], "site_apply");
        assert_eq!(json["params"]["spec"]["slug"], "demo");
        assert_eq!(json["params"]["spec"]["primary_domain"], "example.com");
        assert_eq!(json["params"]["spec"]["tls"], "self_signed");

        let back: Request = serde_json::from_value(json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn site_apply_rejects_invalid_spec_on_decode() {
        let json = serde_json::json!({
            "method": "site_apply",
            "params": {
                "spec": {
                    "slug": "demo",
                    "primary_domain": "../etc/passwd",
                    "aliases": [],
                    "kind": { "type": "static" }
                }
            }
        });
        assert!(serde_json::from_value::<Request>(json).is_err());
    }

    #[test]
    fn unknown_methods_are_rejected() {
        let json = serde_json::json!({ "method": "exec_shell", "params": { "cmd": "rm -rf /" } });
        assert!(serde_json::from_value::<Request>(json).is_err());
    }

    #[test]
    fn deploy_upload_roundtrips() {
        let begin = Request::DeployBegin {
            slug: "demo".into(),
        };
        assert_eq!(
            serde_json::to_value(&begin).unwrap(),
            serde_json::json!({ "method": "deploy_begin", "params": { "slug": "demo" } })
        );

        let chunk = Request::DeployChunk {
            upload: "abc123".into(),
            data: crate::encode_upload_chunk(b"PK\x03\x04"),
        };
        let json = serde_json::to_value(&chunk).unwrap();
        assert_eq!(json["method"], "deploy_chunk");
        assert_eq!(
            serde_json::from_value::<Request>(json).unwrap(),
            chunk,
            "binary bytes survive the base64 hop"
        );

        let report = Response::Deployed(DeployReport {
            slug: "demo".into(),
            release: "0000000001-000000000".into(),
            files: 3,
            bytes: 42,
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "deployed");
        assert_eq!(json["data"]["release"], "0000000001-000000000");
    }

    #[test]
    fn deploy_requests_need_their_arguments() {
        let json = serde_json::json!({ "method": "deploy_commit", "params": {} });
        assert!(serde_json::from_value::<Request>(json).is_err());
    }

    #[test]
    fn git_pull_roundtrips_with_its_commit() {
        let request = Request::GitPull {
            slug: "demo".into(),
            url: "https://example.com/owner/repo.git".into(),
            branch: "release/2024-01".into(),
            token: Some("ghp_secret".into()),
            token_user: Some("oauth2".into()),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "git_pull");
        assert_eq!(json["params"]["branch"], "release/2024-01");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // The credentials are optional: a public repository pulls without them,
        // and an older client that does not know the fields still works.
        let public = serde_json::json!({
            "method": "git_pull",
            "params": { "slug": "demo", "url": "https://example.com/r.git", "branch": "main" }
        });
        let parsed: Request = serde_json::from_value(public).unwrap();
        assert_eq!(
            parsed,
            Request::GitPull {
                slug: "demo".into(),
                url: "https://example.com/r.git".into(),
                branch: "main".into(),
                token: None,
                token_user: None,
            }
        );

        // Every argument is mandatory: no pull without a repository.
        for params in [
            serde_json::json!({ "slug": "demo" }),
            serde_json::json!({ "slug": "demo", "url": "https://example.com/r.git" }),
            serde_json::json!({ "url": "https://example.com/r.git", "branch": "main" }),
        ] {
            let json = serde_json::json!({ "method": "git_pull", "params": params });
            assert!(serde_json::from_value::<Request>(json).is_err());
        }

        let report = Response::GitDeployed(GitReport {
            slug: "demo".into(),
            release: "0000000001-000000000".into(),
            files: 7,
            bytes: 1024,
            commit: "0123456789abcdef0123456789abcdef01234567".into(),
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "git_deployed");
        assert_eq!(json["data"]["files"], 7);
        assert_eq!(
            json["data"]["commit"],
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), report);
    }

    #[test]
    fn release_activate_and_remove_round_trip() {
        let request = Request::ReleaseActivate {
            slug: "demo".into(),
            release: "0000000001-000000000".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "release_activate");
        assert_eq!(json["params"]["release"], "0000000001-000000000");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let request = Request::ReleaseRemove {
            slug: "demo".into(),
            release: "0000000000-000000001".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "release_remove");
        assert_eq!(json["params"]["slug"], "demo");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // Both arguments are mandatory in either direction.
        let missing =
            serde_json::json!({ "method": "release_activate", "params": { "slug": "demo" } });
        assert!(serde_json::from_value::<Request>(missing).is_err());
        let missing =
            serde_json::json!({ "method": "release_remove", "params": { "slug": "demo" } });
        assert!(serde_json::from_value::<Request>(missing).is_err());
    }

    #[test]
    fn release_list_round_trips() {
        let request = Request::ReleaseList {
            slug: "demo".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "release_list");
        assert_eq!(json["params"]["slug"], "demo");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // The slug is mandatory: without it a listing could only be guessed.
        let missing = serde_json::json!({ "method": "release_list", "params": {} });
        assert!(serde_json::from_value::<Request>(missing).is_err());

        let report = Response::Releases(ReleaseListReport {
            slug: "demo".into(),
            releases: vec!["0000000002-000000000".into(), "0000000001-000000000".into()],
            active: Some("0000000002-000000000".into()),
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "releases");
        assert_eq!(json["data"]["releases"][0], "0000000002-000000000");
        assert_eq!(json["data"]["active"], "0000000002-000000000");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), report);

        // A site whose `current` link does not resolve yet reports no active
        // release instead of failing the whole listing.
        let json = serde_json::json!({
            "status": "releases",
            "data": { "slug": "demo", "releases": [] }
        });
        assert_eq!(
            serde_json::from_value::<Response>(json).unwrap(),
            Response::Releases(ReleaseListReport {
                slug: "demo".into(),
                releases: Vec::new(),
                active: None,
            })
        );
    }

    #[test]
    fn site_logs_round_trips() {
        let request = Request::SiteLogs {
            slug: "demo".into(),
            which: LogKind::Error,
            lines: 50,
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "site_logs");
        assert_eq!(json["params"]["which"], "error");
        assert_eq!(json["params"]["lines"], 50);
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // The daemon builds a path from `which`, so an unknown value must not
        // silently become the access log.
        let unknown = serde_json::json!({
            "method": "site_logs",
            "params": { "slug": "demo", "which": "auth", "lines": 10 }
        });
        assert!(serde_json::from_value::<Request>(unknown).is_err());

        let report = Response::Logs(SiteLogsReport {
            slug: "demo".into(),
            which: LogKind::Access,
            path: "/var/log/nginx/demo.access.log".into(),
            lines: vec!["1.2.3.4 - - \"GET / HTTP/1.1\" 200".into()],
            bytes: 4096,
            truncated: true,
            missing: false,
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "logs");
        assert_eq!(json["data"]["which"], "access");
        assert_eq!(json["data"]["truncated"], true);
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), report);
    }

    #[test]
    fn log_kind_maps_both_directions() {
        assert_eq!(LogKind::parse("access"), Some(LogKind::Access));
        assert_eq!(LogKind::parse("error"), Some(LogKind::Error));
        assert_eq!(LogKind::parse("ACCESS"), None);
        assert_eq!(LogKind::Access.as_str(), "access");
        assert_eq!(LogKind::Error.as_str(), "error");
        assert_eq!(LogKind::Access.other(), LogKind::Error);
        assert_eq!(LogKind::Error.other(), LogKind::Access);
    }

    #[test]
    fn upload_limits_leave_room_for_the_frame() {
        let base64_len = crate::encode_upload_chunk(&vec![0u8; UPLOAD_CHUNK_BYTES]).len();
        assert!(base64_len + 128 < MAX_FRAME_LEN);
        // A larger protocol limit would only ever be cut off by the proxy
        // (`client_max_body_size 64m`).
        const {
            assert!(MAX_UPLOAD_BYTES <= 64 * 1024 * 1024);
        }
    }

    #[test]
    fn a_console_report_stays_inside_one_frame() {
        // The daemon keeps at most 128 KiB of `mysql` output and 200 rows; a
        // control byte in a cell grows sixfold in JSON. Even that worst case —
        // 200 rows whose cells together fill the byte budget — has to fit into
        // one frame, otherwise a large `SELECT` would be lost in the framing
        // instead of shown on the page.
        let cell = "\u{1}".repeat(320);
        let report = DatabaseQueryReport {
            site: "demo".into(),
            database: "site_demo".into(),
            sql: "SELECT * FROM wp_posts".into(),
            columns: vec!["a".into(), "b".into()],
            rows: (0..200).map(|_| vec![cell.clone(), cell.clone()]).collect(),
            truncated: true,
            milliseconds: 12,
        };
        let json = serde_json::to_string(&Response::DatabaseQuery(report)).unwrap();
        assert!(json.len() < MAX_FRAME_LEN, "frame is {} bytes", json.len());
    }

    #[test]
    fn certificate_status_roundtrips_and_keeps_its_state() {
        let request = Request::CertificateStatus {
            slug: "demo".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "method": "certificate_status", "params": { "slug": "demo" } })
        );

        let list = serde_json::to_value(Request::CertificateList).unwrap();
        assert_eq!(list, serde_json::json!({ "method": "certificate_list" }));
        assert_eq!(
            serde_json::from_value::<Request>(list).unwrap(),
            Request::CertificateList
        );

        let report = CertificateReport {
            slug: "demo".into(),
            dir: "/var/lib/paneld/certs/demo".into(),
            fullchain: "/var/lib/paneld/certs/demo/fullchain.pem".into(),
            state: CertState::Expiring,
            not_before: Some(1_795_971_130),
            not_after: Some(1_803_000_000),
            days_left: Some(12),
            names: vec!["example.com".into(), "www.example.com".into()],
            subject: Some("CN=example.com".into()),
            issuer: Some("CN=R3,O=Let's Encrypt,C=US".into()),
            self_signed: false,
            managed: true,
            error: None,
            dns01: false,
            pending_dns: Vec::new(),
        };
        let response = Response::Certificates(CertificateListReport {
            certs: vec![report.clone()],
            ..CertificateListReport::default()
        });
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "certificates");
        assert_eq!(json["data"]["certs"][0]["state"], "expiring");
        assert_eq!(json["data"]["certs"][0]["days_left"], 12);
        assert_eq!(json["data"]["certs"][0]["managed"], true);
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);

        let single = serde_json::to_value(Response::Certificate(report)).unwrap();
        assert_eq!(single["status"], "certificate");
        assert_eq!(single["data"]["state"], "expiring");
    }

    #[test]
    fn certificate_import_roundtrips_with_both_pem_fields() {
        let request = Request::CertificateImport {
            slug: "demo".into(),
            fullchain: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
            privkey: "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "certificate_import");
        assert_eq!(json["params"]["slug"], "demo");
        assert!(json["params"]["fullchain"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----"));
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // Both halves are mandatory: a frame with only one of them must not
        // decode, because the daemon cannot verify half a pair.
        let partial = serde_json::json!({
            "method": "certificate_import",
            "params": { "slug": "demo", "fullchain": "x" }
        });
        assert!(serde_json::from_value::<Request>(partial).is_err());
    }

    /// The dns-01 pair: one call hands out the records, a second finishes the
    /// order, and the status carries the open records so a reload keeps them.
    #[test]
    fn dns_01_orders_start_and_finish_over_the_socket() {
        let start = Request::AcmeDnsStart {
            slug: "shop".into(),
            domains: vec!["*.example.com".into(), "example.com".into()],
        };
        let json = serde_json::to_value(&start).unwrap();
        assert_eq!(json["method"], "acme_dns_start");
        assert_eq!(json["params"]["domains"][0], "*.example.com");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), start);

        let finish = Request::AcmeDnsFinish {
            slug: "shop".into(),
        };
        let json = serde_json::to_value(&finish).unwrap();
        assert_eq!(json["method"], "acme_dns_finish");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), finish);

        let response = Response::AcmeDnsChallenge {
            slug: "shop".into(),
            records: vec![DnsTxtRecord {
                name: "_acme-challenge.example.com".into(),
                value: "9Xr1-abc_DEF".into(),
            }],
        };
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "acme_dns_challenge");
        assert_eq!(
            json["data"]["records"][0]["name"],
            "_acme-challenge.example.com"
        );
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
    }

    #[test]
    fn a_report_without_the_dns_fields_still_decodes() {
        // Older daemons and older frames: both new fields are additive.
        let json = serde_json::json!({
            "status": "certificate",
            "data": {
                "slug": "demo",
                "dir": "/var/lib/paneld/certs/demo",
                "fullchain": "/var/lib/paneld/certs/demo/fullchain.pem",
                "state": "valid",
                "not_before": null,
                "not_after": null,
                "days_left": null,
                "names": [],
                "subject": null,
                "issuer": null,
                "self_signed": false,
                "managed": true,
                "error": null
            }
        });
        let Response::Certificate(report) = serde_json::from_value::<Response>(json).unwrap()
        else {
            panic!("expected a certificate report");
        };
        assert!(!report.dns01);
        assert!(report.pending_dns.is_empty());
    }

    /// The button has no fields — the address comes from `panel.toml`, and the
    /// answer has to carry enough to tell "updated" from "nothing to update".
    #[test]
    fn the_acme_account_update_carries_no_arguments_and_answers_with_the_contacts() {
        let request = Request::AcmeAccountUpdate;
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "acme_account_update");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let updated = Response::AcmeAccountUpdated {
            registered: true,
            contacts: vec!["mailto:ops@example.com".into()],
            directory: "https://acme-v02.api.letsencrypt.org/directory".into(),
        };
        let json = serde_json::to_value(&updated).unwrap();
        assert_eq!(json["status"], "acme_account_updated");
        assert_eq!(json["data"]["contacts"][0], "mailto:ops@example.com");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), updated);

        // A fresh install has no account: that is a state, not an error, and an
        // empty contact list must survive the trip.
        let fresh = Response::AcmeAccountUpdated {
            registered: false,
            contacts: Vec::new(),
            directory: "https://acme-staging-v02.api.letsencrypt.org/directory".into(),
        };
        let json = serde_json::to_value(&fresh).unwrap();
        assert_eq!(json["data"]["registered"], false);
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), fresh);
    }

    /// The daemon builds a path from the slug, so a request without one (or
    /// with an unknown state in a response) must not decode.
    #[test]
    fn certificate_requests_need_their_arguments() {
        let json = serde_json::json!({ "method": "certificate_status", "params": {} });
        assert!(serde_json::from_value::<Request>(json).is_err());

        let json = serde_json::json!({
            "status": "certificate",
            "data": { "slug": "demo", "state": "renewing" }
        });
        assert!(serde_json::from_value::<Response>(json).is_err());
    }

    #[test]
    fn backup_list_and_run_round_trip() {
        assert_eq!(
            serde_json::to_value(Request::BackupList).unwrap(),
            serde_json::json!({ "method": "backup_list" })
        );
        assert_eq!(
            serde_json::to_value(Request::BackupRun).unwrap(),
            serde_json::json!({ "method": "backup_run" })
        );
        for request in [Request::BackupList, Request::BackupRun] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
        }

        let report = BackupListReport {
            dir: "/var/backups/kodimans-panel".into(),
            keep_days: 14,
            missing: false,
            entries: vec![
                BackupEntry {
                    file: "panel-2026-11-29.db".into(),
                    kind: BackupKind::Database,
                    date: Some("2026-11-29".into()),
                    bytes: 40_960,
                    modified: 1_796_000_000,
                },
                BackupEntry {
                    file: "notiz.txt".into(),
                    kind: BackupKind::Other,
                    date: None,
                    bytes: 12,
                    modified: 1_795_000_000,
                },
            ],
        };
        let response = Response::Backups(report);
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "backups");
        assert_eq!(json["data"]["keep_days"], 14);
        assert_eq!(json["data"]["entries"][0]["kind"], "database");
        assert_eq!(json["data"]["entries"][0]["date"], "2026-11-29");
        assert_eq!(json["data"]["entries"][1]["kind"], "other");
        assert_eq!(json["data"]["entries"][1]["date"], serde_json::Value::Null);
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);

        let started = Response::BackupStarted {
            unit: "panel-backup.service".into(),
        };
        let json = serde_json::to_value(&started).unwrap();
        assert_eq!(json["status"], "backup_started");
        assert_eq!(json["data"]["unit"], "panel-backup.service");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), started);
    }

    /// Deleting is a struct variant like `SiteRestore`: the name is mandatory in
    /// both directions, so no client can ask for "delete everything".
    #[test]
    fn backup_remove_round_trips_with_its_file_name() {
        let request = Request::BackupRemove {
            file: "www-2026-11-29.tgz".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "backup_remove");
        assert_eq!(json["params"]["file"], "www-2026-11-29.tgz");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let missing = serde_json::json!({ "method": "backup_remove", "params": {} });
        assert!(serde_json::from_value::<Request>(missing).is_err());

        let removed = Response::BackupRemoved {
            file: "www-2026-11-29.tgz".into(),
        };
        let json = serde_json::to_value(&removed).unwrap();
        assert_eq!(json["status"], "backup_removed");
        assert_eq!(json["data"]["file"], "www-2026-11-29.tgz");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), removed);
    }

    /// The probe is two requests: reading the report and starting a run. Both
    /// carry no arguments, so a client cannot ask for a different directory.
    #[test]
    fn backup_probe_requests_and_report_round_trip() {
        for (request, method) in [
            (Request::BackupProbe, "backup_probe"),
            (Request::BackupProbeRun, "backup_probe_run"),
        ] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(json, serde_json::json!({ "method": method }));
            assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
        }

        let started = Response::BackupProbeStarted;
        let json = serde_json::to_value(&started).unwrap();
        assert_eq!(json["status"], "backup_probe_started");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), started);

        let report = BackupProbeReport {
            at: Some(1_796_000_000),
            ok: false,
            duration_secs: 7,
            dir: "/var/backups/kodimans-panel".into(),
            running: true,
            stale_secs: 8 * 86_400,
            parts: vec![
                BackupProbePart {
                    kind: BackupKind::Database,
                    file: Some("panel-2026-12-05.db".into()),
                    status: BackupProbeStatus::Ok,
                    detail: "Kopf und Größe stimmen".into(),
                },
                BackupProbePart {
                    kind: BackupKind::NginxSites,
                    file: None,
                    status: BackupProbeStatus::Missing,
                    detail: "keine Sicherung".into(),
                },
            ],
            sites: 2,
            releases: 1,
            files: 7,
            bytes: 4096,
            skipped: 1,
            problems: vec!["nginx-Sites fehlt".into()],
        };
        let response = Response::BackupProbe(report);
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "backup_probe");
        assert_eq!(json["data"]["parts"][0]["status"], "ok");
        assert_eq!(json["data"]["parts"][1]["status"], "missing");
        assert_eq!(json["data"]["parts"][1]["file"], serde_json::Value::Null);
        assert_eq!(json["data"]["running"], true);
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
    }

    /// An unknown verdict must not decode into the nearest variant.
    #[test]
    fn an_unknown_probe_status_is_rejected() {
        let json = serde_json::json!({
            "status": "backup_probe",
            "data": {
                "at": null,
                "ok": false,
                "duration_secs": 0,
                "dir": "/var/backups/kodimans-panel",
                "parts": [{ "kind": "database", "file": null, "status": "skipped", "detail": "" }],
                "sites": 0,
                "releases": 0,
                "files": 0,
                "bytes": 0,
                "skipped": 0,
                "problems": []
            }
        });
        assert!(serde_json::from_value::<Response>(json).is_err());
    }

    /// A client shows the kind, so an unknown one must not decode silently.
    #[test]
    fn an_unknown_backup_kind_is_rejected() {
        let json = serde_json::json!({
            "status": "backups",
            "data": {
                "dir": "/var/backups/kodimans-panel",
                "keep_days": 14,
                "missing": false,
                "entries": [
                    { "file": "x.zip", "kind": "zip", "date": null, "bytes": 1, "modified": 0 }
                ]
            }
        });
        assert!(serde_json::from_value::<Response>(json).is_err());
    }

    #[test]
    fn error_responses_are_structured() {
        let resp = Response::Error(RpcError::from_validation(
            &ValidationError::DomainDuplicate("example.com".into()),
        ));
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["status"], "error");
        assert_eq!(json["data"]["code"], "validation");
        assert!(json["data"]["message"]
            .as_str()
            .unwrap()
            .contains("example.com"));
    }

    #[test]
    fn project_requests_and_reports_roundtrip() {
        let project = AppProject::new(
            panel_core::Runtime::Node,
            "20",
            "node server.js",
            3000,
            vec![panel_core::EnvVar::new("NODE_ENV", "production")],
        );

        let apply = Request::ProjectApply {
            slug: "demo".into(),
            project: project.clone(),
        };
        let json = serde_json::to_value(&apply).unwrap();
        assert_eq!(json["method"], "project_apply");
        assert_eq!(json["params"]["project"]["runtime"], "node");
        assert_eq!(json["params"]["project"]["port"], 3000);
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), apply);

        let action = Request::ProjectAction {
            slug: "demo".into(),
            action: ServiceAction::Restart,
        };
        let json = serde_json::to_value(&action).unwrap();
        assert_eq!(json["params"]["action"], "restart");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), action);

        let report = ProjectReport {
            slug: "demo".into(),
            unit: "kodimans-demo.service".into(),
            unit_path: "/etc/systemd/system/kodimans-demo.service".into(),
            exists: true,
            active_state: "active".into(),
            sub_state: "running".into(),
            main_pid: Some(4711),
            restarts: Some(1),
            since: Some("Mon 2026-01-12 10:00:00 UTC".into()),
            reachable: true,
            port: Some(3000),
        };
        let response = Response::Project(report.clone());
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "project");
        assert_eq!(json["data"]["unit"], "kodimans-demo.service");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
        assert!(report.running());

        let logs = Response::ProjectLogs {
            lines: vec!["line".into()],
        };
        let json = serde_json::to_value(&logs).unwrap();
        assert_eq!(json["status"], "project_logs");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), logs);
    }

    #[test]
    fn wordpress_reports_roundtrip() {
        let request = Request::WordPressStatus {
            slug: "demo".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "word_press_status");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let report = WordPressReport {
            slug: "demo".into(),
            root: "/var/www/demo/releases/0001".into(),
            installed: true,
            version: Some("6.4.3".into()),
            config_present: true,
            plugins: vec!["akismet".into()],
            plugins_total: 1,
            themes: vec!["twentytwentyfour".into()],
            themes_total: 1,
            wp_cli: true,
            core_update: Some("6.5".into()),
            updates: vec![WordPressUpdateReport {
                kind: "plugin".into(),
                name: "akismet".into(),
                version: "5.3".into(),
            }],
            checksums_ok: Some(true),
            notes: Vec::new(),
        };
        let response = Response::WordPress(report.clone());
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "word_press");
        assert_eq!(json["data"]["version"], "6.4.3");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
        assert_eq!(report.update_count(), 2);
    }

    #[test]
    fn sftp_reports_roundtrip() {
        let request = Request::SftpAdd {
            slug: "demo".into(),
            name: "anna".into(),
            key: "ssh-ed25519 AAAA".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "sftp_add");
        assert_eq!(json["params"]["name"], "anna");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let remove = Request::SftpKeyRemove {
            slug: "demo".into(),
            name: "anna".into(),
            index: 2,
        };
        let json = serde_json::to_value(&remove).unwrap();
        assert_eq!(json["method"], "sftp_key_remove");
        assert_eq!(json["params"]["index"], 2);

        let report = SftpReport {
            slug: "demo".into(),
            available: true,
            note: None,
            chroot: "/var/www/demo/sftp".into(),
            config: "/etc/ssh/sshd_config.d/kodimans-sftp-demo.conf".into(),
            accounts: vec![SftpAccountReport {
                name: "anna".into(),
                user: "kd_demo_anna".into(),
                home: "/var/www/demo/sftp/anna".into(),
                keys: vec!["ssh-ed25519 — laptop".into()],
            }],
        };
        let response = Response::Sftp(report.clone());
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "sftp");
        assert_eq!(json["data"]["accounts"][0]["user"], "kd_demo_anna");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
    }

    #[test]
    fn remote_backup_reports_roundtrip() {
        let request = Request::RemoteBackupDownload {
            file: "panel-2026-12-01.db".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "remote_backup_download");
        assert_eq!(json["params"]["file"], "panel-2026-12-01.db");

        let report = RemoteBackupReport {
            configured: true,
            available: true,
            target: Some("s3:bucket/kodimans".into()),
            keep: 7,
            note: None,
            files: vec![RemoteBackupFileReport {
                name: "panel-2026-12-01.db".into(),
                bytes: 4096,
                modified: Some("2026-12-01T03:00:00Z".into()),
            }],
            missing: vec!["www-2026-11-30.tgz".into()],
            uploaded: Some("panel-2026-12-01.db.age".into()),
            downloaded: Some("panel-2026-12-01.db".into()),
            downloaded_encrypted: false,
            encrypted: Some(
                "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".into(),
            ),
        };
        let response = Response::RemoteBackup(report.clone());
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "remote_backup");
        assert_eq!(json["data"]["target"], "s3:bucket/kodimans");
        assert_eq!(json["data"]["uploaded"], "panel-2026-12-01.db.age");
        assert_eq!(json["data"]["encrypted"], report.encrypted.clone().unwrap());
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
        assert_eq!(Request::RemoteBackupStatus, Request::RemoteBackupStatus);
    }

    #[test]
    fn file_mutations_roundtrip() {
        for request in [
            Request::SiteFileMkdir {
                slug: "demo".into(),
                path: "notizen".into(),
            },
            Request::SiteFileWrite {
                slug: "demo".into(),
                path: "notizen/hallo.txt".into(),
                text: "servus\nzweite Zeile".into(),
            },
            Request::SiteFileRename {
                slug: "demo".into(),
                from: "a.txt".into(),
                to: "b.txt".into(),
            },
            Request::SiteFileTrash {
                slug: "demo".into(),
                path: "b.txt".into(),
            },
            Request::SiteFileTrashList {
                slug: "demo".into(),
            },
            Request::SiteFileRestore {
                slug: "demo".into(),
                id: "2026-12-06/1796500000".into(),
            },
        ] {
            let json = serde_json::to_string(&request).unwrap();
            let back: Request = serde_json::from_str(&json).unwrap();
            assert_eq!(back, request, "{json}");
        }

        let response = Response::FileChanged {
            path: "notizen/hallo.txt".into(),
        };
        let json = serde_json::to_string(&response).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(back, response, "{json}");
    }

    #[test]
    fn system_requests_and_reports_roundtrip() {
        for request in [
            Request::ProcessList {
                limit: MAX_PROCESSES,
            },
            Request::ProcessKill {
                pid: 4242,
                force: true,
            },
            Request::DiskList,
            Request::NetProbe {
                target: "example.com".into(),
                port: Some(443),
            },
            Request::NetProbe {
                target: "example.com".into(),
                port: None,
            },
        ] {
            let json = serde_json::to_string(&request).unwrap();
            let back: Request = serde_json::from_str(&json).unwrap();
            assert_eq!(back, request, "{json}");
        }

        let processes = ProcessReport {
            available: true,
            note: None,
            total: 2,
            memory_total: Some(1024),
            processes: vec![ProcessEntry {
                pid: 1,
                owner: "root".into(),
                state: "S".into(),
                cpu_ms: 1500,
                rss_bytes: 4096,
                command: "/sbin/init".into(),
                protected: true,
                nofile: Some(1024),
                nproc: Some(31_234),
                oom_score: Some(0),
            }],
        };
        let disks = DiskReport {
            available: true,
            note: None,
            disks: vec![DiskEntry {
                device: "/dev/sda1".into(),
                mount: "/".into(),
                fs: "ext4".into(),
                total: 100,
                available: 40,
            }],
        };
        assert_eq!(disks.disks[0].used(), 60);
        assert_eq!(disks.disks[0].used_percent(), 60);
        // An unknown size must not divide by zero.
        let empty = DiskEntry::default();
        assert_eq!(empty.used_percent(), 0);

        let net = NetReport {
            target: "example.com:443".into(),
            kind: "port".into(),
            ok: false,
            lines: vec!["Connection refused".into()],
            elapsed_ms: 3,
        };

        for response in [
            Response::Processes(processes),
            Response::Disks(disks),
            Response::Net(net),
        ] {
            let json = serde_json::to_string(&response).unwrap();
            let back: Response = serde_json::from_str(&json).unwrap();
            assert_eq!(back, response, "{json}");
        }
    }

    #[test]
    fn docker_reports_roundtrip() {
        let request = Request::DockerAction {
            id: "a1b2c3d4e5f6".into(),
            action: ServiceAction::Stop,
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "docker_action");
        assert_eq!(json["params"]["action"], "stop");

        let report = DockerReport {
            available: true,
            note: Some("Docker-Daemon 27.3.1".into()),
            allowed_prefixes: vec!["shop-".into()],
            templates: vec![DockerTemplateReport {
                name: "nginx".into(),
                image: "nginx".into(),
                tag: Some("alpine".into()),
                ports: vec!["127.0.0.1:8080:80".into()],
                volumes: vec!["/usr/share/nginx/html".into()],
                env: vec!["TZ=Europe/Berlin".into()],
                ..DockerTemplateReport::default()
            }],
            // One shipped app: the roundtrip has to carry the origin and the
            // two texts the card renders.
            catalog: vec![DockerTemplateReport {
                name: "redis".into(),
                image: "redis".into(),
                tag: Some("alpine".into()),
                ports: vec!["127.0.0.1:6379:6379".into()],
                volumes: vec!["/data".into()],
                env: Vec::new(),
                source: TemplateSource::Catalog,
                title: "Redis".into(),
                summary: "Cache und Warteschlange.".into(),
            }],
            containers: vec![DockerContainerReport {
                id: "a1b2c3d4e5f6".into(),
                name: "shop-web-1".into(),
                image: "nginx:1.27".into(),
                state: "running".into(),
                status: "Up 3 hours".into(),
                ports: "0.0.0.0:8080->80/tcp".into(),
                actionable: true,
                cpu: Some("0.15%".into()),
                mem: Some("120.5MiB / 1.944GiB".into()),
            }],
            images: Vec::new(),
            stacks: Vec::new(),
            compose_available: false,
            compose_note: None,
            pull: None,
            volumes: vec![DockerVolumeReport {
                name: "shop_html".into(),
                driver: "local".into(),
                mountpoint: "/var/lib/docker/volumes/shop_html/_data".into(),
            }],
            networks: vec![DockerNetworkReport {
                name: "shop_default".into(),
                driver: "bridge".into(),
                scope: "local".into(),
            }],
            // `percent: None` is part of the fixture on purpose: docker ≤ 24
            // prints no share for `Build Cache`, and the wire format has to
            // carry that absence instead of a zero.
            disk: vec![
                DockerDiskReport {
                    kind: "Images".into(),
                    total: 5,
                    active: 2,
                    size: "1.2GB".into(),
                    reclaimable: "800MB".into(),
                    percent: Some(66),
                },
                DockerDiskReport {
                    kind: "Build Cache".into(),
                    total: 10,
                    active: 0,
                    size: "0B".into(),
                    reclaimable: "0B".into(),
                    percent: None,
                },
            ],
            inventory_note: None,
        };
        let response = Response::Docker(report.clone());
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "docker");
        assert_eq!(json["data"]["containers"][0]["name"], "shop-web-1");
        assert_eq!(json["data"]["containers"][0]["actionable"], true);
        assert_eq!(json["data"]["containers"][0]["cpu"], "0.15%");
        assert_eq!(json["data"]["volumes"][0]["name"], "shop_html");
        assert_eq!(json["data"]["networks"][0]["driver"], "bridge");
        assert_eq!(json["data"]["disk"][0]["size"], "1.2GB");
        assert_eq!(json["data"]["disk"][0]["percent"], 66);
        assert!(
            json["data"]["disk"][1]["percent"].is_null(),
            "ein fehlender Anteil bleibt null und wird nicht zu 0"
        );
        assert_eq!(json["data"]["templates"][0]["name"], "nginx");
        assert_eq!(json["data"]["templates"][0]["image"], "nginx");
        assert_eq!(json["data"]["templates"][0]["tag"], "alpine");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
        assert!(report.containers[0].running());

        // The create form's three values survive the roundtrip untouched.
        let request = Request::DockerCreate {
            template: "nginx".into(),
            name: "shop-web-2".into(),
            tag: String::new(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "docker_create");
        assert_eq!(json["params"]["template"], "nginx");
        assert_eq!(json["params"]["name"], "shop-web-2");
        assert_eq!(
            serde_json::from_value::<Request>(json).unwrap(),
            request,
            "a DockerCreate must survive the roundtrip"
        );
    }

    /// Images and stacks: the requests go out as `snake_case` methods, the
    /// report carries the generated file and the job cards back.
    #[test]
    fn image_and_stack_reports_roundtrip() {
        let request = Request::DockerImagePull {
            reference: "nginx:alpine".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "docker_image_pull");
        assert_eq!(json["params"]["reference"], "nginx:alpine");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let request = Request::DockerImageRemove {
            reference: "nginx:alpine".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "docker_image_remove");

        let request = Request::DockerStackAction {
            name: "shop".into(),
            action: StackVerb::Up,
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "docker_stack_action");
        assert_eq!(json["params"]["action"], "up");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        // The three verbs the page may post, and nothing else.
        assert_eq!(StackVerb::parse("up"), Some(StackVerb::Up));
        assert_eq!(StackVerb::parse("down"), Some(StackVerb::Down));
        assert_eq!(StackVerb::parse("restart"), Some(StackVerb::Restart));
        assert_eq!(StackVerb::parse("reload"), None);
        assert_eq!(StackVerb::parse("rm"), None);
        assert_eq!(StackVerb::Down.as_str(), "down");
        assert_eq!(StackVerb::Up.label(), "Starten");

        let report = DockerReport {
            available: true,
            note: None,
            allowed_prefixes: vec!["shop-".into()],
            templates: Vec::new(),
            containers: Vec::new(),
            images: vec![DockerImageReport {
                id: "aa11bb22cc33".into(),
                repository: "nginx".into(),
                tag: "alpine".into(),
                size: "142MB".into(),
                created: "2 weeks ago".into(),
            }],
            stacks: vec![DockerStackReport {
                name: "shop".into(),
                services: 2,
                file: "/srv/panel/compose/shop/docker-compose.yml".into(),
                written: true,
                yaml: "services:\n  web:\n    image: \"nginx:alpine\"\n".into(),
                containers: 2,
                running: 1,
                job: Some(DockerJobReport {
                    unit: "kodimans-compose-shop".into(),
                    label: "shop".into(),
                    active_state: "active".into(),
                    log: vec!["Container shop-web-1  Started".into()],
                }),
            }],
            compose_available: true,
            compose_note: Some("Docker Compose 2.29.7".into()),
            pull: Some(DockerJobReport {
                unit: "kodimans-docker-pull-nginx-alpine".into(),
                label: "nginx:alpine".into(),
                active_state: "inactive".into(),
                log: Vec::new(),
            }),
            ..DockerReport::default()
        };
        let response = Response::Docker(report.clone());
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "docker");
        assert_eq!(json["data"]["images"][0]["tag"], "alpine");
        assert_eq!(json["data"]["stacks"][0]["name"], "shop");
        assert_eq!(
            json["data"]["stacks"][0]["job"]["unit"],
            "kodimans-compose-shop"
        );
        assert_eq!(json["data"]["pull"]["label"], "nginx:alpine");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);

        assert_eq!(
            report.images[0].reference().as_deref(),
            Some("nginx:alpine")
        );
        assert!(!report.images[0].dangling());
        let stack = &report.stacks[0];
        assert_eq!(
            stack.job.as_ref().map(DockerJobReport::running),
            Some(true),
            "an active unit is still going"
        );
        assert_eq!(
            report.pull.as_ref().map(DockerJobReport::empty),
            Some(true),
            "inactive without output is the state after a run"
        );
    }

    /// The update requests and the report survive the wire unchanged; the
    /// daemon and the page read the same closed target ids.
    #[test]
    fn an_update_report_keeps_its_versions_and_jobs() {
        let report = UpdateReport {
            available: true,
            note: None,
            packages: vec![UpdatePackageReport {
                id: "panel".into(),
                label: "Panel".into(),
                package: "kodimans-panel".into(),
                installed: Some("0.2.2".into()),
                candidate: Some("0.2.3".into()),
                service: None,
            }],
            jobs: vec![UpdateJobReport {
                id: "panel".into(),
                unit: "kodimans-update-panel".into(),
                active_state: "active".into(),
                log: vec!["Reading package lists...".into()],
            }],
        };

        let response = Response::Update(report.clone());
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "update");
        assert_eq!(json["data"]["packages"][0]["installed"], "0.2.2");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
        assert!(report.package("panel").unwrap().upgradable());
        assert_eq!(
            report.package("panel").unwrap().status_text(),
            "Update verfügbar"
        );
        assert!(report.busy());

        let request = Request::UpdateStart {
            target: "docker".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "update_start");
        assert_eq!(json["params"]["target"], "docker");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let status = Request::UpdateStatus;
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["method"], "update_status");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), status);

        // `apt-get update` carries no parameter at all: nothing about it comes
        // from a client.
        let refresh = Request::UpdateRefresh;
        let json = serde_json::to_value(&refresh).unwrap();
        assert_eq!(json["method"], "update_refresh");
        assert!(json.get("params").is_none(), "{json}");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), refresh);
    }

    #[test]
    fn security_audit_carries_the_admins_and_sorts_worst_first() {
        let request = Request::SecurityAudit {
            admins: vec![SecurityAdmin {
                username: "root".into(),
                two_factor: false,
            }],
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "security_audit");
        assert_eq!(json["params"]["admins"][0]["username"], "root");
        assert_eq!(
            serde_json::from_value::<Request>(json).unwrap(),
            request,
            "the account list survives the round trip"
        );

        // `#[serde(default)]`: the field is optional inside `params`, so a
        // client that has nothing to report sends `{}` and the audit runs
        // without account facts.
        let bare = serde_json::json!({ "method": "security_audit", "params": {} });
        assert_eq!(
            serde_json::from_value::<Request>(bare).unwrap(),
            Request::SecurityAudit { admins: Vec::new() }
        );

        let mut report = SecurityReport {
            checks: vec![
                SecurityCheck::new("zeta", SecurityLevel::Ok, "Z", "-", "-"),
                SecurityCheck::new("beta", SecurityLevel::Warn, "B", "-", "-"),
                SecurityCheck::new("alpha", SecurityLevel::Critical, "A", "-", "-"),
            ],
        };
        assert_eq!(report.worst(), Some(SecurityLevel::Critical));
        report.sort();
        let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["alpha", "beta", "zeta"]);
        assert_eq!(report.count(SecurityLevel::Warn), 1);

        let response = Response::Security(report.clone());
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "security");
        assert_eq!(json["data"]["checks"][0]["level"], "critical");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
    }

    #[test]
    fn a_domain_check_travels_with_its_traffic_light() {
        let request = Request::DomainCheck {
            domains: vec!["example.com".into(), "*.example.com".into()],
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "domain_check");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let response = Response::DomainCheck(DomainCheckReport {
            caa_identity: "letsencrypt.org".into(),
            available: true,
            note: None,
            domains: vec![DomainStatusReport {
                domain: "example.com".into(),
                light: "blocked".into(),
                reason: Some("CAA verbietet `letsencrypt.org` (`issue` nennt: pki.goog)".into()),
                a: vec!["203.0.113.7".into()],
                aaaa: Vec::new(),
                caa: vec!["0 issue \"pki.goog\"".into()],
                caa_zone: Some("example.com".into()),
                mx: vec!["10 mail.example.com".into()],
                notes: vec!["Kein CAA-Record".into()],
            }],
        });
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["status"], "domain_check");
        assert_eq!(json["data"]["domains"][0]["light"], "blocked");
        assert_eq!(serde_json::from_value::<Response>(json).unwrap(), response);
    }

    /// The site-bound create carries a slug, not a name: the daemon derives
    /// both identifiers itself, so a request cannot name a database the site
    /// does not own.
    #[test]
    fn postgres_create_for_a_site_needs_the_slug() {
        let request = Request::PostgresCreateForSite {
            site: "demo".into(),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "postgres_create_for_site");
        assert_eq!(json["params"]["site"], "demo");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);

        let json = serde_json::json!({ "method": "postgres_create_for_site", "params": {} });
        assert!(serde_json::from_value::<Request>(json).is_err());
    }
}
