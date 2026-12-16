//! `paneld` — the privileged half of the panel.
//!
//! It owns the Unix socket, re-validates every request and is the only process
//! that touches nginx, certificates and `/var/www`. It never listens on the
//! network; the only outbound connections are HTTPS requests to the configured
//! ACME directory (Let's Encrypt), and only when a certificate is due.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use panel_core::{Domain, SiteSpec, Slug, TlsState};
use panel_ipc::{
    DiagnoseReport, DnsTxtRecord, NotifyReport, NotifyTopicReport, OwnershipReport, PathCheck,
    Request, Response, RpcError, SecurityCheck, Server, SiteAppliedReport, SystemStatsReport,
};
use panel_system::{
    acme, AcmeIssuer, CertIssuer, Config, Deployer, Layout, NginxInstaller, Notice, Notifier,
    NotifyLevel, OpenSslCertIssuer, PhpInstaller, ProfileKind, ReleaseManager, Renewal,
    SystemError, Updater, WordPress,
};

mod alerts;
mod apps;
mod backoff;
mod backups;
mod certificates;
mod cron;
mod database;
mod deploy;
mod docker;
mod dockerd;
mod domain;
mod fail2ban;
mod files;
mod fileupload;
mod firewall;
mod hostlogs;
mod integrity;
mod logs;
mod monitor;
mod net;
mod php;
mod postgres;
mod project;
mod protect;
mod registry;
mod remote;
mod scan;
mod security;
mod services;
mod sftp;
mod slowlog;
mod ssh;
mod stathistory;
mod system;
mod update;
mod uptime;
mod wordpress;

#[derive(Debug, Parser)]
#[command(
    name = "paneld",
    version,
    about = "Privileged daemon of Kodimans Server Panel"
)]
struct Cli {
    /// Path to panel.toml (defaults to $PANEL_CONFIG, ./panel.toml or profile defaults)
    #[arg(long, short, env = "PANEL_CONFIG")]
    config: Option<PathBuf>,

    /// Print the effective configuration as JSON and exit
    #[arg(long)]
    print_config: bool,
}

struct DaemonState {
    /// `pub(crate)` for [`alerts`], which scans the same configuration.
    pub(crate) config: Config,
    pub(crate) layout: Layout,
    installer: NginxInstaller,
    /// Writes one PHP-FPM pool per site and reloads the matching FPM.
    pub(crate) php: PhpInstaller,
    /// Writes, starts and removes the systemd unit of a project site.
    projects: panel_system::ProjectInstaller,
    /// Reads a site's WordPress installation (wp-cli only when configured).
    wordpress: WordPress,
    /// Creates and removes SFTP accounts (system user + chroot + sshd block).
    sftp: panel_system::Sftp,
    /// Remote copies of the backup directory (`rclone`, opt-in).
    remote: panel_system::Remote,
    /// Containers of the host (`docker ps`, actions behind an allowlist).
    docker: panel_system::Docker,
    releases: ReleaseManager,
    /// Unpacks uploaded archives into new releases.
    deployer: Deployer,
    /// Archives that are still being received (`DeployBegin` .. `DeployCommit`).
    uploads: deploy::Uploads,
    /// Binary file uploads that are still being received
    /// (`SiteFileUploadBegin` .. `SiteFileUploadCommit`).
    file_uploads: fileupload::FileUploads,
    certs: OpenSslCertIssuer,
    /// `None` while no ACME contact address is configured.
    ///
    /// Behind a lock because `/settings` may write one at runtime: after the
    /// write the daemon swaps the issuer instead of asking for a restart.
    acme: std::sync::RwLock<Option<Arc<AcmeIssuer>>>,
    /// Serialises certificate orders: a UI apply and the background renewal
    /// must never run an order for the same site at the same time.
    acme_lock: std::sync::Mutex<()>,
    /// Per-site retry deadlines after failed ACME orders (see [`backoff`]).
    renewal: std::sync::Mutex<backoff::RenewalBackoff>,
    /// Last `/proc/stat` sample, so the next `SystemStats` call can report the
    /// CPU usage of the interval instead of the average since boot.
    cpu_sample: std::sync::Mutex<Option<panel_system::CpuSample>>,
    /// Host firewall; `ufw` is only ever called through this.
    pub(crate) firewall: Box<dyn panel_system::firewall::Runner>,
    /// `/etc/ufw/before.rules`: the managed block for ICMP and forwarding.
    /// `ufw` has no command for either, so the daemon edits the file and
    /// reloads — see `panel_system::ufwfiles`.
    pub(crate) ufw_files: Box<dyn panel_system::ufwfiles::Host>,
    pub(crate) ufw_paths: panel_system::ufwfiles::Paths,
    /// `fail2ban-client`; the only place a jail is read, banned or toggled.
    pub(crate) jails: Box<dyn panel_system::fail2ban::Runner>,
    /// `systemctl`; the only place a unit is started, stopped or reloaded.
    pub(crate) systemd: Box<dyn panel_system::services::Runner>,
    /// `journalctl`; the only place a unit's log is read.
    pub(crate) journal: Box<dyn panel_system::HostLogJournal>,
    /// `apt-get`/`systemd-run`; the only place a package is installed or
    /// upgraded. The run itself is detached (see `panel_system::update`).
    pub(crate) updater: Updater,
    /// `None` until `notify_mail`, `notify_webhook` or `notify_telegram_token`
    /// is configured.
    pub(crate) notifier: std::sync::Mutex<Option<Notifier>>,
    /// The file the daemon was started with; `NotifyReload` re-reads it so a
    /// new channel or subscription does not need a restart.
    pub(crate) config_path: Option<std::path::PathBuf>,
    /// Why the last delivery failed; shown next to the notification card.
    pub(crate) notify_error: std::sync::Mutex<Option<String>>,
    /// Conditions the scan cannot recompute (failed ACME order, failed reload),
    /// keyed by topic so a second failure replaces the first message.
    pub(crate) events: std::sync::Mutex<std::collections::BTreeMap<String, Notice>>,
    /// The last probe round: site reachability and unit health. Written once a
    /// minute by [`uptime`], read by `Request::Uptime` and [`alerts`].
    pub(crate) health: std::sync::Mutex<uptime::Health>,
    /// `web_user` as uid/gid, for the recursive chown of a fresh release.
    /// `None` in the dev profile (no web user) or when the name does not exist.
    pub(crate) site_owner: Option<panel_system::Owner>,
    /// MariaDB client; the only place SQL is executed.
    pub(crate) database: Box<dyn panel_system::database::Runner>,
    /// PostgreSQL client (`psql` via `runuser`); read-only for now — MariaDB
    /// stays the engine the panel manages.
    pub(crate) postgres: Box<dyn panel_system::pgsql::Runner>,
    /// The minute-by-minute host history (`<root>/metrics.log`).
    pub(crate) metrics: panel_system::MetricsHistory,
    /// Core count of the host, learned by the sampler; the load alarm is per
    /// core, so the report and the thresholds need it.
    pub(crate) metrics_cores: std::sync::Mutex<Option<u32>>,
    /// Verdicts of the hardening check, cached for a minute (see
    /// `security::CACHE_SECS`). The dashboard and `/security` read the same
    /// snapshot instead of running `sshd -T` and `openssl` each time.
    pub(crate) security_cache: std::sync::Mutex<Option<(i64, Vec<SecurityCheck>)>>,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "paneld=info,panel_system=info".into()),
        )
        .init();

    // rustls has no default crypto provider in this workspace (we build without
    // aws-lc-rs so that no C toolchain is needed); install *ring* once.
    acme::install_crypto_provider();

    let cli = Cli::parse();

    let config = match &cli.config {
        Some(path) => Config::load(path)?,
        None => Config::load_env()?,
    };
    // `NotifyReload` re-reads exactly this file; `None` means the daemon runs
    // on profile defaults and the reload has nothing to read.
    let config_path = match &cli.config {
        Some(path) => Some(path.clone()),
        None => Config::path_env(),
    };

    if cli.print_config {
        println!(
            "{}",
            serde_json::to_string_pretty(&config_to_json(&config))?
        );
        return Ok(());
    }

    let layout = config.layout();
    let group = match config.group.as_deref() {
        Some(name) => Some(
            panel_system::resolve_gid(name)
                .with_context(|| format!("cannot resolve group `{name}`"))?,
        ),
        None => None,
    };

    layout
        .ensure_dirs_for(group)
        .with_context(|| format!("cannot create {}", layout.root.display()))?;

    let token = ensure_token(&layout, group)?;
    let socket = layout.socket_path();

    let installer = NginxInstaller::new(config.clone()).with_group(group);
    installer.bootstrap()?;

    tracing::info!(
        profile = config.profile.as_str(),
        root = %layout.root.display(),
        nginx = %config.nginx_bin.display(),
        socket = %socket.display(),
        db = %config.db_path().display(),
        group = config.group.as_deref().unwrap_or("-"),
        "starting paneld"
    );

    let notifier = Notifier::from_config(&config);
    if let Some(notifier) = &notifier {
        tracing::info!(
            mail = notifier.mail_to().unwrap_or("-"),
            webhook = notifier.webhook_label().unwrap_or_default(),
            min_level = notifier.min_level().as_str(),
            "notifications enabled"
        );
    }

    // The site user is resolved once: every deploy path needs it, and a name
    // that does not exist on this host must not turn every upload into an
    // error. The dashboard's repair button reports it instead.
    let site_owner = match config.web_user.as_deref() {
        Some(user) => match panel_system::Owner::resolve(user) {
            Ok(owner) => Some(owner),
            Err(err) => {
                tracing::warn!(
                    user,
                    error = %err,
                    "cannot resolve web_user; new releases keep their root ownership"
                );
                None
            }
        },
        None => None,
    };

    let state = Arc::new(DaemonState {
        releases: ReleaseManager::new(layout.clone()),
        deployer: Deployer::with_keep(
            layout.clone(),
            panel_system::DeployLimits::default(),
            config.release_keep,
        ),
        uploads: deploy::Uploads::new(&layout),
        file_uploads: fileupload::FileUploads::new(&layout),
        installer,
        php: PhpInstaller::new(config.clone()),
        projects: panel_system::ProjectInstaller::new(config.clone()),
        wordpress: WordPress::new(&config),
        sftp: panel_system::Sftp::new(&config),
        remote: panel_system::Remote::new(&config),
        docker: panel_system::Docker::new(&config),
        certs: OpenSslCertIssuer::new(),
        acme: std::sync::RwLock::new(config.acme().map(|acme| Arc::new(AcmeIssuer::new(acme)))),
        acme_lock: std::sync::Mutex::new(()),
        renewal: std::sync::Mutex::new(backoff::RenewalBackoff::default()),
        cpu_sample: std::sync::Mutex::new(None),
        firewall: Box::new(panel_system::firewall::CommandRunner::new(
            config.firewall_bin.clone(),
        )),
        ufw_files: Box::new(panel_system::ufwfiles::CommandHost::new(
            config.firewall_bin.clone(),
        )),
        ufw_paths: panel_system::ufwfiles::Paths::default(),
        jails: Box::new(panel_system::fail2ban::CommandRunner::new(
            config.fail2ban_bin.clone(),
        )),
        systemd: Box::new(panel_system::services::CommandRunner::locate()),
        journal: Box::new(panel_system::Journalctl::new("/usr/bin/journalctl")),
        updater: Updater::new(Box::new(panel_system::UpdateCommandRunner::new())),
        notifier: std::sync::Mutex::new(notifier),
        config_path,
        notify_error: std::sync::Mutex::new(None),
        events: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        health: std::sync::Mutex::new(uptime::Health::default()),
        site_owner,
        database: Box::new(
            panel_system::database::CommandRunner::new(
                config.database_bin.clone(),
                config.database_socket.clone(),
            )
            .with_dump_bin(config.database_dump_bin.clone()),
        ),
        postgres: Box::new(panel_system::pgsql::CommandRunner::new("psql")),
        metrics: panel_system::MetricsHistory::new(&layout.root),
        metrics_cores: std::sync::Mutex::new(None),
        security_cache: std::sync::Mutex::new(None),
        layout: layout.clone(),
        config,
    });

    let handler: panel_ipc::Handler = {
        let state = Arc::clone(&state);
        Arc::new(move |request: Request| handle(&state, request))
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        spawn_renewal(Arc::clone(&state));
        certificates::spawn(Arc::clone(&state));
        alerts::spawn(Arc::clone(&state));
        monitor::spawn(Arc::clone(&state));
        uptime::spawn(Arc::clone(&state));
        stathistory::spawn(Arc::clone(&state));
        backups::spawn(Arc::clone(&state));

        let server = Server::new(socket, token, handler).with_group(group);
        if let Err(err) = server.run().await {
            tracing::error!(error = %err, "paneld stopped");
        }
    });

    Ok(())
}

/// Read the IPC token or create a fresh random one.
///
/// The file is `0600` by default. With a shared `group` it becomes `0640` and
/// is chowned to that group, so the unprivileged UI can present the token while
/// nobody else can read it.
fn ensure_token(layout: &Layout, group: Option<u32>) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;

    let path = layout.token_path();
    let mode = if group.is_some() { 0o640 } else { 0o600 };

    let token = match std::fs::read_to_string(&path) {
        Ok(existing) if existing.trim().len() >= 32 => existing.trim().to_string(),
        _ => {
            let token = deploy::random_hex(32).context("cannot read /dev/urandom")?;
            std::fs::write(&path, &token)
                .with_context(|| format!("cannot write {}", path.display()))?;
            token
        }
    };

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("cannot chmod {}", path.display()))?;
    if let Some(gid) = group {
        panel_system::chown_group(&path, gid)
            .with_context(|| format!("cannot chgrp {}", path.display()))?;
    }

    Ok(token)
}

fn config_to_json(config: &Config) -> serde_json::Value {
    let layout = config.layout();
    serde_json::json!({
        "profile": config.profile.as_str(),
        "root": config.root,
        "nginx_bin": config.nginx_bin,
        "reload": config.reload.as_str(),
        "web_user": config.web_user,
        "php_etc": config.php_etc,
        "http_port": config.http_port,
        "https_port": config.https_port,
        "listen": config.listen,
        "acme_email": config.acme_email,
        "acme_directory": config.acme_directory,
        "group": config.group,
        "db": config.db_path(),
        "firewall_bin": config.firewall_bin,
        "ssh_port": config.ssh_port,
        "notify_mail": config.notify_mail,
        "notify_webhook": config.notify_webhook,
        "notify_min_level": config.notify_min_level.as_str(),
        "notify_mail_bin": config.notify_mail_bin,
        "notify_webhook_bin": config.notify_webhook_bin,
        "database_bin": config.database_bin,
        "database_dump_bin": config.database_dump_bin,
        "database_socket": config.database_socket,
        "wordpress_wp_bin": config.wordpress_wp_bin,
        "fail2ban_bin": config.fail2ban_bin,
        "fail2ban_etc": config.fail2ban_etc,
        "release_keep": config.release_keep,
        "remote_backup_target": config.remote_backup_target,
        "remote_backup_keep": config.remote_backup_keep,
        "remote_backup_rclone_bin": config.remote_backup_rclone_bin,
        // The recipient is a public key: it says whether uploads are encrypted
        // without handing out anything secret. The identity path stays out.
        "backup_age_recipient": config.backup_age_recipient,
        "backup_age_bin": config.backup_age_bin,
        "docker_bin": config.docker_bin,
        "docker_allowed_prefixes": config.docker_allowed_prefixes,
        "monitor_cpu_percent": config.monitor_cpu_percent,
        "monitor_memory_percent": config.monitor_memory_percent,
        "monitor_load_per_core_hundredths": config.monitor_load_per_core_hundredths,
        "nginx_prefix": layout.nginx_prefix,
        "socket": layout.socket_path(),
        "token": layout.token_path(),
    })
}

fn handle(state: &DaemonState, request: Request) -> Response {
    match request {
        // The socket layer already verified the token before we get here.
        Request::Authenticate { .. } => Response::Authenticated,
        Request::Ping => Response::Pong {
            version: panel_system::VERSION.to_string(),
        },
        Request::Diagnose => Response::Diagnose(diagnose(state)),
        // Read-only: the audit writes nothing, it only ranks what the host
        // already shows. The account facts come from the web layer.
        Request::SecurityAudit { admins } => Response::Security(security::audit(state, &admins)),
        Request::NginxTest => match state.installer.test() {
            Ok(output) => Response::NginxTested { output },
            Err(err) => Response::Error(RpcError::new(error_code(&err), err.to_string())),
        },
        Request::SiteApply { spec } => apply_site(state, spec),
        Request::SiteRemove { slug } => remove_site(state, &slug),
        Request::DeployBegin { slug } => state.uploads.begin(&state.deployer, &slug),
        Request::DeployChunk { upload, data } => state.uploads.chunk(&upload, &data),
        Request::DeployCommit { upload } => {
            let response = state.uploads.commit(&state.deployer, &upload);
            chown_after(state, &response);
            response
        }
        Request::DeployAbort { upload } => state.uploads.abort(&upload),
        Request::UploadBegin => state.uploads.begin_detached(),
        Request::UploadChunk { upload, data } => state.uploads.chunk(&upload, &data),
        Request::GitPull {
            slug,
            url,
            branch,
            token,
            token_user,
        } => {
            // An `ssh://` deploy needs the site's key and a pinned host. The
            // key is built here, from the allowlist in `panel.toml`, so the
            // web layer and this handler cannot disagree about what is allowed.
            let ssh = match Slug::parse(&slug) {
                Ok(parsed) if url.starts_with("ssh://") => {
                    match state.config.git_ssh(&state.layout, &parsed) {
                        Ok(key) => Ok(Some(key)),
                        Err(err) => Err(RpcError::new("validation", err.to_string())),
                    }
                }
                // An invalid slug is reported by `git_pull` itself.
                _ => Ok(None),
            };
            let response = match ssh {
                Ok(ssh) => deploy::git_pull(
                    &state.deployer,
                    ssh.as_ref(),
                    &slug,
                    &url,
                    &branch,
                    token.as_deref(),
                    token_user.as_deref(),
                ),
                Err(err) => Response::Error(err),
            };
            chown_after(state, &response);
            response
        }
        Request::ReleaseActivate { slug, release } => {
            deploy::activate(&state.releases, &slug, &release)
        }
        Request::ReleaseRemove { slug, release } => {
            deploy::remove(&state.releases, &slug, &release)
        }
        Request::ReleaseList { slug } => deploy::list(&state.releases, &slug),
        Request::SiteIntegrity { slug } => integrity::status(&state.layout, &slug),
        Request::IntegrityAccept { slug } => integrity::accept(&state.layout, &slug),
        Request::SiteLogs { slug, which, lines } => {
            logs::site_logs(&state.layout, &slug, which, lines)
        }
        Request::CertificateStatus { slug } => {
            certificates::status(&state.layout, acme_now(state).as_deref(), &slug)
        }
        Request::CertificateList => certificates::list(
            &state.layout,
            acme_now(state).as_deref(),
            state.config.ct_monitor,
        ),
        Request::CertificateImport {
            slug,
            fullchain,
            privkey,
        } => certificates::import(
            &state.layout,
            acme_now(state).as_deref(),
            state.certs.bin(),
            &slug,
            &fullchain,
            &privkey,
        ),
        Request::AcmeAccountUpdate => acme_account_update(state),
        Request::AcmeDnsStart { slug, domains } => acme_dns_start(state, &slug, &domains),
        Request::AcmeDnsFinish { slug } => acme_dns_finish(state, &slug),
        Request::BackupList => backups::list(),
        Request::BackupRun => backups::run(),
        Request::BackupRemove { file } => backups::remove(&file),
        Request::BackupProbe => backups::probe(&state.layout),
        Request::BackupProbeRun => backups::probe_start(&state.layout),
        Request::SiteRestore { slug, file } => {
            let response = match Slug::parse(&slug) {
                Ok(slug) => backups::restore_site(
                    &state.deployer,
                    &state.installer,
                    &state.layout.uploads,
                    slug,
                    &file,
                ),
                Err(err) => Response::Error(RpcError::from_validation(&err)),
            };
            chown_after(state, &response);
            response
        }
        Request::SystemStats => Response::SystemStats(system_stats(state)),
        Request::MetricsHistory { hours } => monitor::report(state, hours),
        Request::Uptime => uptime::report(state),
        Request::CronList { slug } => cron::list(
            &state.layout,
            &cron::job_user(state.config.web_user.as_deref()),
            &slug,
        ),
        Request::CronSave {
            slug,
            name,
            schedule,
            command,
        } => cron::save(
            &state.layout,
            &cron::job_user(state.config.web_user.as_deref()),
            &slug,
            &name,
            &schedule,
            &command,
        ),
        Request::CronRemove { slug, name } => cron::remove(
            &state.layout,
            &cron::job_user(state.config.web_user.as_deref()),
            &slug,
            &name,
        ),
        Request::SystemCronList => cron::system_list(&state.layout),
        Request::SystemCronSave { job } => cron::system_save(&state.layout, &job),
        Request::SystemCronRemove { name } => cron::system_remove(&state.layout, &name),
        Request::CronRuns { slug, limit } => cron::runs(&state.layout, &slug, limit),
        Request::FirewallStatus => firewall::status(
            state.firewall.as_ref(),
            state.ufw_files.as_ref(),
            &state.ufw_paths,
            state.config.ssh_port,
        ),
        Request::FirewallAdd {
            action,
            port,
            proto,
            from,
        } => firewall::add(
            state.firewall.as_ref(),
            state.ufw_files.as_ref(),
            &state.ufw_paths,
            state.config.ssh_port,
            &action,
            port,
            &proto,
            from.as_deref(),
        ),
        Request::FirewallRemove {
            action,
            port,
            proto,
            from,
        } => firewall::remove(
            state.firewall.as_ref(),
            state.ufw_files.as_ref(),
            &state.ufw_paths,
            state.config.ssh_port,
            &action,
            port,
            &proto,
            from.as_deref(),
        ),
        Request::FirewallToggle { enabled } => firewall::toggle(
            state.firewall.as_ref(),
            state.ufw_files.as_ref(),
            &state.ufw_paths,
            state.config.ssh_port,
            enabled,
        ),
        Request::FirewallIcmp { echo_request } => firewall::icmp(
            state.firewall.as_ref(),
            state.ufw_files.as_ref(),
            &state.ufw_paths,
            state.config.ssh_port,
            echo_request,
        ),
        Request::FirewallForwardAdd {
            proto,
            port,
            to,
            to_port,
            masquerade,
            iface,
        } => firewall::forward_add(
            state.firewall.as_ref(),
            state.ufw_files.as_ref(),
            &state.ufw_paths,
            state.config.ssh_port,
            &proto,
            port,
            &to,
            to_port,
            masquerade,
            iface.as_deref(),
        ),
        Request::FirewallForwardRemove {
            proto,
            port,
            to_port,
        } => firewall::forward_remove(
            state.firewall.as_ref(),
            state.ufw_files.as_ref(),
            &state.ufw_paths,
            state.config.ssh_port,
            &proto,
            port,
            to_port,
        ),
        Request::JailStatus => fail2ban::status(state.jails.as_ref(), &state.config.fail2ban_etc),
        Request::PostgresStatus => postgres::status(state.postgres.as_ref()),
        Request::PostgresCreate { name } => postgres::create(state.postgres.as_ref(), &name),
        Request::PostgresCreateForSite { site } => postgres::create_for_site(
            state.postgres.as_ref(),
            &|slug| site_exists(state, slug),
            &site,
        ),
        Request::PostgresRotate { database, role } => {
            postgres::rotate(state.postgres.as_ref(), &database, &role)
        }
        Request::PostgresDrop { database, role } => {
            postgres::drop_database(state.postgres.as_ref(), &database, &role)
        }
        Request::PostgresTables { database } => {
            postgres::tables(state.postgres.as_ref(), &database)
        }
        Request::PostgresActivity => postgres::activity(state.postgres.as_ref()),
        Request::PostgresDump { database } => postgres::dump(state.postgres.as_ref(), &database),
        Request::PostgresRestore { database, upload } => postgres::restore(
            state.postgres.as_ref(),
            &state.layout.dumps,
            &database,
            state.uploads.take(&upload),
        ),
        Request::JailBan { jail, ip } => {
            fail2ban::ban(state.jails.as_ref(), &state.config.fail2ban_etc, &jail, &ip)
        }
        Request::JailUnban { jail, ip } => {
            fail2ban::unban(state.jails.as_ref(), &state.config.fail2ban_etc, &jail, &ip)
        }
        Request::JailToggle { jail, enabled } => fail2ban::toggle(
            state.jails.as_ref(),
            &state.config.fail2ban_etc,
            &jail,
            enabled,
        ),
        Request::NotifyStatus => Response::Notify(notify_status(state)),
        Request::NotifyReload => match notify_reload(state) {
            Ok(()) => Response::Notify(notify_status(state)),
            Err(err) => Response::Error(RpcError::new(error_code(&err), err.to_string())),
        },
        Request::NotifyTest => match notify_test(state) {
            Ok(report) => Response::NotifyTested {
                delivered: u32::try_from(report.delivered).unwrap_or(u32::MAX),
                failures: report.failures,
            },
            Err(err) => Response::Error(RpcError::new(error_code(&err), err.to_string())),
        },
        Request::ConfigWrite { body } => match config_write(state, &body) {
            Ok(bytes) => Response::ConfigWritten { bytes },
            Err(err) => Response::Error(RpcError::new(error_code(&err), err.to_string())),
        },
        Request::SiteChown { slug } => chown_site(state, &slug),
        Request::DatabaseStatus => {
            database::status(state.database.as_ref(), &state.config.database_bin)
        }
        Request::DatabaseCreate { site } => database::create(
            state.database.as_ref(),
            &|slug| site_exists(state, slug),
            &site,
        ),
        Request::DatabaseRotate { site } => database::rotate(
            state.database.as_ref(),
            &|slug| site_exists(state, slug),
            &site,
        ),
        Request::DatabaseDrop { site } => database::drop_database(
            state.database.as_ref(),
            &|slug| site_exists(state, slug),
            &site,
        ),
        Request::DatabaseTables { site } => database::tables(
            state.database.as_ref(),
            &|slug| site_exists(state, slug),
            &site,
        ),
        Request::DatabaseProcesses => database::processes(state.database.as_ref()),
        Request::DatabaseQuery { site, sql } => database::query(
            state.database.as_ref(),
            &|slug| site_exists(state, slug),
            &site,
            &sql,
        ),
        Request::DatabaseDump { site } => database::dump(
            state.database.as_ref(),
            &|slug| site_exists(state, slug),
            &site,
        ),
        Request::DatabaseRestore { site, upload } => database::restore(
            state.database.as_ref(),
            &|slug| site_exists(state, slug),
            &state.layout.dumps,
            &site,
            state.uploads.take(&upload),
        ),
        Request::DatabaseGrants { site } => database::grants(
            state.database.as_ref(),
            &|slug| site_exists(state, slug),
            &site,
        ),
        Request::DatabaseGrantSave { site, privileges } => database::grant_save(
            state.database.as_ref(),
            &|slug| site_exists(state, slug),
            &site,
            &privileges,
        ),
        Request::DatabaseKill { id } => database::kill(state.database.as_ref(), id),
        Request::DatabaseSlow => slowlog::status(&state.config),
        Request::DatabaseSlowSave {
            enabled,
            long_query_time_hundredths,
        } => slowlog::save(
            state.database.as_ref(),
            &state.config,
            enabled,
            long_query_time_hundredths,
        ),
        Request::SiteScan => Response::SiteScan(scan::scan(&state.layout)),
        Request::ServiceList => services::list(state.systemd.as_ref(), &state.config.php_etc),
        Request::ServiceAction { unit, action } => {
            services::act(state.systemd.as_ref(), &state.config.php_etc, &unit, action)
        }
        Request::HostLog { source, lines } => {
            hostlogs::read(&state.layout, state.journal.as_ref(), &source, lines)
        }
        Request::SiteStats { slug, days } => logs::site_stats(&state.layout, &slug, days),
        Request::SiteStatsHistory { slug, days } => stathistory::report(&state.layout, &slug, days),
        Request::SshStatus => ssh::status(state),
        Request::SshSave {
            port,
            password_auth,
            root_login,
            max_auth_tries,
        } => ssh::save(state, port, password_auth, root_login, max_auth_tries),
        Request::ProcessList { limit } => system::list(limit),
        Request::ProcessKill { pid, force } => system::kill(pid, force),
        Request::DiskList => system::disks(),
        Request::NetProbe { target, port } => system::net(&target, port),
        Request::SiteFiles { slug, path } => files::listing(&state.layout, &slug, &path),
        Request::SiteFilePreview { slug, path } => files::preview(&state.layout, &slug, &path),
        Request::SiteFileChunk {
            slug,
            path,
            offset,
            length,
        } => files::chunk(&state.layout, &slug, &path, offset, length),
        Request::SiteFileMkdir { slug, path } => files::mkdir(&state.layout, &slug, &path),
        Request::SiteFileWrite { slug, path, text } => {
            files::write(&state.layout, &slug, &path, &text)
        }
        Request::SiteFileRename { slug, from, to } => {
            files::rename(&state.layout, &slug, &from, &to)
        }
        Request::SiteFileTrash { slug, path } => files::trash(&state.layout, &slug, &path),
        Request::SiteFileTrashList { slug } => files::trash_list(&state.layout, &slug),
        Request::SiteFileRestore { slug, id } => files::restore(&state.layout, &slug, &id),
        Request::SiteFileMode { slug, path, mode } => {
            files::chmod(&state.layout, &slug, &path, mode)
        }
        Request::SiteFileUploadBegin { slug, path } => {
            state.file_uploads.begin(&state.layout, &slug, &path)
        }
        Request::SiteFileUploadChunk { upload, data } => state.file_uploads.chunk(&upload, &data),
        Request::SiteFileUploadCommit { upload } => {
            state.file_uploads.commit(&state.layout, &upload)
        }
        Request::SiteFileUploadAbort { upload } => state.file_uploads.abort(&upload),
        Request::PhpSettings { slug, version } => php::read(&state.php, &slug, &version),
        Request::PhpSave {
            slug,
            version,
            settings,
        } => php::save(&state.php, &state.layout, &slug, &version, settings),
        Request::PhpExtensions => {
            php::extensions(&state.php, &panel_system::phpext::CommandHost::new())
        }
        Request::PhpExtensionInstall { version, module } => php::install_extension(
            &state.php,
            &panel_system::phpext::CommandHost::new(),
            &version,
            &module,
        ),
        Request::NetDiagnose { kind, target } => {
            net::probe(&panel_system::netdiag::CommandHost::new(), &kind, &target)
        }
        Request::DomainCheck { domains } => domain::check_system(&domains),
        // A fresh `Protector` per request: it borrows nothing but the config,
        // and the two files it owns are the shared state.
        Request::ProtectStatus { slug } => protect::status(&protector(state), &slug),
        Request::ProtectEnable { slug, realm } => protect::enable(&protector(state), &slug, &realm),
        Request::ProtectDisable { slug } => protect::disable(&protector(state), &slug),
        Request::ProtectUser {
            slug,
            name,
            password,
        } => protect::add_user(&protector(state), &slug, &name, &password),
        Request::ProtectRemoveUser { slug, name } => {
            protect::remove_user(&protector(state), &slug, &name)
        }
        Request::ProjectStatus { slug } => project::status(&state.projects, &slug),
        Request::ProjectApply { slug, project } => project::apply(&state.projects, &slug, project),
        Request::ProjectRemove { slug } => {
            let response = project::remove(&state.projects, &slug);
            if Slug::parse(&slug).is_ok() {
                tracing::info!(slug = %slug, "project unit removed");
            }
            response
        }
        Request::ProjectAction { slug, action } => project::act(&state.projects, &slug, action),
        Request::ProjectLogs { slug, lines } => project::logs(&state.projects, &slug, lines),
        Request::WordPressStatus { slug } => wordpress::status(&state.wordpress, &slug),
        Request::SftpList { slug } => sftp::list(&state.sftp, &slug),
        Request::SftpAdd { slug, name, key } => sftp::add(&state.sftp, &slug, &name, &key),
        Request::SftpKeyAdd { slug, name, key } => sftp::add_key(&state.sftp, &slug, &name, &key),
        Request::SftpKeyRemove { slug, name, index } => {
            sftp::remove_key(&state.sftp, &slug, &name, index)
        }
        Request::SftpRemove { slug, name } => sftp::remove(&state.sftp, &slug, &name),
        Request::RemoteBackupStatus => remote::status(&state.remote),
        Request::RemoteBackupUpload => remote::upload(&state.remote),
        Request::RemoteBackupPrune => remote::prune(&state.remote),
        Request::RemoteBackupDownload { file } => remote::download(&state.remote, &file),
        Request::RemoteBackupDelete { file } => remote::delete(&state.remote, &file),
        Request::DockerStatus => docker::status(&state.docker),
        Request::AppStatus { app } => apps::run(&state.config, &app, apps::Action::Status),
        Request::AppInstall(settings) => apps::run(
            &state.config,
            &settings.app,
            apps::Action::Install(&settings),
        ),
        Request::AppApprove { request_id } => apps::run(
            &state.config,
            "openclaw",
            apps::Action::Approve(&request_id),
        ),
        Request::DockerLogs { id, lines } => docker::logs(&state.docker, &id, lines),
        Request::DockerAction { id, action } => docker::act(&state.docker, &id, action),
        Request::DockerCreate {
            template,
            name,
            tag,
        } => docker::create(&state.docker, &template, &name, &tag),
        Request::DockerRemove { id } => docker::remove(&state.docker, &id),
        Request::DockerImagePull { reference } => docker::image_pull(&state.docker, &reference),
        Request::DockerImageRemove { reference } => docker::image_remove(&state.docker, &reference),
        Request::DockerStackAction { name, action } => {
            docker::stack_act(&state.docker, &name, action)
        }
        Request::DockerRegistries => registry::status(),
        Request::DockerRegistryLogin {
            server,
            username,
            password,
        } => registry::login(&state.config, &server, &username, &password),
        Request::DockerRegistryLogout { server } => registry::logout(&state.config, &server),
        Request::DockerDaemonSettings => dockerd::settings(),
        Request::DockerDaemonSave {
            registry_mirrors,
            log_driver,
            log_max_size,
            log_max_file,
            cgroup_driver,
            iptables,
            ipv6,
        } => dockerd::save(
            &state.config,
            &registry_mirrors,
            &log_driver,
            &log_max_size,
            &log_max_file,
            &cgroup_driver,
            iptables,
            ipv6,
        ),
        Request::UpdateStatus => update::status(&state.updater),
        Request::UpdateStart { target } => update::start(&state.updater, &target),
        Request::UpdateRefresh => update::refresh(&state.updater),
    }
}

/// A `Protector` over the daemon's configuration (see [`Request::ProtectStatus`]).
fn protector(state: &DaemonState) -> panel_system::Protector {
    panel_system::Protector::new(state.config.clone())
}

/// A site exists when the daemon created its directory — the same rule the
/// cron handlers use. The web layer checks its own table first; this guards
/// the daemon against a stale client.
fn site_exists(state: &DaemonState, slug: &Slug) -> bool {
    state.layout.site_root(slug).is_dir()
}

/// `0.52` → `52`, clamped to what the report can carry.
fn hundredths(value: f64) -> u16 {
    (value * 100.0).round().clamp(0.0, u16::MAX as f64) as u16
}

/// Read `/proc` and `statvfs` and keep the CPU sample for the next call.
fn system_stats(state: &DaemonState) -> SystemStatsReport {
    let previous = state
        .cpu_sample
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();

    let (stats, sample) = panel_system::sysinfo::read(&state.layout.root, previous);

    if let Some(sample) = sample {
        *state
            .cpu_sample
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sample);
    }

    SystemStatsReport {
        load1_hundredths: stats.load.map(|(one, _, _)| hundredths(one)),
        load5_hundredths: stats.load.map(|(_, five, _)| hundredths(five)),
        load15_hundredths: stats.load.map(|(_, _, fifteen)| hundredths(fifteen)),
        cores: stats.cores,
        cpu_percent: stats
            .cpu_percent
            .map(|percent| percent.round().clamp(0.0, 100.0) as u8),
        memory_total: stats.memory_total,
        memory_available: stats.memory_available,
        uptime_secs: stats.uptime_secs,
        disk_path: state.layout.root.display().to_string(),
        disk_total: stats.disk_total,
        disk_available: stats.disk_available,
    }
}

/// What the dashboard shows next to the notification card.
fn notify_status(state: &DaemonState) -> NotifyReport {
    let mut report = {
        let notifier = state
            .notifier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match notifier.as_ref() {
            Some(notifier) => NotifyReport {
                enabled: true,
                mail: notifier.mail_to().map(str::to_string),
                mail_via: notifier.mail_route(),
                webhook: notifier.webhook_label(),
                telegram: notifier.telegram_label(),
                min_level: notifier.min_level().as_str().to_string(),
                open: Notifier::open_from(notifier.state_path())
                    .into_iter()
                    .map(|notice| NotifyTopicReport {
                        level: notice.level.as_str().to_string(),
                        topic: notice.topic,
                        text: notice.text,
                    })
                    .collect(),
                error: None,
            },
            None => NotifyReport {
                enabled: false,
                mail: None,
                mail_via: None,
                webhook: None,
                telegram: None,
                min_level: panel_system::NotifyLevel::Warning.as_str().to_string(),
                open: Vec::new(),
                error: None,
            },
        }
    };

    report.error = state
        .notify_error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    report
}

/// Write the configuration document `panel-web` rendered.
///
/// `/settings` and `/notifications` belong to the UI, but the file they edit
/// does not: `panel-web` runs as `panelweb` behind `ProtectSystem=strict`, so
/// `/etc/kodimans` is read-only for it — that is where
/// "I/O error on /etc/kodimans/panel.toml.tmp: Read-only file system (os error
/// 30)" came from. Handing the directory to the UI would be the other way out
/// and the wrong one: whoever writes `panel.toml` decides `profile`, `root`,
/// `sites_enabled` and `php_etc`, and the daemon resolves those as root on the
/// next start. So the UI only renders (comments and foreign keys included) and
/// this side writes, atomically and without accepting a document the panel
/// could not load.
fn config_write(state: &DaemonState, body: &str) -> panel_system::Result<u64> {
    let bytes = write_config_at(state.config_path.as_deref(), body)?;
    // `/settings` writes `acme_email`/`acme_directory`; the issuer holds them,
    // so it is rebuilt here instead of at the next start.
    reload_acme(state);
    Ok(bytes)
}

/// The ACME issuer as configured right now, `None` while `acme_email` is unset.
///
/// Clone out of the lock instead of holding the guard: an order runs for
/// minutes, and `/settings` must still be able to swap the issuer meanwhile.
fn acme_now(state: &DaemonState) -> Option<Arc<AcmeIssuer>> {
    state
        .acme
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// The DNS provider from `panel.toml`, `None` when `[dns]` is absent.
///
/// Built on demand: it is one value from the configuration plus an HTTP
/// client, and it is used at most once per order. A broken section is a
/// warning, not a failed daemon start — without it the panel falls back to
/// the manual two-step order, which still works.
fn dns_now(state: &DaemonState) -> Option<Box<dyn panel_system::dns::DnsProvider>> {
    match panel_system::dns::from_config(state.config.dns.as_ref()) {
        Ok(provider) => provider,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "der DNS-Anbieter aus panel.toml lässt sich nicht aufbauen"
            );
            None
        }
    }
}

/// Answer for [`Request::AcmeAccountUpdate`]: one `POST` to the CA.
///
/// Deliberately not part of `config_write`: a save has to work while the CA is
/// unreachable or rate-limited, and the request must not be repeated by every
/// save that keeps the same address.
fn acme_account_update(state: &DaemonState) -> Response {
    let Some(issuer) = acme_now(state) else {
        return Response::Error(RpcError::new(
            "acme_not_configured",
            "ACME ist nicht konfiguriert: `acme_email` fehlt in panel.toml.",
        ));
    };

    match issuer.update_account(&state.layout.ssl) {
        Ok(Some(updated)) => Response::AcmeAccountUpdated {
            registered: true,
            contacts: updated.contacts,
            directory: updated
                .directory
                .unwrap_or_else(|| issuer.directory().to_string()),
        },
        // No account yet: the next order registers one with the current address.
        Ok(None) => Response::AcmeAccountUpdated {
            registered: false,
            contacts: Vec::new(),
            directory: issuer.directory().to_string(),
        },
        Err(err) => Response::Error(RpcError::new("acme_account", err.to_string())),
    }
}

/// Answer for [`Request::AcmeDnsStart`]: create the order, hand out the records.
///
/// The domain list arrives as strings and is parsed here — the daemon builds an
/// order from it, so it does not trust the caller's validation.
fn acme_dns_start(state: &DaemonState, raw_slug: &str, raw_domains: &[String]) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    let mut domains = Vec::with_capacity(raw_domains.len());
    for raw in raw_domains {
        match Domain::parse(raw) {
            Ok(domain) => domains.push(domain),
            Err(err) => return Response::Error(RpcError::from_validation(&err)),
        }
    }
    if domains.is_empty() {
        return Response::Error(RpcError::new(
            "validation",
            "Ohne Domain gibt es nichts zu bestätigen.",
        ));
    }

    let Some(acme) = acme_now(state) else {
        return Response::Error(RpcError::new(
            "acme_not_configured",
            "ACME ist nicht konfiguriert: `acme_email` fehlt in panel.toml.",
        ));
    };

    // One order at a time: two parallel orders for the same site would show two
    // different sets of TXT records and only one of them could be finished.
    let _guard = state
        .acme_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    // Mit einem Anbieter setzt das Panel die Records selbst und schließt die
    // Order im selben Lauf ab; der zweite Schritt mit einem Menschen entfällt.
    if let Some(provider) = dns_now(state) {
        let cert_dir = state.layout.cert_dir(&slug);
        return match acme.issue_dns(&domains, &cert_dir, provider.as_ref()) {
            Ok(paths) => {
                tracing::info!(
                    slug = %slug,
                    provider = provider.kind(),
                    fullchain = %paths.fullchain.display(),
                    "dns-01 order finished over the provider API"
                );
                certificates::status(&state.layout, Some(&acme), slug.as_str())
            }
            Err(err) => Response::Error(RpcError::new("acme", err.to_string())),
        };
    }

    match acme.start_dns_order(&domains, &state.layout.cert_dir(&slug)) {
        Ok(records) => {
            tracing::info!(
                slug = %slug,
                records = records.len(),
                "dns-01 order started, waiting for the TXT records"
            );
            Response::AcmeDnsChallenge {
                slug: slug.to_string(),
                records: records
                    .into_iter()
                    .map(|record| DnsTxtRecord {
                        name: record.name,
                        value: record.value,
                    })
                    .collect(),
            }
        }
        Err(err) => Response::Error(RpcError::new("acme", err.to_string())),
    }
}

/// Answer for [`Request::AcmeDnsFinish`]: validate the published records and
/// install the pair.
///
/// The vhost is *not* rendered here: `panel-web` re-applies the site right
/// after this call, which also updates the row and keeps the apply path the
/// single place that writes `nginx/sites/`.
fn acme_dns_finish(state: &DaemonState, raw_slug: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    let Some(acme) = acme_now(state) else {
        return Response::Error(RpcError::new(
            "acme_not_configured",
            "ACME ist nicht konfiguriert: `acme_email` fehlt in panel.toml.",
        ));
    };

    let _guard = state
        .acme_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let cert_dir = state.layout.cert_dir(&slug);
    match acme.finish_dns_order(&cert_dir) {
        Ok(paths) => {
            tracing::info!(
                slug = %slug,
                fullchain = %paths.fullchain.display(),
                "dns-01 order finished"
            );
            certificates::status(&state.layout, Some(&acme), slug.as_str())
        }
        Err(err) => Response::Error(RpcError::new("acme", err.to_string())),
    }
}

/// The issuer a configuration file describes; `None` keeps ACME off.
///
/// Split from [`reload_acme`] so the parsing half is testable without a whole
/// daemon.
fn acme_issuer(path: Option<&std::path::Path>) -> panel_system::Result<Option<Arc<AcmeIssuer>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let config = Config::load(path)?;
    Ok(config.acme().map(|acme| Arc::new(AcmeIssuer::new(acme))))
}

/// Rebuild the ACME issuer from `panel.toml` after the file was written.
///
/// A file that no longer loads is a warning, not a failed save: the write has
/// already happened, `panel-web` validated every value it rendered, and the
/// running daemon keeps the issuer it started with. `/settings` reports the
/// save as successful because it *is* — only the swap did not happen.
fn reload_acme(state: &DaemonState) {
    let path = state.config_path.as_deref();
    match acme_issuer(path) {
        Ok(issuer) => {
            let enabled = issuer.is_some();
            *state
                .acme
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = issuer;
            if let Some(path) = path {
                tracing::info!(path = %path.display(), enabled, "reloaded the ACME settings");
            }
        }
        Err(err) => tracing::warn!(
            error = %err,
            "wrote the configuration but could not rebuild the ACME issuer"
        ),
    }
}

/// The half of [`config_write`] that does not need a whole daemon.
fn write_config_at(path: Option<&std::path::Path>, body: &str) -> panel_system::Result<u64> {
    let Some(path) = path else {
        return Err(SystemError::Invalid(
            "paneld wurde ohne Konfigurationsdatei gestartet; es gibt nichts zu schreiben.".into(),
        ));
    };
    panel_system::settings::write_config(path, body)?;
    let bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
    tracing::info!(path = %path.display(), bytes, "wrote the configuration");
    Ok(bytes)
}

/// Rebuild the notifier from `panel.toml`.
///
/// The rest of the daemon keeps its start-up configuration: nginx paths, ports
/// and the IPC socket are not safe to swap under running requests. The
/// announced topics survive, because they live in `<root>/notify.json` and the
/// new notifier reads that file — a reload must not re-announce an open alarm.
fn notify_reload(state: &DaemonState) -> panel_system::Result<()> {
    let Some(path) = state.config_path.as_deref() else {
        return Err(SystemError::Invalid(
            "paneld wurde ohne Konfigurationsdatei gestartet; es gibt nichts neu zu laden.".into(),
        ));
    };
    let config = Config::load(path)?;
    let notifier = Notifier::from_config(&config);
    let enabled = notifier.is_some();
    *state
        .notifier
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = notifier;
    // A stale delivery error would describe the previous channel.
    *state
        .notify_error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    tracing::info!(path = %path.display(), enabled, "reloaded the notification settings");
    Ok(())
}

/// Deliver a test message through every configured channel.
fn notify_test(state: &DaemonState) -> panel_system::Result<panel_system::notify::SendReport> {
    let notifier = state
        .notifier
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match notifier.as_ref() {
        Some(notifier) => notifier.test(),
        None => Err(SystemError::Invalid(
            "Benachrichtigungen sind nicht konfiguriert: `notify_mail` oder \
             `notify_webhook` in panel.toml setzen und paneld neu starten."
                .into(),
        )),
    }
}

/// Repair the ownership of whatever a deploy path just produced.
///
/// The three paths that unpack as root answer with the release they created;
/// this is the one place that turns that into a chown. A site with a project
/// unit is restarted right after — the new release is not live until the
/// program reads it.
fn chown_after(state: &DaemonState, response: &Response) {
    match response {
        Response::Deployed(report) => {
            chown_release(state, &report.slug, &report.release);
            restart_project(state, &report.slug);
        }
        Response::GitDeployed(report) => {
            chown_release(state, &report.slug, &report.release);
            restart_project(state, &report.slug);
        }
        Response::SiteRestored(report) => {
            chown_release(state, &report.slug, &report.release);
            restart_project(state, &report.slug);
        }
        _ => {}
    }
}

/// Restart the project unit of a site after a deploy (no-op without one).
fn restart_project(state: &DaemonState, raw_slug: &str) {
    if let Ok(slug) = Slug::parse(raw_slug) {
        state.projects.restart_if_present(&slug);
    }
}

/// Give one fresh release to the site user.
///
/// A failure is logged, never returned: the deploy itself worked, and the site
/// page can repeat the chown once the cause is fixed.
fn chown_release(state: &DaemonState, raw_slug: &str, release: &str) {
    let Some(owner) = state.site_owner.as_ref() else {
        return;
    };
    let Ok(slug) = Slug::parse(raw_slug) else {
        return;
    };
    // Release names are generated by the daemon, but this is the last place
    // before root hands a tree to the web server: refuse anything that could
    // leave the site directory.
    if release.is_empty()
        || release.contains('/')
        || release.contains("..")
        || release.starts_with('.')
    {
        tracing::warn!(slug = %slug, release, "refusing to chown a suspicious release name");
        return;
    }

    let path = state.layout.releases(&slug).join(release);
    match panel_system::chown_tree(&path, owner) {
        Ok(report) if report.is_clean() => tracing::info!(
            slug = %slug,
            release,
            entries = report.entries,
            owner = %owner.user,
            "release ownership set"
        ),
        Ok(report) => tracing::warn!(
            slug = %slug,
            release,
            failures = ?report.failures,
            "release ownership only partly set"
        ),
        Err(err) => tracing::warn!(
            slug = %slug,
            release,
            error = %err,
            "cannot set the release ownership"
        ),
    }
}

/// `Request::SiteChown`: repair the active release on demand.
fn chown_site(state: &DaemonState, raw_slug: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };
    let Some(owner) = state.site_owner.as_ref() else {
        return Response::Error(RpcError::new(
            "config",
            "`web_user` ist nicht gesetzt oder unbekannt — im Profil dev gibt es \
             keinen Site-Benutzer, dessen Besitz repariert werden könnte.",
        ));
    };

    let docroot = state.layout.docroot(&slug);
    let target = match std::fs::canonicalize(&docroot) {
        Ok(target) => target,
        Err(err) => {
            return Response::Error(RpcError::new(
                "not_found",
                format!(
                    "`{}` lässt sich nicht lesen ({err}) — die Site hat noch kein Release.",
                    docroot.display()
                ),
            ))
        }
    };
    // `current` is a symlink into `releases/`; a link that points somewhere
    // else must not make root chown half the filesystem.
    let releases = std::fs::canonicalize(state.layout.releases(&slug))
        .unwrap_or_else(|_| state.layout.releases(&slug));
    if !target.starts_with(&releases) {
        return Response::Error(RpcError::new(
            "validation",
            format!(
                "`{}` zeigt aus dem Site-Verzeichnis heraus; nichts geändert.",
                docroot.display()
            ),
        ));
    }

    match panel_system::chown_tree(&target, owner) {
        Ok(report) => {
            tracing::info!(
                slug = %slug,
                entries = report.entries,
                owner = %owner.user,
                "site ownership repaired on request"
            );
            Response::SiteChowned(OwnershipReport {
                slug: slug.as_str().to_string(),
                owner: owner.user.clone(),
                entries: report.entries,
                failures: report.failures,
            })
        }
        Err(err) => Response::Error(RpcError::new(error_code(&err), err.to_string())),
    }
}

fn apply_site(state: &DaemonState, spec: SiteSpec) -> Response {
    if let Err(err) = spec.validate() {
        return Response::Error(RpcError::from_validation(&err));
    }

    let domains: Vec<_> = spec.all_domains().cloned().collect();
    let cert_dir = state.layout.cert_dir(&spec.slug);

    match spec.tls {
        TlsState::Plain => {}
        // An imported pair is already on disk: the operator uploaded it and
        // `import_pair` verified it. Applying the site must not overwrite it —
        // paneld never renews what it did not issue.
        TlsState::Imported => {}
        TlsState::SelfSigned => {
            if let Err(err) = state.certs.issue_self_signed(&domains, &cert_dir) {
                return Response::Error(RpcError::new("certificate", err.to_string()));
            }
        }
        TlsState::Acme => {
            // Clone the `Arc` out of the lock: the guard must not live across
            // the `await`/blocking order below, and a swapped issuer must not
            // be pulled out from under a running order.
            let acme = state
                .acme
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            let Some(acme) = acme else {
                return Response::Error(RpcError::new(
                    "acme_not_configured",
                    "Let's Encrypt is disabled: set `acme_email` in panel.toml or on /settings",
                ));
            };
            let _guard = state
                .acme_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());

            if acme.needs_issue(&cert_dir, &domains) {
                // A wildcard has no host to fetch `/.well-known/…` from, so
                // http-01 cannot validate it. The browser starts a dns-01 order
                // and finishes it on the certificate page; this path is an API
                // caller (or an old form) that skipped that step.
                if AcmeIssuer::dns_required(&domains) {
                    return Response::Error(RpcError::new(
                        "acme_dns01",
                        "Wildcard-Domains werden über DNS bestätigt: im Panel unter \
                         „Zertifikat“ die TXT-Records veröffentlichen und die Ausstellung \
                         abschließen.",
                    ));
                }

                // Before the vhost is touched and the CA is asked: does the name
                // resolve, and does a CAA record allow this CA? A blocked answer
                // would otherwise cost a failed validation and a rate-limit hit.
                if let Some(reason) = domain::preflight_system(&domains) {
                    return Response::Error(RpcError::new(
                        "dns",
                        format!("Die DNS-Prüfung verhindert die Bestellung: {reason}"),
                    ));
                }

                let previous = std::fs::read_to_string(state.layout.site_config(&spec.slug)).ok();

                // The CA validates over plain HTTP. Expose nothing but the
                // challenge directory while the order is running.
                if let Err(err) = state.installer.apply_acme_bootstrap(&spec) {
                    restore_vhost(state, &spec, previous.as_deref());
                    return Response::Error(RpcError::new(error_code(&err), err.to_string()));
                }

                if let Err(err) =
                    acme.issue(&domains, &cert_dir, &state.layout.site_root(&spec.slug))
                {
                    restore_vhost(state, &spec, previous.as_deref());
                    return Response::Error(RpcError::new("acme", err.to_string()));
                }
            }
        }
    }

    if let Err(err) = state.releases.ensure_placeholder(&spec.slug) {
        return Response::Error(RpcError::new(error_code(&err), err.to_string()));
    }

    // The pool has to exist before nginx points at its socket, otherwise the
    // first request fails with a 502 that looks like a broken script.
    if let Err(err) = state.php.apply(&spec) {
        return Response::Error(RpcError::new(error_code(&err), err.to_string()));
    }

    match state.installer.apply(&spec) {
        Ok(report) => {
            // The allowance is not part of the vhost, so it is stored here and
            // not in the renderer: the daemon's copy (`<stats>/<slug>.quota`)
            // is what the alert scan reads, and it has to follow a save that
            // nginx never noticed. A failure is a warning, not a rejection —
            // the site itself is applied and the page shows the drift.
            if let Err(err) = panel_system::stathistory::write_quota(
                &state.layout.quota_file(&spec.slug),
                spec.quota_bytes,
            ) {
                tracing::warn!(
                    slug = %spec.slug,
                    path = %state.layout.quota_file(&spec.slug).display(),
                    error = %err,
                    "cannot store the traffic allowance"
                );
            }

            Response::SiteApplied(SiteAppliedReport {
                slug: spec.slug.to_string(),
                config_path: report.config_path.display().to_string(),
                docroot: report.docroot.display().to_string(),
                reloaded: report.reloaded,
                nginx_output: report.nginx_output,
            })
        }
        Err(err) => Response::Error(RpcError::new(error_code(&err), err.to_string())),
    }
}

/// Undo the http-01 bootstrap after a failed order, so that the site does not
/// stay on the 404-only configuration.
fn restore_vhost(state: &DaemonState, spec: &SiteSpec, previous: Option<&str>) {
    if let Err(err) = state.installer.restore(&spec.slug, previous) {
        tracing::error!(
            slug = %spec.slug,
            error = %err,
            "cannot restore the vhost after a failed ACME order"
        );
    }
}

/// How often the daemon looks for certificates that are close to expiry.
const RENEWAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);

/// Renew certificates in the background.
///
/// Let's Encrypt certificates are valid for 90 days and are renewed once they
/// have 30 days left (`ACME_RENEWAL_WINDOW_SECS`), so a check every six hours is
/// plenty. The first pass runs right after startup, which also recovers from a
/// missed renewal during downtime.
fn spawn_renewal(state: Arc<DaemonState>) {
    // Started even while ACME is off: `/settings` may set a contact address at
    // runtime, and `renew_expiring` does nothing without an issuer.
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(RENEWAL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            ticker.tick().await;

            let state = Arc::clone(&state);
            match tokio::task::spawn_blocking(move || renew_expiring(&state)).await {
                Ok(0) => tracing::debug!("no certificate needs renewal"),
                Ok(count) => tracing::info!(count, "renewed certificates"),
                Err(err) => tracing::error!(error = %err, "renewal task failed"),
            }
        }
    });
}

/// One renewal pass over `<ssl>/*/acme.json`; returns the number of renewed
/// certificates.
///
/// A dns-01 pair is reported instead of renewed: the panel has no DNS
/// credentials, so only an operator can publish the TXT record. The notice is
/// recorded under the same topic every pass, so a notification is sent once per
/// condition, not every six hours.
fn renew_expiring(state: &DaemonState) -> usize {
    let Some(acme) = acme_now(state) else {
        return 0;
    };

    let _guard = state
        .acme_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut renewed = 0;
    let now = std::time::Instant::now();
    let provider = dns_now(state);
    let provider_name = provider.as_ref().map(|provider| provider.kind());
    for Renewal {
        slug,
        domains,
        needs_human,
    } in acme.pending_renewals(&state.layout.ssl, provider_name)
    {
        if needs_human {
            alerts::record_event(
                state,
                Notice::new(
                    NotifyLevel::Warning,
                    format!("acme-manual:{slug}"),
                    format!(
                        "Das Zertifikat für `{slug}` wurde über DNS bestätigt und läuft bald ab. \
                         Bitte im Panel unter „Zertifikat“ neu ausstellen (TXT-Records setzen)."
                    ),
                ),
            );
            tracing::warn!(
                slug = %slug,
                "dns-01 certificate needs a manual renewal"
            );
            continue;
        }

        {
            let gate = state
                .renewal
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !gate.due(slug.as_str(), now) {
                tracing::debug!(
                    slug = %slug,
                    attempts = gate.attempts(slug.as_str()),
                    "renewal still inside the backoff window"
                );
                continue;
            }
        }
        let cert_dir = state.layout.cert_dir(&slug);
        let webroot = state.layout.site_root(&slug);

        // The same question the form path asks, but without a browser: a CAA
        // record that forbids the CA fails the order on every tick and counts
        // against the rate limit. Skipping leaves the certificate expired — and
        // visible on `/certificates` — instead of burning attempts.
        if let Some(reason) = domain::preflight_system(&domains) {
            alerts::record_event(
                state,
                Notice::new(
                    NotifyLevel::Warning,
                    format!("acme:{slug}"),
                    format!(
                        "Die Erneuerung für `{slug}` ist durch die DNS-Prüfung blockiert: \
                         {reason}"
                    ),
                ),
            );
            tracing::warn!(slug = %slug, reason = %reason, "ACME renewal blocked by DNS");
            continue;
        }

        // http-01: the running vhost already answers
        // `/.well-known/acme-challenge/`, so renewal does not interrupt the
        // site. dns-01: only when a provider is configured — the record is
        // then set and removed by the panel.
        let outcome = match (acme.challenge_of(&cert_dir), provider.as_deref()) {
            (Some(acme::ChallengeKind::Dns01), Some(provider)) => {
                acme.issue_dns(&domains, &cert_dir, provider)
            }
            _ => acme.issue(&domains, &cert_dir, &webroot),
        };
        match outcome {
            Ok(_) => {
                state
                    .renewal
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .succeed(slug.as_str());
                renewed += 1;
                alerts::clear_event(state, &format!("acme:{slug}"));
                tracing::info!(slug = %slug, "certificate renewed");
            }
            Err(err) => {
                // Push the next attempt back: a DNS or port-80 problem rarely
                // heals within one tick, and the CA counts failed validations.
                let attempts = {
                    let mut gate = state
                        .renewal
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    gate.fail(slug.as_str(), now);
                    gate.attempts(slug.as_str())
                };
                // The admin is not looking at the panel when the order fails;
                // the notifier is the only channel that reaches them.
                alerts::record_event(
                    state,
                    Notice::new(
                        NotifyLevel::Warning,
                        format!("acme:{slug}"),
                        format!(
                            "Die Erneuerung des Zertifikats für `{slug}` ist \
                             fehlgeschlagen (Versuch {attempts}): {err}"
                        ),
                    ),
                );
                tracing::warn!(
                    slug = %slug,
                    attempts,
                    error = %err,
                    "certificate renewal failed"
                )
            }
        }
    }
    drop(_guard);

    if renewed > 0 {
        match state.installer.reload() {
            Ok(()) => alerts::clear_event(state, "nginx-reload"),
            Err(err) => {
                alerts::record_event(
                    state,
                    Notice::new(
                        NotifyLevel::Critical,
                        "nginx-reload",
                        format!(
                            "nginx konnte nach der Zertifikatserneuerung nicht neu \
                             geladen werden: {err}"
                        ),
                    ),
                );
                tracing::warn!(error = %err, "nginx reload after certificate renewal failed");
            }
        }
    }

    renewed
}

fn remove_site(state: &DaemonState, raw_slug: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    // Drop the pool first: a leftover pool is a running FPM master for a site
    // the panel no longer knows. Best effort — a pool file that cannot be
    // removed must not keep the vhost alive.
    if let Err(err) = state.php.remove(&slug) {
        tracing::warn!(slug = %slug, error = %err, "cannot remove the php pool");
    }

    // The htpasswd file and its include go with the site; a leftover include
    // would keep a Basic-Auth prompt in front of a name that no longer exists.
    if let Err(err) = protector(state).clear(&slug) {
        tracing::warn!(slug = %slug, error = %err, "cannot clear the directory protection");
    }

    // A unit that outlives its site would restart a program whose release is
    // gone. Best effort for the same reason as above.
    match state.projects.remove(&slug) {
        Ok(true) => tracing::info!(slug = %slug, "project unit removed with the site"),
        Ok(false) => {}
        Err(err) => tracing::warn!(slug = %slug, error = %err, "cannot remove the project unit"),
    }

    // The allowance goes with the site. The stored history stays where it is:
    // it is a record of traffic that happened, and a slug that comes back
    // later should not start with a made-up zero.
    if let Err(err) = panel_system::stathistory::write_quota(&state.layout.quota_file(&slug), None)
    {
        tracing::warn!(slug = %slug, error = %err, "cannot clear the traffic allowance");
    }

    match state.installer.remove(&slug) {
        Ok(()) => Response::Ok,
        Err(err) => Response::Error(RpcError::new(error_code(&err), err.to_string())),
    }
}

fn diagnose(state: &DaemonState) -> DiagnoseReport {
    let layout = &state.layout;

    let candidates = [
        ("root", &layout.root),
        ("www", &layout.www),
        ("logs", &layout.logs),
        ("sites-available", &layout.sites_available),
        ("sites-enabled", &layout.sites_enabled),
        ("certs", &layout.ssl),
        ("run", &layout.run),
        ("uploads", &layout.uploads),
    ];

    let paths = candidates
        .iter()
        .map(|(_, path)| PathCheck {
            path: path.display().to_string(),
            exists: path.exists(),
            writable: probe_writable(path),
        })
        .collect();

    let nginx_version = state.installer.nginx_version();
    let acme = state
        .acme
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .map(|acme| acme.directory().to_string());
    let mut warnings = Vec::new();

    if nginx_version.contains("not available") {
        warnings.push(format!(
            "nginx binary `{}` is not runnable",
            state.config.nginx_bin.display()
        ));
    }
    if acme.is_none() {
        warnings.push(
            "ACME (Let's Encrypt) is disabled; set `acme_email` in panel.toml to enable it"
                .to_string(),
        );
    }
    if state.config.profile == ProfileKind::Production && !layout.nginx_conf().exists() {
        warnings.push(format!(
            "`{}` is missing; install nginx first",
            layout.nginx_conf().display()
        ));
    }
    if !state.certs.is_available() {
        warnings.push("openssl is not available; TLS cannot be issued".to_string());
    }
    if panel_system::git::version().is_none() {
        warnings.push(
            "`git` is not available or not executable; Git deploys (and webhooks) are disabled"
                .to_string(),
        );
    }
    if let Some(warning) = database_warning(&state.config) {
        warnings.push(warning);
    }

    DiagnoseReport {
        version: panel_system::VERSION.to_string(),
        profile: state.config.profile.as_str().to_string(),
        root: layout.root.display().to_string(),
        nginx_bin: state.config.nginx_bin.display().to_string(),
        nginx_version,
        reload_style: state.config.reload.as_str().to_string(),
        socket: layout.socket_path().display().to_string(),
        acme,
        paths,
        warnings,
        sites: enabled_sites(layout),
    }
}

/// Warn while the UI database is missing.
///
/// `panel-web` creates the database on its first start, so this is a
/// setup-time hint and not an error. It must be based on
/// [`Config::db_path`] rather than `<root>/panel.db`: a packaged install keeps
/// the database in the UI's own state directory, and a warning that can never
/// go away is worse than no warning.
fn database_warning(config: &Config) -> Option<String> {
    let db = config.db_path();
    (!db.exists()).then(|| {
        format!(
            "database file `{}` does not exist yet (panel-web creates it)",
            db.display()
        )
    })
}

/// Slugs of the vhosts that are currently enabled.
fn enabled_sites(layout: &Layout) -> Vec<String> {
    let entries = match std::fs::read_dir(&layout.sites_enabled) {
        Ok(entries) => entries,
        Err(_) => return Vec::new(),
    };

    let mut sites: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            name.strip_suffix(".conf").map(|slug| slug.to_string())
        })
        .collect();

    sites.sort();
    sites
}

fn probe_writable(path: &std::path::Path) -> bool {
    let probe = path.join(format!(".paneld-probe-{}", std::process::id()));
    match std::fs::write(&probe, b"probe") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Map a system error to the code the UI and `panelctl` report.
pub(crate) fn error_code(err: &SystemError) -> &'static str {
    match err {
        SystemError::Validation(_) => "validation",
        SystemError::Invalid(_) => "validation",
        SystemError::Config(_) => "config",
        SystemError::NginxMissing(_) => "nginx_missing",
        SystemError::NginxTest(_) => "nginx_test",
        SystemError::NginxReload(_) => "nginx_reload",
        SystemError::Io { .. } => "io",
        SystemError::Command { .. } => "command",
        SystemError::Other(_) => "internal",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Production config whose database lives outside `root`, the way the
    /// Debian package sets it up.
    fn config_with_db(db: PathBuf) -> Config {
        let mut config = Config::for_profile(ProfileKind::Production).expect("production defaults");
        config.root = PathBuf::from("/var/lib/paneld");
        config.db = Some(db);
        config
    }

    #[test]
    fn no_warning_once_the_configured_database_exists() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("panel.db");
        std::fs::write(&db, b"").unwrap();

        assert_eq!(database_warning(&config_with_db(db)), None);
    }

    #[test]
    fn warning_names_the_configured_path_while_it_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("panel.db");

        let warning = database_warning(&config_with_db(db.clone())).expect("warning expected");

        assert!(
            warning.contains(&db.display().to_string()),
            "warning must name the configured path, got: {warning}"
        );
    }

    /// Without `db` the database lives at `<root>/panel.db` — the profile
    /// default, not `/var/lib/paneld` as soon as `root` is overridden.
    #[test]
    fn default_database_path_follows_root() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config_with_db(dir.path().join("unused.db"));
        config.db = None;
        config.root = dir.path().to_path_buf();

        let warning = database_warning(&config).expect("warning expected");
        assert!(
            warning.contains(&dir.path().join("panel.db").display().to_string()),
            "warning must point at <root>/panel.db, got: {warning}"
        );

        std::fs::write(dir.path().join("panel.db"), b"").unwrap();
        assert_eq!(database_warning(&config), None);
    }

    /// `/settings` renders in `panel-web` and writes here. Without a config path
    /// there is nothing to write and no file to guess.
    #[test]
    fn a_config_write_needs_a_path_and_stores_what_it_validated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        std::fs::write(
            &path,
            "profile = \"production\"\nlisten = \"127.0.0.1:8443\"\n",
        )
        .unwrap();

        let err = write_config_at(None, "profile = \"production\"\n").unwrap_err();
        assert!(
            err.to_string().contains("ohne Konfigurationsdatei"),
            "{err}"
        );
        // A document without `profile` would silently fall back to
        // `local-nginx`; the daemon refuses instead of writing it.
        assert!(write_config_at(Some(&path), "listen = \"127.0.0.1:9443\"\n").is_err());
        assert!(std::fs::read_to_string(&path).unwrap().contains("8443"));

        let body = "profile = \"production\"\nlisten = \"127.0.0.1:9443\"\n";
        let bytes = write_config_at(Some(&path), body).unwrap();
        assert_eq!(bytes, body.len() as u64);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
    }

    /// `/settings` writes the ACME contact address; the daemon rebuilds its
    /// issuer from the file it just wrote. No path means "keep ACME off", and
    /// an address is enough to switch it on.
    #[test]
    fn the_acme_issuer_follows_the_written_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.toml");
        std::fs::write(&path, "profile = \"production\"\n").unwrap();

        assert!(acme_issuer(None).unwrap().is_none());
        assert!(acme_issuer(Some(&path)).unwrap().is_none());

        std::fs::write(
            &path,
            "profile = \"production\"\nacme_email = \"ops@example.com\"\n\
             acme_directory = \"https://acme-staging-v02.api.letsencrypt.org/directory\"\n",
        )
        .unwrap();

        let issuer = acme_issuer(Some(&path))
            .unwrap()
            .expect("a contact address enables ACME");
        assert_eq!(issuer.directory(), panel_system::acme::LETS_ENCRYPT_STAGING);
        assert_eq!(
            issuer.config().email.as_deref(),
            Some("ops@example.com"),
            "the address the form stored is the one the CA sees"
        );

        // A file that no longer loads must not panic; the helper reports it and
        // the running daemon keeps what it has.
        std::fs::write(
            &path,
            "profile = \"production\"\nacme_email = \"kein-at\"\n",
        )
        .unwrap();
        assert!(acme_issuer(Some(&path)).is_err());
    }
}
