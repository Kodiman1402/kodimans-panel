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
use panel_core::{SiteSpec, Slug, TlsState};
use panel_ipc::{
    DiagnoseReport, NotifyReport, NotifyTopicReport, OwnershipReport, PathCheck, Request, Response,
    RpcError, Server, SiteAppliedReport, SystemStatsReport,
};
use panel_system::{
    acme, AcmeIssuer, CertIssuer, Config, Deployer, Layout, NginxInstaller, Notice, Notifier,
    NotifyLevel, OpenSslCertIssuer, PhpInstaller, ProfileKind, ReleaseManager, SystemError,
};

mod alerts;
mod backoff;
mod backups;
mod certificates;
mod cron;
mod database;
mod deploy;
mod firewall;
mod logs;
mod scan;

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
    php: PhpInstaller,
    releases: ReleaseManager,
    /// Unpacks uploaded archives into new releases.
    deployer: Deployer,
    /// Archives that are still being received (`DeployBegin` .. `DeployCommit`).
    uploads: deploy::Uploads,
    certs: OpenSslCertIssuer,
    /// `None` until `acme_email` is configured in `panel.toml`.
    acme: Option<AcmeIssuer>,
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
    /// `None` until `notify_mail` or `notify_webhook` is configured.
    pub(crate) notifier: std::sync::Mutex<Option<Notifier>>,
    /// Why the last delivery failed; shown next to the notification card.
    pub(crate) notify_error: std::sync::Mutex<Option<String>>,
    /// Conditions the scan cannot recompute (failed ACME order, failed reload),
    /// keyed by topic so a second failure replaces the first message.
    pub(crate) events: std::sync::Mutex<std::collections::BTreeMap<String, Notice>>,
    /// `web_user` as uid/gid, for the recursive chown of a fresh release.
    /// `None` in the dev profile (no web user) or when the name does not exist.
    pub(crate) site_owner: Option<panel_system::Owner>,
    /// MariaDB client; the only place SQL is executed.
    pub(crate) database: Box<dyn panel_system::database::Runner>,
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
        installer,
        php: PhpInstaller::new(config.clone()),
        certs: OpenSslCertIssuer::new(),
        acme: config.acme().map(AcmeIssuer::new),
        acme_lock: std::sync::Mutex::new(()),
        renewal: std::sync::Mutex::new(backoff::RenewalBackoff::default()),
        cpu_sample: std::sync::Mutex::new(None),
        firewall: Box::new(panel_system::firewall::CommandRunner::new(
            config.firewall_bin.clone(),
        )),
        notifier: std::sync::Mutex::new(notifier),
        notify_error: std::sync::Mutex::new(None),
        events: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        site_owner,
        database: Box::new(panel_system::database::CommandRunner::new(
            config.database_bin.clone(),
            config.database_socket.clone(),
        )),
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
        alerts::spawn(Arc::clone(&state));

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
        "database_socket": config.database_socket,
        "release_keep": config.release_keep,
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
        Request::SiteLogs { slug, which, lines } => {
            logs::site_logs(&state.layout, &slug, which, lines)
        }
        Request::CertificateStatus { slug } => certificates::status(&state.layout, &slug),
        Request::CertificateList => certificates::list(&state.layout),
        Request::BackupList => backups::list(),
        Request::BackupRun => backups::run(),
        Request::BackupRemove { file } => backups::remove(&file),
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
        Request::FirewallStatus => firewall::status(state.firewall.as_ref(), state.config.ssh_port),
        Request::FirewallAdd {
            action,
            port,
            proto,
            from,
        } => firewall::add(
            state.firewall.as_ref(),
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
            state.config.ssh_port,
            &action,
            port,
            &proto,
            from.as_deref(),
        ),
        Request::FirewallToggle { enabled } => {
            firewall::toggle(state.firewall.as_ref(), state.config.ssh_port, enabled)
        }
        Request::NotifyStatus => Response::Notify(notify_status(state)),
        Request::NotifyTest => match notify_test(state) {
            Ok(report) => Response::NotifyTested {
                delivered: u32::try_from(report.delivered).unwrap_or(u32::MAX),
                failures: report.failures,
            },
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
        Request::SiteScan => Response::SiteScan(scan::scan(&state.layout)),
    }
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
                webhook: notifier.webhook_label(),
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
                webhook: None,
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
/// this is the one place that turns that into a chown.
fn chown_after(state: &DaemonState, response: &Response) {
    match response {
        Response::Deployed(report) => chown_release(state, &report.slug, &report.release),
        Response::GitDeployed(report) => chown_release(state, &report.slug, &report.release),
        Response::SiteRestored(report) => chown_release(state, &report.slug, &report.release),
        _ => {}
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
        TlsState::SelfSigned => {
            if let Err(err) = state.certs.issue_self_signed(&domains, &cert_dir) {
                return Response::Error(RpcError::new("certificate", err.to_string()));
            }
        }
        TlsState::Acme => {
            let Some(acme) = state.acme.as_ref() else {
                return Response::Error(RpcError::new(
                    "acme_not_configured",
                    "Let's Encrypt is disabled: set `acme_email` in panel.toml and restart paneld",
                ));
            };
            let _guard = state
                .acme_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());

            if acme.needs_issue(&cert_dir, &domains) {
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
        Ok(report) => Response::SiteApplied(SiteAppliedReport {
            slug: spec.slug.to_string(),
            config_path: report.config_path.display().to_string(),
            docroot: report.docroot.display().to_string(),
            reloaded: report.reloaded,
            nginx_output: report.nginx_output,
        }),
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
    if state.acme.is_none() {
        return;
    }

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
fn renew_expiring(state: &DaemonState) -> usize {
    let Some(acme) = state.acme.as_ref() else {
        return 0;
    };

    let _guard = state
        .acme_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut renewed = 0;
    let now = std::time::Instant::now();
    for (slug, domains) in acme.pending_renewals(&state.layout.ssl) {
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

        // The running vhost already answers `/.well-known/acme-challenge/`,
        // so renewal does not interrupt the site.
        match acme.issue(&domains, &cert_dir, &webroot) {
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
    let acme = state.acme.as_ref().map(|acme| acme.directory().to_string());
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
}
