//! `panelctl` — administrative CLI (doctor, ping, render, sites, deploys,
//! updates).

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use panel_core::{PhpVersion, RewritePreset, SiteKind, SiteSpec, TlsState, Upstream};
use panel_ipc::{
    encode_upload_chunk, Client, DockerContainerReport, DockerDaemonReport, DockerJobReport,
    DockerReport, Request, Response, ServiceAction, StackVerb, UptimeState, MAX_UPLOAD_BYTES,
    UPLOAD_CHUNK_BYTES,
};
use panel_system::{local_stamp, Config, NginxInstaller};

mod accounts;
mod gitkeys;

#[derive(Debug, Parser)]
#[command(
    name = "panelctl",
    version,
    about = "Administrative CLI for Kodimans Server Panel"
)]
struct Cli {
    /// Path to panel.toml
    #[arg(long, short, env = "PANEL_CONFIG", global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show paths, nginx state and whether paneld answers
    Doctor,
    /// Send a ping to paneld
    Ping,
    /// Show site reachability and the health of the service catalog's units
    Uptime,
    /// Print the effective configuration as JSON
    Config,
    /// Run `nginx -t` on the managed configuration
    NginxTest,
    /// Render a vhost to stdout without touching the disk
    Render {
        /// Site name (slug is derived from it)
        #[arg(long)]
        name: String,
        /// Primary domain, e.g. example.com
        #[arg(long)]
        domain: String,
        /// Additional domain (repeatable)
        #[arg(long = "alias")]
        aliases: Vec<String>,
        /// Reverse proxy target HOST:PORT; omit for a static site
        #[arg(long)]
        proxy: Option<String>,
        /// static preset: none | spa | wordpress | laravel
        #[arg(long, default_value = "none")]
        preset: String,
        /// tls mode: plain | self_signed | acme
        #[arg(long, default_value = "plain")]
        tls: String,
        /// PHP version for a static site, e.g. 8.3 (needs php8.3-fpm on the host)
        #[arg(long)]
        php: Option<String>,
    },
    /// Manage sites through the daemon
    Site {
        #[command(subcommand)]
        action: SiteAction,
    },
    /// Inspect and repair panel accounts (no login needed)
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Create a release from an archive or a Git repository
    Deploy {
        #[command(subcommand)]
        action: DeployAction,
    },
    /// Inspect releases and switch between them
    Release {
        #[command(subcommand)]
        action: ReleaseAction,
    },
    /// Prepare `ssh://` deploys: deploy keys and pinned host keys
    Git {
        #[command(subcommand)]
        action: GitAction,
    },
    /// Show and start package updates for the panel and Docker
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
    /// List containers and remove a stopped one (no browser needed)
    Docker {
        #[command(subcommand)]
        action: DockerCliAction,
    },
    /// Show and control the units of the service catalog (`/services`)
    Service {
        #[command(subcommand)]
        action: ServiceCliAction,
    },
    /// Compare a site's active release with its integrity manifest
    Integrity {
        /// Site slug
        slug: String,
    },
    /// Report the last restore probe, or start one
    ///
    /// Prints the stored verdict per part (database, settings, nginx sites,
    /// website archive). Exit 2 when the last run failed, 1 when it never ran.
    ///
    /// `--run` starts a probe through the daemon and waits for the report: the
    /// same job the weekly loop and the button on `/backups` start.
    BackupProbe {
        /// Start a new probe and wait for its report
        #[arg(long)]
        run: bool,
    },
    /// Restore the host from the backup directory
    ///
    /// Prints a plan by default: the newest file of each kind, its SHA-256 and
    /// where it would go. `--apply` writes and needs `--yes` on top, because it
    /// replaces the database of a running panel.
    ///
    /// Before anything is overwritten, the previous database, `/etc/paneld`,
    /// `/etc/kodimans` and the nginx site files are packed into
    /// `vor-restore-<unix>.tgz` in the backup directory. Nothing is deleted:
    /// unpacking goes over the existing tree, so a file that exists only on the
    /// host survives. `/var/www` is the large part and only part of the run with
    /// `--with-www`.
    RestoreHost {
        /// Backup directory; default `/var/backups/kodimans-panel`
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Also restore `/var/www` (the large part)
        #[arg(long)]
        with_www: bool,
        /// Write to the host instead of printing the plan
        #[arg(long)]
        apply: bool,
        /// Confirm that database and `/etc` are replaced
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SiteAction {
    /// Create or update a site
    Apply {
        /// Site name (slug is derived from it)
        #[arg(long)]
        name: String,
        /// Primary domain
        #[arg(long)]
        domain: String,
        /// Additional domain (repeatable)
        #[arg(long = "alias")]
        aliases: Vec<String>,
        /// Reverse proxy target HOST:PORT; omit for a static site
        #[arg(long)]
        proxy: Option<String>,
        /// static preset: none | spa | wordpress | laravel
        #[arg(long, default_value = "none")]
        preset: String,
        /// tls mode: plain | self_signed | acme
        #[arg(long, default_value = "plain")]
        tls: String,
        /// PHP version for a static site, e.g. 8.3 (needs php8.3-fpm on the host)
        #[arg(long)]
        php: Option<String>,
    },
    /// Deactivate a site (files are kept)
    Remove {
        /// Site slug, e.g. demo
        slug: String,
    },
    /// Open a dns-01 order for a wildcard site and print its TXT records
    ///
    /// A wildcard cannot be validated over HTTP, so the record has to be
    /// published by hand. This creates the order and prints name and value;
    /// `site dns-finish <slug>` completes it once the zone answers.
    DnsStart {
        /// Site slug, e.g. shop
        slug: String,
        /// Domain to certify, repeatable; `*.example.com` is allowed
        #[arg(long)]
        domain: Vec<String>,
    },
    /// Finish the open dns-01 order and install the certificate
    ///
    /// Afterwards `site apply` renders the vhost: the daemon keeps the vhost out
    /// of the certificate path, so a failure cannot leave half a site behind.
    DnsFinish {
        /// Site slug, e.g. shop
        slug: String,
    },
}

#[derive(Debug, Subcommand)]
enum AccountAction {
    /// List the accounts of the panel database (name and role)
    List,
    /// Set a new password and revoke every session of the account
    ///
    /// Use this when nobody can log in any more: it needs root and the panel
    /// database, not a session. The same password rules as the login form apply.
    ///
    /// The reset locks out whoever knows the old password, so a terminal asks
    /// first and a script has to say `--yes`: a pipe is not consent.
    Password {
        /// Username, as shown by `panelctl account list`
        username: String,
        /// Read the password from stdin instead of prompting (for scripts)
        #[arg(long)]
        stdin: bool,
        /// Skip the confirmation — for scripts that really mean to reset it
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DeployAction {
    /// Upload a ZIP archive, unpack it and activate it
    Zip {
        /// Site slug, e.g. demo
        slug: String,
        /// Path to the .zip file
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
    },
    /// Clone a repository and activate its working tree
    Git {
        /// Site slug, e.g. demo
        slug: String,
        /// Repository URL (https://, file:// or ssh://)
        #[arg(long)]
        repo: String,
        /// Branch to deploy (empty means main)
        #[arg(long, default_value = "")]
        branch: String,
        /// File with the access token of a private repository
        ///
        /// A file and not an argument on purpose: a token on the command line
        /// is visible to every local user in `ps`. Trailing whitespace is
        /// trimmed, an empty file means "no token".
        #[arg(long, value_name = "FILE")]
        token_file: Option<PathBuf>,
        /// User name that goes with the token (GitLab wants `oauth2`)
        #[arg(long, default_value = "")]
        token_user: String,
    },
}

#[derive(Debug, Subcommand)]
enum GitAction {
    /// Create the site's ed25519 deploy key and print the public half
    ///
    /// Paste the output into the repository as a deploy key (read-only is
    /// enough). The private half stays in `<root>/git/keys/<slug>` with mode
    /// 0600; it is never shown and never leaves the server.
    Key {
        /// Site slug, e.g. demo
        slug: String,
        /// Replace an existing key (the forge must then get the new one)
        #[arg(long)]
        force: bool,
    },
    /// Pin a host key: scan `host`, show the fingerprints, then write them
    /// into `<root>/git/known_hosts`
    ///
    /// The host has to be listed in `git_ssh_allowed_hosts` first. Deploys use
    /// `StrictHostKeyChecking=yes` against exactly this file, so an unknown
    /// host is refused instead of trusted on first use.
    Trust {
        /// Host or host:port, e.g. github.com
        host: String,
        /// Do not ask for confirmation (for scripts)
        #[arg(long)]
        yes: bool,
    },
    /// Show the allowlist, the pinned host keys and the deploy keys
    Show,
}

#[derive(Debug, Subcommand)]
enum ReleaseAction {
    /// List releases of a site, newest first
    List {
        /// Site slug, e.g. demo
        slug: String,
    },
    /// Point `current` at an existing release (rollback)
    Activate {
        /// Site slug, e.g. demo
        slug: String,
        /// Release name from `release list`
        release: String,
    },
    /// Delete a release that is not the active one
    Remove {
        /// Site slug, e.g. demo
        slug: String,
        /// Release name from `release list`
        release: String,
    },
}

#[derive(Debug, Subcommand)]
enum UpdateAction {
    /// Show installed and offered versions plus the last detached run
    Status,
    /// Start the apt run for one target (panel or docker), detached
    Start {
        /// panel | docker — the form value of the /update page
        target: String,
    },
    /// Refresh the package index (`apt-get update`) without installing anything
    Refresh,
}

#[derive(Debug, Subcommand)]
enum DockerCliAction {
    /// List the containers the daemon sees, with their state
    List,
    /// Show usage, volumes and networks (the `/docker` page without a browser)
    ///
    /// The container list stays `docker list`; this adds the three samples the
    /// page shows as a column and a card (`docker stats`, `volume ls`,
    /// `network ls`). A host without a reachable docker says so.
    Inventory,
    /// Show what the daemon's images, containers, volumes and build cache take
    /// up (`docker system df`)
    ///
    /// One line per object type with size and the part a prune could free.
    /// Read-only on purpose: `prune` stays on the shell, exactly like on the
    /// page.
    Df,
    /// Show the modelled keys of `/etc/docker/daemon.json`
    ///
    /// Read-only: saving restarts the daemon for every container on the host,
    /// so that stays on `/docker/daemon` where the warning is.
    Daemon,
    /// Create one container from a `docker_templates` entry in panel.toml or
    /// from an app the panel ships
    Create {
        /// Template name as shown in `docker list` … and on `/docker`
        #[arg(long)]
        template: String,
        /// Container name; it must start with a prefix from `docker_allowed_prefixes`.
        /// Without it the daemon derives `<prefix><template>-<n>` — the same
        /// one-click path the button on `/docker` takes
        #[arg(long, default_value = "")]
        name: String,
        /// Image tag; without it the template's tag applies, then `latest`
        #[arg(long)]
        tag: Option<String>,
    },
    /// Remove one stopped container from the allowlist (`docker rm`, no --force)
    Remove {
        /// Container id as shown by `docker list` (the 12-character short id
        /// is enough — the daemon wants hex, not a name)
        id: String,
    },
    /// List the images the daemon has, with their size
    Images,
    /// Pull one image in its own systemd unit and print the unit
    Pull {
        /// Image reference (`nginx:alpine`, `ghcr.io/example/app:1.2`)
        reference: String,
    },
    /// Remove one image no container uses (`docker rmi`, no --force)
    Rmi {
        /// Image reference (`nginx:alpine`) or its 12-character id
        reference: String,
    },
    /// Compose stacks from `docker_stacks` in panel.toml
    Compose {
        #[command(subcommand)]
        action: ComposeCliAction,
    },
}

/// The stack verbs `/docker` offers, for a console session.
///
/// `save` and `rm` are missing on purpose: the file below `<root>/compose` is
/// generated from `panel.toml`, and a stack is removed by deleting its entry
/// there and taking it down first.
#[derive(Debug, Subcommand)]
enum ComposeCliAction {
    /// List the stacks with their file, services and container counts
    List,
    /// `docker compose up -d`, detached
    Up { name: String },
    /// `docker compose down` — containers and networks go, volumes stay
    Down { name: String },
    /// `docker compose restart`
    Restart { name: String },
}

/// `/services` from the console. `unit` is checked by the daemon against its
/// own catalog, so a wrong name is refused there and not here.
#[derive(Debug, Subcommand)]
enum ServiceCliAction {
    /// List the units of the catalog and their state
    List,
    /// Start one unit
    Start { unit: String },
    /// Stop one unit
    Stop { unit: String },
    /// Restart one unit
    Restart { unit: String },
    /// Reload one unit
    Reload { unit: String },
}

fn main() -> Result<()> {
    restore_sigpipe();
    let cli = Cli::parse();

    let config = match &cli.config {
        Some(path) => Config::load(path)?,
        None => Config::load_env()?,
    };

    match cli.command {
        Command::Config => print_config(config),
        Command::Doctor => doctor(config),
        Command::Ping => runtime()?.block_on(ping(config)),
        Command::Uptime => runtime()?.block_on(uptime(config)),
        Command::NginxTest => {
            let installer = NginxInstaller::new(config);
            println!("OK: {}", installer.test()?);
            Ok(())
        }
        Command::Render {
            name,
            domain,
            aliases,
            proxy,
            preset,
            tls,
            php,
        } => {
            let spec = build_spec(name, domain, aliases, proxy, preset, tls, php)?;
            let installer = NginxInstaller::new(config);
            print!("{}", installer.render(&spec)?);
            Ok(())
        }
        Command::Site { action } => runtime()?.block_on(site(config, action)),
        Command::Account { action } => runtime()?.block_on(account(config, action)),
        Command::Deploy { action } => runtime()?.block_on(deploy(config, action)),
        Command::Release { action } => runtime()?.block_on(release(config, action)),
        Command::Git { action } => match action {
            GitAction::Key { slug, force } => gitkeys::key(&config, &slug, force),
            GitAction::Trust { host, yes } => gitkeys::trust(&config, &host, yes),
            GitAction::Show => gitkeys::show(&config),
        },
        Command::Update { action } => runtime()?.block_on(update(config, action)),
        Command::Docker { action } => runtime()?.block_on(docker(config, action)),
        Command::Service { action } => runtime()?.block_on(service(config, action)),
        Command::Integrity { slug } => runtime()?.block_on(integrity(config, slug)),
        Command::BackupProbe { run } => runtime()?.block_on(backup_probe(config, run)),
        Command::RestoreHost {
            dir,
            with_www,
            apply,
            yes,
        } => restore_host(config, dir, with_www, apply, yes),
    }
}

/// `panelctl restore-host`: the plan first, the restore only on request.
///
/// Exit codes follow the rest of the CLI: 0 when the plan is complete (or the
/// restore ran), 2 when a part is missing — a timer or a playbook then sees the
/// difference between "nichts zu tun" and "das Backup ist unvollständig".
fn restore_host(
    config: Config,
    dir: Option<PathBuf>,
    with_www: bool,
    apply: bool,
    yes: bool,
) -> Result<()> {
    use panel_system::hostrestore;

    let layout = config.layout();
    let targets = hostrestore::Targets::from_layout(&layout, config.db_path());
    let dir = dir.unwrap_or_else(panel_system::backup::dir);
    println!("Backup-Verzeichnis: {}", dir.display());

    let plan = hostrestore::plan(&dir, &targets, with_www)?;
    if plan.parts.is_empty() {
        bail!("{} enthält kein Backup", dir.display());
    }

    // One line per part: kind, file, size, hash prefix, destination. The hash
    // is printed at all so that two runs can be compared by eye.
    for part in &plan.parts {
        println!(
            "  {:<28} {:<32} {:>9}  sha256 {}…  → {}",
            hostrestore::label(part.kind),
            part.file.name,
            human(part.file.bytes),
            &part.sha256[..12],
            part.destination.display()
        );
    }
    if !with_www {
        println!("  (Web-Verzeichnisse bleiben liegen; mit --with-www werden sie mitgesichert)");
    }
    for kind in &plan.missing {
        println!("  fehlt: {}", hostrestore::label(*kind));
    }

    if !apply {
        if plan.complete() {
            println!("\nTrockenlauf: nichts geschrieben. Einspielen mit `--apply --yes`.");
            return Ok(());
        }
        println!("\nDer Plan ist unvollständig — ein Einspielen würde nur Teile ersetzen.");
        std::process::exit(2);
    }

    if !yes {
        bail!(
            "`--apply` ersetzt Datenbank, Einstellungen und Site-Dateien. \
             Zur Bestätigung erneut mit `--yes` aufrufen."
        );
    }
    if !plan.complete() {
        bail!(
            "Der Plan ist unvollständig ({}). Erst ein vollständiges Backup abwarten \
             oder die fehlenden Dateien in {} ablegen.",
            plan.missing
                .iter()
                .map(|kind| hostrestore::label(*kind))
                .collect::<Vec<_>>()
                .join(", "),
            dir.display()
        );
    }

    // Seconds since the epoch: sortable, unambiguous, independent of the zone.
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs().to_string())
        .unwrap_or_else(|_| "jetzt".to_string());

    let report = hostrestore::apply(&plan, &targets, &stamp)?;
    for step in &report.steps {
        println!("{step}");
    }
    if let Some(copy) = &report.database_backup {
        println!("Bisherige Datenbank liegt als {}", copy.display());
    }

    // The vhost files come back with the archive; `nginx -t` is the cheapest
    // proof that the host can still serve them.
    let installer = NginxInstaller::new(config);
    match installer.test() {
        Ok(line) => println!("nginx -t: {line}"),
        Err(err) => println!("nginx -t meldet: {err}"),
    }
    println!(
        "\nNächster Schritt: `systemctl restart panel-web paneld` (sonst arbeitet \
         der laufende Prozess mit der alten Datenbank weiter), danach `panelctl doctor`."
    );
    Ok(())
}

/// `panelctl integrity <slug>`: the `/sites/{slug}/integrity` page as text.
///
/// Exit 0 when the release matches its manifest, 2 when it deviates (the same
/// convention as `panelctl uptime`), so a timer or a monitoring check only has
/// to look at the exit code. A site without a manifest is a state, not a
/// failure: the command explains it and exits 0.
async fn integrity(config: Config, slug: String) -> Result<()> {
    let mut client = connect(&config).await?;
    let response = client.call(&Request::SiteIntegrity { slug }).await?;
    let Response::Integrity(report) = response else {
        bail!("unexpected answer to SiteIntegrity: {response:?}");
    };

    println!(
        "{}  release {}",
        report.slug,
        if report.release.is_empty() {
            "-"
        } else {
            &report.release
        }
    );

    if !report.available {
        println!(
            "  {}",
            report
                .reason
                .unwrap_or_else(|| "nothing to compare".to_string())
        );
        return Ok(());
    }

    let created = report
        .manifest_created
        .and_then(local_stamp)
        .unwrap_or_else(|| "-".to_string());
    println!(
        "  manifest {created} · {} files · {}",
        report.manifest_files,
        human(report.manifest_bytes)
    );

    if report.added_count + report.modified_count + report.missing_count == 0 {
        println!("  clean");
        return Ok(());
    }

    println!(
        "  {} added, {} modified, {} missing",
        report.added_count, report.modified_count, report.missing_count
    );
    for path in &report.added {
        println!("  + {path}");
    }
    for path in &report.modified {
        println!("  ~ {path}");
    }
    for path in &report.missing {
        println!("  - {path}");
    }
    if report.truncated {
        println!(
            "  (lists are cut at {} entries; the counters are complete)",
            panel_system::integrity::MAX_REPORT_ROWS
        );
    }

    std::process::exit(2);
}

/// Bytes in the unit an operator reads, one decimal for KiB and above.
fn human(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;

    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// `service list` / `service start <unit>`: the `/services` page from a shell.
///
/// The unit catalog lives in `paneld`; this only sends the name, so `paneld`
/// still refuses `paneld`/`panel-web` and anything outside the catalog.
async fn service(config: Config, action: ServiceCliAction) -> Result<()> {
    let (request, acted) = match action {
        ServiceCliAction::List => (Request::ServiceList, None),
        ServiceCliAction::Start { unit } => (
            Request::ServiceAction {
                unit: unit.clone(),
                action: ServiceAction::Start,
            },
            Some((unit, ServiceAction::Start)),
        ),
        ServiceCliAction::Stop { unit } => (
            Request::ServiceAction {
                unit: unit.clone(),
                action: ServiceAction::Stop,
            },
            Some((unit, ServiceAction::Stop)),
        ),
        ServiceCliAction::Restart { unit } => (
            Request::ServiceAction {
                unit: unit.clone(),
                action: ServiceAction::Restart,
            },
            Some((unit, ServiceAction::Restart)),
        ),
        ServiceCliAction::Reload { unit } => (
            Request::ServiceAction {
                unit: unit.clone(),
                action: ServiceAction::Reload,
            },
            Some((unit, ServiceAction::Reload)),
        ),
    };

    let mut client = connect(&config).await?;
    let response = client
        .call(&request)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let Response::Services(report) = response else {
        bail!("unexpected reply: {response:?}");
    };

    if let Some((unit, action)) = acted {
        println!("{} {unit}", action.as_str());
    }
    if report.units.is_empty() {
        println!("none of the catalog's units exist on this host");
    }
    for entry in &report.units {
        println!(
            "{:<12} {:<10} {:<10} {}{}",
            entry.unit,
            entry.active_state,
            entry.sub_state,
            entry.description,
            if entry.controllable {
                ""
            } else {
                "  (read-only)"
            }
        );
    }
    Ok(())
}

/// `docker list` / `docker remove`: the `/docker` page for a console session.
///
/// Removing goes through the same daemon call as the form on the page, so the
/// allowlist and the "no --force" rule are checked exactly once — in `paneld`.
async fn docker(config: Config, action: DockerCliAction) -> Result<()> {
    // `create` and `remove` answer with the fresh list, so a second
    // `DockerStatus` round trip would only repeat what is already here.
    let request = match &action {
        DockerCliAction::List => Request::DockerStatus,
        DockerCliAction::Inventory => Request::DockerStatus,
        DockerCliAction::Df => Request::DockerStatus,
        DockerCliAction::Daemon => Request::DockerDaemonSettings,
        DockerCliAction::Create {
            template,
            name,
            tag,
        } => Request::DockerCreate {
            template: template.clone(),
            name: name.clone(),
            tag: tag.clone().unwrap_or_default(),
        },
        DockerCliAction::Remove { id } => Request::DockerRemove { id: id.clone() },
        DockerCliAction::Images => Request::DockerStatus,
        DockerCliAction::Pull { reference } => Request::DockerImagePull {
            reference: reference.clone(),
        },
        DockerCliAction::Rmi { reference } => Request::DockerImageRemove {
            reference: reference.clone(),
        },
        DockerCliAction::Compose { action } => match action {
            ComposeCliAction::List => Request::DockerStatus,
            ComposeCliAction::Up { name } => Request::DockerStackAction {
                name: name.clone(),
                action: StackVerb::Up,
            },
            ComposeCliAction::Down { name } => Request::DockerStackAction {
                name: name.clone(),
                action: StackVerb::Down,
            },
            ComposeCliAction::Restart { name } => Request::DockerStackAction {
                name: name.clone(),
                action: StackVerb::Restart,
            },
        },
    };

    // A create without a name derives one inside the daemon; the CLI then has
    // to learn which name it became. One `DockerStatus` before the call gives
    // the difference — cheaper and calmer than guessing from the list.
    let before = match &action {
        DockerCliAction::Create { name, .. } if name.trim().is_empty() => {
            let mut client = connect(&config).await?;
            match client.call(&Request::DockerStatus).await {
                Ok(Response::Docker(report)) => report
                    .containers
                    .into_iter()
                    .map(|container| container.name)
                    .collect::<Vec<_>>(),
                // A refused status is not a reason to refuse the create.
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    };

    let mut client = connect(&config).await?;
    let response = client
        .call(&request)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    // `docker daemon` reads a different report; it is a separate branch so the
    // container list stays the shape every other verb prints.
    if matches!(action, DockerCliAction::Daemon) {
        let Response::DockerDaemon(report) = response else {
            bail!("unexpected reply: {response:?}");
        };
        for line in daemon_lines(&report) {
            println!("{line}");
        }
        return Ok(());
    }

    let Response::Docker(report) = response else {
        bail!("unexpected reply: {response:?}");
    };

    if let DockerCliAction::Create { name, .. } = &action {
        let created = if name.trim().is_empty() {
            report
                .containers
                .iter()
                .find(|container| !before.contains(&container.name))
        } else {
            report
                .containers
                .iter()
                .find(|container| &container.name == name)
        };
        match created {
            Some(container) => println!(
                "created `{}` ({}) as {} — {}",
                container.name, container.image, container.id, container.status
            ),
            None => bail!(
                "the daemon created a container, but it is not in the list — see `panelctl docker list`"
            ),
        }
    }

    if let DockerCliAction::Remove { id } = &action {
        // The daemon only takes hex ids (`valid_id`), so a name is not a
        // second spelling here — it is a refusal.
        if report
            .containers
            .iter()
            .all(|container| &container.id != id)
        {
            println!("`{id}` is gone");
        } else {
            bail!("`{id}` is still there — see `panelctl docker list`");
        }
    }

    if !report.available {
        println!("docker is not reachable on this host");
    }
    if let Some(note) = &report.note {
        println!("{note}");
    }

    // Images and stacks print their own tables: `docker list` stays the
    // container list, and a caller that asked for images gets images.
    match &action {
        DockerCliAction::Inventory => {
            for line in inventory_lines(&report) {
                println!("{line}");
            }
            return Ok(());
        }
        DockerCliAction::Df => {
            for line in disk_lines(&report) {
                println!("{line}");
            }
            return Ok(());
        }
        DockerCliAction::Images => {
            print_images(&report);
            return Ok(());
        }
        DockerCliAction::Pull { reference } => {
            let Some(job) = &report.pull else {
                bail!("the daemon reported no pull for `{reference}`");
            };
            println!("pull `{reference}` started as {}", job.unit);
            print_job(job);
            return Ok(());
        }
        DockerCliAction::Rmi { reference } => {
            let still_there = report.images.iter().any(|image| {
                image.id == *reference
                    || reference.starts_with(image.id.as_str())
                    || image.reference().as_deref() == Some(reference.as_str())
            });
            if still_there {
                bail!("`{reference}` is still there — see `panelctl docker images`");
            }
            println!("`{reference}` is gone");
            return Ok(());
        }
        DockerCliAction::Compose { action } => {
            match action {
                ComposeCliAction::List => print_stacks(&report),
                _ => {
                    let name = match action {
                        ComposeCliAction::Up { name }
                        | ComposeCliAction::Down { name }
                        | ComposeCliAction::Restart { name } => name,
                        ComposeCliAction::List => unreachable!("handled above"),
                    };
                    let Some(stack) = report.stacks.iter().find(|stack| &stack.name == name) else {
                        bail!("`{name}` is not a stack — see `panelctl docker compose list`");
                    };
                    println!(
                        "stack `{name}`: {} services, file {}",
                        stack.services, stack.file
                    );
                    match &stack.job {
                        Some(job) => print_job(job),
                        None => {
                            println!("no unit reported yet — `journalctl -u 'kodimans-compose-*'`")
                        }
                    }
                    return Ok(());
                }
            }
            return Ok(());
        }
        _ => {}
    }
    if report.containers.is_empty() {
        println!("no containers");
    }
    for container in &report.containers {
        println!(
            "{:<13} {:<24} {:<10} {:<12} {}{}",
            container.id,
            container.name,
            container.state,
            container.image,
            container.status,
            if container.actionable {
                ""
            } else {
                "  (not in docker_allowed_prefixes)"
            }
        );
    }
    Ok(())
}

/// The console view of the page's "Auslastung" column and its inventory card.
///
/// Lines instead of `println!` so the shape is assertable: `paneld` sends
/// `cpu`/`mem` only for a running container, and an empty list is a fact
/// ("no volumes"), not an error. The note at the end is the daemon's own
/// sentence about a call that failed — it never replaces the other blocks.
fn inventory_lines(report: &DockerReport) -> Vec<String> {
    let mut lines = Vec::new();
    let measured: Vec<&DockerContainerReport> = report
        .containers
        .iter()
        .filter(|container| container.cpu.is_some() || container.mem.is_some())
        .collect();
    if measured.is_empty() {
        lines.push("no usage sample (no running container, or `docker stats` failed)".to_string());
    }
    for container in measured {
        lines.push(format!(
            "{:<24} {:<8} {}",
            container.name,
            container.cpu.as_deref().unwrap_or("-"),
            container.mem.as_deref().unwrap_or("-")
        ));
    }

    lines.push(String::new());
    if report.volumes.is_empty() {
        lines.push("no volumes".to_string());
    } else {
        lines.push(format!("volumes ({})", report.volumes.len()));
        for volume in &report.volumes {
            lines.push(format!(
                "  {:<40} {:<10} {}",
                volume.name, volume.driver, volume.mountpoint
            ));
        }
    }

    lines.push(String::new());
    if report.networks.is_empty() {
        lines.push("no networks".to_string());
    } else {
        lines.push(format!("networks ({})", report.networks.len()));
        for network in &report.networks {
            lines.push(format!(
                "  {:<40} {:<10} {}",
                network.name, network.driver, network.scope
            ));
        }
    }

    if let Some(note) = &report.inventory_note {
        lines.push(String::new());
        lines.push(note.clone());
    }
    lines
}

/// One line per object type: `Images`, then counts, size, reclaimable share.
///
/// The console shape of the page's disk card. A host whose docker cannot answer
/// `docker system df` says so instead of printing an empty table.
fn disk_lines(report: &DockerReport) -> Vec<String> {
    if report.disk.is_empty() {
        return vec![
            "no `docker system df` (docker unavailable, or the daemon refused)".to_string(),
        ];
    }

    let mut lines = Vec::new();
    for row in &report.disk {
        let share = match row.percent {
            Some(percent) => format!("{percent:>3}%"),
            None => "   -".to_string(),
        };
        lines.push(format!(
            "{:<16} {:>4} total {:>4} active {:>9} {:>9} reclaimable {share}",
            row.kind, row.total, row.active, row.size, row.reclaimable
        ));
    }
    if let Some(note) = &report.inventory_note {
        lines.push(String::new());
        lines.push(note.clone());
    }
    lines
}

/// The console shape of `/docker/daemon`: the file, the modelled keys, and the
/// keys the panel leaves alone.
fn daemon_lines(report: &DockerDaemonReport) -> Vec<String> {
    let mut lines = vec![report.path.clone()];
    if !report.configured {
        lines.push("(no file - docker defaults apply)".to_string());
    }
    lines.push(format!(
        "registry-mirrors: {}",
        if report.registry_mirrors.is_empty() {
            "-".to_string()
        } else {
            report.registry_mirrors.join(", ")
        }
    ));
    lines.push(format!("log-driver:       {}", dash(&report.log_driver)));
    lines.push(format!(
        "log-opts:         max-size {}, max-file {}",
        dash(&report.log_max_size),
        dash(&report.log_max_file)
    ));
    lines.push(format!("cgroupdriver:     {}", dash(&report.cgroup_driver)));
    lines.push(format!("iptables:         {}", switch(report.iptables)));
    lines.push(format!("ipv6:             {}", switch(report.ipv6)));
    if !report.other_keys.is_empty() {
        lines.push(format!(
            "untouched keys:   {}",
            report.other_keys.join(", ")
        ));
    }
    if !report.other_log_opts.is_empty() {
        lines.push(format!(
            "untouched log-opts: {}",
            report.other_log_opts.join(", ")
        ));
    }
    lines
}

fn dash(raw: &str) -> &str {
    if raw.is_empty() {
        "-"
    } else {
        raw
    }
}

fn switch(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "not set (docker default)",
    }
}

/// One image per line: reference (or `<none>`), id, size, age.
fn print_images(report: &DockerReport) {
    if report.images.is_empty() {
        println!("no images");
        return;
    }
    for image in &report.images {
        let name = image.reference().unwrap_or_else(|| "<none>".to_string());
        println!(
            "{:<13} {:<40} {:<10} {}",
            image.id, name, image.size, image.created
        );
    }
}

/// One stack per line, then the last run of each with a journal.
fn print_stacks(report: &DockerReport) {
    if report.stacks.is_empty() {
        println!("no stacks (see `docker_stacks` in panel.toml)");
        return;
    }
    if !report.compose_available {
        println!(
            "{}",
            report
                .compose_note
                .as_deref()
                .unwrap_or("`docker compose` is missing on this host")
        );
    }
    for stack in &report.stacks {
        println!(
            "{:<24} {:<9} {}/{} running  {}{}",
            stack.name,
            format!("{} services", stack.services),
            stack.running,
            stack.containers,
            stack.file,
            if stack.written {
                ""
            } else {
                "  (not written yet)"
            }
        );
    }
    for stack in &report.stacks {
        if let Some(job) = &stack.job {
            if job.empty() {
                continue;
            }
            println!("\n{}", stack.name);
            print_job(job);
        }
    }
}

/// State plus the journal tail of one detached unit.
fn print_job(job: &DockerJobReport) {
    println!("  state: {}", job.active_state);
    for line in &job.log {
        println!("  {line}");
    }
    println!("  journalctl -u {}", job.unit);
}

/// the `/update` page, for a host without a browser session in reach.
async fn update(config: Config, action: UpdateAction) -> Result<()> {
    let request = match action {
        UpdateAction::Status => Request::UpdateStatus,
        UpdateAction::Start { target } => Request::UpdateStart { target },
        UpdateAction::Refresh => Request::UpdateRefresh,
    };

    let mut client = connect(&config).await?;
    let response = client
        .call(&request)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let Response::Update(report) = response else {
        bail!("unexpected reply: {response:?}");
    };

    // The unit name comes from the report, not from a copy of the prefix: the
    // daemon is the one that names its units.
    let started = match &request {
        Request::UpdateStart { target } => report.job(target),
        Request::UpdateRefresh => report.job("index"),
        _ => None,
    };
    if let Some(job) = started {
        println!("{} is running in its own systemd unit", job.unit);
        println!("watch it with: journalctl -u {} -f\n", job.unit);
    }
    print_update(&report);
    Ok(())
}

fn print_update(report: &panel_ipc::UpdateReport) {
    print!("{}", render_update(report));
}

/// What [`print_update`] writes, kept apart from stdout so that a test can read
/// it. The formatting is part of the contract: `packaging/smoke-test.sh` greps
/// the output for the package and for the index unit.
fn render_update(report: &panel_ipc::UpdateReport) -> String {
    let mut out = String::new();
    if !report.available {
        out.push_str("apt-get is not available on this host\n");
    }
    for package in &report.packages {
        let versions = match (&package.installed, &package.candidate) {
            (Some(now), Some(next)) if now != next => format!("{now} -> {next}"),
            (Some(now), _) => now.clone(),
            (None, Some(next)) => format!("(not installed) -> {next}"),
            (None, None) => "unknown".to_string(),
        };
        let state = if !package.known() {
            "no repository carries it"
        } else if package.installed.is_none() {
            "not installed"
        } else if package.installed == package.candidate {
            "up to date"
        } else {
            "upgrade available"
        };
        let service = match package.service.as_deref() {
            Some(state) => format!("  [{state}]"),
            None => String::new(),
        };
        out.push_str(&format!(
            "{:<7} {:<16} {:<28} {}{}\n",
            package.id, package.package, versions, state, service
        ));
    }
    if let Some(note) = &report.note {
        out.push_str(&format!("\n{note}\n"));
    }
    // A unit that never ran gets no card — one exception: the index. It belongs
    // to no target, and its unit name is the way out of a stale "up to date"
    // (that column comes from the lists `apt-get update` wrote). The page shows
    // a button at this place; the CLI has to name the command instead.
    if let Some(index) = report.job("index") {
        if index.empty() {
            out.push_str(&format!(
                "\n{}  {}  has never run — `panelctl update refresh` refreshes the package index\n",
                index.id, index.unit
            ));
        }
    }
    for job in &report.jobs {
        if job.empty() {
            continue;
        }
        out.push_str(&format!(
            "\n{}  {}  {}\n",
            job.id, job.unit, job.active_state
        ));
        for line in &job.log {
            out.push_str(&format!("  {line}\n"));
        }
    }
    out
}

/// Rust ignores `SIGPIPE`, so the next `println!` after a reader went away
/// panics with "failed printing to stdout: Broken pipe" and a backtrace.
/// A pipeline does that on purpose: `panelctl git key demo | grep -q
/// '^ssh-ed25519 '` closes the pipe after the first match, and the smoke test
/// does exactly that. With the default handler the process ends quietly like
/// every other Unix tool — the exit status of the pipeline is `grep`'s anyway.
#[cfg(unix)]
fn restore_sigpipe() {
    // SAFETY: installing SIG_DFL for SIGPIPE is async-signal-safe and only
    // restores the disposition the C runtime starts with.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
fn restore_sigpipe() {}

/// `account list` / `account password`: the way back in without a session.
async fn account(config: Config, action: AccountAction) -> Result<()> {
    match action {
        AccountAction::List => {
            let accounts = accounts::list(&config).await?;
            println!("{}", config.db_path().display());
            if accounts.is_empty() {
                println!("  no accounts yet — the setup wizard creates the first one");
                return Ok(());
            }
            for entry in accounts {
                println!("  {:<24} {}", entry.username, entry.role);
            }
            println!("\nreset a password: panelctl account password <username>");
        }
        AccountAction::Password {
            username,
            stdin,
            yes,
        } => {
            confirm_reset(&config, &username, yes).await?;
            let password = accounts::read_password(stdin)?;
            let revoked = accounts::set_password(&config, &username, &password).await?;
            println!("password for `{username}` changed, {revoked} session(s) revoked");
            println!("the login form accepts it at once; no restart needed");
        }
    }
    Ok(())
}

/// Whether `account password` may write, has to ask, or has to refuse.
#[derive(Debug, PartialEq, Eq)]
enum Confirmation {
    /// `--yes` was given: the caller said it wants this.
    Given,
    /// No `--yes`, but a terminal is there to ask on.
    Ask,
    /// No `--yes` and no terminal: refuse. A pipe is not consent.
    Refuse,
}

fn confirmation(yes: bool, stdin_is_terminal: bool) -> Confirmation {
    match (yes, stdin_is_terminal) {
        (true, _) => Confirmation::Given,
        (false, true) => Confirmation::Ask,
        (false, false) => Confirmation::Refuse,
    }
}

/// The answer that lets the reset through: `yes`, `y`, `ja` or `j`.
fn answer_is_yes(answer: &str) -> bool {
    matches!(answer.trim(), "yes" | "y" | "ja" | "j")
}

/// Ask before a reset overwrites a password nobody handed to us.
///
/// A reset revokes every session and locks out whoever knows the old password,
/// so it must never happen as a side effect of a half-typed command: `--yes` in
/// a script, a typed `yes` on a terminal, nothing otherwise. A name that is not
/// in the account list is left to `set_password`, which reports it.
async fn confirm_reset(config: &Config, username: &str, yes: bool) -> Result<()> {
    let role = accounts::list(config)
        .await?
        .into_iter()
        .find(|entry| entry.username == username)
        .map(|entry| entry.role);
    let Some(role) = role else {
        return Ok(());
    };

    match confirmation(yes, std::io::stdin().is_terminal()) {
        Confirmation::Given => Ok(()),
        Confirmation::Refuse => bail!(
            "refusing to reset the password of `{username}` ({role}) without \
             confirmation: it revokes its sessions and locks out whoever knows \
             the old one. Pass --yes when that is what you want — or ask the \
             account's owner for the password instead of replacing it."
        ),
        Confirmation::Ask => {
            eprint!(
                "Reset the password of `{username}` ({role}) and revoke its \
                 sessions? Type `yes` to continue: "
            );
            let mut answer = String::new();
            std::io::stdin()
                .read_line(&mut answer)
                .context("cannot read the confirmation")?;
            if answer_is_yes(&answer) {
                Ok(())
            } else {
                bail!("aborted, nothing changed")
            }
        }
    }
}

fn build_spec(
    name: String,
    domain: String,
    aliases: Vec<String>,
    proxy: Option<String>,
    preset: String,
    tls: String,
    php: Option<String>,
) -> Result<SiteSpec> {
    let kind = match proxy {
        Some(target) => SiteKind::ReverseProxy {
            upstream: Upstream::parse(&target)?,
        },
        None => SiteKind::Static,
    };

    let preset: RewritePreset = preset.parse()?;
    let tls: TlsState = tls.parse()?;
    let php: Option<PhpVersion> = php.map(|v| v.parse()).transpose()?;

    let spec = SiteSpec::new(&name, &domain, aliases, kind, preset)?
        .with_tls(tls)
        .with_php(php);
    spec.validate()?;
    Ok(spec)
}

async fn site(config: Config, action: SiteAction) -> Result<()> {
    let mut client = connect(&config).await?;

    let request = match action {
        SiteAction::Apply {
            name,
            domain,
            aliases,
            proxy,
            preset,
            tls,
            php,
        } => Request::SiteApply {
            spec: build_spec(name, domain, aliases, proxy, preset, tls, php)?,
        },
        SiteAction::Remove { slug } => Request::SiteRemove { slug },
        SiteAction::DnsStart { slug, domain } => Request::AcmeDnsStart {
            slug,
            domains: domain,
        },
        SiteAction::DnsFinish { slug } => Request::AcmeDnsFinish { slug },
    };

    match client.call(&request).await? {
        Response::SiteApplied(report) => {
            println!("site `{}` applied", report.slug);
            println!("  config  {}", report.config_path);
            println!("  docroot {}", report.docroot);
            println!("  reload  {}", report.reloaded);
            if !report.nginx_output.is_empty() {
                println!("  nginx   {}", report.nginx_output);
            }
        }
        Response::AcmeDnsChallenge { slug, records } => {
            println!("dns-01 order open for `{slug}`");
            for record in &records {
                println!("  {} IN TXT \"{}\"", record.name, record.value);
            }
            if records.is_empty() {
                println!("  (the CA reused a recent validation, no record needed)");
            }
            println!("publish the records, wait for the zone to answer, then:");
            println!("  panelctl site dns-finish {slug}");
        }
        Response::Certificate(report) => {
            println!("certificate for `{}`: {:?}", report.slug, report.state);
            println!("  fullchain {}", report.fullchain);
            if !report.names.is_empty() {
                println!("  names     {}", report.names.join(", "));
            }
            // The vhost deliberately stays with `site apply`: one code path
            // renders it, so a CLI run cannot end up with a different config.
            println!("render the vhost with: panelctl site apply … (domains as before)");
        }
        Response::Ok => println!("ok"),
        other => println!("{other:?}"),
    }

    Ok(())
}

/// `deploy zip|git`: create a release and make it the active one.
///
/// The daemon owns the filesystem; this side only transports bytes and prints
/// what came back. The limits (`MAX_UPLOAD_BYTES`, `UPLOAD_CHUNK_BYTES`) are
/// the protocol's, so an archive the web layer accepts is accepted here too.
async fn deploy(config: Config, action: DeployAction) -> Result<()> {
    let mut client = connect(&config).await?;

    match action {
        DeployAction::Git {
            slug,
            repo,
            branch,
            token_file,
            token_user,
        } => {
            // Read the token from a file: the CLI never puts it on a command
            // line, where `ps` would show it, and never prints it back.
            let token = match token_file {
                Some(path) => {
                    let raw = std::fs::read_to_string(&path)
                        .with_context(|| format!("cannot read token file {}", path.display()))?;
                    Some(raw.trim().to_string())
                }
                None => None,
            }
            .filter(|token| !token.is_empty());
            let token_user = Some(token_user).filter(|user| !user.is_empty());

            let request = Request::GitPull {
                slug,
                url: repo,
                branch,
                token,
                token_user,
            };
            match client.call(&request).await? {
                Response::GitDeployed(report) => {
                    println!("deployed `{}` from git", report.slug);
                    println!("  release {}", report.release);
                    println!("  commit  {}", report.commit);
                    println!("  files   {}", report.files);
                    println!("  bytes   {}", report.bytes);
                }
                Response::Error(err) => bail!("deploy failed: {err}"),
                other => bail!("unexpected answer to GitPull: {other:?}"),
            }
        }
        DeployAction::Zip { slug, file } => deploy_zip(&mut client, &slug, &file).await?,
    }

    Ok(())
}

/// `DeployBegin` → one `DeployChunk` per 512 KiB → `DeployCommit`.
async fn deploy_zip(client: &mut Client, slug: &str, file: &Path) -> Result<()> {
    let bytes = std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    if bytes.len() as u64 > MAX_UPLOAD_BYTES {
        bail!(
            "{} is {} bytes, the limit is {MAX_UPLOAD_BYTES}",
            file.display(),
            bytes.len()
        );
    }

    let request = Request::DeployBegin {
        slug: slug.to_string(),
    };
    let upload = match client.call(&request).await? {
        Response::DeployStarted { upload, max_bytes } => {
            // The daemon re-checks the size; failing here keeps a staging file
            // from being created for an archive that cannot fit anyway.
            if bytes.len() as u64 > max_bytes {
                bail!(
                    "{} is {} bytes, paneld accepts at most {max_bytes}",
                    file.display(),
                    bytes.len()
                );
            }
            upload
        }
        Response::Error(err) => bail!("cannot start the upload: {err}"),
        other => bail!("unexpected answer to DeployBegin: {other:?}"),
    };

    for chunk in bytes.chunks(UPLOAD_CHUNK_BYTES) {
        let request = Request::DeployChunk {
            upload: upload.clone(),
            data: encode_upload_chunk(chunk),
        };
        match client.call(&request).await {
            Ok(Response::Ok) => {}
            Ok(Response::Error(err)) => {
                abort(client, &upload).await;
                bail!("upload failed: {err}");
            }
            Ok(other) => {
                abort(client, &upload).await;
                bail!("unexpected answer to DeployChunk: {other:?}");
            }
            // A broken connection leaves the staging file behind; paneld purges
            // it after `STALE_UPLOAD_AGE`, so there is nobody left to tell.
            Err(err) => return Err(err).context("paneld closed the connection during the upload"),
        }
    }

    // `DeployCommit` drops the staging entry itself, so no abort on failure.
    let request = Request::DeployCommit { upload };
    match client.call(&request).await? {
        Response::Deployed(report) => {
            println!("deployed `{}` from {}", report.slug, file.display());
            println!("  release {}", report.release);
            println!("  files   {}", report.files);
            println!("  bytes   {}", report.bytes);
            Ok(())
        }
        Response::Error(err) => bail!("deploy failed: {err}"),
        other => bail!("unexpected answer to DeployCommit: {other:?}"),
    }
}

/// Best effort: a staging file that survives is purged by paneld later.
async fn abort(client: &mut Client, upload: &str) {
    let request = Request::DeployAbort {
        upload: upload.to_string(),
    };
    if let Err(err) = client.call(&request).await {
        eprintln!("warning: cannot abort upload {upload}: {err}");
    }
}

/// `release list|activate|remove`: rollback and cleanup without the web UI.
async fn release(config: Config, action: ReleaseAction) -> Result<()> {
    let mut client = connect(&config).await?;

    match action {
        ReleaseAction::List { slug } => {
            let request = Request::ReleaseList { slug };
            match client.call(&request).await? {
                Response::Releases(report) => {
                    if report.releases.is_empty() {
                        println!("no releases for `{}`", report.slug);
                    }
                    for name in &report.releases {
                        if report.active.as_ref() == Some(name) {
                            println!("{name} (active)");
                        } else {
                            println!("{name}");
                        }
                    }
                    Ok(())
                }
                Response::Error(err) => bail!("cannot list releases: {err}"),
                other => bail!("unexpected answer to ReleaseList: {other:?}"),
            }
        }
        ReleaseAction::Activate { slug, release } => {
            let request = Request::ReleaseActivate {
                slug,
                release: release.clone(),
            };
            match client.call(&request).await? {
                Response::Ok => {
                    println!("release `{release}` is now active");
                    Ok(())
                }
                Response::Error(err) => bail!("cannot activate `{release}`: {err}"),
                other => bail!("unexpected answer to ReleaseActivate: {other:?}"),
            }
        }
        ReleaseAction::Remove { slug, release } => {
            let request = Request::ReleaseRemove {
                slug,
                release: release.clone(),
            };
            match client.call(&request).await? {
                Response::Ok => {
                    println!("release `{release}` removed");
                    Ok(())
                }
                Response::Error(err) => bail!("cannot remove `{release}`: {err}"),
                other => bail!("unexpected answer to ReleaseRemove: {other:?}"),
            }
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

fn print_config(config: Config) -> Result<()> {
    let layout = config.layout();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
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
            "audit_keep_days": config.audit_keep_days,
            "socket": layout.socket_path(),
            "token": layout.token_path(),
            "db": config.db_path(),
        }))?
    );
    Ok(())
}

async fn ping(config: Config) -> Result<()> {
    let mut client = connect(&config).await?;

    let version = client.ping().await?;
    println!("pong from paneld {version}");
    Ok(())
}

/// `panelctl uptime`: the daemon's probe cache, one line per site and unit.
///
/// It reads the same cache the page paints and the alert scan feeds, so a run
/// here and a red row in the panel cannot disagree. Exit code 2 when a site or
/// a unit is down — a check script can react without parsing the text.
async fn uptime(config: Config) -> Result<()> {
    let mut client = connect(&config).await?;
    let response = client
        .call(&Request::Uptime)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let Response::Uptime(report) = response else {
        bail!("unexpected reply: {response:?}");
    };

    match report.checked_at {
        Some(at) => println!(
            "last probe round {} (every {}s)",
            local_stamp(at).unwrap_or_else(|| at.to_string()),
            report.interval_secs
        ),
        None => println!("the first probe round has not finished yet"),
    }
    if report.sites.is_empty() {
        println!("no site has a vhost to probe");
    }
    for site in &report.sites {
        let state = site.state();
        // Latency only means something for an answer; otherwise the streak is
        // the interesting number. The labels are spelled out here instead of
        // using `UptimeState::label`, which is German for the page.
        let (label, detail) = match (state, site.last_ms) {
            (UptimeState::Up, Some(millis)) => ("up", format!("{millis} ms")),
            (UptimeState::Up, None) => ("up", "-".to_string()),
            (UptimeState::Pending, _) => ("pending", "-".to_string()),
            (UptimeState::Down, _) => ("down", format!("{} failed in a row", site.failures)),
        };
        println!(
            "{:<20} {:<8} {:>16}  {}",
            site.slug, label, detail, site.domain
        );
    }
    for unit in &report.units {
        println!(
            "{:<20} {:<8} {}{}",
            unit.unit,
            if unit.failed { "failed" } else { "active" },
            unit.description,
            if unit.critical { "  [critical]" } else { "" }
        );
    }

    let down = report
        .sites
        .iter()
        .filter(|site| site.state() == UptimeState::Down)
        .count();
    let failed = report.failed_units().count();
    if down > 0 || failed > 0 {
        println!("\n{down} site(s) down, {failed} unit(s) failed");
        std::process::exit(2);
    }
    Ok(())
}

/// Print the last restore probe — or start one and wait for it.
///
/// Exit 2 when the last run failed (a script can mail that), 1 when the probe
/// never ran: "no evidence" is not "everything is fine".
async fn backup_probe(config: Config, run: bool) -> Result<()> {
    let mut client = connect(&config).await?;

    if run {
        match client
            .call(&Request::BackupProbeRun)
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))?
        {
            Response::BackupProbeStarted => println!("probe started, waiting for the report"),
            Response::Error(error) => {
                bail!("cannot start the probe: {} ({})", error.message, error.code)
            }
            other => bail!("unexpected reply: {other:?}"),
        }

        // The daemon answers `busy` for a started job and writes the report
        // when it is done; polling keeps the connection short.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30 * 60);
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let report = fetch_probe(&mut client).await?;
            if !report.running {
                break;
            }
            if std::time::Instant::now() > deadline {
                bail!("the probe did not finish within 30 minutes");
            }
        }
    }

    let report = fetch_probe(&mut client).await?;
    let Some(at) = report.at else {
        println!("no restore probe has run yet — `panelctl backup-probe --run` starts one");
        println!("backup directory: {}", report.dir);
        std::process::exit(1);
    };

    println!(
        "restore probe: {}",
        if report.ok { "passed" } else { "FAILED" }
    );
    println!(
        "  last run {} ({}s)",
        local_stamp(at).unwrap_or_else(|| at.to_string()),
        report.duration_secs
    );
    println!(
        "  {} site(s), {} with a manifest, {} file(s), {} bytes, {} skipped",
        report.sites, report.releases, report.files, report.bytes, report.skipped
    );
    for part in &report.parts {
        println!(
            "  {:<8} {:<8} {}",
            probe_kind(part.kind),
            probe_state(part.status),
            part.detail
        );
    }
    for problem in &report.problems {
        println!("  - {problem}");
    }

    if !report.ok {
        std::process::exit(2);
    }
    Ok(())
}

async fn fetch_probe(client: &mut Client) -> Result<panel_ipc::BackupProbeReport> {
    match client
        .call(&Request::BackupProbe)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?
    {
        Response::BackupProbe(report) => Ok(report),
        other => bail!("unexpected reply: {other:?}"),
    }
}

fn probe_kind(kind: panel_ipc::BackupKind) -> &'static str {
    match kind {
        panel_ipc::BackupKind::Database => "database",
        panel_ipc::BackupKind::PaneldEtc => "etc",
        panel_ipc::BackupKind::NginxSites => "nginx",
        panel_ipc::BackupKind::Www => "www",
        panel_ipc::BackupKind::Other => "other",
    }
}

fn probe_state(state: panel_ipc::BackupProbeStatus) -> &'static str {
    match state {
        panel_ipc::BackupProbeStatus::Ok => "ok",
        panel_ipc::BackupProbeStatus::Failed => "FAILED",
        panel_ipc::BackupProbeStatus::Missing => "missing",
    }
}

/// Open one connection to `paneld` with the token from the runtime directory.
///
/// Every subcommand that talks to the daemon starts here, so a missing socket
/// and a missing token produce the same two messages instead of five variants.
async fn connect(config: &Config) -> Result<Client> {
    let layout = config.layout();
    let token = read_token(&layout)?;
    Client::connect(layout.socket_path(), &token)
        .await
        .context("cannot reach paneld (is it running?)")
}

fn read_token(layout: &panel_system::Layout) -> Result<String> {
    let path = layout.token_path();
    std::fs::read_to_string(&path)
        .map(|token| token.trim().to_string())
        .with_context(|| format!("cannot read IPC token at {}", path.display()))
}

fn doctor(config: Config) -> Result<()> {
    let layout = config.layout();
    let installer = NginxInstaller::new(config.clone());

    println!("Kodimans Server Panel {}", panel_system::VERSION);
    println!("profile      {}", config.profile.as_str());
    println!("root         {}", layout.root.display());
    println!("nginx        {}", config.nginx_bin.display());
    println!("nginx ver    {}", installer.nginx_version());
    println!("reload       {}", config.reload.as_str());
    println!("http port    {}", config.http_port);
    println!("https port   {}", config.https_port);
    println!("ui listen    {}", config.listen);
    println!(
        "acme         {}",
        config
            .acme()
            .map(|acme| acme.directory)
            .unwrap_or_else(|| "disabled (acme_email is missing)".to_string())
    );
    println!("socket       {}", layout.socket_path().display());
    println!("token        {}", layout.token_path().display());
    println!("database     {}", config.db_path().display());
    println!(
        "group        {}",
        match config.group.as_deref() {
            Some(name) => match panel_system::resolve_gid(name) {
                Ok(gid) => format!("{name} (gid {gid})"),
                Err(err) => format!("{name} — {err}"),
            },
            None => "none (socket and token are root-only)".to_string(),
        }
    );
    // The UI prunes the log itself, so this is a property of panel-web, not of
    // the daemon - `doctor` still prints it because it explains the log size.
    println!(
        "audit keep   {}",
        match config.audit_keep_days {
            Some(days) => format!("{days} days"),
            None => "forever (audit_keep_days is not set)".to_string(),
        }
    );

    println!("\npaths:");
    for (label, path) in [
        ("www", &layout.www),
        ("logs", &layout.logs),
        ("sites-available", &layout.sites_available),
        ("sites-enabled", &layout.sites_enabled),
        ("certs", &layout.ssl),
        ("run", &layout.run),
    ] {
        println!(
            "  {label:<16} {:<8} {}",
            if path.exists() { "ok" } else { "missing" },
            path.display()
        );
    }

    println!("\ndaemon:");
    match read_token(&layout) {
        Err(err) => println!("  token unreadable: {err}"),
        Ok(token) => {
            let rt = runtime()?;
            let socket = layout.socket_path();
            let outcome = rt.block_on(async {
                let attempt =
                    tokio::time::timeout(Duration::from_secs(2), Client::connect(&socket, &token))
                        .await;
                match attempt {
                    Ok(Ok(mut client)) => match client.call(&Request::Ping).await {
                        Ok(panel_ipc::Response::Pong { version }) => {
                            format!("reachable, paneld {version}")
                        }
                        Ok(other) => format!("unexpected reply: {other:?}"),
                        Err(err) => format!("handshake failed: {err}"),
                    },
                    Ok(Err(err)) => format!("not reachable: {err}"),
                    Err(_) => "not reachable: timeout".to_string(),
                }
            });
            println!("  {outcome}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Command {
        Cli::try_parse_from(args)
            .unwrap_or_else(|err| panic!("{args:?} must parse: {err}"))
            .command
    }

    #[test]
    fn uptime_is_a_bare_subcommand() {
        assert!(matches!(parse(&["panelctl", "uptime"]), Command::Uptime));
    }

    /// The integrity check takes the slug as its only argument, so a script
    /// cannot forget which site it asked about.
    #[test]
    fn integrity_takes_the_slug() {
        assert!(matches!(
            parse(&["panelctl", "integrity", "demo"]),
            Command::Integrity { slug } if slug == "demo"
        ));
        assert!(Cli::try_parse_from(["panelctl", "integrity"]).is_err());
    }

    /// `--run` is the only thing that starts a probe; without it the command
    /// reads, so a cron wrapper cannot kick off gigabytes by accident.
    #[test]
    fn the_restore_probe_reads_unless_run_is_given() {
        assert!(matches!(
            parse(&["panelctl", "backup-probe"]),
            Command::BackupProbe { run: false }
        ));
        assert!(matches!(
            parse(&["panelctl", "backup-probe", "--run"]),
            Command::BackupProbe { run: true }
        ));
    }

    /// Byte sizes are printed in the unit an operator reads.
    #[test]
    fn sizes_are_printed_in_a_readable_unit() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1023), "1023 B");
        assert_eq!(human(4096), "4.0 KiB");
        assert_eq!(human(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(human(2 * 1024 * 1024 * 1024), "2.0 GiB");
    }

    #[test]
    fn docker_inventory_is_a_subcommand() {
        assert!(matches!(
            parse(&["panelctl", "docker", "inventory"]),
            Command::Docker {
                action: DockerCliAction::Inventory
            }
        ));
    }

    /// The console shape of the page's inventory card: one usage line per
    /// measured container, both lists with a count, and the daemon's sentence
    /// last. A stopped container contributes nothing — the page shows a dash
    /// because the row exists, the console only has rows it can fill.
    #[test]
    fn inventory_lines_show_usage_lists_and_the_note() {
        let container = |name: &str, cpu: Option<&str>| DockerContainerReport {
            id: "0f1e2d3c4b5a".into(),
            name: name.into(),
            image: "nginx:alpine".into(),
            state: if cpu.is_some() { "running" } else { "exited" }.into(),
            status: "Up 3 hours".into(),
            ports: "0.0.0.0:8080->80/tcp".into(),
            actionable: true,
            cpu: cpu.map(str::to_string),
            mem: cpu.map(|_| "6.734MiB / 128MiB".to_string()),
        };
        let report = DockerReport {
            available: true,
            note: None,
            allowed_prefixes: vec!["shop-".into()],
            templates: Vec::new(),
            catalog: Vec::new(),
            containers: vec![
                container("shop-web-1", Some("0.15%")),
                container("shop-db-1", None),
            ],
            images: Vec::new(),
            stacks: Vec::new(),
            compose_available: false,
            compose_note: None,
            pull: None,
            volumes: vec![panel_ipc::DockerVolumeReport {
                name: "shop_html".into(),
                driver: "local".into(),
                mountpoint: "/var/lib/docker/volumes/shop_html/_data".into(),
            }],
            networks: vec![panel_ipc::DockerNetworkReport {
                name: "shop_default".into(),
                driver: "bridge".into(),
                scope: "local".into(),
            }],
            disk: vec![panel_ipc::DockerDiskReport {
                kind: "Images".into(),
                total: 5,
                active: 2,
                size: "1.2GB".into(),
                reclaimable: "800MB".into(),
                percent: Some(66),
            }],
            inventory_note: Some("`docker network ls` schlug fehl: exit status 1".into()),
        };

        let lines = inventory_lines(&report);
        assert!(
            lines[0].starts_with("shop-web-1 ")
                && lines[0].contains("0.15%")
                && lines[0].ends_with("6.734MiB / 128MiB"),
            "{lines:?}"
        );
        assert!(
            lines.iter().all(|line| !line.starts_with("shop-db-1")),
            "ein gestoppter Container hat keinen Messpunkt: {lines:?}"
        );
        assert!(lines.contains(&"volumes (1)".to_string()), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|line| line.contains("shop_html") && line.ends_with("/_data")),
            "{lines:?}"
        );
        assert!(lines.contains(&"networks (1)".to_string()), "{lines:?}");
        assert_eq!(
            lines.last().map(String::as_str),
            Some("`docker network ls` schlug fehl: exit status 1"),
            "die Notiz steht am Ende und ersetzt keinen Block"
        );

        // A host with nothing to show says so instead of printing nothing.
        let empty = DockerReport {
            containers: Vec::new(),
            volumes: Vec::new(),
            networks: Vec::new(),
            disk: Vec::new(),
            inventory_note: None,
            ..report
        };
        let lines = inventory_lines(&empty);
        assert!(lines[0].starts_with("no usage sample"), "{lines:?}");
        assert!(lines.contains(&"no volumes".to_string()), "{lines:?}");
        assert!(lines.contains(&"no networks".to_string()), "{lines:?}");
        assert_eq!(lines.last().map(String::as_str), Some("no networks"));
    }

    /// `panelctl docker df`: one line per type, the share right-aligned, and a
    /// row without a share gets a dash instead of `0%`.
    #[test]
    fn disk_lines_show_sizes_and_shares() {
        let report = DockerReport {
            available: true,
            note: None,
            disk: vec![
                panel_ipc::DockerDiskReport {
                    kind: "Images".into(),
                    total: 5,
                    active: 2,
                    size: "1.2GB".into(),
                    reclaimable: "800MB".into(),
                    percent: Some(66),
                },
                panel_ipc::DockerDiskReport {
                    kind: "Build Cache".into(),
                    total: 10,
                    active: 0,
                    size: "0B".into(),
                    reclaimable: "0B".into(),
                    percent: None,
                },
            ],
            ..DockerReport::default()
        };

        let lines = disk_lines(&report);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("Images"), "{lines:?}");
        assert!(lines[0].contains("1.2GB"), "{lines:?}");
        assert!(lines[0].contains("800MB"), "{lines:?}");
        assert!(lines[0].ends_with(" 66%"), "{lines:?}");
        assert!(
            lines[1].ends_with("   -"),
            "ohne Anteil steht ein Strich, keine 0: {lines:?}"
        );

        // A host without `system df` says so instead of printing nothing.
        let empty = DockerReport {
            disk: Vec::new(),
            ..DockerReport::default()
        };
        let lines = disk_lines(&empty);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("no `docker system df`"), "{lines:?}");
    }

    /// `panelctl docker daemon`: the modelled keys, the file and the keys the
    /// panel leaves alone — read-only, like the page's list.
    #[test]
    fn daemon_lines_show_the_modelled_keys() {
        let report = DockerDaemonReport {
            path: "/etc/docker/daemon.json".into(),
            configured: true,
            registry_mirrors: vec!["https://mirror.example.com".into()],
            log_driver: "json-file".into(),
            log_max_size: "10m".into(),
            log_max_file: "3".into(),
            cgroup_driver: String::new(),
            iptables: Some(true),
            ipv6: None,
            other_keys: vec!["data-root".into()],
            other_log_opts: vec!["tag".into()],
            changed: Vec::new(),
        };

        let lines = daemon_lines(&report);
        assert_eq!(lines[0], "/etc/docker/daemon.json", "{lines:?}");
        assert!(lines.contains(&"registry-mirrors: https://mirror.example.com".to_string()));
        assert!(lines.iter().any(|line| line.contains("max-size 10m")));
        assert!(lines
            .iter()
            .any(|line| line.contains("iptables:         yes")));
        assert!(lines
            .iter()
            .any(|line| line.contains("ipv6:             not set (docker default)")));
        assert!(lines
            .iter()
            .any(|line| line.contains("untouched keys:   data-root")));
        assert!(lines
            .iter()
            .any(|line| line.contains("untouched log-opts: tag")));

        // A host without the file says so instead of printing empty values.
        let fresh = DockerDaemonReport {
            configured: false,
            ..DockerDaemonReport::default()
        };
        let lines = daemon_lines(&fresh);
        assert!(
            lines.iter().any(|line| line.contains("docker defaults")),
            "{lines:?}"
        );
    }

    #[test]
    fn parses_zip_deploy_with_file_and_slug() {
        match parse(&[
            "panelctl",
            "deploy",
            "zip",
            "demo",
            "--file",
            "/tmp/site.zip",
        ]) {
            Command::Deploy {
                action: DeployAction::Zip { slug, file },
            } => {
                assert_eq!(slug, "demo");
                assert_eq!(file, PathBuf::from("/tmp/site.zip"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn zip_deploy_requires_a_file() {
        assert!(Cli::try_parse_from(["panelctl", "deploy", "zip", "demo"]).is_err());
    }

    /// A host that never refreshed the index still has to learn its unit name:
    /// `packaging/smoke-test.sh` greps for exactly this line, and without it the
    /// operator has no hint that `apt-get update` is the way out of a stale
    /// "up to date".
    #[test]
    fn update_status_names_the_index_unit_even_before_it_ran() {
        let job = |id: &str, unit: &str, state: &str, log: &[&str]| panel_ipc::UpdateJobReport {
            id: id.to_string(),
            unit: unit.to_string(),
            active_state: state.to_string(),
            log: log.iter().map(|line| line.to_string()).collect(),
        };
        let report = |jobs: Vec<panel_ipc::UpdateJobReport>| panel_ipc::UpdateReport {
            available: true,
            note: None,
            packages: vec![panel_ipc::UpdatePackageReport {
                id: "panel".to_string(),
                label: "Panel".to_string(),
                package: "kodimans-panel".to_string(),
                installed: Some("0.2.7".to_string()),
                candidate: Some("0.2.7".to_string()),
                service: None,
            }],
            jobs,
        };

        let text = render_update(&report(vec![
            job("index", "kodimans-update-index", "inactive", &[]),
            job("panel", "kodimans-update-panel", "inactive", &[]),
        ]));

        assert!(text.contains("kodimans-panel"), "{text}");
        assert!(text.contains("kodimans-update-index"), "{text}");
        assert!(text.contains("panelctl update refresh"), "{text}");
        // The target's own never-run unit stays out of the way — one exception
        // is enough, and a second empty card would be noise.
        assert!(!text.contains("kodimans-update-panel"), "{text}");
    }

    /// Once the index ran, its log is the card — the hint must not appear twice.
    #[test]
    fn a_finished_index_run_is_one_block() {
        let report = panel_ipc::UpdateReport {
            available: true,
            note: None,
            packages: Vec::new(),
            jobs: vec![panel_ipc::UpdateJobReport {
                id: "index".to_string(),
                unit: "kodimans-update-index".to_string(),
                active_state: "inactive".to_string(),
                log: vec!["Hit:1 http://archive.ubuntu.com stable InRelease".to_string()],
            }],
        };

        let text = render_update(&report);

        assert_eq!(text.matches("kodimans-update-index").count(), 1, "{text}");
        assert!(!text.contains("has never run"), "{text}");
        assert!(text.contains("Hit:1"), "{text}");
    }

    #[test]
    fn update_status_and_start_parse() {
        match parse(&["panelctl", "update", "status"]) {
            Command::Update {
                action: UpdateAction::Status,
            } => {}
            other => panic!("unexpected command: {other:?}"),
        }
        match parse(&["panelctl", "update", "start", "panel"]) {
            Command::Update {
                action: UpdateAction::Start { target },
            } => assert_eq!(target, "panel"),
            other => panic!("unexpected command: {other:?}"),
        }
        // No implicit target: `update start` alone must not guess.
        assert!(Cli::try_parse_from(["panelctl", "update", "start"]).is_err());
        assert!(Cli::try_parse_from(["panelctl", "update"]).is_err());
        // `refresh` takes nothing: no repository, no package.
        match parse(&["panelctl", "update", "refresh"]) {
            Command::Update {
                action: UpdateAction::Refresh,
            } => {}
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(Cli::try_parse_from(["panelctl", "update", "refresh", "panel"]).is_err());
    }

    #[test]
    fn docker_list_and_remove_parse() {
        match parse(&["panelctl", "docker", "list"]) {
            Command::Docker {
                action: DockerCliAction::List,
            } => {}
            other => panic!("unexpected command: {other:?}"),
        }
        match parse(&["panelctl", "docker", "remove", "shop-web-old"]) {
            Command::Docker {
                action: DockerCliAction::Remove { id },
            } => assert_eq!(id, "shop-web-old"),
            other => panic!("unexpected command: {other:?}"),
        }
        // A remove without a container would be a guess.
        assert!(Cli::try_parse_from(["panelctl", "docker", "remove"]).is_err());
    }

    /// Images and stacks are the same daemon calls as the page: a reference is
    /// one argument, a stack verb is one of three.
    #[test]
    fn docker_images_and_compose_parse() {
        match parse(&["panelctl", "docker", "images"]) {
            Command::Docker {
                action: DockerCliAction::Images,
            } => {}
            other => panic!("unexpected command: {other:?}"),
        }
        match parse(&["panelctl", "docker", "pull", "nginx:alpine"]) {
            Command::Docker {
                action: DockerCliAction::Pull { reference },
            } => assert_eq!(reference, "nginx:alpine"),
            other => panic!("unexpected command: {other:?}"),
        }
        match parse(&["panelctl", "docker", "rmi", "aa11bb22cc33"]) {
            Command::Docker {
                action: DockerCliAction::Rmi { reference },
            } => assert_eq!(reference, "aa11bb22cc33"),
            other => panic!("unexpected command: {other:?}"),
        }
        match parse(&["panelctl", "docker", "compose", "up", "shop"]) {
            Command::Docker {
                action:
                    DockerCliAction::Compose {
                        action: ComposeCliAction::Up { name },
                    },
            } => assert_eq!(name, "shop"),
            other => panic!("unexpected command: {other:?}"),
        }
        match parse(&["panelctl", "docker", "compose", "list"]) {
            Command::Docker {
                action:
                    DockerCliAction::Compose {
                        action: ComposeCliAction::List,
                    },
            } => {}
            other => panic!("unexpected command: {other:?}"),
        }
        // `save` and `rm` do not exist: the file is generated from panel.toml.
        assert!(Cli::try_parse_from(["panelctl", "docker", "compose", "save"]).is_err());
        assert!(Cli::try_parse_from(["panelctl", "docker", "compose", "rm"]).is_err());
        assert!(Cli::try_parse_from(["panelctl", "docker", "pull"]).is_err());
    }

    #[test]
    fn docker_create_parses_with_and_without_a_tag() {
        match parse(&[
            "panelctl",
            "docker",
            "create",
            "--template",
            "nginx",
            "--name",
            "shop-web-1",
        ]) {
            Command::Docker {
                action:
                    DockerCliAction::Create {
                        template,
                        name,
                        tag,
                    },
            } => {
                assert_eq!(template, "nginx");
                assert_eq!(name, "shop-web-1");
                // No tag means "the template decides" — not an empty image.
                assert_eq!(tag, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        match parse(&[
            "panelctl",
            "docker",
            "create",
            "--template",
            "nginx",
            "--name",
            "shop-web-1",
            "--tag",
            "1.27",
        ]) {
            Command::Docker {
                action: DockerCliAction::Create { tag, .. },
            } => assert_eq!(tag.as_deref(), Some("1.27")),
            other => panic!("unexpected command: {other:?}"),
        }
        // Template is what the daemon needs; the name is optional, because an
        // empty one lets the daemon derive `<prefix><template>-<n>`.
        assert!(Cli::try_parse_from(["panelctl", "docker", "create", "--name", "web-1"]).is_err());
        match parse(&["panelctl", "docker", "create", "--template", "nginx"]) {
            Command::Docker {
                action: DockerCliAction::Create { name, .. },
            } => assert_eq!(name, ""),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn service_actions_parse_with_a_unit() {
        match parse(&["panelctl", "service", "restart", "docker.service"]) {
            Command::Service {
                action: ServiceCliAction::Restart { unit },
            } => assert_eq!(unit, "docker.service"),
            other => panic!("unexpected command: {other:?}"),
        }
        match parse(&["panelctl", "service", "list"]) {
            Command::Service {
                action: ServiceCliAction::List,
            } => {}
            other => panic!("unexpected command: {other:?}"),
        }
        // No unit, no action: the daemon's catalog decides what exists.
        assert!(Cli::try_parse_from(["panelctl", "service", "start"]).is_err());
    }

    #[test]
    fn git_deploy_defaults_to_an_empty_branch() {
        // Empty means `GIT_DEFAULT_BRANCH` in the daemon; the CLI must not
        // invent a branch name that then disagrees with the web form.
        match parse(&[
            "panelctl",
            "deploy",
            "git",
            "demo",
            "--repo",
            "https://example.com/owner/repo.git",
        ]) {
            Command::Deploy {
                action:
                    DeployAction::Git {
                        slug,
                        repo,
                        branch,
                        token_file,
                        token_user,
                    },
            } => {
                assert_eq!(slug, "demo");
                assert_eq!(repo, "https://example.com/owner/repo.git");
                assert_eq!(branch, "");
                // No token by default, and the file is only read when given.
                assert!(token_file.is_none());
                assert_eq!(token_user, "");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn git_deploy_reads_the_token_from_a_file() {
        // The token must never be an argument: `ps` would show it to every
        // local user. A file is the only source the CLI accepts.
        match parse(&[
            "panelctl",
            "deploy",
            "git",
            "demo",
            "--repo",
            "https://example.com/owner/repo.git",
            "--token-file",
            "/etc/panel/git-token",
            "--token-user",
            "oauth2",
        ]) {
            Command::Deploy {
                action:
                    DeployAction::Git {
                        token_file,
                        token_user,
                        ..
                    },
            } => {
                assert_eq!(
                    token_file.as_deref(),
                    Some(std::path::Path::new("/etc/panel/git-token"))
                );
                assert_eq!(token_user, "oauth2");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_release_list_activate_and_remove() {
        assert!(matches!(
            parse(&["panelctl", "release", "list", "demo"]),
            Command::Release {
                action: ReleaseAction::List { slug },
            } if slug == "demo"
        ));
        assert!(matches!(
            parse(&["panelctl", "release", "activate", "demo", "0001-000"]),
            Command::Release {
                action: ReleaseAction::Activate { slug, release },
            } if slug == "demo" && release == "0001-000"
        ));
        assert!(matches!(
            parse(&["panelctl", "release", "remove", "demo", "0001-000"]),
            Command::Release {
                action: ReleaseAction::Remove { slug, release },
            } if slug == "demo" && release == "0001-000"
        ));
        // A release name is never optional: guessing one would be a rollback.
        assert!(Cli::try_parse_from(["panelctl", "release", "activate", "demo"]).is_err());
    }

    /// A password reset locks somebody out, so `--yes` has to be typed out; a
    /// pipe alone is never consent (this is the 6.12.2026 lesson: a script
    /// reset the owner's password to get a login for a test run).
    #[test]
    fn a_reset_without_a_terminal_needs_yes() {
        assert_eq!(confirmation(false, false), Confirmation::Refuse);
        assert_eq!(confirmation(true, false), Confirmation::Given);
        assert_eq!(confirmation(false, true), Confirmation::Ask);
        assert_eq!(confirmation(true, true), Confirmation::Given);
    }

    /// Only an explicit yes passes; an empty line, `n` or anything else stops.
    #[test]
    fn only_a_typed_yes_confirms_a_reset() {
        for answer in ["yes", "y", "ja", "j", "yes\n", "  ja \r\n"] {
            assert!(answer_is_yes(answer), "{answer:?} must confirm");
        }
        for answer in ["", "\n", "n", "no", "nein", "yess", "ja bitte", "0"] {
            assert!(!answer_is_yes(answer), "{answer:?} must not confirm");
        }
    }

    /// The flag reaches the parser, and two spellings exist because scripts
    /// read better with `-y`.
    #[test]
    fn account_password_takes_yes_in_both_spellings() {
        assert!(matches!(
            parse(&["panelctl", "account", "password", "admin", "--yes"]),
            Command::Account {
                action: AccountAction::Password { yes: true, .. },
            }
        ));
        assert!(matches!(
            parse(&["panelctl", "account", "password", "admin", "-y"]),
            Command::Account {
                action: AccountAction::Password { yes: true, .. },
            }
        ));
        assert!(matches!(
            parse(&["panelctl", "account", "password", "admin"]),
            Command::Account {
                action: AccountAction::Password { yes: false, .. },
            }
        ));
    }
}
