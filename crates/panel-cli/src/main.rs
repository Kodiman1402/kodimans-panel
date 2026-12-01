//! `panelctl` — administrative CLI (doctor, ping, render, sites, deploys).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use panel_core::{PhpVersion, RewritePreset, SiteKind, SiteSpec, TlsState, Upstream};
use panel_ipc::{
    encode_upload_chunk, Client, Request, Response, MAX_UPLOAD_BYTES, UPLOAD_CHUNK_BYTES,
};
use panel_system::{Config, NginxInstaller};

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
}

#[derive(Debug, Subcommand)]
enum AccountAction {
    /// List the accounts of the panel database (name and role)
    List,
    /// Set a new password and revoke every session of the account
    ///
    /// Use this when nobody can log in any more: it needs root and the panel
    /// database, not a session. The same password rules as the login form apply.
    Password {
        /// Username, as shown by `panelctl account list`
        username: String,
        /// Read the password from stdin instead of prompting (for scripts)
        #[arg(long)]
        stdin: bool,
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

fn main() -> Result<()> {
    let cli = Cli::parse();

    let config = match &cli.config {
        Some(path) => Config::load(path)?,
        None => Config::load_env()?,
    };

    match cli.command {
        Command::Config => print_config(config),
        Command::Doctor => doctor(config),
        Command::Ping => runtime()?.block_on(ping(config)),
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
    }
}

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
        AccountAction::Password { username, stdin } => {
            let password = accounts::read_password(stdin)?;
            let revoked = accounts::set_password(&config, &username, &password).await?;
            println!("password for `{username}` changed, {revoked} session(s) revoked");
            println!("the login form accepts it at once; no restart needed");
        }
    }
    Ok(())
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
}
