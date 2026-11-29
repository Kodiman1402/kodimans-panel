//! `panelctl` — administrative CLI (doctor, ping, render, sites, deploys).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use panel_core::{RewritePreset, SiteKind, SiteSpec, TlsState, Upstream};
use panel_ipc::{
    encode_upload_chunk, Client, Request, Response, MAX_UPLOAD_BYTES, UPLOAD_CHUNK_BYTES,
};
use panel_system::{Config, NginxInstaller};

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
    },
    /// Manage sites through the daemon
    Site {
        #[command(subcommand)]
        action: SiteAction,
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
    },
    /// Deactivate a site (files are kept)
    Remove {
        /// Site slug, e.g. demo
        slug: String,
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
        /// Repository URL (https:// or file://)
        #[arg(long)]
        repo: String,
        /// Branch to deploy (empty means main)
        #[arg(long, default_value = "")]
        branch: String,
    },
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
        } => {
            let spec = build_spec(name, domain, aliases, proxy, preset, tls)?;
            let installer = NginxInstaller::new(config);
            print!("{}", installer.render(&spec)?);
            Ok(())
        }
        Command::Site { action } => runtime()?.block_on(site(config, action)),
        Command::Deploy { action } => runtime()?.block_on(deploy(config, action)),
        Command::Release { action } => runtime()?.block_on(release(config, action)),
    }
}

fn build_spec(
    name: String,
    domain: String,
    aliases: Vec<String>,
    proxy: Option<String>,
    preset: String,
    tls: String,
) -> Result<SiteSpec> {
    let kind = match proxy {
        Some(target) => SiteKind::ReverseProxy {
            upstream: Upstream::parse(&target)?,
        },
        None => SiteKind::Static,
    };

    let preset: RewritePreset = preset.parse()?;
    let tls: TlsState = tls.parse()?;
    Ok(SiteSpec::new(&name, &domain, aliases, kind, preset)?.with_tls(tls))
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
        } => Request::SiteApply {
            spec: build_spec(name, domain, aliases, proxy, preset, tls)?,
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
        DeployAction::Git { slug, repo, branch } => {
            let request = Request::GitPull {
                slug,
                url: repo,
                branch,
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
            "http_port": config.http_port,
            "https_port": config.https_port,
            "listen": config.listen,
            "acme_email": config.acme_email,
            "acme_directory": config.acme_directory,
            "group": config.group,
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
                action: DeployAction::Git { slug, repo, branch },
            } => {
                assert_eq!(slug, "demo");
                assert_eq!(repo, "https://example.com/owner/repo.git");
                assert_eq!(branch, "");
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
