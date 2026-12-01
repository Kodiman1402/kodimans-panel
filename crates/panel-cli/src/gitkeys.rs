//! `panelctl git ...`: the two administrative steps an `ssh://` deploy needs.
//!
//! A deploy key is generated per site (the private half never leaves the
//! server, the public half is printed for the forge), and a host key is pinned
//! only after showing its fingerprint — `ssh-keyscan` output alone is not
//! trusted, because that would be trust-on-first-use without the "trust".

use std::io::Write;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use panel_core::Slug;
use panel_system::{git, Config};

/// Create the site's ed25519 deploy key and print the public half.
pub fn key(config: &Config, raw_slug: &str, force: bool) -> Result<()> {
    let slug = Slug::parse(raw_slug).map_err(|err| anyhow::anyhow!(err.to_string()))?;
    let layout = config.layout();
    let dir = layout.git.join("keys");
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot create `{}`", dir.display()))?;
    private_dir(&layout.git)?;
    private_dir(&dir)?;

    let key = layout.git_key(&slug);
    let public = layout.git_key_public(&slug);
    if key.exists() && !force {
        bail!(
            "`{}` already exists — a new key would have to be added to the forge again. \
             Use `--force` to replace it.",
            key.display()
        );
    }
    if force {
        remove_if_exists(&key)?;
        remove_if_exists(&public)?;
    }

    // `-N ""`: no passphrase, because no human can type one during a webhook
    // deploy. The key is protected by root ownership and mode 0600 instead.
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C"])
        .arg(format!("kodimans-panel:{slug}"))
        .arg("-f")
        .arg(&key)
        .status()
        .context("cannot run ssh-keygen — install openssh-client")?;
    if !status.success() {
        bail!("`ssh-keygen` failed for `{}`", key.display());
    }
    private_file(&key)?;

    let text = std::fs::read_to_string(&public)
        .with_context(|| format!("cannot read `{}`", public.display()))?;
    println!("{}", text.trim());
    println!();
    println!("Im Repository als Deploy-Key eintragen (nur Lesen genügt).");
    println!("Privater Schlüssel: {}", key.display());
    Ok(())
}

/// Scan `host` and append its keys to the pinned `known_hosts` after showing
/// the fingerprints.
pub fn trust(config: &Config, host: &str, yes: bool) -> Result<()> {
    let host = host.trim().to_ascii_lowercase();
    if !git::valid_ssh_host(&host) {
        bail!("`{host}` is not a host — use `example.com` or `example.com:2222`");
    }
    // Trusting a host that is not allowed would produce a file that never
    // matches; the check also keeps a typo from looking like a success.
    if !config
        .git_ssh_allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        bail!(
            "`{host}` is not in `git_ssh_allowed_hosts` — add it to panel.toml first \
             (a deploy is refused for every other host)"
        );
    }

    let layout = config.layout();
    std::fs::create_dir_all(&layout.git)
        .with_context(|| format!("cannot create `{}`", layout.git.display()))?;
    private_dir(&layout.git)?;

    let output = Command::new("ssh-keyscan")
        .args(["-T", "10", "-t", "ed25519,rsa"])
        .arg(&host)
        .output()
        .context("cannot run ssh-keyscan — install openssh-client")?;
    let scanned: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect();
    if scanned.is_empty() {
        bail!(
            "`ssh-keyscan` returned no host key for `{host}`: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    println!("Host: {host}");
    for line in fingerprints(&scanned.join("\n"))? {
        println!("  {line}");
    }
    println!();
    println!("Vergleiche den Fingerabdruck mit dem Wert, den der Git-Host veröffentlicht.");
    if !yes && !confirmed()? {
        bail!("abgebrochen — nichts geändert");
    }

    let path = layout.git_known_hosts();
    let mut existing = std::fs::read_to_string(&path).unwrap_or_default();
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    let mut added = 0;
    for line in &scanned {
        // A re-run must not grow the file; a changed key stays visible as a
        // second line, which is exactly the case an admin has to look at.
        if !existing.lines().any(|have| have == line) {
            existing.push_str(line);
            existing.push('\n');
            added += 1;
        }
    }
    std::fs::write(&path, &existing)
        .with_context(|| format!("cannot write `{}`", path.display()))?;
    println!(
        "{added} Eintrag/Einträge in {} — Deploys auf diesen Host sind jetzt gepinnt.",
        path.display()
    );
    Ok(())
}

/// Show the allowlist, the pinned hosts and the deploy keys that exist.
pub fn show(config: &Config) -> Result<()> {
    let layout = config.layout();
    if config.git_ssh_allowed_hosts.is_empty() {
        println!("ssh-Deploys: aus (git_ssh_allowed_hosts ist leer)");
    } else {
        println!("ssh-Deploys: {}", config.git_ssh_allowed_hosts.join(", "));
    }

    let known_hosts = layout.git_known_hosts();
    let pinned = std::fs::read_to_string(&known_hosts)
        .map(|text| {
            text.lines()
                .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
                .count()
        })
        .unwrap_or(0);
    println!("Host-Keys: {pinned} in {}", known_hosts.display());

    let keys = layout.git.join("keys");
    let mut entries: Vec<String> = match std::fs::read_dir(&keys) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| !entry.file_name().to_string_lossy().ends_with(".pub"))
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect(),
        Err(_) => Vec::new(),
    };
    entries.sort();
    if entries.is_empty() {
        println!("Deploy-Keys: keine (panelctl git key <slug>)");
    } else {
        println!("Deploy-Keys:");
        for name in entries {
            println!("  {name}");
        }
    }
    Ok(())
}

/// `ssh-keygen -lf -` on the scanned lines: the SHA-256 fingerprint a forge
/// or `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` shows as well.
fn fingerprints(known_hosts: &str) -> Result<Vec<String>> {
    let mut child = Command::new("ssh-keygen")
        .args(["-l", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run ssh-keygen — install openssh-client")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(known_hosts.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "`ssh-keygen -lf` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect())
}

/// Ask before pinning: this prompt is the whole point of `trust`.
fn confirmed() -> Result<bool> {
    print!("Host-Keys übernehmen? [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "ja" | "j"))
}

fn remove_if_exists(path: &std::path::Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("cannot remove `{}`", path.display())),
    }
}

/// `0711`: traversable but not listable.
///
/// `panel-web` runs as an unprivileged user and has to `stat` the key to render
/// "no deploy key yet" instead of a bare SSH error; the key itself stays `0600`
/// and the directory cannot be listed. `0700` would make the stat fail with
/// "permission denied" and turn a clear message into "missing".
#[cfg(unix)]
fn private_dir(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o711))
        .with_context(|| format!("cannot chmod 711 `{}`", path.display()))
}

#[cfg(not(unix))]
fn private_dir(_path: &std::path::Path) -> Result<()> {
    Ok(())
}

/// `0600`: `ssh` refuses anything wider anyway; doing it here makes the panel's
/// own check pass.
#[cfg(unix)]
fn private_file(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot chmod 600 `{}`", path.display()))
}

#[cfg(not(unix))]
fn private_file(_path: &std::path::Path) -> Result<()> {
    Ok(())
}
