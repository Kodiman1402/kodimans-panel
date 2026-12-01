//! Git checkouts as a deploy source.
//!
//! `paneld` shells out to the system `git`; nothing about the repository is
//! trusted, so the call is locked down:
//!
//! * the URL must be `https://` or `file://` — `ext::`, `ssh://`, `git://` and
//!   plain `http://` are refused, which keeps arbitrary command execution and
//!   unauthenticated transfers out of the picture;
//! * a user name or password in the URL is refused as well: credentials belong
//!   in the access token field, where they never reach the audit log, the
//!   deploy history or a `git` error message;
//! * an access token for a private repository is passed as a **host-scoped**
//!   `http.https://<host>/.extraHeader` through git's environment
//!   (`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`): not on the command line, where
//!   `ps` would show it to every other user, and not sent to any other host,
//!   so a submodule pointing elsewhere never sees it;
//! * submodules are checked out level by level, with every URL in every
//!   `.gitmodules` validated against the same allowlist and with
//!   `update = checkout` forced per submodule — `.gitmodules` may name an
//!   `update = !command`, and that must never run. Level by level (instead of
//!   `--recursive`) is what keeps that guarantee for nested submodules; depth
//!   and count are capped;
//! * the branch name is validated instead of passed through (`git` treats a
//!   leading `-` as an option);
//! * the child gets a scrubbed environment (`env_clear`), so neither
//!   `GIT_DIR`/`GIT_WORK_TREE` from the daemon nor a system/global git config
//!   can redirect the checkout, and `GIT_TERMINAL_PROMPT=0` forbids questions;
//! * only the tip of one branch is fetched (`--depth 1 --single-branch
//!   --no-tags`), so neither history nor tags waste disk;
//! * a hard timeout kills a hanging transfer; the daemon must stay responsive;
//! * `.git` is removed after the commit was read, so the release directory
//!   never serves repository metadata.
//!
//! The checkout directory is staging only: [`crate::Deployer::deploy_tree`]
//! copies it into a fresh release with the same guardrails as ZIP uploads.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{Result, SystemError};

/// Hard limit for a single clone/fetch, in seconds.
pub const GIT_TIMEOUT: Duration = Duration::from_secs(120);

/// Longest accepted repository URL.
pub const MAX_URL_LEN: usize = 512;

/// Longest accepted branch name.
pub const MAX_BRANCH_LEN: usize = 128;

/// Branch used when the form leaves the field empty.
pub const DEFAULT_BRANCH: &str = "main";

/// Longest accepted access token for a private repository.
pub const MAX_TOKEN_LEN: usize = 512;

/// Longest accepted user name next to an access token.
pub const MAX_USER_LEN: usize = 64;

/// User name used when the token field is filled but the user field is not.
///
/// GitHub itself accepts any user name next to a fine-grained token; the other
/// forges differ (GitLab wants `oauth2`, Gitea ignores it), which is why the
/// form has a field for it and this is only the default.
pub const DEFAULT_TOKEN_USER: &str = "x-access-token";

/// Largest `.gitmodules` the daemon reads (64 KiB).
///
/// A real `.gitmodules` is a few hundred bytes; the limit keeps a hostile
/// repository from making the daemon read an arbitrarily large file.
pub const MAX_GITMODULES_LEN: u64 = 64 * 1024;

/// How deep submodules may nest (`sub/sub/sub/...`).
///
/// Real repositories nest one or two levels. The cap bounds the work a hostile
/// repository can cause, and it catches a repository that references itself.
pub const MAX_SUBMODULE_DEPTH: usize = 5;

/// Total number of submodules across all levels.
pub const MAX_SUBMODULES: usize = 64;

/// Fine-grained validation errors of [`GitSource`] (no filesystem involved).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GitSourceError {
    #[error("repository URL is empty")]
    UrlEmpty,
    #[error("repository URL is longer than {MAX_URL_LEN} characters")]
    UrlTooLong,
    #[error("repository URL must start with https:// or file://")]
    UrlScheme,
    #[error("repository URL contains characters that are not allowed")]
    UrlChars,
    #[error("repository URL has no host")]
    UrlHost,
    #[error(
        "repository URL must not contain a user name or password — use the access token field"
    )]
    UrlCredentials,
    #[error("an access token only works with https:// repositories")]
    TokenNeedsHttps,
    #[error("access token is empty")]
    TokenEmpty,
    #[error("access token is longer than {MAX_TOKEN_LEN} characters")]
    TokenTooLong,
    #[error("access token contains characters that are not allowed")]
    TokenChars,
    #[error("the token user name is longer than {MAX_USER_LEN} characters or contains characters that are not allowed")]
    TokenUser,
    #[error("an ssh:// repository needs a deploy key and an allowed host — no access token")]
    SshNeedsSshUrl,
    #[error("ssh deploys are not enabled — set `git_ssh_allowed_hosts` in panel.toml first")]
    SshNotEnabled,
    #[error("host `{0}` is not in `git_ssh_allowed_hosts`")]
    SshHostNotAllowed(String),
    #[error("ssh:// URLs must not carry a password — use a deploy key")]
    SshUrlPassword,
    #[error("deploy key `{0}` is missing or empty")]
    SshKeyMissing(String),
    #[error("deploy key `{0}` must not be readable by group or others (chmod 600)")]
    SshKeyPermissions(String),
    #[error("`{0}` is missing or empty — run `panelctl git trust <host>` first")]
    SshKnownHostsMissing(String),
    #[error("`git_ssh_allowed_hosts` is empty or contains `{0}`")]
    SshAllowlistInvalid(String),
    #[error("branch name is longer than {MAX_BRANCH_LEN} characters")]
    BranchTooLong,
    #[error("branch name `{0}` is not allowed")]
    BranchInvalid(String),
}

/// Credentials for a private repository: HTTP basic auth over HTTPS.
///
/// The token is deliberately not part of the URL. It reaches `git` as a
/// host-scoped `http.https://<host>/.extraHeader` in the environment, so it is
/// invisible in `ps`, cannot be redirected to another host, and never shows up
/// in a repository URL that the panel stores, audits or displays.
#[derive(Clone, PartialEq, Eq)]
pub struct GitAuth {
    user: String,
    token: String,
}

/// Never print the token: this type travels through logs and error paths.
impl std::fmt::Debug for GitAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitAuth")
            .field("user", &self.user)
            .field("token", &"***")
            .finish()
    }
}

impl GitAuth {
    /// Validate a token from the form; an empty user means
    /// [`DEFAULT_TOKEN_USER`].
    pub fn new(user: &str, token: &str) -> std::result::Result<Self, GitSourceError> {
        let token = token.trim();
        if token.is_empty() {
            return Err(GitSourceError::TokenEmpty);
        }
        if token.len() > MAX_TOKEN_LEN {
            return Err(GitSourceError::TokenTooLong);
        }
        // Printable ASCII only: a newline or a space would end the header
        // early and turn the rest into a second, attacker-chosen header.
        if !token.chars().all(|ch| ch.is_ascii_graphic()) {
            return Err(GitSourceError::TokenChars);
        }

        let user = user.trim();
        let user = if user.is_empty() {
            DEFAULT_TOKEN_USER
        } else {
            user
        };
        let user_ok = user.len() <= MAX_USER_LEN
            && !user.starts_with('-')
            && user
                .chars()
                .all(|ch| ch.is_ascii_graphic() && ch != ':' && ch != '@');
        if !user_ok {
            return Err(GitSourceError::TokenUser);
        }

        Ok(Self {
            user: user.to_string(),
            token: token.to_string(),
        })
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    /// `Authorization` header value, base64 of `user:token` (RFC 7617 §2).
    ///
    /// Callers must not log or display the result.
    pub fn header(&self) -> String {
        let plain = format!("{}:{}", self.user, self.token);
        format!("Authorization: Basic {}", base64(plain.as_bytes()))
    }
}

/// Standard base64 with padding (RFC 4648 §4).
///
/// The panel needs exactly one header value, so the twenty lines here are less
/// than a dependency that has to be audited and kept up to date.
fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// Single-quote a value for `GIT_SSH_COMMAND`, which git hands to a shell.
fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '_' | '-' | ':'))
    {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// A group/world-readable key is refused (Unix only; other platforms have no
/// mode bits to check).
#[cfg(unix)]
fn mode_is_private(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn mode_is_private(_meta: &std::fs::Metadata) -> bool {
    true
}

/// `host` or `host:port`, lower-case, no scheme and no path.
pub fn valid_ssh_host(host: &str) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if name.is_empty() || name.len() > 253 || name.starts_with('-') || name.starts_with('.') {
        return false;
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
    {
        return false;
    }
    match port {
        Some(port) => port.parse::<u16>().is_ok_and(|port| port != 0),
        None => true,
    }
}

/// Host of an `ssh://[user@]host[:port]/path` URL, without the user name.
fn ssh_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("ssh://")?;
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or(authority);
    (!host.is_empty()).then_some(host)
}

/// `host` and optional port from that authority; `None` for a bracketed IPv6.
fn ssh_host_port(url: &str) -> Option<(&str, Option<u16>)> {
    let host = ssh_host(url)?;
    if host.contains(['[', ']']) {
        return None;
    }
    match host.rsplit_once(':') {
        Some((name, port)) => {
            let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
            (!name.is_empty()).then_some((name, Some(port)))
        }
        None => Some((host, None)),
    }
}

/// SSH credentials for one deploy: the site's deploy key, the pinned
/// `known_hosts` and the hosts the admin allowed.
///
/// The daemon never falls back to the SSH agent or `~/.ssh` of the user it runs
/// as: a deploy uses exactly this key against exactly these hosts, with
/// `StrictHostKeyChecking=yes` and `UserKnownHostsFile` pointing at the pinned
/// file. That is what keeps an `ssh://` source from becoming a man-in-the-middle
/// path — and the allowlist keeps it from becoming a port scanner.
#[derive(Clone, PartialEq, Eq)]
pub struct SshKey {
    key: PathBuf,
    known_hosts: PathBuf,
    allowed_hosts: Vec<String>,
}

/// Paths are not secrets; the key material never enters this type.
impl std::fmt::Debug for SshKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshKey")
            .field("key", &self.key)
            .field("known_hosts", &self.known_hosts)
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

impl SshKey {
    /// Check that the key and the pinned host file are usable.
    ///
    /// A key readable by group or others is refused instead of silently
    /// accepted: `ssh` would reject it too, just with a much less helpful
    /// message. An empty allowlist means SSH is off, which is an error here and
    /// not "allow everything".
    pub fn new(
        key: &Path,
        known_hosts: &Path,
        allowed_hosts: &[String],
    ) -> std::result::Result<Self, GitSourceError> {
        let allowed: Vec<String> = allowed_hosts
            .iter()
            .map(|host| host.trim().to_ascii_lowercase())
            .filter(|host| !host.is_empty())
            .collect();
        if allowed.is_empty() {
            return Err(GitSourceError::SshNotEnabled);
        }
        for host in &allowed {
            if !valid_ssh_host(host) {
                return Err(GitSourceError::SshAllowlistInvalid(host.clone()));
            }
        }

        let hosts_meta = std::fs::metadata(known_hosts);
        let hosts_ok = hosts_meta
            .as_ref()
            .is_ok_and(|meta| meta.is_file() && meta.len() > 0);
        if !hosts_ok {
            return Err(GitSourceError::SshKnownHostsMissing(
                known_hosts.display().to_string(),
            ));
        }

        let key_meta = std::fs::metadata(key);
        let key_ok = key_meta
            .as_ref()
            .is_ok_and(|meta| meta.is_file() && meta.len() > 0);
        if !key_ok {
            return Err(GitSourceError::SshKeyMissing(key.display().to_string()));
        }
        if let Ok(meta) = key_meta {
            if !mode_is_private(&meta) {
                return Err(GitSourceError::SshKeyPermissions(key.display().to_string()));
            }
        }

        Ok(Self {
            key: key.to_path_buf(),
            known_hosts: known_hosts.to_path_buf(),
            allowed_hosts: allowed,
        })
    }

    pub fn key(&self) -> &Path {
        &self.key
    }

    pub fn known_hosts(&self) -> &Path {
        &self.known_hosts
    }

    pub fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }

    /// Whether `host` (optionally with a port) was allowed by the admin.
    ///
    /// A bare host in the list allows every port on it; a `host:port` entry
    /// allows only that one. Both spellings are compared lower-case.
    fn allows(&self, host: &str, port: Option<u16>) -> bool {
        let host = host.to_ascii_lowercase();
        if self.allowed_hosts.iter().any(|entry| entry == &host) {
            return true;
        }
        match port {
            Some(port) => self
                .allowed_hosts
                .iter()
                .any(|entry| entry == &format!("{host}:{port}")),
            None => false,
        }
    }

    /// `GIT_SSH_COMMAND` for this key.
    ///
    /// `-F /dev/null` is not optional: without it `ssh` would read the root
    /// user's `~/.ssh/config`, which may contain a `ProxyCommand` — a single
    /// line there would turn every deploy into arbitrary command execution.
    fn command(&self) -> String {
        format!(
            "ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes \
             -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null \
             -o UserKnownHostsFile={hosts} -o ConnectTimeout=15 \
             -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -i {key}",
            hosts = shell_quote(&self.known_hosts.display().to_string()),
            key = shell_quote(&self.key.display().to_string()),
        )
    }
}

/// A repository plus the branch to deploy, with optional credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSource {
    url: String,
    branch: String,
    auth: Option<GitAuth>,
    ssh: Option<SshKey>,
}

impl GitSource {
    /// Validate user input; an empty branch means [`DEFAULT_BRANCH`].
    pub fn new(url: &str, branch: &str) -> std::result::Result<Self, GitSourceError> {
        Self::with_credentials(url, branch, None, None)
    }

    /// Like [`Self::new`], plus credentials for a private repository.
    ///
    /// A token requires `https://`: with `file://` it would be pointless, and
    /// `http://` is refused anyway.
    pub fn with_auth(
        url: &str,
        branch: &str,
        auth: Option<GitAuth>,
    ) -> std::result::Result<Self, GitSourceError> {
        Self::with_credentials(url, branch, auth, None)
    }

    /// Like [`Self::with_auth`], plus a deploy key for an `ssh://` repository.
    ///
    /// `ssh://` is only accepted together with an [`SshKey`]: the key carries
    /// the allowlist the host has to be on, and a URL without a pinning key
    /// would silently use the daemon's ambient SSH setup.
    pub fn with_credentials(
        url: &str,
        branch: &str,
        auth: Option<GitAuth>,
        ssh: Option<SshKey>,
    ) -> std::result::Result<Self, GitSourceError> {
        let url = url.trim();
        let branch = branch.trim();

        if url.is_empty() {
            return Err(GitSourceError::UrlEmpty);
        }
        if url.len() > MAX_URL_LEN {
            return Err(GitSourceError::UrlTooLong);
        }
        let is_ssh = url.starts_with("ssh://");
        if !(url.starts_with("https://") || url.starts_with("file://") || is_ssh) {
            return Err(GitSourceError::UrlScheme);
        }
        // `--` keeps a leading dash harmless, but a URL with whitespace or
        // control characters is never a repository and could smuggle options.
        if url.starts_with('-') || !url.chars().all(|ch| ch.is_ascii_graphic()) {
            return Err(GitSourceError::UrlChars);
        }

        if is_ssh {
            if auth.is_some() {
                return Err(GitSourceError::SshNeedsSshUrl);
            }
            // `ssh://user:pass@host/...` would end up in every log line; a
            // deploy key is the way to authenticate.
            if let Some((user, _)) = authority(url).rsplit_once('@') {
                if user.contains(':') {
                    return Err(GitSourceError::SshUrlPassword);
                }
                let user_ok = !user.is_empty()
                    && user.len() <= MAX_USER_LEN
                    && !user.starts_with('-')
                    && user.chars().all(|ch| ch.is_ascii_graphic() && ch != '@');
                if !user_ok {
                    return Err(GitSourceError::TokenUser);
                }
            }
            let Some((host, port)) = ssh_host_port(url) else {
                return Err(GitSourceError::UrlHost);
            };
            let Some(key) = ssh.as_ref() else {
                return Err(GitSourceError::SshNotEnabled);
            };
            // The allowlist is the difference between a deploy and a port scan.
            if !key.allows(host, port) {
                return Err(GitSourceError::SshHostNotAllowed(host.to_string()));
            }
        } else {
            // `https://user:token@host/...` puts the credential in every log
            // line and into `ps`; the token field exists exactly to avoid that.
            if url.starts_with("https://") && authority(url).contains('@') {
                return Err(GitSourceError::UrlCredentials);
            }
            if url.starts_with("https://") && https_host(url).is_none_or(str::is_empty) {
                return Err(GitSourceError::UrlHost);
            }
            if ssh.is_some() {
                return Err(GitSourceError::SshNeedsSshUrl);
            }
            if auth.is_some() && !url.starts_with("https://") {
                return Err(GitSourceError::TokenNeedsHttps);
            }
        }

        let branch = if branch.is_empty() {
            DEFAULT_BRANCH
        } else {
            branch
        };
        if branch.len() > MAX_BRANCH_LEN {
            return Err(GitSourceError::BranchTooLong);
        }
        if !valid_branch(branch) {
            return Err(GitSourceError::BranchInvalid(branch.to_string()));
        }

        Ok(Self {
            url: url.to_string(),
            branch: branch.to_string(),
            auth,
            ssh,
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }

    pub fn auth(&self) -> Option<&GitAuth> {
        self.auth.as_ref()
    }

    /// Deploy key and allowlist for an `ssh://` source.
    pub fn ssh(&self) -> Option<&SshKey> {
        self.ssh.as_ref()
    }

    /// Host (with port, if any) of an `https://` URL, used to scope the
    /// credential header. `None` for `file://`.
    pub fn host(&self) -> Option<&str> {
        https_host(&self.url)
    }
}

/// `https://user@host:port/path` → `user@host:port`.
fn authority(url: &str) -> &str {
    url.split_once("://")
        .and_then(|(_, rest)| rest.split('/').next())
        .unwrap_or_default()
}

/// Host part of an `https://` URL, without a user name.
fn https_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split('/').next().unwrap_or_default();
    // The credentials check already refused `@`; strip it anyway so this
    // helper is safe on its own.
    (!authority.is_empty()).then(|| authority.rsplit('@').next().unwrap_or(authority))
}

/// `git check-ref-format --branch` in small: no option-like names, no `..`,
/// no `//`, no leading/trailing slash or dot, no `.lock` suffix.
fn valid_branch(branch: &str) -> bool {
    branch.len() <= MAX_BRANCH_LEN
        && !branch.starts_with('-')
        && !branch.starts_with('/')
        && !branch.starts_with('.')
        && !branch.ends_with('/')
        && !branch.ends_with('.')
        && !branch.ends_with(".lock")
        && !branch.contains("..")
        && !branch.contains("//")
        && branch
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '/' | '-'))
}

/// A finished checkout: where it is and which commit it contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkout {
    pub dir: PathBuf,
    /// Full hash `HEAD` pointed at; 40 hex digits for SHA-1, 64 for SHA-256.
    pub commit: String,
}

/// Clone `source` into `dest`, read `HEAD` and delete `.git`.
///
/// `dest` must not exist: `git clone` creates it (and refuses to write into a
/// non-empty directory), which also guarantees that no stale file from a
/// previous run is published.
pub fn checkout(source: &GitSource, dest: &Path) -> Result<Checkout> {
    if dest.exists() {
        return Err(SystemError::Other(format!(
            "checkout directory `{}` already exists",
            dest.display()
        )));
    }

    let clone = clone_command(source, dest)?;
    let output = run_with_timeout(clone, GIT_TIMEOUT)?;
    if !output.status.success() {
        return Err(SystemError::Other(format!(
            "git clone failed: {}",
            command_detail(&output)
        )));
    }

    let commit = head(dest)?;
    update_submodules(source, dest)?;
    strip_git_metadata(dest)?;

    Ok(Checkout {
        dir: dest.to_path_buf(),
        commit,
    })
}

/// `git --version`, or `None` when git is missing or unusable.
pub fn version() -> Option<String> {
    let mut command = git_command(Path::new("/"));
    command.arg("--version");
    let output = run_with_timeout(command, Duration::from_secs(10)).ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Read `HEAD` of a checkout and make sure it looks like a commit hash.
fn head(dest: &Path) -> Result<String> {
    let mut command = git_command(dest);
    command.arg("-C").arg(dest).args(["rev-parse", "HEAD"]);

    let output = run_with_timeout(command, Duration::from_secs(30))?;
    if !output.status.success() {
        return Err(SystemError::Other(format!(
            "cannot read the checked out commit: {}",
            command_detail(&output)
        )));
    }

    let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let plausible =
        (40..=64).contains(&commit.len()) && commit.chars().all(|ch| ch.is_ascii_hexdigit());
    if !plausible {
        return Err(SystemError::Other(format!(
            "`git rev-parse HEAD` returned `{commit}`, which is not a commit hash"
        )));
    }
    Ok(commit)
}

/// One block of `.gitmodules`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Submodule {
    name: String,
    path: String,
    url: String,
}

/// Read the `[submodule "..."]` blocks of a `.gitmodules` file.
///
/// Only the three keys the daemon acts on are read; everything else (branch,
/// update, ignore, ...) is left to git. A missing `path` or `url` stays empty
/// and is refused by [`update_submodules`].
fn parse_gitmodules(text: &str) -> Vec<Submodule> {
    let mut out: Vec<Submodule> = Vec::new();
    let mut current: Option<Submodule> = None;

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if let Some(done) = current.take() {
                out.push(done);
            }
            // A non-submodule section ends the previous block without
            // contributing one of its own.
            let name = line
                .strip_prefix("[submodule")
                .and_then(|rest| rest.strip_suffix(']'))
                .map(str::trim)
                .map(|name| name.trim_matches('"').to_string());
            current = name.map(|name| Submodule {
                name,
                path: String::new(),
                url: String::new(),
            });
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        match key.trim() {
            "path" if entry.path.is_empty() => entry.path = value.to_string(),
            "url" if entry.url.is_empty() => entry.url = value.to_string(),
            _ => {}
        }
    }
    if let Some(done) = current.take() {
        out.push(done);
    }
    out
}

/// A relative path below the checkout: no traversal, no absolute path.
fn valid_submodule_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 255
        && !path.starts_with('-')
        && !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && path.chars().all(|ch| ch.is_ascii_graphic())
}

/// The same allowlist as the main repository: `https://`, `file://` — or a
/// path relative to the superproject, which git resolves with the parent's
/// scheme. `ssh://` is only accepted while the deploy itself uses a key, and
/// only on a host from that key's allowlist.
///
/// `github.com:owner/repo.git` (scp syntax) is *not* relative: it starts with
/// neither `./` nor `../` and would select ssh, so it is refused.
fn valid_submodule_url(url: &str, ssh: Option<&SshKey>) -> bool {
    let graphic = !url.is_empty() && url.chars().all(|ch| ch.is_ascii_graphic());
    let relative = (url.starts_with("./") || url.starts_with("../")) && !url.contains('\\');
    if relative {
        return graphic;
    }
    if url.starts_with("file://") {
        return graphic;
    }
    if url.starts_with("ssh://") {
        let Some(key) = ssh else {
            return false;
        };
        let Some((host, port)) = ssh_host_port(url) else {
            return false;
        };
        let no_password = authority(url)
            .rsplit_once('@')
            .is_none_or(|(user, _)| !user.contains(':'));
        return graphic && no_password && key.allows(host, port);
    }
    url.starts_with("https://") && graphic && !authority(url).contains('@')
}
/// Read `<dir>/.gitmodules`; an absent file means "no submodules".
///
/// Every level of a nested checkout is read the same way, so a hostile
/// `.gitmodules` deep inside cannot skip the checks the top level gets.
fn read_gitmodules(dir: &Path) -> Result<Vec<Submodule>> {
    let file = dir.join(".gitmodules");
    let meta = match std::fs::symlink_metadata(&file) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(SystemError::io(&file, err)),
    };
    if !meta.is_file() {
        return Err(SystemError::Other(format!(
            "`{}` is not a regular file",
            file.display()
        )));
    }
    if meta.len() > MAX_GITMODULES_LEN {
        return Err(SystemError::Other(format!(
            "`{}` is larger than {} KiB",
            file.display(),
            MAX_GITMODULES_LEN / 1024
        )));
    }

    let text = std::fs::read_to_string(&file).map_err(|err| SystemError::io(&file, err))?;
    Ok(parse_gitmodules(&text))
}

/// Check out the submodules of a fresh clone, level by level.
///
/// `git submodule update --recursive` is deliberately not used: it would run
/// the `update` values of nested `.gitmodules` files before this daemon has
/// seen them, and a nested file may name `update = !command`. Instead each
/// level is read, validated and updated on its own, with `update = checkout`
/// pinned per declared submodule. [`MAX_SUBMODULE_DEPTH`] and
/// [`MAX_SUBMODULES`] bound the work a repository can cause.
fn update_submodules(source: &GitSource, dest: &Path) -> Result<()> {
    let mut pending: Vec<(PathBuf, usize)> = vec![(dest.to_path_buf(), 0)];
    let mut total = 0usize;

    while let Some((dir, depth)) = pending.pop() {
        let submodules = read_gitmodules(&dir)?;
        if submodules.is_empty() {
            continue;
        }
        if depth >= MAX_SUBMODULE_DEPTH {
            return Err(SystemError::Other(format!(
                "submodules in `{}` are nested deeper than {} levels",
                dir.display(),
                MAX_SUBMODULE_DEPTH
            )));
        }
        total += submodules.len();
        if total > MAX_SUBMODULES {
            return Err(SystemError::Other(format!(
                "repository has more than {MAX_SUBMODULES} submodules"
            )));
        }

        for sub in &submodules {
            if !valid_submodule_path(&sub.path) {
                return Err(SystemError::Other(format!(
                    "submodule `{}` has an unusable path `{}`",
                    sub.name, sub.path
                )));
            }
            if !valid_submodule_url(&sub.url, source.ssh()) {
                let allowed = if source.ssh().is_some() {
                    "only https://, file:// and ssh:// on allowed hosts are allowed"
                } else {
                    "only https:// and file:// are allowed"
                };
                return Err(SystemError::Other(format!(
                    "submodule `{}` points at `{}` — {allowed}",
                    sub.name, sub.url
                )));
            }
        }

        let mut command = git_command(&dir);
        command
            .args(["-c", "protocol.allow=never"])
            .args(["-c", "protocol.https.allow=always"])
            .args(["-c", "protocol.file.allow=always"])
            .args(["-c", "protocol.ext.allow=never"]);
        if let Some(ssh) = source.ssh() {
            command
                .env("GIT_SSH_COMMAND", ssh.command())
                .env("GIT_SSH_VARIANT", "ssh")
                .env("GIT_ALLOW_PROTOCOL", "https:file:ssh")
                .args(["-c", "protocol.ssh.allow=always"]);
        }
        if let Some(auth) = source.auth() {
            if let Some(host) = source.host() {
                command
                    .env("GIT_CONFIG_COUNT", "1")
                    .env(
                        "GIT_CONFIG_KEY_0",
                        format!("http.https://{host}/.extraHeader"),
                    )
                    .env("GIT_CONFIG_VALUE_0", auth.header())
                    .args(["-c", "http.followRedirects=false"]);
            }
        }
        // `.gitmodules` may set `update = !command`, and git runs that when it
        // initialises a submodule. Pinning `checkout` per declared submodule is
        // what keeps the repository from choosing a command.
        for sub in &submodules {
            command.args(["-c", &format!("submodule.{}.update=checkout", sub.name)]);
        }
        // No `--recursive`: the children are handled by the next pass, after
        // their own `.gitmodules` went through the same checks.
        command
            .arg("-C")
            .arg(&dir)
            .args(["submodule", "update", "--init", "--quiet"]);

        let output = run_with_timeout(command, GIT_TIMEOUT)?;
        if !output.status.success() {
            return Err(SystemError::Other(format!(
                "git submodule update in `{}` failed: {}",
                dir.display(),
                command_detail(&output)
            )));
        }

        for sub in &submodules {
            pending.push((dir.join(&sub.path), depth + 1));
        }
    }

    Ok(())
}

/// Remove `.git` from a checkout; a leftover would end up in the docroot.
///
/// `.gitmodules` and the metadata of every submodule, at every level, go with
/// it: the release serves files, not repository bookkeeping.
pub fn strip_git_metadata(dest: &Path) -> Result<()> {
    strip_tree(dest, 0)
}

/// Walk one level of submodules, then remove the metadata of `dir` itself.
fn strip_tree(dir: &Path, depth: usize) -> Result<()> {
    if depth < MAX_SUBMODULE_DEPTH {
        for sub in read_gitmodules(dir)? {
            if valid_submodule_path(&sub.path) {
                strip_tree(&dir.join(&sub.path), depth + 1)?;
            }
        }
    }
    strip_git_dir(dir)?;

    let gitmodules = dir.join(".gitmodules");
    match std::fs::remove_file(&gitmodules) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SystemError::io(&gitmodules, err)),
    }
}

/// Remove one `.git` — a directory in a plain clone, a file in a worktree or a
/// submodule (there it points at the parent's modules directory).
fn strip_git_dir(dir: &Path) -> Result<()> {
    let git = dir.join(".git");
    let meta = match std::fs::symlink_metadata(&git) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SystemError::io(&git, err)),
    };

    let removed = if meta.is_dir() {
        std::fs::remove_dir_all(&git)
    } else {
        std::fs::remove_file(&git)
    };
    removed.map_err(|err| SystemError::io(&git, err))
}

/// Build the `git clone` invocation for `source`.
///
/// Every `-c` switch has to precede the subcommand: the arguments after the
/// `--` that ends the options are positional, and git aborts with "too many
/// arguments" as soon as a third one follows. Both switches below are
/// conditional, which is why they are collected first instead of being added
/// while the rest of the command is built.
fn clone_command(source: &GitSource, dest: &Path) -> Result<Command> {
    let mut switches: Vec<(&str, &str)> = vec![
        ("protocol.allow", "never"),
        ("protocol.https.allow", "always"),
        ("protocol.file.allow", "always"),
        ("protocol.ext.allow", "never"),
    ];
    // An `ssh://` deploy uses exactly one key against exactly the pinned hosts;
    // `SshKey::command` explains why `-F /dev/null` is part of that.
    if source.ssh().is_some() {
        switches.push(("protocol.ssh.allow", "always"));
    }
    // curl keeps a custom header on a redirect; refusing redirects keeps the
    // credential on the one host it was meant for.
    if source.auth().is_some() {
        switches.push(("http.followRedirects", "false"));
    }

    let mut clone = git_command(dest);
    for (key, value) in switches {
        clone.arg("-c").arg(format!("{key}={value}"));
    }
    clone
        .args([
            "clone",
            "--quiet",
            "--depth",
            "1",
            "--single-branch",
            "--no-tags",
            "--branch",
            source.branch(),
            "--",
        ])
        .arg(source.url())
        .arg(dest);

    if let Some(ssh) = source.ssh() {
        clone
            .env("GIT_SSH_COMMAND", ssh.command())
            .env("GIT_SSH_VARIANT", "ssh")
            .env("GIT_ALLOW_PROTOCOL", "https:file:ssh");
    }

    // A private repository needs a credential. It goes into git's environment
    // as a host-scoped header instead of the command line, where `ps` would
    // show it to every local user. The URL scope is what keeps submodules on
    // other hosts from receiving it.
    if let Some(auth) = source.auth() {
        let Some(host) = source.host() else {
            return Err(SystemError::Other(
                "an access token needs an https:// host".to_string(),
            ));
        };
        clone
            .env("GIT_CONFIG_COUNT", "1")
            .env(
                "GIT_CONFIG_KEY_0",
                format!("http.https://{host}/.extraHeader"),
            )
            .env("GIT_CONFIG_VALUE_0", auth.header());
    }

    Ok(clone)
}

/// A `git` invocation that cannot see the daemon's environment or config.
fn git_command(working_dir: &Path) -> Command {
    let mut command = Command::new("git");
    command
        .env_clear()
        // No PATH means no helper programs; keep the usual locations only.
        .env(
            "PATH",
            "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/bin/false")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        // Belt and braces next to the `protocol.*` switches below.
        .env("GIT_ALLOW_PROTOCOL", "https:file")
        // Abort a transfer that stalls instead of waiting for the timeout.
        .env("GIT_HTTP_LOW_SPEED_LIMIT", "1000")
        .env("GIT_HTTP_LOW_SPEED_TIME", "30")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(parent) = working_dir.parent() {
        command.current_dir(parent);
    }

    command
}

/// Run `command`, collecting both pipes and killing it after `timeout`.
///
/// The pipes are drained by threads: a chatty `git` must never block on a full
/// pipe while the parent waits for the process to exit.
fn run_with_timeout(mut command: Command, timeout: Duration) -> Result<std::process::Output> {
    let mut child = command.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SystemError::Other(
                "`git` ist nicht installiert — Git-Deploys sind nicht verfügbar".to_string(),
            )
        } else {
            SystemError::Other(format!("cannot start git: {err}"))
        }
    })?;

    let stdout = child.stdout.take().map(drain);
    let stderr = child.stderr.take().map(drain);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                return Err(SystemError::Other(format!("cannot wait for git: {err}")));
            }
        }

        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SystemError::Other(format!(
                "git did not finish within {} seconds",
                timeout.as_secs()
            )));
        }

        std::thread::sleep(Duration::from_millis(50));
    };

    Ok(std::process::Output {
        status,
        stdout: stdout.map(join).unwrap_or_default(),
        stderr: stderr.map(join).unwrap_or_default(),
    })
}

fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = pipe.read_to_end(&mut buffer);
        buffer
    })
}

fn join(handle: std::thread::JoinHandle<Vec<u8>>) -> Vec<u8> {
    handle.join().unwrap_or_default()
}

/// First lines of `stderr` (or `stdout`), for logs and the UI.
fn command_detail(output: &std::process::Output) -> String {
    let stream = if output.stderr.is_empty() {
        &output.stdout
    } else {
        &output.stderr
    };
    let text = String::from_utf8_lossy(stream);
    let detail: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(8)
        .collect();

    if detail.is_empty() {
        format!("exit status {}", output.status)
    } else {
        detail.join(" · ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Create a one-commit repository and return `(dir, commit)`.
    pub(crate) fn sample_repo() -> Option<(tempfile::TempDir, String)> {
        if version().is_none() {
            eprintln!("skipping: git is not installed");
            return None;
        }

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();

        let run = |args: &[&str]| {
            let status = Command::new("git")
                .args([
                    "-c",
                    "user.name=Panel Test",
                    "-c",
                    "user.email=test@example.com",
                    "-c",
                    "init.defaultBranch=main",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .arg("-C")
                .arg(repo)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };

        run(&["init", "--quiet"]);
        std::fs::write(repo.join("index.html"), "<h1>aus git</h1>").unwrap();
        std::fs::create_dir_all(repo.join("assets")).unwrap();
        std::fs::write(repo.join("assets/app.js"), "console.log(1)").unwrap();
        run(&["add", "."]);
        run(&["commit", "--quiet", "-m", "erster Stand"]);

        let commit = Command::new("git")
            .args(["-C"])
            .arg(repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(commit.status.success());
        let commit = String::from_utf8_lossy(&commit.stdout).trim().to_string();

        Some((dir, commit))
    }

    pub(crate) fn file_url(dir: &Path) -> String {
        format!("file://{}", dir.display())
    }

    #[test]
    fn validates_urls_and_branches() {
        let ok = GitSource::new("https://example.com/owner/repo.git", "main").unwrap();
        assert_eq!(ok.url(), "https://example.com/owner/repo.git");
        assert_eq!(ok.branch(), "main");

        // A blank branch means the default, and surrounding space is ignored.
        let default = GitSource::new("  https://example.com/repo.git ", "  ").unwrap();
        assert_eq!(default.branch(), DEFAULT_BRANCH);
        assert_eq!(default.url(), "https://example.com/repo.git");

        for url in [
            "",
            "   ",
            "http://example.com/repo.git",
            "git://example.com/repo.git",
            "ssh://git@example.com/repo.git",
            "ext::sh -c touch% /tmp/pwned",
            "file:///srv/repo.git\n--upload-pack=sh",
            "-uhttps://example.com/repo.git",
            &format!("https://example.com/{}", "a".repeat(MAX_URL_LEN)),
        ] {
            assert!(
                GitSource::new(url, "main").is_err(),
                "URL {url:?} must be refused"
            );
        }

        for branch in [
            "-main",
            "/main",
            ".main",
            "main/",
            "main.",
            "main.lock",
            "ma..in",
            "main//x",
            "main branch",
            "main\nx",
            &"a".repeat(MAX_BRANCH_LEN + 1),
        ] {
            assert!(
                GitSource::new("https://example.com/repo.git", branch).is_err(),
                "branch {branch:?} must be refused"
            );
        }

        // Release-style branch names are common and stay valid.
        for branch in ["main", "release/2024-01", "feature_x.y", "v1.2.3"] {
            assert!(
                GitSource::new("https://example.com/repo.git", branch).is_ok(),
                "branch {branch:?} must be accepted"
            );
        }
    }

    #[test]
    fn base64_matches_the_rfc_4648_vectors() {
        // RFC 4648 §10, the complete set: padding and every tail length.
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded, "{plain:?}");
        }
        // Bytes above 0x7f are the case a hand-rolled encoder gets wrong.
        assert_eq!(base64(&[0xff, 0xfe, 0xfd]), "//79");
        assert_eq!(base64(&[0x00, 0x00, 0x00]), "AAAA");
    }

    #[test]
    fn ssh_command_paths_are_shell_quoted() {
        // `GIT_SSH_COMMAND` is parsed by a shell, so a space in the root
        // (`Application Support` on macOS) must not split the argument.
        assert_eq!(
            shell_quote("/var/lib/paneld/git/known_hosts"),
            "/var/lib/paneld/git/known_hosts"
        );
        assert_eq!(shell_quote("/tmp/mit leer"), "'/tmp/mit leer'");
        // A quote closes the string, escapes itself and opens a new one.
        assert_eq!(shell_quote("/tmp/a'b"), r"'/tmp/a'\''b'");
    }

    #[test]
    fn a_token_becomes_a_basic_auth_header_and_is_never_printed() {
        let auth = GitAuth::new("x-access-token", "ghp_s3cret").unwrap();
        assert_eq!(auth.user(), "x-access-token");
        // base64("x-access-token:ghp_s3cret")
        assert_eq!(
            auth.header(),
            "Authorization: Basic eC1hY2Nlc3MtdG9rZW46Z2hwX3MzY3JldA=="
        );
        assert!(!format!("{auth:?}").contains("ghp_s3cret"), "{auth:?}");
        assert!(format!("{auth:?}").contains("***"));
        // A `GitSource` derives Debug from it, so the redaction holds there too.
        let source =
            GitSource::with_auth("https://example.com/repo.git", "main", Some(auth.clone()))
                .unwrap();
        assert!(!format!("{source:?}").contains("ghp_s3cret"));

        // An empty user falls back to the documented default.
        let default = GitAuth::new("   ", "t").unwrap();
        assert_eq!(default.user(), DEFAULT_TOKEN_USER);
        // GitLab wants `oauth2`; the field exists exactly for that.
        assert_eq!(GitAuth::new("oauth2", "t").unwrap().user(), "oauth2");

        let long = "a".repeat(MAX_TOKEN_LEN + 1);
        let long_user = "u".repeat(MAX_USER_LEN + 1);
        for (user, token) in [
            ("", ""),
            ("", "   "),
            ("", "zwei worte"),
            ("", "zeile\nheader: x"),
            ("", long.as_str()),
            ("mit:doppelpunkt", "t"),
            ("mit@at", "t"),
            ("-option", "t"),
            (long_user.as_str(), "t"),
        ] {
            assert!(
                GitAuth::new(user, token).is_err(),
                "user {user:?} / token {token:?} must be refused"
            );
        }
    }

    #[test]
    fn credentials_in_the_url_are_refused() {
        for url in [
            "https://user:token@example.com/repo.git",
            "https://x-access-token@example.com/repo.git",
            "https://@example.com/repo.git",
        ] {
            let err = GitSource::new(url, "main").unwrap_err();
            assert_eq!(err, GitSourceError::UrlCredentials, "{url}");
            // The message has to point at the alternative, not just say no.
            assert!(err.to_string().contains("access token"));
        }
        // A `@` in the path is not a credential.
        assert!(GitSource::new("https://example.com/repo@2.git", "main").is_ok());
    }

    #[test]
    fn a_token_requires_https_and_reaches_the_source() {
        let auth = GitAuth::new("", "t").unwrap();
        let source = GitSource::with_auth(
            "https://example.com:8443/owner/repo.git",
            "main",
            Some(auth.clone()),
        )
        .unwrap();
        assert_eq!(source.host(), Some("example.com:8443"));
        assert_eq!(source.auth(), Some(&auth));

        // `file://` cannot authenticate, and pretending otherwise would only
        // fail later in git.
        let err = GitSource::with_auth("file:///srv/repo.git", "main", Some(auth)).unwrap_err();
        assert_eq!(err, GitSourceError::TokenNeedsHttps);

        // Without a token nothing changes.
        let plain = GitSource::new("https://example.com/repo.git", "main").unwrap();
        assert_eq!(plain.host(), Some("example.com"));
        assert!(plain.auth().is_none());
        assert!(GitSource::new("file:///srv/repo.git", "main")
            .unwrap()
            .host()
            .is_none());
        assert_eq!(
            GitSource::new("https:///repo.git", "main").unwrap_err(),
            GitSourceError::UrlHost
        );
    }

    #[test]
    fn gitmodules_is_parsed_into_its_blocks() {
        let parsed = parse_gitmodules(
            "# comment\n\
             [submodule \"theme\"]\n\
             \tpath = vendor/theme\n\
             \turl = https://example.com/theme.git\n\
             \tupdate = !touch /tmp/pwned\n\
             [core]\n\
             \tbare = false\n\
             [submodule \"docs\"]\n\
             \tpath = docs\n\
             \turl = ../docs.git\n",
        );
        let expected = vec![
            Submodule {
                name: "theme".into(),
                path: "vendor/theme".into(),
                url: "https://example.com/theme.git".into(),
            },
            Submodule {
                name: "docs".into(),
                path: "docs".into(),
                url: "../docs.git".into(),
            },
        ];
        assert_eq!(parsed, expected);
        assert!(parse_gitmodules("").is_empty());
        // An unterminated block still counts: git would act on it too.
        assert_eq!(parse_gitmodules("[submodule \"x\"]\n").len(), 1);
    }

    #[test]
    fn submodule_paths_and_urls_are_checked() {
        for path in ["vendor/theme", "docs", "a/b/c", "x.y"] {
            assert!(valid_submodule_path(path), "{path}");
        }
        for path in [
            "", "..", "../x", "/etc", "a/../b", "a//b", "a\\b", "-x", "a b",
        ] {
            assert!(!valid_submodule_path(path), "{path} must be refused");
        }

        for url in [
            "https://example.com/theme.git",
            "file:///srv/git/theme.git",
            "../docs.git",
            "./docs.git",
        ] {
            assert!(valid_submodule_url(url, None), "{url}");
        }
        for url in [
            "",
            "ext::sh -c id",
            "ssh://git@example.com/x.git",
            "git://example.com/x.git",
            "github.com:owner/repo.git",
            "https://user:pw@example.com/x.git",
            "http://example.com/x.git",
            "https://example.com/x.git\n--upload-pack=sh",
        ] {
            assert!(!valid_submodule_url(url, None), "{url} must be refused");
        }

        // With a deploy key, ssh is allowed on the listed host only, and still
        // without a password in the URL.
        let (key, _dir) = ssh_fixture(&["example.com:2222"]);
        assert!(valid_submodule_url(
            "ssh://git@example.com:2222/x.git",
            Some(&key)
        ));
        for url in [
            "ssh://git@example.com/x.git",
            "ssh://git@example.com:22/x.git",
            "ssh://git@other.example:2222/x.git",
            "ssh://git:pw@example.com:2222/x.git",
        ] {
            assert!(
                !valid_submodule_url(url, Some(&key)),
                "{url} must be refused"
            );
        }
    }

    /// Regression: the conditional `-c` switches used to be appended after the
    /// two positional arguments, so every `ssh://` deploy died in
    /// `git clone` with "fatal: Too many arguments".
    #[test]
    fn clone_puts_every_switch_in_front_of_the_positionals() {
        let (key, _dir) = ssh_fixture(&["example.com"]);
        let source = GitSource::with_credentials(
            "ssh://git@example.com/owner/repo.git",
            "main",
            None,
            Some(key),
        )
        .unwrap();
        let dest = Path::new("/tmp/panel-clone-args/checkout");
        let command = clone_command(&source, dest).unwrap();
        let args: Vec<String> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();

        let separator = args
            .iter()
            .position(|arg| arg == "--")
            .expect("`--` separates the options from the repository");
        assert_eq!(
            &args[separator + 1..],
            [
                "ssh://git@example.com/owner/repo.git",
                "/tmp/panel-clone-args/checkout"
            ],
            "only the repository and the target may follow `--`: {args:?}"
        );

        let verb = args.iter().position(|arg| arg == "clone").expect("verb");
        let ssh = args
            .iter()
            .position(|arg| arg == "protocol.ssh.allow=always")
            .expect("the ssh protocol switch belongs to an `ssh://` source");
        assert!(
            ssh < verb,
            "-c switches must precede the subcommand: {args:?}"
        );
        assert!(args.iter().any(|arg| arg == "--branch"), "{args:?}");
    }

    /// A key plus a `known_hosts`, with the mode `ssh` insists on.
    fn ssh_fixture(hosts: &[&str]) -> (SshKey, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("deploy-key");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let known_hosts = dir.path().join("known_hosts");
        std::fs::write(&known_hosts, "example.com ssh-ed25519 AAAAC3NzaC1lZDI1\n").unwrap();
        let hosts: Vec<String> = hosts.iter().map(|host| host.to_string()).collect();
        (SshKey::new(&key, &known_hosts, &hosts).unwrap(), dir)
    }

    #[test]
    fn ssh_keys_are_checked_before_use() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        let known_hosts = dir.path().join("known_hosts");
        std::fs::write(&key, "key").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        // No allowlist means SSH is off, never "allow everything".
        assert_eq!(
            SshKey::new(&key, &known_hosts, &[]).unwrap_err(),
            GitSourceError::SshNotEnabled
        );
        assert_eq!(
            SshKey::new(&key, &known_hosts, &["https://example.com".into()]).unwrap_err(),
            GitSourceError::SshAllowlistInvalid("https://example.com".into())
        );

        let hosts = vec!["example.com".to_string()];
        // No pinned host key yet.
        let err = SshKey::new(&key, &known_hosts, &hosts).unwrap_err();
        assert_eq!(
            err,
            GitSourceError::SshKnownHostsMissing(known_hosts.display().to_string())
        );
        assert!(err.to_string().contains("panelctl git trust"), "{err}");

        std::fs::write(&known_hosts, "example.com ssh-ed25519 AAAAC3NzaC1lZDI1\n").unwrap();
        // A world-readable private key is refused with the fix in the message.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = SshKey::new(&key, &known_hosts, &hosts).unwrap_err();
            assert!(err.to_string().contains("chmod 600"), "{err}");
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let key_ok = SshKey::new(&key, &known_hosts, &hosts).unwrap();
        assert!(key_ok.allows("EXAMPLE.com", None));
        assert!(!key_ok.allows("example.org", None));
        // `-F /dev/null` is what keeps root's `~/.ssh/config` out of the deploy.
        let command = key_ok.command();
        for part in [
            "-F /dev/null",
            "-o StrictHostKeyChecking=yes",
            "-o GlobalKnownHostsFile=/dev/null",
            "-o IdentitiesOnly=yes",
            "-o BatchMode=yes",
            "-i ",
            "UserKnownHostsFile=",
        ] {
            assert!(command.contains(part), "{part} missing in {command}");
        }

        std::fs::remove_file(&key).unwrap();
        assert_eq!(
            SshKey::new(&key, &known_hosts, &hosts).unwrap_err(),
            GitSourceError::SshKeyMissing(key.display().to_string())
        );
    }

    #[test]
    fn ssh_sources_need_a_key_on_an_allowed_host() {
        let (key, _dir) = ssh_fixture(&["example.com"]);
        let source = GitSource::with_credentials(
            "ssh://git@example.com/owner/repo.git",
            "main",
            None,
            Some(key.clone()),
        )
        .unwrap();
        assert!(source.ssh().is_some());
        assert!(source.auth().is_none());
        // The key path is not a secret, and it is all the debug output shows.
        assert!(!format!("{key:?}").contains("PRIVATE KEY"));

        // Without a key the scheme stays closed, as it always was.
        assert_eq!(
            GitSource::with_credentials("ssh://git@example.com/r.git", "main", None, None)
                .unwrap_err(),
            GitSourceError::SshNotEnabled
        );
        assert_eq!(
            GitSource::new("ssh://git@example.com/r.git", "main").unwrap_err(),
            GitSourceError::SshNotEnabled
        );
        assert_eq!(
            GitSource::with_credentials(
                "ssh://git@example.org/r.git",
                "main",
                None,
                Some(key.clone())
            )
            .unwrap_err(),
            GitSourceError::SshHostNotAllowed("example.org".into())
        );
        assert_eq!(
            GitSource::with_credentials(
                "ssh://git:pw@example.com/r.git",
                "main",
                None,
                Some(key.clone())
            )
            .unwrap_err(),
            GitSourceError::SshUrlPassword
        );
        assert_eq!(
            GitSource::with_credentials("ssh:///r.git", "main", None, Some(key.clone()))
                .unwrap_err(),
            GitSourceError::UrlHost
        );
        assert_eq!(
            GitSource::with_credentials(
                "ssh://git@example.com:0/r.git",
                "main",
                None,
                Some(key.clone())
            )
            .unwrap_err(),
            GitSourceError::UrlHost
        );
        // A token is an HTTPS credential; mixing it with a key is refused.
        let auth = GitAuth::new("", "t").unwrap();
        assert_eq!(
            GitSource::with_credentials(
                "ssh://git@example.com/r.git",
                "main",
                Some(auth),
                Some(key.clone())
            )
            .unwrap_err(),
            GitSourceError::SshNeedsSshUrl
        );
        // And a key is only for ssh, never for https or file.
        assert_eq!(
            GitSource::with_credentials(
                "https://example.com/r.git",
                "main",
                None,
                Some(key.clone())
            )
            .unwrap_err(),
            GitSourceError::SshNeedsSshUrl
        );
    }

    #[test]
    fn clones_the_tip_of_a_local_repository() {
        let Some((repo, commit)) = sample_repo() else {
            return;
        };
        let source = GitSource::new(&file_url(repo.path()), "main").unwrap();

        let staging = tempfile::tempdir().unwrap();
        let dest = staging.path().join("checkout");

        let checkout = checkout(&source, &dest).unwrap();
        assert_eq!(checkout.commit, commit);
        assert_eq!(checkout.dir, dest);
        assert_eq!(
            std::fs::read_to_string(dest.join("index.html")).unwrap(),
            "<h1>aus git</h1>"
        );
        assert!(dest.join("assets/app.js").is_file());
        assert!(
            !dest.join(".git").exists(),
            "repository metadata must not end up in the release"
        );
    }

    /// `git` with the test identity and `file://` transport enabled.
    fn run_git(repo: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=Panel Test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "protocol.file.allow=always",
            ])
            .arg("-C")
            .arg(repo)
            .args(args)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "git {args:?} failed in {}",
            repo.display()
        );
    }

    /// A superproject with one submodule; with `nested`, that submodule has one
    /// of its own. `update` is appended to the `.gitmodules` block, which is
    /// where a repository would try to steer the daemon.
    fn repo_tree(nested: bool, update: Option<&str>) -> Option<tempfile::TempDir> {
        if version().is_none() {
            eprintln!("skipping: git is not installed");
            return None;
        }

        let base = tempfile::tempdir().unwrap();
        let inner = base.path().join("inner");
        let theme = base.path().join("theme");
        let site = base.path().join("site");

        for dir in [&theme, &site] {
            std::fs::create_dir(dir).unwrap();
            run_git(dir, &["init", "--quiet"]);
        }
        std::fs::write(theme.join("theme.css"), "body{}").unwrap();
        run_git(&theme, &["add", "."]);
        run_git(&theme, &["commit", "--quiet", "-m", "theme"]);

        if nested {
            std::fs::create_dir(&inner).unwrap();
            run_git(&inner, &["init", "--quiet"]);
            std::fs::write(inner.join("inner.txt"), "inner").unwrap();
            run_git(&inner, &["add", "."]);
            run_git(&inner, &["commit", "--quiet", "-m", "inner"]);
            run_git(
                &theme,
                &["submodule", "add", "--quiet", &file_url(&inner), "inner"],
            );
            run_git(&theme, &["commit", "--quiet", "-m", "inner submodule"]);
        }

        std::fs::write(site.join("index.html"), "<h1>mit submodule</h1>").unwrap();
        run_git(&site, &["add", "."]);
        run_git(&site, &["commit", "--quiet", "-m", "erster Stand"]);
        run_git(
            &site,
            &[
                "submodule",
                "add",
                "--quiet",
                &file_url(&theme),
                "vendor/theme",
            ],
        );
        if let Some(update) = update {
            let gitmodules = site.join(".gitmodules");
            let mut text = std::fs::read_to_string(&gitmodules).unwrap();
            text.push_str(&format!("\tupdate = {update}\n"));
            std::fs::write(&gitmodules, text).unwrap();
            run_git(&site, &["add", ".gitmodules"]);
        }
        run_git(&site, &["commit", "--quiet", "-m", "submodule"]);

        Some(base)
    }

    #[test]
    fn clones_submodules_and_ignores_their_update_mode() {
        // `update = none` would leave the directory empty; the daemon pins
        // `checkout`, so the submodule is there either way.
        let Some(base) = repo_tree(false, Some("none")) else {
            return;
        };
        let source = GitSource::new(&file_url(&base.path().join("site")), "main").unwrap();

        let staging = tempfile::tempdir().unwrap();
        let dest = staging.path().join("checkout");
        let checkout = checkout(&source, &dest).unwrap();
        assert_eq!(checkout.commit.len(), 40);

        assert!(dest.join("index.html").is_file());
        assert_eq!(
            std::fs::read_to_string(dest.join("vendor/theme/theme.css")).unwrap(),
            "body{}"
        );
        // The release serves files: no repository bookkeeping at all.
        assert!(!dest.join(".git").exists());
        assert!(!dest.join(".gitmodules").exists());
        assert!(!dest.join("vendor/theme/.git").exists());
    }

    #[test]
    fn never_executes_an_update_command_from_gitmodules() {
        let Some(base) = repo_tree(false, Some("!sh -c 'echo pwned > pwned.txt'")) else {
            return;
        };
        let source = GitSource::new(&file_url(&base.path().join("site")), "main").unwrap();

        let staging = tempfile::tempdir().unwrap();
        let dest = staging.path().join("checkout");
        // Current git already refuses such a value from `.gitmodules`; older
        // ones would run it. Either way the command must not run, which is
        // what the pinned `update = checkout` guarantees.
        let _ = checkout(&source, &dest);
        assert!(
            !dest.join("pwned.txt").exists(),
            "`update = !command` from .gitmodules must never run"
        );
        assert!(!staging.path().join("pwned.txt").exists());
    }

    #[test]
    fn nested_submodules_are_checked_out_level_by_level() {
        let Some(base) = repo_tree(true, None) else {
            return;
        };
        let source = GitSource::new(&file_url(&base.path().join("site")), "main").unwrap();

        let staging = tempfile::tempdir().unwrap();
        let dest = staging.path().join("checkout");
        checkout(&source, &dest).unwrap();

        assert!(dest.join("index.html").is_file());
        assert_eq!(
            std::fs::read_to_string(dest.join("vendor/theme/theme.css")).unwrap(),
            "body{}"
        );
        // The submodule of the submodule is the point: it comes from the second
        // pass, not from a `--recursive` run that never checked its URL.
        assert_eq!(
            std::fs::read_to_string(dest.join("vendor/theme/inner/inner.txt")).unwrap(),
            "inner"
        );

        // No repository bookkeeping at any level, not just at the top.
        for path in [
            ".git",
            ".gitmodules",
            "vendor/theme/.git",
            "vendor/theme/.gitmodules",
            "vendor/theme/inner/.git",
            "vendor/theme/inner/.gitmodules",
        ] {
            assert!(!dest.join(path).exists(), "`{path}` must be gone");
        }
    }

    #[test]
    fn a_foreign_url_in_a_nested_gitmodules_is_refused() {
        if version().is_none() {
            eprintln!("skipping: git is not installed");
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let inner = base.path().join("inner");
        let theme = base.path().join("theme");
        let site = base.path().join("site");
        for dir in [&inner, &theme, &site] {
            std::fs::create_dir(dir).unwrap();
            run_git(dir, &["init", "--quiet"]);
        }
        std::fs::write(inner.join("inner.txt"), "inner").unwrap();
        run_git(&inner, &["add", "."]);
        run_git(&inner, &["commit", "--quiet", "-m", "inner"]);

        std::fs::write(theme.join("theme.css"), "body{}").unwrap();
        run_git(&theme, &["add", "."]);
        run_git(&theme, &["commit", "--quiet", "-m", "theme"]);
        run_git(
            &theme,
            &["submodule", "add", "--quiet", &file_url(&inner), "inner"],
        );
        // A repository can rewrite `.gitmodules` after `submodule add`; the
        // second level must be checked exactly like the first.
        let gitmodules = theme.join(".gitmodules");
        let text = std::fs::read_to_string(&gitmodules).unwrap();
        std::fs::write(
            &gitmodules,
            text.replace(&file_url(&inner), "ext::sh -c id"),
        )
        .unwrap();
        run_git(&theme, &["add", ".gitmodules"]);
        run_git(&theme, &["commit", "--quiet", "-m", "evil url"]);

        std::fs::write(site.join("index.html"), "<h1>evil</h1>").unwrap();
        run_git(&site, &["add", "."]);
        run_git(&site, &["commit", "--quiet", "-m", "site"]);
        run_git(
            &site,
            &[
                "submodule",
                "add",
                "--quiet",
                &file_url(&theme),
                "vendor/theme",
            ],
        );
        run_git(&site, &["commit", "--quiet", "-m", "submodule"]);

        let source = GitSource::new(&file_url(&site), "main").unwrap();
        let staging = tempfile::tempdir().unwrap();
        let err = checkout(&source, &staging.path().join("checkout")).unwrap_err();
        assert!(
            err.to_string().contains("only https:// and file://"),
            "{err}"
        );
        assert!(!staging.path().join("pwned").exists());
    }

    #[test]
    fn foreign_submodule_urls_are_refused_before_git_runs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".gitmodules"),
            "[submodule \"evil\"]\n\tpath = evil\n\turl = ext::sh -c id\n",
        )
        .unwrap();
        let source = GitSource::new("https://example.com/repo.git", "main").unwrap();

        let err = update_submodules(&source, dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("only https:// and file://"),
            "{err}"
        );
    }

    #[test]
    fn strip_removes_the_metadata_of_submodules_too() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::fs::write(
            dir.path().join(".gitmodules"),
            "[submodule \"s\"]\n\tpath = sub\n\turl = https://example.com/s.git\n",
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/.git"), "gitdir: ../.git/modules/s").unwrap();
        std::fs::write(dir.path().join("sub/file.txt"), "x").unwrap();

        strip_git_metadata(dir.path()).unwrap();
        assert!(!dir.path().join(".git").exists());
        assert!(!dir.path().join(".gitmodules").exists());
        assert!(!dir.path().join("sub/.git").exists());
        assert!(dir.path().join("sub/file.txt").is_file());
    }

    #[test]
    fn refuses_to_reuse_a_checkout_directory() {
        let Some((repo, _)) = sample_repo() else {
            return;
        };
        let source = GitSource::new(&file_url(repo.path()), "main").unwrap();

        let staging = tempfile::tempdir().unwrap();
        let dest = staging.path().join("checkout");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("leftover.txt"), "x").unwrap();

        let err = checkout(&source, &dest).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(
            std::fs::read_to_string(dest.join("leftover.txt")).unwrap(),
            "x",
            "an existing directory is never touched"
        );
    }

    #[test]
    fn reports_missing_repositories_with_gits_own_message() {
        let Some((repo, _)) = sample_repo() else {
            return;
        };
        let missing = repo.path().join("gibt-es-nicht");
        let source = GitSource::new(&file_url(&missing), "main").unwrap();

        let staging = tempfile::tempdir().unwrap();
        let err = checkout(&source, &staging.path().join("checkout")).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("git clone failed"), "{message}");
        assert!(!message.contains('\n'), "the detail is joined sensibly");
    }

    #[test]
    fn missing_branches_are_not_created() {
        let Some((repo, _)) = sample_repo() else {
            return;
        };
        let source = GitSource::new(&file_url(repo.path()), "gibt-es-nicht").unwrap();

        let staging = tempfile::tempdir().unwrap();
        let err = checkout(&source, &staging.path().join("checkout")).unwrap_err();
        assert!(err.to_string().contains("git clone failed"), "{err}");
    }

    #[test]
    fn version_reports_the_installed_git() {
        if let Some(version) = version() {
            assert!(version.starts_with("git version"), "{version}");
        }
    }
}
