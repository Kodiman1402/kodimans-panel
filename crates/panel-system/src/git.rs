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
//! * submodules are checked out one level deep, with every URL in `.gitmodules`
//!   validated against the same allowlist and with `update = checkout` forced
//!   per submodule — `.gitmodules` may name an `update = !command`, and that
//!   must never run;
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

/// A repository plus the branch to deploy, with optional credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSource {
    url: String,
    branch: String,
    auth: Option<GitAuth>,
}

impl GitSource {
    /// Validate user input; an empty branch means [`DEFAULT_BRANCH`].
    pub fn new(url: &str, branch: &str) -> std::result::Result<Self, GitSourceError> {
        Self::with_auth(url, branch, None)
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
        let url = url.trim();
        let branch = branch.trim();

        if url.is_empty() {
            return Err(GitSourceError::UrlEmpty);
        }
        if url.len() > MAX_URL_LEN {
            return Err(GitSourceError::UrlTooLong);
        }
        if !(url.starts_with("https://") || url.starts_with("file://")) {
            return Err(GitSourceError::UrlScheme);
        }
        // `--` keeps a leading dash harmless, but a URL with whitespace or
        // control characters is never a repository and could smuggle options.
        if url.starts_with('-') || !url.chars().all(|ch| ch.is_ascii_graphic()) {
            return Err(GitSourceError::UrlChars);
        }
        // `https://user:token@host/...` puts the credential in every log line
        // and into `ps`; the token field exists exactly to avoid that.
        if url.starts_with("https://") && authority(url).contains('@') {
            return Err(GitSourceError::UrlCredentials);
        }
        if url.starts_with("https://") && https_host(url).is_none_or(str::is_empty) {
            return Err(GitSourceError::UrlHost);
        }
        if auth.is_some() && !url.starts_with("https://") {
            return Err(GitSourceError::TokenNeedsHttps);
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

    let mut clone = git_command(dest);
    clone
        .args(["-c", "protocol.allow=never"])
        .args(["-c", "protocol.https.allow=always"])
        .args(["-c", "protocol.file.allow=always"])
        .args(["-c", "protocol.ext.allow=never"])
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
            .env("GIT_CONFIG_VALUE_0", auth.header())
            // curl keeps a custom header on a redirect; refusing redirects
            // keeps the credential on the one host it was meant for.
            .args(["-c", "http.followRedirects=false"]);
    }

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
/// scheme.
///
/// `github.com:owner/repo.git` (scp syntax) is *not* relative: it starts with
/// neither `./` nor `../` and would select ssh, so it is refused.
fn valid_submodule_url(url: &str) -> bool {
    let graphic = !url.is_empty() && url.chars().all(|ch| ch.is_ascii_graphic());
    let relative = (url.starts_with("./") || url.starts_with("../")) && !url.contains('\\');
    if relative {
        return graphic;
    }
    if url.starts_with("file://") {
        return graphic;
    }
    url.starts_with("https://") && graphic && !authority(url).contains('@')
}
/// Check out the submodules of a fresh clone.
///
/// One level only: a submodule may not bring its own `.gitmodules`, because
/// its `update` values would then be executed without ever being validated
/// here. Repositories with nested submodules are refused with a clear message
/// instead of being half-deployed.
fn update_submodules(source: &GitSource, dest: &Path) -> Result<()> {
    let file = dest.join(".gitmodules");
    let meta = match std::fs::symlink_metadata(&file) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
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
    let submodules = parse_gitmodules(&text);
    if submodules.is_empty() {
        return Ok(());
    }

    for sub in &submodules {
        if !valid_submodule_path(&sub.path) {
            return Err(SystemError::Other(format!(
                "submodule `{}` has an unusable path `{}`",
                sub.name, sub.path
            )));
        }
        if !valid_submodule_url(&sub.url) {
            return Err(SystemError::Other(format!(
                "submodule `{}` points at `{}` — only https:// and file:// are allowed",
                sub.name, sub.url
            )));
        }
    }

    let mut command = git_command(dest);
    command
        .args(["-c", "protocol.allow=never"])
        .args(["-c", "protocol.https.allow=always"])
        .args(["-c", "protocol.file.allow=always"])
        .args(["-c", "protocol.ext.allow=never"]);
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
    command
        .arg("-C")
        .arg(dest)
        .args(["submodule", "update", "--init", "--quiet"]);

    let output = run_with_timeout(command, GIT_TIMEOUT)?;
    if !output.status.success() {
        return Err(SystemError::Other(format!(
            "git submodule update failed: {}",
            command_detail(&output)
        )));
    }

    // The update is one level; a nested `.gitmodules` would mean the files are
    // incomplete anyway, so failing here is honest.
    for sub in &submodules {
        let nested = dest.join(&sub.path).join(".gitmodules");
        match std::fs::symlink_metadata(&nested) {
            Ok(_) => {
                return Err(SystemError::Other(format!(
                "submodule `{}` contains its own submodules; nested submodules are not supported",
                sub.name
            )))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(SystemError::io(&nested, err)),
        }
    }

    Ok(())
}

/// Remove `.git` from a checkout; a leftover would end up in the docroot.
///
/// `.gitmodules` and the metadata of every submodule go with it: the release
/// serves files, not repository bookkeeping.
pub fn strip_git_metadata(dest: &Path) -> Result<()> {
    strip_git_dir(dest)?;

    let gitmodules = dest.join(".gitmodules");
    let text = match std::fs::read_to_string(&gitmodules) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SystemError::io(&gitmodules, err)),
    };
    for sub in parse_gitmodules(&text) {
        if valid_submodule_path(&sub.path) {
            strip_git_dir(&dest.join(&sub.path))?;
        }
    }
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
            assert!(valid_submodule_url(url), "{url}");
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
            assert!(!valid_submodule_url(url), "{url} must be refused");
        }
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
    fn nested_submodules_are_refused() {
        let Some(base) = repo_tree(true, None) else {
            return;
        };
        let source = GitSource::new(&file_url(&base.path().join("site")), "main").unwrap();

        let staging = tempfile::tempdir().unwrap();
        let err = checkout(&source, &staging.path().join("checkout")).unwrap_err();
        assert!(
            err.to_string()
                .contains("nested submodules are not supported"),
            "{err}"
        );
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
