//! Git checkouts as a deploy source.
//!
//! `paneld` shells out to the system `git`; nothing about the repository is
//! trusted, so the call is locked down:
//!
//! * the URL must be `https://` or `file://` — `ext::`, `ssh://`, `git://` and
//!   plain `http://` are refused, which keeps arbitrary command execution and
//!   unauthenticated transfers out of the picture;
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
    #[error("branch name is longer than {MAX_BRANCH_LEN} characters")]
    BranchTooLong,
    #[error("branch name `{0}` is not allowed")]
    BranchInvalid(String),
}

/// A repository plus the branch to deploy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSource {
    url: String,
    branch: String,
}

impl GitSource {
    /// Validate user input; an empty branch means [`DEFAULT_BRANCH`].
    pub fn new(url: &str, branch: &str) -> std::result::Result<Self, GitSourceError> {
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
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }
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

    let output = run_with_timeout(clone, GIT_TIMEOUT)?;
    if !output.status.success() {
        return Err(SystemError::Other(format!(
            "git clone failed: {}",
            command_detail(&output)
        )));
    }

    let commit = head(dest)?;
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

/// Remove `.git` from a checkout; a leftover would end up in the docroot.
pub fn strip_git_metadata(dest: &Path) -> Result<()> {
    let git = dest.join(".git");
    let meta = match std::fs::symlink_metadata(&git) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SystemError::io(&git, err)),
    };

    // A plain file is how `git worktree` marks its directory; both forms go.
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
