//! SFTP accounts per site: one system user each, chrooted into the site's own
//! upload directory.
//!
//! Why not an FTP daemon: `sshd` is already there, is audited, and its `Match`
//! block is the only mechanism an operator can read on the shell the next day.
//! Why a chroot into `<site_root>/sftp` and not into the release: a release
//! belongs to `web_user` and contains `.env`, keys and the protection hashes —
//! an SFTP account must not read them. The chroot is root-owned (sshd refuses
//! anything else) and holds one directory per account, which the account owns.
//!
//! Rules that keep this small:
//! * Only **public keys**. A password would have to travel through the IPC
//!   frame and into `chpasswd`; a key is a line of text and can be revoked by
//!   deleting it.
//! * The account name is validated (`[a-z0-9][a-z0-9_-]{0,11}`) and prefixed, so
//!   a request can never name an existing system user.
//! * `authorized_keys` and `.ssh` belong to root: an account that could edit
//!   its own keys could add one and keep access after a removal.
//! * Removing an account stops the login but keeps its files; deleting data is
//!   a separate decision the page does not make for the operator.

use std::path::{Path, PathBuf};
use std::process::Command;

use panel_core::Slug;

use crate::config::{Config, ProfileKind};
use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::nginx::{conf_path, write_atomic};

/// Accounts one site may have.
pub const MAX_ACCOUNTS: usize = 10;
/// Public keys per account.
pub const MAX_KEYS: usize = 5;
/// Longest account name.
pub const MAX_NAME_LEN: usize = 12;
/// `useradd`/`LOGIN_NAME_MAX`: a longer name cannot be created.
pub const MAX_USER_LEN: usize = 32;
/// Prefix of every generated user, so a purge can find them.
pub const PREFIX: &str = "kd_";
/// Key types `sshd` accepts for these accounts.
const KEY_TYPES: [&str; 6] = [
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
];

/// A validated account name (without the site prefix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountName(String);

impl AccountName {
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        let text = raw.trim().to_ascii_lowercase();
        let valid = !text.is_empty()
            && text.len() <= MAX_NAME_LEN
            && text.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && !text.ends_with(['-', '_'])
            && text
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'));
        if !valid {
            return Err(format!(
                "`{raw}` ist kein gültiger Name: 1–{MAX_NAME_LEN} Zeichen aus a–z, 0–9, `-` und \
                 `_`, beginnend mit Buchstabe oder Ziffer."
            ));
        }
        Ok(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// FNV-1a, 32 bit: stable across builds, which a `DefaultHasher` is not — the
/// value ends up in a persistent user name.
fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in bytes {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// The prefix every account of `slug` shares (`kd_<slug>_`).
///
/// A long slug is replaced by its hash: `useradd` refuses names above
/// `LOGIN_NAME_MAX` (32), and a truncated slug would collide two sites.
pub fn prefix_for(slug: &Slug) -> String {
    let base: String = slug
        .as_str()
        .chars()
        .map(|ch| if ch == '-' { '_' } else { ch })
        .collect();
    let short = format!("{PREFIX}{base}_");
    if short.len() + MAX_NAME_LEN <= MAX_USER_LEN {
        short
    } else {
        format!("{PREFIX}{:08x}_", fnv1a(slug.as_str().as_bytes()))
    }
}

/// `kd_<slug>_<name>` — the system user of one account.
pub fn user_for(slug: &Slug, name: &AccountName) -> String {
    format!("{}{}", prefix_for(slug), name.as_str())
}

/// One public key as stored in `authorized_keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// `ssh-ed25519`, `ssh-rsa`, …
    pub kind: String,
    /// Base64 body, never empty.
    pub blob: String,
    /// Everything after the blob; empty when the key has no comment.
    pub comment: String,
}

impl PublicKey {
    /// Parse one line, refusing anything but `TYPE BLOB [COMMENT]`.
    ///
    /// In particular an `options` field before the type is refused: a
    /// `command="…"` would turn a key into a remote shell.
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        let line = raw.trim();
        if line.is_empty() {
            return Err("Der Schlüssel ist leer.".into());
        }
        if line.len() > 8192 || !line.chars().all(|c| (' '..='~').contains(&c)) {
            return Err("Der Schlüssel enthält unerlaubte Zeichen.".into());
        }

        let mut parts = line.splitn(3, ' ');
        let kind = parts.next().unwrap_or_default();
        let blob = parts.next().unwrap_or_default();
        let comment = parts.next().unwrap_or_default().trim().to_string();

        if !KEY_TYPES.contains(&kind) {
            return Err(format!(
                "`{kind}` ist kein unterstützter Schlüsseltyp (erlaubt: {}).",
                KEY_TYPES.join(", ")
            ));
        }
        let blob_ok = blob.len() >= 32
            && blob.len() <= 8192
            && blob.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '+' || c == '/')
            && blob
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
        if !blob_ok {
            return Err("Der Schlüssel hat keinen gültigen Base64-Teil.".into());
        }

        Ok(Self {
            kind: kind.to_string(),
            blob: blob.to_string(),
            comment,
        })
    }

    /// `authorized_keys` line.
    pub fn line(&self) -> String {
        if self.comment.is_empty() {
            format!("{} {}", self.kind, self.blob)
        } else {
            format!("{} {} {}", self.kind, self.blob, self.comment)
        }
    }

    /// What the page shows: type and comment, never the whole blob.
    pub fn label(&self) -> String {
        if self.comment.is_empty() {
            let tail = &self.blob[self.blob.len().saturating_sub(8)..];
            format!("{} …{tail}", self.kind)
        } else {
            format!("{} — {}", self.kind, self.comment)
        }
    }

    /// Labels of every key in an `authorized_keys` file; a broken line yields
    /// a label that says so instead of disappearing.
    pub fn listed(text: &str) -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| match Self::parse(line) {
                Ok(key) => key.label(),
                Err(_) => "unlesbarer Eintrag".to_string(),
            })
            .collect()
    }
}

/// Runs `useradd`, `userdel`, `getent passwd` and the `sshd` reload.
pub trait Runner: Send + Sync {
    /// `passwd`-style lines (`getent passwd` or `/etc/passwd`).
    fn passwd(&self) -> Result<String>;
    fn add_user(&self, user: &str, home: &Path, comment: &str) -> Result<()>;
    fn remove_user(&self, user: &str) -> Result<()>;
    /// Reload `sshd`; `Ok(false)` on a host without a unit to reload.
    fn reload_sshd(&self) -> Result<bool>;
    /// `uid`/`gid` of `user`, when the account exists.
    fn owner(&self, user: &str) -> Result<Option<(u32, Option<u32>)>>;
    /// Hand `path` to the account (`root` only).
    fn chown(&self, path: &Path, uid: u32, gid: Option<u32>) -> Result<()>;
    /// `useradd` is available on this host.
    fn available(&self) -> bool;
}

/// The real thing: `useradd`/`userdel` from shadow-utils and `systemctl`.
#[derive(Debug, Clone, Default)]
pub struct CommandRunner;

impl CommandRunner {
    pub fn new() -> Self {
        Self
    }

    fn run(&self, bin: &Path, args: &[&str]) -> Result<String> {
        let output = Command::new(bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .env("LANG", "C")
            .output()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    SystemError::Other(format!(
                        "`{}` ist nicht installiert oder nicht im PATH.",
                        bin.display()
                    ))
                } else {
                    SystemError::io(bin, err)
                }
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if output.status.success() {
            return Ok(stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("{} {}", bin.display(), args.join(" ")),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        })
    }
}

/// `useradd` lives in `/usr/sbin` on Debian and RHEL.
fn useradd() -> PathBuf {
    for candidate in ["/usr/sbin/useradd", "/usr/bin/useradd", "/sbin/useradd"] {
        if Path::new(candidate).is_file() {
            return PathBuf::from(candidate);
        }
    }
    PathBuf::from("useradd")
}

fn userdel() -> PathBuf {
    for candidate in ["/usr/sbin/userdel", "/usr/bin/userdel", "/sbin/userdel"] {
        if Path::new(candidate).is_file() {
            return PathBuf::from(candidate);
        }
    }
    PathBuf::from("userdel")
}

impl Runner for CommandRunner {
    fn passwd(&self) -> Result<String> {
        // `getent` is the portable answer; the file is the fallback for a
        // minimal container without glibc's helper.
        let getent = if Path::new("/usr/bin/getent").is_file() {
            PathBuf::from("/usr/bin/getent")
        } else {
            PathBuf::from("getent")
        };
        match self.run(&getent, &["passwd"]) {
            Ok(text) => Ok(text),
            Err(_) => {
                let path = Path::new("/etc/passwd");
                std::fs::read_to_string(path).map_err(|err| SystemError::io(path, err))
            }
        }
    }

    fn add_user(&self, user: &str, home: &Path, comment: &str) -> Result<()> {
        let home = conf_path(home)?;
        self.run(
            &useradd(),
            &[
                "--home-dir",
                &home,
                "--shell",
                "/usr/sbin/nologin",
                "--no-create-home",
                "--comment",
                comment,
                user,
            ],
        )
        .map(|_| ())
    }

    fn remove_user(&self, user: &str) -> Result<()> {
        // `--force` removes a user that is logged in; the daemon has no session
        // to ask, and a stale `userdel` would block the page instead.
        self.run(&userdel(), &["--force", user]).map(|_| ())
    }

    fn reload_sshd(&self) -> Result<bool> {
        for unit in ["ssh", "sshd"] {
            if self
                .run(Path::new("/usr/bin/systemctl"), &["reload", unit])
                .is_ok()
            {
                return Ok(true);
            }
        }
        // No unit: a sandbox or a container. The file is still written.
        Ok(false)
    }

    fn available(&self) -> bool {
        Path::new("/usr/sbin/useradd").is_file() || Path::new("/usr/bin/useradd").is_file()
    }

    fn owner(&self, user: &str) -> Result<Option<(u32, Option<u32>)>> {
        match crate::users::resolve_uid(user) {
            Ok(uid) => Ok(Some((uid, crate::users::resolve_gid(user).ok()))),
            Err(_) => Ok(None),
        }
    }

    fn chown(&self, path: &Path, uid: u32, gid: Option<u32>) -> Result<()> {
        crate::users::chown_owner(path, uid, gid).map_err(|err| SystemError::io(path, err))
    }
}

/// One account as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Name without the site prefix (`anna`).
    pub name: String,
    /// System user (`kd_demo_anna`).
    pub user: String,
    /// `<site_root>/sftp/<name>` — the directory the account owns.
    pub home: PathBuf,
    /// Key labels (`ssh-ed25519 — laptop`), never the blob.
    pub keys: Vec<String>,
}

/// State of a site's SFTP accounts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SftpReport {
    pub slug: String,
    /// `sshd` includes the directory *and* `useradd` exists.
    pub available: bool,
    /// Why it is not available, or what else to know.
    pub note: Option<String>,
    /// Root-owned chroot directory (`<site_root>/sftp`).
    pub chroot: PathBuf,
    /// The generated `Match` file.
    pub config: PathBuf,
    pub accounts: Vec<Account>,
}

impl SftpReport {
    /// Accounts that may log in right now.
    pub fn active(&self) -> usize {
        self.accounts.len()
    }
}

/// Writes accounts, keys and the `sshd` block of one site.
pub struct Sftp {
    config: Config,
    layout: Layout,
    runner: Box<dyn Runner>,
}

impl Sftp {
    pub fn new(config: &Config) -> Self {
        let layout = config.layout();
        Self {
            config: config.clone(),
            layout,
            runner: Box::new(CommandRunner::new()),
        }
    }

    pub fn with_runner(mut self, runner: Box<dyn Runner>) -> Self {
        self.runner = runner;
        self
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// `<site_root>/sftp` — the chroot.
    pub fn chroot(&self, slug: &Slug) -> PathBuf {
        self.layout.sftp_dir(slug)
    }

    /// `<chroot>/<name>` — the account's own directory.
    pub fn home(&self, slug: &Slug, name: &AccountName) -> PathBuf {
        self.chroot(slug).join(name.as_str())
    }

    /// `<home>/.ssh/authorized_keys`
    fn keys_path(&self, slug: &Slug, name: &AccountName) -> PathBuf {
        self.home(slug, name).join(".ssh").join("authorized_keys")
    }

    /// Read the accounts of `slug`.
    pub fn report(&self, slug: &Slug) -> Result<SftpReport> {
        let prefix = prefix_for(slug);
        let mut report = SftpReport {
            slug: slug.as_str().to_string(),
            chroot: self.chroot(slug),
            config: self.layout.sftp_config(slug),
            ..SftpReport::default()
        };

        let include = self.include_ok();
        report.available = include && self.runner.available();
        report.note = match (include, self.runner.available()) {
            (true, true) => None,
            (false, _) => Some(format!(
                "`{}` bindet `{}` nicht ein — ohne `Include` liest sshd die Blöcke nicht.",
                self.sshd_config().display(),
                self.layout.sshd_dir.display()
            )),
            (_, false) => Some(
                "`useradd` fehlt auf diesem Host — SFTP-Konten lassen sich hier nicht anlegen."
                    .into(),
            ),
        };

        let passwd = self.runner.passwd().unwrap_or_default();
        for (user, home) in accounts_in(&passwd, &prefix) {
            let name = user.trim_start_matches(&prefix).to_string();
            let keys = std::fs::read_to_string(home.join(".ssh").join("authorized_keys"))
                .map(|text| PublicKey::listed(&text))
                .unwrap_or_default();
            report.accounts.push(Account {
                name,
                user,
                home,
                keys,
            });
        }
        report.accounts.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(report)
    }

    /// `sshd_config` of the host (only used for the `Include` check).
    fn sshd_config(&self) -> PathBuf {
        match self.config.profile {
            ProfileKind::Production => PathBuf::from("/etc/ssh/sshd_config"),
            _ => self.layout.root.join("sshd_config"),
        }
    }

    /// Does the host's `sshd_config` include our directory?
    ///
    /// A missing file counts as "no": writing blocks nothing reads would look
    /// like a working account.
    fn include_ok(&self) -> bool {
        let path = self.sshd_config();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return false;
        };
        let dir = self.layout.sshd_dir.display().to_string();
        text.lines().any(|line| {
            let line = line.trim();
            line.starts_with("Include") && (line.contains(&dir) || line.contains("sshd_config.d"))
        })
    }
}

impl Sftp {
    /// Create an account with its first key.
    pub fn add(&self, slug: &Slug, name: &AccountName, key: &PublicKey) -> Result<SftpReport> {
        let current = self.report(slug)?;
        if current.accounts.len() >= MAX_ACCOUNTS {
            return Err(SystemError::Invalid(format!(
                "Höchstens {MAX_ACCOUNTS} SFTP-Konten pro Site."
            )));
        }
        let user = user_for(slug, name);
        if current.accounts.iter().any(|account| account.user == user) {
            return Err(SystemError::Invalid(format!(
                "Das Konto `{}` gibt es schon.",
                name.as_str()
            )));
        }

        let home = self.home(slug, name);
        // The comment ends up in `/etc/passwd`; the slug cannot carry a
        // newline and the name is validated, so neither can.
        let comment = format!("kodimans sftp {}", slug.as_str());
        self.runner.add_user(&user, &home, &comment)?;

        // Directories first, then ownership: an account that could write its
        // own `.ssh` could add a key and outlive its removal.
        std::fs::create_dir_all(&home).map_err(|err| SystemError::io(&home, err))?;
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).map_err(|err| SystemError::io(&ssh, err))?;
        set_mode(&ssh, 0o700)?;
        set_mode(&home, 0o700)?;
        let (uid, gid) = self.runner.owner(&user)?.ok_or_else(|| {
            SystemError::Invalid(format!("Benutzer `{user}` wurde nicht angelegt."))
        })?;
        let chroot = self.chroot(slug);
        std::fs::create_dir_all(&chroot).map_err(|err| SystemError::io(&chroot, err))?;
        set_mode(&chroot, 0o755)?;
        self.runner.chown(&home, uid, gid)?;

        self.write_keys(slug, name, std::slice::from_ref(key))?;
        self.apply(slug)?;
        self.report(slug)
    }

    /// Add one more key to an existing account.
    pub fn add_key(&self, slug: &Slug, name: &AccountName, key: &PublicKey) -> Result<SftpReport> {
        let report = self.report(slug)?;
        if !report
            .accounts
            .iter()
            .any(|account| account.name == name.as_str())
        {
            return Err(SystemError::Invalid(format!(
                "Das Konto `{}` gibt es nicht.",
                name.as_str()
            )));
        }

        let path = self.keys_path(slug, name);
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut keys = parse_keys(&text);
        if keys.iter().any(|existing| existing.blob == key.blob) {
            return Err(SystemError::Invalid(
                "Dieser Schlüssel ist für das Konto schon hinterlegt.".into(),
            ));
        }
        if keys.len() >= MAX_KEYS {
            return Err(SystemError::Invalid(format!(
                "Höchstens {MAX_KEYS} Schlüssel pro Konto."
            )));
        }
        keys.push(key.clone());
        self.write_keys(slug, name, &keys)?;
        self.report(slug)
    }

    /// Remove the key at `index` (1-based, as the page lists them).
    pub fn remove_key(&self, slug: &Slug, name: &AccountName, index: usize) -> Result<SftpReport> {
        let path = self.keys_path(slug, name);
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut keys = parse_keys(&text);
        if index == 0 || index > keys.len() {
            return Err(SystemError::Invalid(format!(
                "Schlüssel {index} gibt es nicht."
            )));
        }
        keys.remove(index - 1);
        self.write_keys(slug, name, &keys)?;
        self.report(slug)
    }

    /// Delete the account. Its files stay: deleting data is a separate
    /// decision the page does not make for the operator.
    pub fn remove(&self, slug: &Slug, name: &AccountName) -> Result<SftpReport> {
        let user = user_for(slug, name);
        let report = self.report(slug)?;
        if !report.accounts.iter().any(|account| account.user == user) {
            return Err(SystemError::Invalid(format!(
                "Das Konto `{}` gibt es nicht.",
                name.as_str()
            )));
        }

        self.runner.remove_user(&user)?;
        // The keys belonged to root; they must not stay behind for a user that
        // no longer exists.
        let ssh = self.home(slug, name).join(".ssh");
        match std::fs::remove_dir_all(&ssh) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(SystemError::io(&ssh, err)),
        }
        self.apply(slug)?;
        self.report(slug)
    }
}

impl Sftp {
    /// Write `keys` as `authorized_keys` (root-owned, `0600`).
    fn write_keys(&self, slug: &Slug, name: &AccountName, keys: &[PublicKey]) -> Result<()> {
        let path = self.keys_path(slug, name);
        let mut body = String::from(
            "# managed by kodimans-server-panel - do not edit, changes are overwritten\n",
        );
        for key in keys {
            body.push_str(&key.line());
            body.push('\n');
        }
        write_atomic(&path, &body)?;
        set_mode(&path, 0o600)
    }

    /// Render the `Match` blocks of every account of `slug`.
    pub fn render_config(&self, slug: &Slug, accounts: &[String]) -> Result<String> {
        let chroot = quote(&conf_path(&self.chroot(slug))?);

        let mut out = String::new();
        out.push_str("# managed by kodimans-server-panel - do not edit, changes are overwritten\n");
        out.push_str(&format!(
            "# site: {slug} - SFTP accounts, chroot {}\n",
            self.chroot(slug).display()
        ));
        out.push_str("# Every block ends with the file; sshd applies it only to its user.\n");

        for account in accounts {
            let user = format!("{}{}", prefix_for(slug), account);
            let keys = self.keys_path(slug, &AccountName(account.clone()));
            let keys = quote(&conf_path(&keys)?);
            out.push_str(&format!(
                "\nMatch User {user}\n\
                 \x20   ChrootDirectory {chroot}\n\
                 \x20   ForceCommand internal-sftp\n\
                 \x20   AuthorizedKeysFile {keys}\n\
                 \x20   PasswordAuthentication no\n\
                 \x20   KbdInteractiveAuthentication no\n\
                 \x20   PermitTTY no\n\
                 \x20   AllowAgentForwarding no\n\
                 \x20   AllowTcpForwarding no\n\
                 \x20   X11Forwarding no\n"
            ));
        }

        Ok(out)
    }

    /// Write (or remove) the `sshd` block and reload `sshd`.
    ///
    /// The accounts come from `/etc/passwd`, not from the request: the system
    /// is the truth, and a file that lists an account twice or misses one
    /// would be worse than a reload that fails.
    fn apply(&self, slug: &Slug) -> Result<()> {
        let prefix = prefix_for(slug);
        let passwd = self.runner.passwd()?;
        let names: Vec<String> = accounts_in(&passwd, &prefix)
            .into_iter()
            .map(|(user, _)| user.trim_start_matches(&prefix).to_string())
            .collect();

        let target = self.layout.sftp_config(slug);
        if names.is_empty() {
            match std::fs::remove_file(&target) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(SystemError::io(&target, err)),
            }
        } else {
            let body = self.render_config(slug, &names)?;
            write_atomic(&target, &body)?;
        }

        self.runner.reload_sshd()?;
        Ok(())
    }
}

/// Quote a path for `sshd_config` (double quotes, `\` and `"` escaped).
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|err| SystemError::io(path, err))
}

/// `(user, home)` of every account that carries `prefix`.
///
/// `passwd` lines are `name:x:uid:gid:comment:home:shell`; a malformed line is
/// skipped instead of failing the page.
fn accounts_in(passwd: &str, prefix: &str) -> Vec<(String, PathBuf)> {
    passwd
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let user = fields.next()?;
            if !user.starts_with(prefix) || user.len() == prefix.len() {
                return None;
            }
            // 1 password, 2 uid, 3 gid, 4 comment, 5 home.
            let home = fields.nth(4)?;
            if home.is_empty() {
                return None;
            }
            Some((user.to_string(), PathBuf::from(home)))
        })
        .collect()
}

/// Parsed keys of a file; unreadable lines are dropped, because a line that
/// is not a key would make `sshd` refuse the whole file.
fn parse_keys(text: &str) -> Vec<PublicKey> {
    let mut keys = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(key) = PublicKey::parse(line) {
            keys.push(key);
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Simulates `useradd`/`userdel` by keeping a `/etc/passwd` in memory.
    struct Stub {
        passwd: Mutex<String>,
        removed: Mutex<Vec<String>>,
        reloads: Mutex<u32>,
        available: bool,
        /// `owner` answers `None`, as if `useradd` had not run.
        owner_missing: bool,
    }

    impl Stub {
        fn new() -> Self {
            Self {
                passwd: Mutex::new(String::new()),
                removed: Mutex::new(Vec::new()),
                reloads: Mutex::new(0),
                available: true,
                owner_missing: false,
            }
        }
    }

    impl Runner for Stub {
        fn passwd(&self) -> Result<String> {
            Ok(self.passwd.lock().unwrap().clone())
        }

        fn add_user(&self, user: &str, home: &Path, comment: &str) -> Result<()> {
            let mut passwd = self.passwd.lock().unwrap();
            passwd.push_str(&format!(
                "{user}:x:1000:1000:{comment}:{}:/usr/sbin/nologin\n",
                home.display()
            ));
            Ok(())
        }

        fn remove_user(&self, user: &str) -> Result<()> {
            self.removed.lock().unwrap().push(user.to_string());
            let mut passwd = self.passwd.lock().unwrap();
            *passwd = passwd
                .lines()
                .filter(|line| !line.starts_with(&format!("{user}:")))
                .map(|line| format!("{line}\n"))
                .collect();
            Ok(())
        }

        fn reload_sshd(&self) -> Result<bool> {
            *self.reloads.lock().unwrap() += 1;
            Ok(true)
        }

        fn owner(&self, user: &str) -> Result<Option<(u32, Option<u32>)>> {
            if self.owner_missing {
                return Ok(None);
            }
            Ok(Some((1000 + user.len() as u32, Some(1000))))
        }

        fn chown(&self, _path: &Path, _uid: u32, _gid: Option<u32>) -> Result<()> {
            Ok(())
        }

        fn available(&self) -> bool {
            self.available
        }
    }

    fn slug() -> Slug {
        Slug::parse("demo").unwrap()
    }

    /// A sandbox whose `sshd_config` includes the block directory.
    fn installer(root: &Path, runner: Box<dyn Runner>) -> Sftp {
        let mut config = Config::for_profile(ProfileKind::LocalNginx).unwrap();
        config.root = root.to_path_buf();
        let layout = Layout::new(root.to_path_buf(), ProfileKind::LocalNginx);
        std::fs::create_dir_all(&layout.sshd_dir).unwrap();
        std::fs::write(
            root.join("sshd_config"),
            "Include /etc/ssh/sshd_config.d/*.conf\n",
        )
        .unwrap();
        Sftp {
            config,
            layout,
            runner,
        }
    }

    fn key() -> PublicKey {
        PublicKey::parse(&format!("ssh-ed25519 {} anna@laptop", "A".repeat(68))).unwrap()
    }

    #[test]
    fn account_names_are_validated() {
        for good in ["anna", "a", "web-1", "db_2", "a1-b2_c3"] {
            assert!(AccountName::parse(good).is_ok(), "`{good}` must be valid");
        }
        for bad in [
            "",
            "-anna",
            "_anna",
            "anna-",
            "anna_",
            "Anna!",
            "a b",
            "../../etc",
            "x/y",
            "sehrlangerName",
        ] {
            assert!(AccountName::parse(bad).is_err(), "`{bad}` must be refused");
        }
        // Upper case is normalised, not refused.
        assert_eq!(AccountName::parse(" ANNA ").unwrap().as_str(), "anna");
    }

    #[test]
    fn user_names_stay_within_the_login_limit() {
        let short = user_for(&slug(), &AccountName::parse("anna").unwrap());
        assert_eq!(short, "kd_demo_anna");
        assert!(short.len() <= MAX_USER_LEN);

        let long = Slug::parse("a-very-long-site-name-that-keeps-going").unwrap();
        let user = user_for(&long, &AccountName::parse("anna").unwrap());
        assert!(user.len() <= MAX_USER_LEN, "{user}");
        assert!(user.starts_with("kd_"), "{user}");
        // Two long slugs never share a prefix.
        let other = Slug::parse("a-very-long-site-name-that-keeps-goinh").unwrap();
        assert_ne!(prefix_for(&long), prefix_for(&other));
    }

    #[test]
    fn keys_are_parsed_and_options_are_refused() {
        let key = key();
        assert_eq!(key.kind, "ssh-ed25519");
        assert_eq!(key.comment, "anna@laptop");
        assert_eq!(key.label(), "ssh-ed25519 — anna@laptop");
        assert!(key.line().starts_with("ssh-ed25519 AAAAA"));

        // A key without a comment still works, its label shows the tail.
        let bare = PublicKey::parse(&format!("ssh-rsa {}", "B".repeat(64))).unwrap();
        assert!(bare.label().starts_with("ssh-rsa …"));
        assert!(bare.line().ends_with("BBBBBBBB"));

        for bad in [
            "".to_string(),
            "   ".to_string(),
            format!("command=\"/bin/sh -c x\" ssh-ed25519 {}", "A".repeat(68)),
            "ssh-ed25519".to_string(),
            format!("ssh-ed25519 {}", "A".repeat(8)),
            format!("ssh-dss {}", "A".repeat(68)),
            format!("ssh-ed25519 {} kommentar\nzweite zeile", "A".repeat(68)),
            "-----BEGIN OPENSSH PRIVATE KEY-----".to_string(),
        ] {
            assert!(PublicKey::parse(&bad).is_err(), "`{bad}` must be refused");
        }
    }

    #[test]
    fn keys_are_listed_without_their_blob() {
        let text = format!(
            "# managed\n\nssh-ed25519 {} anna@laptop\nkaputt\n",
            "A".repeat(68)
        );
        let listed = PublicKey::listed(&text);
        assert_eq!(
            listed,
            vec!["ssh-ed25519 — anna@laptop", "unlesbarer Eintrag"]
        );
    }

    #[test]
    fn accounts_are_read_from_passwd() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      kd_demo_anna:x:1000:1000::/var/www/demo/sftp/anna:/usr/sbin/nologin\n\
                      kd_demo_bert:x:1001:1001::/var/www/demo/sftp/bert:/usr/sbin/nologin\n\
                      kd_other_x:x:1002:1002::/var/www/other/sftp/x:/usr/sbin/nologin\n\
                      kaputt\n";
        let found = accounts_in(passwd, "kd_demo_");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0, "kd_demo_anna");
        assert_eq!(found[1].1, PathBuf::from("/var/www/demo/sftp/bert"));
    }

    #[test]
    fn the_config_names_chroot_and_keys() {
        let dir = tempfile::tempdir().unwrap();
        let sftp = installer(dir.path(), Box::new(Stub::new()));

        let body = sftp
            .render_config(&slug(), &["anna".to_string(), "bert".to_string()])
            .unwrap();

        assert!(body.contains("Match User kd_demo_anna"), "{body}");
        assert!(body.contains("Match User kd_demo_bert"), "{body}");
        assert!(body.contains("ForceCommand internal-sftp"), "{body}");
        assert!(body.contains("PasswordAuthentication no"), "{body}");
        assert!(body.contains("AllowTcpForwarding no"), "{body}");
        assert!(body.contains("X11Forwarding no"), "{body}");
        assert!(body.contains("ChrootDirectory \""), "{body}");
        assert!(body.contains("/www/demo/sftp\""), "{body}");
        assert!(body.contains("authorized_keys\""), "{body}");
    }

    #[test]
    fn adding_an_account_writes_home_keys_and_config() {
        let dir = tempfile::tempdir().unwrap();
        let sftp = installer(dir.path(), Box::new(Stub::new()));
        let name = AccountName::parse("anna").unwrap();

        let report = sftp.add(&slug(), &name, &key()).unwrap();
        assert_eq!(report.accounts.len(), 1);
        assert_eq!(report.accounts[0].user, "kd_demo_anna");
        assert_eq!(report.accounts[0].keys, vec!["ssh-ed25519 — anna@laptop"]);
        assert!(report.available);

        let home = sftp.home(&slug(), &name);
        assert!(home.is_dir());
        let keys = std::fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap();
        assert!(keys.contains("ssh-ed25519 AAAAA"), "{keys}");
        assert!(keys.contains("anna@laptop"), "{keys}");

        let config = std::fs::read_to_string(sftp.layout().sftp_config(&slug())).unwrap();
        assert!(config.contains("Match User kd_demo_anna"), "{config}");

        // A second add of the same name is refused.
        assert!(sftp.add(&slug(), &name, &key()).is_err());
    }

    #[test]
    fn keys_can_be_added_and_removed_by_position() {
        let dir = tempfile::tempdir().unwrap();
        let sftp = installer(dir.path(), Box::new(Stub::new()));
        let name = AccountName::parse("anna").unwrap();
        sftp.add(&slug(), &name, &key()).unwrap();

        let second = PublicKey::parse(&format!("ssh-rsa {} bert@server", "B".repeat(64))).unwrap();
        let report = sftp.add_key(&slug(), &name, &second).unwrap();
        assert_eq!(report.accounts[0].keys.len(), 2);

        // The same key twice is refused.
        assert!(sftp.add_key(&slug(), &name, &second).is_err());

        let report = sftp.remove_key(&slug(), &name, 1).unwrap();
        assert_eq!(report.accounts[0].keys, vec!["ssh-rsa — bert@server"]);
        assert!(sftp.remove_key(&slug(), &name, 5).is_err());
        assert!(sftp.remove_key(&slug(), &name, 0).is_err());
    }

    #[test]
    fn removing_the_last_account_deletes_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let sftp = installer(dir.path(), Box::new(Stub::new()));
        let name = AccountName::parse("anna").unwrap();
        sftp.add(&slug(), &name, &key()).unwrap();
        assert!(sftp.layout().sftp_config(&slug()).is_file());

        let report = sftp.remove(&slug(), &name).unwrap();
        assert!(report.accounts.is_empty());
        assert!(
            !sftp.layout().sftp_config(&slug()).exists(),
            "a block for a user that no longer exists is stale"
        );
        // The home stays: removing an account must not delete data.
        assert!(sftp.home(&slug(), &name).is_dir());
        // And removing it twice is a clear refusal.
        assert!(sftp.remove(&slug(), &name).is_err());
    }

    #[test]
    fn a_host_without_the_include_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let sftp = installer(dir.path(), Box::new(Stub::new()));
        std::fs::write(dir.path().join("sshd_config"), "# nothing here\n").unwrap();

        let report = sftp.report(&slug()).unwrap();
        assert!(!report.available);
        assert!(report.note.unwrap().contains("Include"));

        // Without `useradd` the same: a state, not a panic.
        let dir = tempfile::tempdir().unwrap();
        let sftp = installer(
            dir.path(),
            Box::new(Stub {
                available: false,
                ..Stub::new()
            }),
        );
        let report = sftp.report(&slug()).unwrap();
        assert!(!report.available);
        assert!(report.note.unwrap().contains("useradd"));
    }

    #[test]
    fn a_user_that_was_not_created_fails_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let sftp = installer(
            dir.path(),
            Box::new(Stub {
                owner_missing: true,
                ..Stub::new()
            }),
        );
        let err = sftp
            .add(&slug(), &AccountName::parse("anna").unwrap(), &key())
            .unwrap_err();
        assert!(err.to_string().contains("nicht angelegt"), "{err}");
    }
}
