//! Host SSH settings: port, password login, root login, `MaxAuthTries`.
//!
//! The panel never edits `/etc/ssh/sshd_config`. It writes one fragment
//! (`<sshd_dir>/kodimans-ssh.conf`) that the distribution's config includes —
//! the same mechanism the SFTP accounts of a site already use. Four global
//! directives, nothing per-user: a `Match` block here would be a second place
//! where access is decided.
//!
//! Three rules make this safe enough to offer from a browser:
//!
//! * **Look before you leap.** `sshd -t` runs on the complete configuration
//!   *before* the service is reloaded. A file sshd refuses is rolled back
//!   byte for byte, so a typo in a port cannot lock the operator out.
//! * **The truth is `sshd -T`, not the file.** The page shows both: what the
//!   panel wrote and what sshd actually applies (a distribution drop-in with a
//!   later `Port` wins over ours, and the operator has to see that).
//! * **Read-only where it is a secret.** Authorized keys are listed as type and
//!   comment, never as key material; writing a key is a decision for the shell,
//!   not a form without an undo button.
//!
//! Changing the port does *not* touch the firewall: the panel says so on the
//! page instead of opening a port the operator did not ask for.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::Config;
use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::nginx::write_atomic;

/// File name of the fragment inside `sshd_config.d`.
pub const FILE_NAME: &str = "kodimans-ssh.conf";

/// Ports the panel refuses because they belong to something else on the host.
pub const RESERVED_PORTS: [u16; 2] = [80, 443];

/// What the panel writes and the page edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub port: u16,
    /// `PasswordAuthentication`.
    pub password_auth: bool,
    /// `PermitRootLogin` — `false` means `prohibit-password`.
    pub root_login: bool,
    /// `MaxAuthTries` (1–10).
    pub max_auth_tries: u8,
}

impl Default for Settings {
    /// The defaults the panel recommends: public-key login only, no root
    /// password, three tries and the standard port.
    fn default() -> Self {
        Self {
            port: 22,
            password_auth: false,
            root_login: false,
            max_auth_tries: 3,
        }
    }
}

impl Settings {
    pub const MIN_PORT: u16 = 1;
    pub const MAX_PORT: u16 = 65_535;
    pub const MIN_AUTH_TRIES: u8 = 1;
    pub const MAX_AUTH_TRIES: u8 = 10;

    /// Check the numbers the page sent.
    ///
    /// The port must be usable and must not collide with a web port: an operator
    /// who types `80` would break nginx, not sshd, and would not look here.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.port < Self::MIN_PORT {
            return Err("Der SSH-Port muss zwischen 1 und 65535 liegen.".to_string());
        }
        if RESERVED_PORTS.contains(&self.port) {
            return Err(format!(
                "Port {} gehört dem Webserver; bitte einen anderen Port wählen.",
                self.port
            ));
        }
        if !(Self::MIN_AUTH_TRIES..=Self::MAX_AUTH_TRIES).contains(&self.max_auth_tries) {
            return Err(format!(
                "MaxAuthTries muss zwischen {} und {} liegen.",
                Self::MIN_AUTH_TRIES,
                Self::MAX_AUTH_TRIES
            ));
        }
        Ok(())
    }

    /// The fragment, with a header that says where it comes from.
    pub fn render(&self) -> String {
        format!(
            "# managed by kodimans-server-panel - do not edit, changes are overwritten\n\
             # global SSH settings (sshd reads this via sshd_config.d)\n\
             Port {port}\n\
             PasswordAuthentication {password}\n\
             PermitRootLogin {root}\n\
             MaxAuthTries {tries}\n",
            port = self.port,
            password = yes_no(self.password_auth),
            root = if self.root_login {
                "yes"
            } else {
                "prohibit-password"
            },
            tries = self.max_auth_tries,
        )
    }

    /// Read a fragment this module wrote.
    ///
    /// Missing directives keep a default; `PermitRootLogin` counts as `true`
    /// only for `yes` (`forced-commands-only` is not "root login" in the sense
    /// of this page).
    pub fn parse(text: &str) -> Option<Self> {
        let mut settings = Self {
            port: 0,
            password_auth: true,
            root_login: false,
            max_auth_tries: 6,
        };
        let mut seen = false;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let key = parts.next()?.to_ascii_lowercase();
            let value = parts.next()?;
            match key.as_str() {
                "port" => {
                    settings.port = value.parse().ok()?;
                    seen = true;
                }
                "passwordauthentication" => {
                    settings.password_auth = yes(value);
                    seen = true;
                }
                "permitrootlogin" => {
                    settings.root_login = yes(value);
                    seen = true;
                }
                "maxauthtries" => {
                    settings.max_auth_tries = value.parse().ok()?;
                    seen = true;
                }
                _ => {}
            }
        }
        // A file without a Port is not a settings file this module wrote.
        if !seen || settings.port == 0 {
            return None;
        }
        Some(settings)
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn yes(value: &str) -> bool {
    value.eq_ignore_ascii_case("yes")
}

/// One authorized key as the page shows it: type and comment, never the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKey {
    pub key_type: String,
    pub comment: String,
}

impl AuthorizedKey {
    /// Read `authorized_keys` lines, skipping options and comments.
    ///
    /// The key body is dropped on purpose: the page only has to answer "which
    /// key is this", and the comment is what a human recognises.
    pub fn listed(text: &str) -> Vec<Self> {
        let mut keys = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let first = parts.next().unwrap_or_default();
            // Options come first (`command="…",no-pty ssh-ed25519 AAAA…`); the
            // type is the first token that looks like one.
            let is_type = |token: &str| token.contains("ssh-") || token.contains("ecdsa-");
            let (key_type, body, tail) = if is_type(first) {
                (first, parts.next(), parts.next())
            } else {
                let Some(key_type) = parts.next() else {
                    continue;
                };
                (key_type, parts.next(), parts.next())
            };
            if !is_type(key_type) {
                continue;
            }
            // The second token is the key body (`AAAA…`), the third is the
            // comment a human recognises. A key without a comment is listed as
            // type only.
            let comment: String = match (body, tail) {
                (Some(body), Some(tail)) if !body.is_empty() && !tail.starts_with("AAAA") => {
                    tail.chars().take(80).collect()
                }
                _ => String::new(),
            };
            keys.push(Self {
                key_type: key_type.to_string(),
                comment,
            });
        }
        keys
    }
}

/// Runs `sshd -t`, `sshd -T` and `systemctl reload ssh`.
pub trait Runner: Send + Sync {
    /// `sshd -t`: does sshd accept the configuration on disk?
    fn test(&self) -> Result<()>;
    /// `sshd -T`: the effective configuration, one `key value` per line.
    fn effective(&self) -> Result<String>;
    /// Reload the unit; `Ok(false)` on a host without systemd.
    fn reload(&self) -> Result<bool>;
    /// `sshd` exists on this host.
    fn available(&self) -> bool;
}

/// The real thing: `/usr/sbin/sshd` and `systemctl`.
#[derive(Debug, Clone, Default)]
pub struct CommandRunner;

impl CommandRunner {
    pub fn new() -> Self {
        Self
    }

    fn sshd() -> PathBuf {
        for candidate in ["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"] {
            if Path::new(candidate).is_file() {
                return PathBuf::from(candidate);
            }
        }
        PathBuf::from("sshd")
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

impl Runner for CommandRunner {
    fn test(&self) -> Result<()> {
        self.run(&Self::sshd(), &["-t"]).map(|_| ())
    }

    fn effective(&self) -> Result<String> {
        self.run(&Self::sshd(), &["-T"])
    }

    fn reload(&self) -> Result<bool> {
        for unit in ["ssh", "sshd"] {
            if self
                .run(Path::new("/usr/bin/systemctl"), &["reload", unit])
                .is_ok()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn available(&self) -> bool {
        Self::sshd().is_file()
    }
}

/// What [`Ssh::save`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveReport {
    /// The reload ran (false on a host without the unit).
    pub reloaded: bool,
    /// The file changed (false when the settings were already stored).
    pub changed: bool,
}

/// The fragment on disk plus the two read-only views next to it.
pub struct Ssh {
    layout: Layout,
    runner: Box<dyn Runner>,
}

impl Ssh {
    pub fn new(config: &Config) -> Self {
        Self {
            layout: Layout::new(config.root.clone(), config.profile),
            runner: Box::new(CommandRunner),
        }
    }

    pub fn with_runner(config: &Config, runner: Box<dyn Runner>) -> Self {
        Self {
            layout: Layout::new(config.root.clone(), config.profile),
            runner,
        }
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn fragment(&self) -> PathBuf {
        self.layout.ssh_config()
    }

    /// `sshd -t`/`-T` are only meaningful where sshd exists.
    pub fn available(&self) -> bool {
        self.runner.available()
    }

    /// The settings the panel wrote, if it wrote any.
    pub fn load(&self) -> Result<Option<Settings>> {
        let path = self.fragment();
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Settings::parse(&text)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(SystemError::io(path, err)),
        }
    }

    /// What sshd actually applies (`sshd -T`), parsed.
    ///
    /// A host without sshd (a container, the dev profile) answers `None`; the
    /// page then says "nicht verfügbar" instead of showing a guess.
    pub fn effective(&self) -> Option<Settings> {
        if !self.available() {
            return None;
        }
        let text = self.runner.effective().ok()?;
        Settings::parse(&text)
    }

    /// The keys root may log in with — type and comment only.
    pub fn authorized_keys(&self) -> Vec<AuthorizedKey> {
        let path = self.layout.ssh_authorized_keys();
        match std::fs::read_to_string(&path) {
            Ok(text) => AuthorizedKey::listed(&text),
            Err(_) => Vec::new(),
        }
    }

    /// Write, test, reload — and roll back if sshd refuses the result.
    ///
    /// Order matters: the previous content is read first, the new file is
    /// tested **before** the reload, and any failure restores the old bytes.
    /// That way the worst case is "nothing happened", never "sshd is down and
    /// the file is broken".
    pub fn save(&self, settings: &Settings) -> Result<SaveReport> {
        settings.validate().map_err(SystemError::Other)?;

        let path = self.fragment();
        let previous = std::fs::read_to_string(&path).ok();
        let body = settings.render();
        if previous.as_deref() == Some(body.as_str()) {
            return Ok(SaveReport {
                reloaded: false,
                changed: false,
            });
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| SystemError::io(parent.to_path_buf(), err))?;
        }

        // No sshd on this host (a container, the dev profile): the file is still
        // written, so a sandbox can prove the rendering.
        if !self.available() {
            write_atomic(&path, &body)?;
            return Ok(SaveReport {
                reloaded: false,
                changed: true,
            });
        }

        write_atomic(&path, &body)?;
        if let Err(err) = self.runner.test() {
            let restore = match &previous {
                Some(text) => write_atomic(&path, text),
                None => {
                    std::fs::remove_file(&path).map_err(|err| SystemError::io(path.clone(), err))
                }
            };
            return Err(match restore {
                Ok(()) => SystemError::Other(format!(
                    "sshd hat die Einstellungen abgelehnt ({err}); die vorherige Datei \
                     wurde zurückgeschrieben."
                )),
                Err(restore) => SystemError::Other(format!(
                    "sshd hat die Einstellungen abgelehnt ({err}); das Zurückschreiben \
                     ist ebenfalls fehlgeschlagen: {restore}"
                )),
            });
        }

        let reloaded = self.runner.reload()?;
        Ok(SaveReport {
            reloaded,
            changed: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileKind;

    /// A scripted sshd: accepts or refuses the test, reloads or not.
    pub(super) struct Stub {
        pub(super) accepts: bool,
        pub(super) reloads: bool,
        pub(super) effective: String,
        pub(super) tests: std::sync::Arc<std::sync::atomic::AtomicU32>,
    }

    impl Stub {
        pub(super) fn accepting() -> Self {
            Self {
                accepts: true,
                reloads: true,
                effective: String::new(),
                tests: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
            }
        }

        pub(super) fn rejecting() -> Self {
            Self {
                accepts: false,
                ..Self::accepting()
            }
        }

        /// Accepts the file, but there is no unit to reload.
        pub(super) fn no_unit() -> Self {
            Self {
                reloads: false,
                ..Self::accepting()
            }
        }

        pub(super) fn shared(self) -> (std::sync::Arc<Self>, std::sync::Arc<StubRunner>) {
            let stub = std::sync::Arc::new(self);
            (stub.clone(), std::sync::Arc::new(StubRunner(stub)))
        }
    }

    pub(super) struct StubRunner(std::sync::Arc<Stub>);

    impl Runner for StubRunner {
        fn test(&self) -> Result<()> {
            self.0
                .tests
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.0.accepts {
                Ok(())
            } else {
                Err(SystemError::Command {
                    cmd: "sshd -t".into(),
                    stderr: "Bad configuration option: Portx".into(),
                })
            }
        }

        fn effective(&self) -> Result<String> {
            Ok(self.0.effective.clone())
        }

        fn reload(&self) -> Result<bool> {
            Ok(self.0.reloads)
        }

        fn available(&self) -> bool {
            true
        }
    }

    /// A shared runner so a test can still read the counter afterwards.
    pub(super) struct BoxedRunner(std::sync::Arc<StubRunner>);

    impl Runner for BoxedRunner {
        fn test(&self) -> Result<()> {
            self.0.test()
        }
        fn effective(&self) -> Result<String> {
            self.0.effective()
        }
        fn reload(&self) -> Result<bool> {
            self.0.reload()
        }
        fn available(&self) -> bool {
            self.0.available()
        }
    }

    pub(super) fn config_in(dir: &Path) -> Config {
        Config {
            root: dir.to_path_buf(),
            ..Config::for_profile(ProfileKind::Dev).unwrap()
        }
    }

    pub(super) fn ssh_with(config: &Config, stub: Stub) -> (Ssh, std::sync::Arc<Stub>) {
        let (shared, runner) = stub.shared();
        let ssh = Ssh::with_runner(config, Box::new(BoxedRunner(runner)));
        (ssh, shared)
    }

    pub(super) fn test_count(stub: &Stub) -> u32 {
        stub.tests.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A host with no sshd at all: writing is allowed, `-t`/`-T` are not.
    pub(super) struct NoSshd;

    impl Runner for NoSshd {
        fn test(&self) -> Result<()> {
            panic!("test() must not run without sshd");
        }
        fn effective(&self) -> Result<String> {
            panic!("effective() must not run without sshd");
        }
        fn reload(&self) -> Result<bool> {
            panic!("reload() must not run without sshd");
        }
        fn available(&self) -> bool {
            false
        }
    }

    #[test]
    fn the_fragment_round_trips_and_defaults_to_key_only_login() {
        let settings = Settings::default();
        assert_eq!(settings.port, 22);
        assert!(!settings.password_auth);
        assert!(!settings.root_login);

        let text = settings.render();
        assert!(text.contains("Port 22\n"), "{text}");
        assert!(text.contains("PasswordAuthentication no\n"), "{text}");
        assert!(
            text.contains("PermitRootLogin prohibit-password\n"),
            "{text}"
        );
        assert!(text.contains("MaxAuthTries 3\n"), "{text}");
        assert_eq!(Settings::parse(&text), Some(settings));
    }

    #[test]
    fn a_foreign_file_without_a_port_is_not_our_settings() {
        assert_eq!(Settings::parse(""), None);
        assert_eq!(Settings::parse("# nur ein Kommentar\n"), None);
        assert_eq!(Settings::parse("PasswordAuthentication no\n"), None);
        assert_eq!(Settings::parse("Port zwei\n"), None);
    }

    #[test]
    fn only_a_real_root_login_counts_as_yes() {
        let settings = Settings::parse("Port 2222\nPermitRootLogin forced-commands-only\n");
        let settings = settings.unwrap();
        assert!(!settings.root_login);
        assert_eq!(settings.port, 2222);
    }

    #[test]
    fn the_validation_names_the_reserved_ports_and_the_tries() {
        let mut settings = Settings {
            port: 80,
            ..Settings::default()
        };
        assert!(settings.validate().unwrap_err().contains("Webserver"));
        settings.port = 443;
        assert!(settings.validate().is_err());
        settings.port = 2222;
        settings.validate().unwrap();

        settings.max_auth_tries = 0;
        assert!(settings.validate().is_err());
        settings.max_auth_tries = 11;
        assert!(settings.validate().is_err());
        settings.max_auth_tries = 10;
        settings.validate().unwrap();
    }
}

#[cfg(test)]
mod save_tests {
    use super::tests::*;
    use super::*;

    #[test]
    fn a_save_writes_tests_and_reloads_exactly_once() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        let (ssh, stub) = ssh_with(&config, Stub::accepting());

        let report = ssh.save(&Settings::default()).unwrap();
        assert!(report.changed);
        assert!(report.reloaded);
        assert_eq!(test_count(&stub), 1);
        assert!(ssh.fragment().is_file());
        assert_eq!(ssh.load().unwrap(), Some(Settings::default()));

        // The same settings again: no write, no test, no reload.
        let again = ssh.save(&Settings::default()).unwrap();
        assert!(!again.changed);
        assert!(!again.reloaded);
        assert_eq!(test_count(&stub), 1);
    }

    #[test]
    fn a_rejected_file_is_rolled_back_byte_for_byte() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        let (good, _stub) = ssh_with(&config, Stub::accepting());
        good.save(&Settings::default()).unwrap();
        let before = std::fs::read_to_string(good.fragment()).unwrap();

        let (rejecting, _stub) = ssh_with(&config, Stub::rejecting());
        let broken = Settings {
            port: 2222,
            ..Settings::default()
        };
        let err = rejecting.save(&broken).unwrap_err();
        assert!(err.to_string().contains("abgelehnt"), "{err}");
        assert_eq!(std::fs::read_to_string(good.fragment()).unwrap(), before);

        // The first save of a rejected file leaves no file behind.
        let fresh = tempfile::tempdir().unwrap();
        let config = config_in(fresh.path());
        let (rejecting, _stub) = ssh_with(&config, Stub::rejecting());
        assert!(rejecting.save(&Settings::default()).is_err());
        assert!(!rejecting.fragment().exists());
    }

    #[test]
    fn a_host_without_sshd_writes_the_file_and_says_it_did_not_reload() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = Ssh::with_runner(&config_in(dir.path()), Box::new(NoSshd));

        assert!(!ssh.available());
        let report = ssh.save(&Settings::default()).unwrap();
        assert!(report.changed);
        assert!(!report.reloaded);
        assert!(ssh.fragment().is_file());
        assert_eq!(ssh.effective(), None);
    }

    #[test]
    fn an_invalid_setting_never_touches_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (ssh, stub) = ssh_with(&config_in(dir.path()), Stub::accepting());
        let bad = Settings {
            port: 80,
            ..Settings::default()
        };

        let err = ssh.save(&bad).unwrap_err();
        assert!(err.to_string().contains("Webserver"), "{err}");
        assert!(!ssh.fragment().exists());
        assert_eq!(
            test_count(&stub),
            0,
            "sshd is not asked about a refused form"
        );
    }

    #[test]
    fn a_host_without_the_unit_still_writes_and_reports_no_reload() {
        let dir = tempfile::tempdir().unwrap();
        let (ssh, _stub) = ssh_with(&config_in(dir.path()), Stub::no_unit());
        let report = ssh.save(&Settings::default()).unwrap();
        assert!(report.changed);
        assert!(!report.reloaded);
    }
}

#[cfg(test)]
mod reads_tests {
    use super::tests::*;
    use super::*;

    #[test]
    fn the_effective_config_comes_from_sshd_not_from_our_file() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub {
            effective: "port 2222\npermitrootlogin no\npasswordauthentication no\n\
                        maxauthtries 4\n"
                .to_string(),
            ..Stub::accepting()
        };
        let (ssh, _stub) = ssh_with(&config_in(dir.path()), stub);

        // Our file does not exist, but sshd answers — the page shows the truth.
        assert_eq!(ssh.load().unwrap(), None);
        let effective = ssh.effective().expect("effective settings");
        assert_eq!(effective.port, 2222);
        assert_eq!(effective.max_auth_tries, 4);
        assert!(!effective.root_login);
    }

    #[test]
    fn authorized_keys_are_listed_as_type_and_comment_without_the_key() {
        let text = "\
# a comment\n\
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample anna@laptop\n\
command=\"dump\",no-pty ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB ops@backup\n\
kaputt\n\
";
        let keys = AuthorizedKey::listed(text);
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].key_type, "ssh-ed25519");
        assert_eq!(keys[0].comment, "anna@laptop");
        // Options in front of the type do not hide the key.
        assert_eq!(keys[1].key_type, "ssh-rsa");
        assert_eq!(keys[1].comment, "ops@backup");
        for key in &keys {
            assert!(!key.comment.contains("AAAA"), "{key:?}");
            assert!(!key.key_type.contains("AAAA"), "{key:?}");
        }
    }

    #[test]
    fn a_key_without_a_comment_is_listed_as_type_only() {
        let keys = AuthorizedKey::listed("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n");
        assert_eq!(keys.len(), 1);
        assert!(keys[0].comment.is_empty(), "{:?}", keys[0]);
    }

    #[test]
    fn the_keys_come_from_the_layout_path_and_a_missing_file_is_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        let (ssh, _stub) = ssh_with(&config_in(dir.path()), Stub::accepting());
        assert!(ssh.authorized_keys().is_empty());

        let path = ssh.layout().ssh_authorized_keys();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "ssh-ed25519 AAAA test@laptop\n").unwrap();
        let keys = ssh.authorized_keys();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].comment, "test@laptop");
    }
}
