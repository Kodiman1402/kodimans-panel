//! Encrypting the remote copies with `age`.
//!
//! A copy that leaves the host over `rclone` carries the session table, the
//! password hashes and every private key below `/etc/paneld`. The transport is
//! `rclone`'s business; the bytes resting in a foreign bucket are not. `age`
//! encrypts them with a public key (`age_recipient` in `panel.toml`), and the
//! private key stays with the operator — on a laptop, in a drawer, anywhere but
//! on the host the backup protects.
//!
//! Only the copy that is about to travel is encrypted. The local directory
//! stays plaintext: `panelctl restore-host`, the download on `/backups` and the
//! weekly restore probe all read it, and `0700 root` on the host is a different
//! promise than a bucket someone else may list. A probe that had to decrypt
//! first would also test the wrong thing.
//!
//! Limits, deliberately:
//! * Native `age1…` recipients only. An SSH public key or an `age` plugin looks
//!   similar but takes a different code path inside `age`; a wrapper script
//!   pointed at with `age_bin` covers that case.
//! * Without `age` installed the upload refuses instead of falling back to
//!   plaintext: the silent fallback would be the one mistake nobody notices.
//! * The recipient is public and shown on `/backups/remote`. The identity file
//!   is only ever handed to `age` as a path — the panel never reads it.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::Config;
use crate::error::{Result, SystemError};

/// Suffix of an encrypted copy on the remote side (`www-2026-12-05.tgz.age`).
pub const SUFFIX: &str = ".age";

/// Length of a native `age` recipient: `age1` plus 58 bech32 characters.
const RECIPIENT_LEN: usize = 62;

/// The bech32 alphabet `age` uses after the `1` separator.
const BECH32: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// `Ok(())` when `raw` is a native `age` public key.
///
/// Checked at `Config::validate` and again before every upload, because a
/// recipient that is only nearly right encrypts into a key nobody holds: the
/// error would surface on the day the copy is needed.
pub fn valid_recipient(raw: &str) -> std::result::Result<(), String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("Der Empfänger ist leer.".into());
    }
    let Some(data) = text.strip_prefix("age1") else {
        return Err(
            "Der Empfänger muss ein `age`-Public-Key sein (beginnt mit `age1`). \
                    SSH-Schlüssel und Plugins gehen nicht — dafür `age_bin` auf ein \
                    Wrapper-Skript zeigen lassen."
                .into(),
        );
    };
    if text.len() != RECIPIENT_LEN {
        return Err(format!(
            "Ein `age`-Empfänger hat {RECIPIENT_LEN} Zeichen, dieser hat {}.",
            text.len()
        ));
    }
    if !data.bytes().all(|byte| BECH32.contains(&byte)) {
        return Err(
            "Der Empfänger enthält Zeichen, die in bech32 nicht vorkommen \
                    (erlaubt sind nur Kleinbuchstaben ohne `b`, `i`, `o` und die Ziffern \
                    ohne `1`)."
                .into(),
        );
    }
    Ok(())
}

/// `true` when `name` is an encrypted copy (`…tgz.age`).
pub fn is_encrypted(name: &str) -> bool {
    name.len() > SUFFIX.len() && name.ends_with(SUFFIX)
}

/// `name` without [`SUFFIX`]; `None` when it carries none.
pub fn plain_name(name: &str) -> Option<&str> {
    name.strip_suffix(SUFFIX).filter(|rest| !rest.is_empty())
}

/// Where `age` lives and which key it encrypts for (`[backup]` in `panel.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeConfig {
    pub bin: PathBuf,
    /// Public key, `age1…`. Shown on the page; not a secret.
    pub recipient: String,
    /// Private key file for `--decrypt`; `None` leaves a download encrypted.
    pub identity: Option<PathBuf>,
}

impl AgeConfig {
    /// Read from `panel.toml`; `None` when no recipient is configured.
    pub fn from_config(config: &Config) -> Option<Self> {
        let recipient = config.backup_age_recipient.clone()?;
        Some(Self {
            bin: config.backup_age_bin.clone(),
            recipient,
            identity: config.backup_age_identity.clone(),
        })
    }
}

/// Runs `age`. The trait keeps the tests off the host's `age` — and off the
/// operator's private key.
pub trait Tool: Send + Sync {
    /// `age --version` — proves the binary is there and usable.
    fn version(&self) -> Result<String>;
    /// `age --encrypt --recipient <r> --output <target> <source>`
    fn encrypt(&self, recipient: &str, source: &Path, target: &Path) -> Result<()>;
    /// `age --decrypt --identity <file> --output <target> <source>`
    fn decrypt(&self, identity: &Path, source: &Path, target: &Path) -> Result<()>;
}

/// The real thing: `age` from the host's `PATH` or `panel.toml`.
#[derive(Debug, Clone)]
pub struct CommandTool {
    bin: PathBuf,
}

impl CommandTool {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    fn run(&self, args: &[&OsStr]) -> Result<String> {
        let output = Command::new(&self.bin)
            .args(args)
            // `age` asks for a passphrase on a terminal and otherwise takes the
            // key material from the file we name; a closed stdin keeps it from
            // waiting on a prompt inside a systemd unit.
            .stdin(std::process::Stdio::null())
            .env("LANG", "C")
            .output()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    SystemError::Other(format!(
                        "`{}` ist nicht installiert oder nicht im PATH.",
                        self.bin.display()
                    ))
                } else {
                    SystemError::io(&self.bin, err)
                }
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if output.status.success() {
            return Ok(stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            cmd: format!(
                "{} {}",
                self.bin.display(),
                args.iter()
                    .map(|arg| arg.to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        })
    }
}

impl Tool for CommandTool {
    fn version(&self) -> Result<String> {
        self.run(&[OsStr::new("--version")])
    }

    fn encrypt(&self, recipient: &str, source: &Path, target: &Path) -> Result<()> {
        // `age` refuses to overwrite an existing output file, so the caller has
        // to remove a leftover before it starts.
        self.run(&[
            OsStr::new("--encrypt"),
            OsStr::new("--recipient"),
            OsStr::new(recipient),
            OsStr::new("--output"),
            target.as_os_str(),
            source.as_os_str(),
        ])
        .map(|_| ())
    }

    fn decrypt(&self, identity: &Path, source: &Path, target: &Path) -> Result<()> {
        self.run(&[
            OsStr::new("--decrypt"),
            OsStr::new("--identity"),
            identity.as_os_str(),
            OsStr::new("--output"),
            target.as_os_str(),
            source.as_os_str(),
        ])
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The example recipient from the `age` documentation.
    const RECIPIENT: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

    /// A stand-in for `age` that logs its arguments and copies the source to the
    /// file after `--output`. Enough to prove the argument order without the
    /// binary installed.
    fn fake_age(dir: &Path, log: &Path) -> PathBuf {
        let path = dir.join("age");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncp \"$6\" \"$5\"\n",
            log.display()
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn logged(log: &Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn the_documented_recipient_is_accepted() {
        assert_eq!(RECIPIENT.len(), RECIPIENT_LEN);
        assert!(valid_recipient(RECIPIENT).is_ok());
        // Surrounding whitespace from a copied line is not an error.
        assert!(valid_recipient(&format!("  {RECIPIENT}\n")).is_ok());
    }

    #[test]
    fn everything_that_only_looks_like_a_recipient_is_refused() {
        for bad in [
            "",
            "   ",
            "age1",
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8", // one short
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8pp", // one long
            // `b`, `i`, `o` and `1` are not in the bech32 alphabet.
            "age1qb3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac81",
            // Uppercase, an SSH key and a path are not native recipients.
            "AGE1QL3Z7HJY54PW3HYWW5AYYFG7ZQGVC7W3J2ELW8ZMRJ2KG5SFN9AQMCAC8P",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI",
            "/root/backup-key.txt",
        ] {
            assert!(valid_recipient(bad).is_err(), "`{bad}` must be refused");
        }
    }

    #[test]
    fn encrypted_names_are_recognised_and_stripped() {
        assert!(is_encrypted("www-2026-12-05.tgz.age"));
        assert_eq!(
            plain_name("www-2026-12-05.tgz.age"),
            Some("www-2026-12-05.tgz")
        );
        for plain in [
            "www-2026-12-05.tgz",
            "panel-2026-12-05.db",
            ".age",
            "x.age.txt",
        ] {
            assert!(!is_encrypted(plain), "{plain}");
        }
        assert_eq!(plain_name("www-2026-12-05.tgz"), None);
    }

    #[test]
    fn encrypting_hands_age_the_recipient_and_both_paths() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("args.txt");
        let tool = CommandTool::new(fake_age(dir.path(), &log));
        let source = dir.path().join("www-2026-12-05.tgz");
        let target = dir.path().join("www-2026-12-05.tgz.age");
        std::fs::write(&source, b"tar bytes").unwrap();

        tool.encrypt(RECIPIENT, &source, &target).unwrap();

        assert_eq!(
            logged(&log),
            [
                "--encrypt",
                "--recipient",
                RECIPIENT,
                "--output",
                target.to_str().unwrap(),
                source.to_str().unwrap(),
            ]
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"tar bytes");
    }

    #[test]
    fn decrypting_hands_age_the_identity() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("args.txt");
        let tool = CommandTool::new(fake_age(dir.path(), &log));
        let identity = dir.path().join("key.txt");
        let source = dir.path().join("panel-2026-12-05.db.age");
        let target = dir.path().join("panel-2026-12-05.db");
        std::fs::write(&source, b"db bytes").unwrap();

        tool.decrypt(&identity, &source, &target).unwrap();

        assert_eq!(
            logged(&log),
            [
                "--decrypt",
                "--identity",
                identity.to_str().unwrap(),
                "--output",
                target.to_str().unwrap(),
                source.to_str().unwrap(),
            ]
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"db bytes");
    }

    /// The message has to name the binary: "failed" alone leaves an operator
    /// looking at `rclone`.
    #[test]
    fn a_missing_age_is_a_plain_error() {
        let tool = CommandTool::new("age-that-is-not-installed");
        let err = tool.version().unwrap_err();
        assert!(err.to_string().contains("nicht installiert"), "got: {err}");
    }

    /// A failing `age` reports what it said on stderr, together with the call.
    #[test]
    fn a_failing_age_reports_its_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("age");
        std::fs::write(&bin, "#!/bin/sh\necho 'age: no such key' >&2\nexit 1\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let err = CommandTool::new(&bin)
            .encrypt(RECIPIENT, &dir.path().join("in"), &dir.path().join("out"))
            .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("no such key"), "got: {text}");
        assert!(text.contains("--recipient"), "got: {text}");
    }

    #[test]
    fn the_config_supplies_binary_key_and_identity() {
        let mut config = Config::for_profile(crate::config::ProfileKind::LocalNginx).unwrap();
        assert!(AgeConfig::from_config(&config).is_none());

        config.backup_age_recipient = Some(RECIPIENT.to_string());
        config.backup_age_identity = Some(PathBuf::from("/root/backup-identity.txt"));
        let age = AgeConfig::from_config(&config).expect("recipient");
        assert_eq!(age.recipient, RECIPIENT);
        assert_eq!(
            age.identity.as_deref(),
            Some(Path::new("/root/backup-identity.txt"))
        );
        assert!(!age.bin.as_os_str().is_empty());
    }
}
