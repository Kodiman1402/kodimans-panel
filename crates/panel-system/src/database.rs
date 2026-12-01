//! MariaDB databases for sites, through the `mysql` client.
//!
//! The panel runs as root and Debian's MariaDB authenticates `root@localhost`
//! over the unix socket, so no database credentials live in `panel.toml`. A
//! `mysql` binary is started with `--batch --skip-column-names --execute`; the
//! SQL is built here, from a slug-derived name and a generated password.
//!
//! Two rules make that safe:
//! * **Identifiers never come from a form.** The database and account names are
//!   derived from the validated slug ([`names_for`]) and must match a strict
//!   pattern ([`SqlId`]); the daemon also refuses anything without the site
//!   prefix, so `DROP DATABASE mysql` cannot be expressed.
//! * **The password is generated, never sent in.** [`new_password`] uses the OS
//!   CSPRNG; quoting is still applied so a future change cannot break the SQL.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Result, SystemError};

/// Longest MariaDB database name; accounts are limited to 32 characters.
const MAX_DATABASE_LEN: usize = 64;
const MAX_ACCOUNT_LEN: usize = 32;
/// Prefix every panel-managed object carries; the daemon refuses anything else.
pub const DATABASE_PREFIX: &str = "site_";
pub const ACCOUNT_PREFIX: &str = "s_";
/// Length of a generated password.
const PASSWORD_LEN: usize = 24;

/// A database or account identifier: lowercase, digits and `_`, starting with a
/// letter. Deliberately stricter than MariaDB so the name is also safe in a log
/// line and in a `SHOW` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlId(String);

impl SqlId {
    pub fn parse(raw: &str) -> Result<Self> {
        let value = raw.trim();
        let mut chars = value.chars();
        let Some(first) = chars.next() else {
            return Err(SystemError::Invalid("Der Datenbankname ist leer.".into()));
        };
        let valid = first.is_ascii_lowercase()
            && value.len() <= MAX_DATABASE_LEN
            && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_');
        if !valid {
            return Err(SystemError::Invalid(format!(
                "`{value}` ist kein gültiger Datenbankname (a-z, 0-9, _, maximal \
                 {MAX_DATABASE_LEN} Zeichen)."
            )));
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Database and account name for a site, derived from its (validated) slug.
///
/// A slug may be 40 characters, an account only 32: long slugs keep their first
/// 23 characters plus a stable eight-hex-digit FNV-1a suffix, so two long slugs
/// cannot map onto one account.
pub fn names_for(slug: &str) -> (String, String) {
    let base: String = slug
        .chars()
        .map(|ch| if ch == '-' { '_' } else { ch })
        .collect();
    let database = format!("{DATABASE_PREFIX}{base}");
    let account = if base.len() + ACCOUNT_PREFIX.len() <= MAX_ACCOUNT_LEN {
        format!("{ACCOUNT_PREFIX}{base}")
    } else {
        // 32 - "s_" - "_" - 8 hex = 21 characters of the slug.
        const HASH_LEN: usize = 8;
        let keep = MAX_ACCOUNT_LEN - ACCOUNT_PREFIX.len() - 1 - HASH_LEN;
        format!(
            "{ACCOUNT_PREFIX}{}_{:08x}",
            &base[..keep],
            fnv1a(slug.as_bytes())
        )
    };
    (database, account)
}

/// FNV-1a, 32 bit: stable across builds and Rust versions, which a
/// `DefaultHasher` is not — the value ends up in a persistent account name.
fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in bytes {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// A generated password: 24 characters from an alphabet without `0/O/1/l/I`.
pub fn new_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    // 224 is the largest multiple of 56 below 256; rejecting the rest avoids a
    // modulo bias towards the first letters.
    const LIMIT: u8 = 224;

    let rng = ring::rand::SystemRandom::new();
    let mut out = String::with_capacity(PASSWORD_LEN);
    while out.len() < PASSWORD_LEN {
        let mut buffer = [0u8; 64];
        ring::rand::SecureRandom::fill(&rng, &mut buffer)
            .expect("the OS CSPRNG is unavailable; refusing weak database passwords");
        for byte in buffer {
            if byte < LIMIT && out.len() < PASSWORD_LEN {
                out.push(ALPHABET[usize::from(byte) % ALPHABET.len()] as char);
            }
        }
    }
    out
}

/// `CREATE DATABASE` + account + grant, all idempotent.
pub fn create_script(db: &SqlId, account: &SqlId, password: &str) -> String {
    let password = quote(password);
    format!(
        "CREATE DATABASE IF NOT EXISTS `{db}` CHARACTER SET utf8mb4 \
         COLLATE utf8mb4_unicode_ci;\n\
         CREATE USER IF NOT EXISTS '{account}'@'localhost' IDENTIFIED BY '{password}';\n\
         ALTER USER '{account}'@'localhost' IDENTIFIED BY '{password}';\n\
         GRANT ALL PRIVILEGES ON `{db}`.* TO '{account}'@'localhost';\n\
         FLUSH PRIVILEGES;",
        db = db.as_str(),
        account = account.as_str(),
    )
}

/// `ALTER USER`: a new password for the existing account.
pub fn rotate_script(account: &SqlId, password: &str) -> String {
    format!(
        "ALTER USER '{account}'@'localhost' IDENTIFIED BY '{password}';\nFLUSH PRIVILEGES;",
        account = account.as_str(),
        password = quote(password),
    )
}

/// `DROP DATABASE` and `DROP USER`; both are idempotent.
pub fn drop_script(db: &SqlId, account: &SqlId) -> String {
    format!(
        "DROP DATABASE IF EXISTS `{db}`;\nDROP USER IF EXISTS '{account}'@'localhost';",
        db = db.as_str(),
        account = account.as_str(),
    )
}

/// MariaDB's default escaping: a backslash escapes the next character, and a
/// doubled quote is a literal quote.
fn quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "''")
}

/// How the daemon talks to MariaDB. A trait so tests can record the SQL.
pub trait Runner: Send + Sync {
    fn run(&self, sql: &str) -> Result<String>;
    /// `true` when the client binary exists.
    fn available(&self) -> bool;
}

/// Calls the `mysql` client. `socket` is passed explicitly: `paneld` runs in a
/// sandbox where the default socket path may not be discoverable.
pub struct CommandRunner {
    bin: PathBuf,
    socket: Option<PathBuf>,
}

impl CommandRunner {
    pub fn new(bin: impl Into<PathBuf>, socket: Option<PathBuf>) -> Self {
        Self {
            bin: bin.into(),
            socket,
        }
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }
}

impl Runner for CommandRunner {
    fn run(&self, sql: &str) -> Result<String> {
        let mut command = Command::new(&self.bin);
        command.arg("--batch").arg("--skip-column-names");
        if let Some(socket) = &self.socket {
            command.arg("--socket").arg(socket);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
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

        // The SQL goes through stdin, never `--execute`: it contains the
        // generated password, and argv is readable by every local user in `ps`.
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(sql.as_bytes())
                .map_err(|err| SystemError::io(&self.bin, err))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|err| SystemError::io(&self.bin, err))?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if output.status.success() {
            return Ok(stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            // The SQL is not part of the error message: it contains the password.
            cmd: format!("{} (SQL)", self.bin.display()),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        })
    }

    fn available(&self) -> bool {
        Command::new(&self.bin)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_derived_from_the_slug() {
        assert_eq!(names_for("shop"), ("site_shop".into(), "s_shop".into()));
        assert_eq!(
            names_for("my-shop"),
            ("site_my_shop".into(), "s_my_shop".into())
        );

        let long = "a".repeat(40);
        let (database, account) = names_for(&long);
        assert_eq!(database, format!("site_{long}"));
        assert!(account.len() <= MAX_ACCOUNT_LEN, "{account}");
        assert!(account.starts_with("s_aaaaaaaaaaaaaaaaaaaaa_"), "{account}");
        assert_eq!(names_for(&long).1, account, "the suffix is stable");

        let other = format!("{}b", "a".repeat(39));
        assert_ne!(names_for(&other).1, account);
    }

    #[test]
    fn sql_ids_strictly_reject_anything_else() {
        assert!(SqlId::parse("site_demo").is_ok());
        assert!(SqlId::parse("s_demo_2").is_ok());
        for bad in ["", "Demo", "site demo", "site-demo", "1site", "site_demo;"] {
            assert!(SqlId::parse(bad).is_err(), "{bad}");
        }
        assert!(SqlId::parse(&format!("site_{}", "a".repeat(60))).is_err());
    }

    #[test]
    fn passwords_avoid_confusable_characters_and_are_long() {
        let password = new_password();
        assert_eq!(password.len(), PASSWORD_LEN);
        assert!(!password
            .chars()
            .any(|ch| matches!(ch, '0' | 'O' | '1' | 'l' | 'I')));
        assert_ne!(password, new_password());
    }

    #[test]
    fn scripts_are_idempotent_and_quote_the_password() {
        let db = SqlId::parse("site_demo").unwrap();
        let account = SqlId::parse("s_demo").unwrap();

        let sql = create_script(&db, &account, "pa'ss\\word");
        assert!(
            sql.contains("CREATE DATABASE IF NOT EXISTS `site_demo`"),
            "{sql}"
        );
        assert!(
            sql.contains("CREATE USER IF NOT EXISTS 's_demo'@'localhost'"),
            "{sql}"
        );
        assert!(sql.contains("IDENTIFIED BY 'pa''ss\\\\word'"), "{sql}");
        assert!(
            sql.contains("GRANT ALL PRIVILEGES ON `site_demo`.* TO 's_demo'@'localhost'"),
            "{sql}"
        );

        let drop = drop_script(&db, &account);
        assert!(drop.contains("DROP DATABASE IF EXISTS `site_demo`"));
        assert!(drop.contains("DROP USER IF EXISTS 's_demo'@'localhost'"));

        let rotate = rotate_script(&account, "neu");
        assert!(
            rotate.starts_with("ALTER USER 's_demo'@'localhost' IDENTIFIED BY 'neu'"),
            "{rotate}"
        );
    }

    #[test]
    fn a_missing_client_names_the_path() {
        let runner =
            CommandRunner::new("/nonexistent/mysql", Some("/run/mysqld/mysqld.sock".into()));
        assert!(!runner.available());
        let err = runner.run("SELECT 1").unwrap_err();
        assert!(err.to_string().contains("/nonexistent/mysql"), "{err}");
    }

    /// The password lives in the SQL, so it must travel over stdin: argv is
    /// visible to every local user in `ps`.
    #[test]
    fn the_sql_travels_over_stdin_not_argv() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let captured = dir.path().join("sql");
        let stub = dir.path().join("mysql");
        std::fs::write(
            &stub,
            format!("#!/bin/sh\ncat > '{}'\n", captured.display()),
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let runner = CommandRunner::new(stub, None);
        runner
            .run("CREATE USER 's_demo'@'localhost' IDENTIFIED BY 'geheim';")
            .expect("stub exits 0");

        let sql = std::fs::read_to_string(&captured).unwrap();
        assert!(sql.contains("IDENTIFIED BY 'geheim'"), "{sql}");
    }
}
