//! `panelctl account ...` — the escape hatch when nobody can log in.
//!
//! Accounts live in the web UI's SQLite database (`users`, `sessions`,
//! `audit_log`). `paneld` deliberately does not write that file, so this module
//! opens it directly: `panelctl` runs as root, the file belongs to `panelweb`,
//! and the database is the only place a password hash can be changed without a
//! session.
//!
//! Two details matter in practice:
//! * The UI opens the database in WAL mode. A write from root creates
//!   `panel.db-wal`/`-shm` files owned by root, and `panelweb` could no longer
//!   open its own database. The ownership is therefore captured before the
//!   write and restored afterwards.
//! * A reset revokes **every** session of the account. Otherwise a cookie an
//!   attacker already holds would keep working — which defeats the reset.
//!
//! Everything the UI would refuse (too short, contains the username, a known
//! weak fragment) is refused here too: the rules live in `panel-core`.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use panel_core::password::{validate_password, MAX_PASSWORD_LEN};
use panel_system::Config;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::Row;

/// Fixed actor name for audit entries written by this command.
const ACTOR: &str = "panelctl";

/// One row of `panelctl account list`.
pub struct Account {
    pub username: String,
    pub role: String,
}

/// Open the web database for reading and writing.
///
/// `create_if_missing(false)` on purpose: a typo in `--config` must not leave an
/// empty database behind that the UI would then migrate from scratch.
async fn open(path: &Path) -> Result<SqlitePool> {
    if !path.is_file() {
        bail!(
            "no panel database at {} — is the package installed and the setup wizard done?",
            path.display()
        );
    }

    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .with_context(|| format!("cannot open SQLite database {}", path.display()))
}

/// All accounts, sorted by name. Reads no hashes: a list does not need them.
pub async fn list(config: &Config) -> Result<Vec<Account>> {
    let pool = open(&config.db_path()).await?;
    let rows = sqlx::query("SELECT username, role FROM users ORDER BY username")
        .fetch_all(&pool)
        .await
        .context("cannot read the accounts")?;
    pool.close().await;

    Ok(rows
        .iter()
        .map(|row| Account {
            username: row.get::<String, _>("username"),
            role: row.get::<String, _>("role"),
        })
        .collect())
}

/// Argon2id with the crate defaults (m=19 MiB, t=2, p=1) — the parameters
/// `panel-web/src/auth.rs` uses for the login form. The PHC string carries them,
/// so the UI can verify a hash written here even if one side changes defaults.
pub fn hash_password(password: &str) -> Result<String> {
    let mut salt_bytes = [0u8; 16];
    getrandom::getrandom(&mut salt_bytes).map_err(|err| anyhow!("no OS randomness: {err}"))?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|err| anyhow!("salt: {err}"))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|err| anyhow!("cannot hash the password: {err}"))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs() as i64)
        .unwrap_or(0)
}

/// Set a new password for `username` and revoke that account's sessions.
///
/// Returns the number of revoked sessions so the caller can report it.
pub async fn set_password(config: &Config, username: &str, password: &str) -> Result<u64> {
    // Same policy as the forms; both entries are identical here because the CLI
    // compares them while reading (twice on a terminal, one line from stdin).
    validate_password(username, password, password).map_err(|message| anyhow!(message))?;

    let path = config.db_path();
    let owner = Owner::of(&path);
    let pool = open(&path).await?;

    let hash = hash_password(password)?;
    let result = apply_password(&pool, username, &hash, unix_now()).await;
    pool.close().await;
    owner.restore(&path);

    result
}

/// The database part of [`set_password`], without opening or closing anything.
async fn apply_password(pool: &SqlitePool, username: &str, hash: &str, now: i64) -> Result<u64> {
    let updated =
        sqlx::query("UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE username = ?3")
            .bind(hash)
            .bind(now)
            .bind(username)
            .execute(pool)
            .await
            .context("cannot update the password")?;

    if updated.rows_affected() == 0 {
        bail!("no account `{username}` in this database");
    }

    // Every session of that account, including the one that may still be open in
    // a browser: a reset has to invalidate what an attacker holds.
    let revoked = sqlx::query(
        "DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ?1)",
    )
    .bind(username)
    .execute(pool)
    .await
    .context("cannot revoke the sessions")?
    .rows_affected();

    sqlx::query(
        "INSERT INTO audit_log (at, actor, action, target, detail, ip) \
         VALUES (?1, ?2, 'account_password_reset', ?3, ?4, NULL)",
    )
    .bind(now)
    .bind(ACTOR)
    .bind(username)
    .bind(format!(
        "password set on the shell; {revoked} session(s) revoked"
    ))
    .execute(pool)
    .await
    .context("cannot write the audit entry")?;

    Ok(revoked)
}

/// Ownership of the database files before the write.
///
/// SQLite in WAL mode writes `-wal` and `-shm` next to the database; running as
/// root would leave them owned by root, and `panel-web` (user `panelweb`) could
/// no longer open its own database afterwards.
struct Owner(Option<(u32, u32)>);

impl Owner {
    #[cfg(unix)]
    fn of(path: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self(
            std::fs::metadata(path)
                .ok()
                .map(|meta| (meta.uid(), meta.gid())),
        )
    }

    #[cfg(not(unix))]
    fn of(_path: &Path) -> Self {
        Self(None)
    }

    #[cfg(unix)]
    fn restore(&self, path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        let Some((uid, gid)) = self.0 else {
            return;
        };
        for suffix in ["", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            let file = PathBuf::from(name);
            if !file.exists() {
                continue;
            }
            if let Err(err) = std::os::unix::fs::chown(&file, Some(uid), Some(gid)) {
                eprintln!(
                    "warning: cannot restore the owner of {}: {err}",
                    file.display()
                );
            }
            // The database is 0600; the journal files carry the same content.
            let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600));
        }
    }

    #[cfg(not(unix))]
    fn restore(&self, _path: &Path) {}
}

/// Read a password for the reset.
///
/// `from_stdin` is what scripts use (`printf '%s\n' … | panelctl account
/// password admin --stdin`); on a terminal the prompt does not echo and asks
/// twice, so a typo cannot lock the last admin out a second time.
pub fn read_password(from_stdin: bool) -> Result<String> {
    if from_stdin {
        use std::io::Read as _;
        let mut buffer = String::new();
        std::io::stdin()
            .take(MAX_PASSWORD_LEN as u64 + 2)
            .read_to_string(&mut buffer)
            .context("cannot read the password from stdin")?;
        let password = buffer.trim_end_matches(['\n', '\r']).to_string();
        if password.is_empty() {
            bail!("stdin was empty; nothing to set");
        }
        return Ok(password);
    }

    let first = rpassword::prompt_password("Neues Passwort: ")
        .context("cannot read the password from the terminal")?;
    let second = rpassword::prompt_password("Passwort wiederholen: ")
        .context("cannot read the password from the terminal")?;
    if first != second {
        bail!("die beiden Eingaben stimmen nicht überein");
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal schema: the columns this module touches, in the shape
    /// `migrations/0001_init.sql` defines them.
    async fn pool() -> (tempfile::TempDir, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.db");
        std::fs::write(&path, b"").unwrap();
        let pool = open(&path).await.unwrap();
        sqlx::query(
            "CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
             )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE sessions (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
             )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at INTEGER NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                detail TEXT,
                ip TEXT
             )",
        )
        .execute(&pool)
        .await
        .unwrap();
        (dir, pool)
    }

    async fn add_user(pool: &SqlitePool, name: &str) {
        sqlx::query(
            "INSERT INTO users (username, password_hash, role, created_at, updated_at) \
             VALUES (?1, 'alt', 'admin', 0, 0)",
        )
        .bind(name)
        .execute(pool)
        .await
        .unwrap();
    }

    #[test]
    fn the_hash_carries_the_same_parameters_as_the_ui() {
        let hash = hash_password("Korrekt-Pferd-Batterie").unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{hash}"
        );
        // Two hashes of the same password differ: the salt is fresh.
        assert_ne!(hash, hash_password("Korrekt-Pferd-Batterie").unwrap());
    }

    #[tokio::test]
    async fn a_reset_changes_the_hash_and_revokes_every_session() {
        let (_dir, pool) = pool().await;
        add_user(&pool, "admin").await;
        add_user(&pool, "leser").await;
        for (id, user) in [("s1", "admin"), ("s2", "admin"), ("s3", "leser")] {
            sqlx::query(
                "INSERT INTO sessions (id, user_id, created_at, expires_at) \
                 SELECT ?1, id, 0, 9999999999 FROM users WHERE username = ?2",
            )
            .bind(id)
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        }

        let hash = hash_password("Korrekt-Pferd-Batterie").unwrap();
        let revoked = apply_password(&pool, "admin", &hash, 1_700_000_000)
            .await
            .unwrap();

        assert_eq!(revoked, 2, "both admin sessions are gone");
        let stored: String =
            sqlx::query("SELECT password_hash FROM users WHERE username = 'admin'")
                .fetch_one(&pool)
                .await
                .unwrap()
                .get("password_hash");
        assert_eq!(stored, hash);
        let remaining: i64 = sqlx::query("SELECT COUNT(*) AS n FROM sessions")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(remaining, 1, "the other account keeps its session");
    }

    #[tokio::test]
    async fn the_reset_is_written_to_the_audit_log() {
        let (_dir, pool) = pool().await;
        add_user(&pool, "admin").await;

        let hash = hash_password("Korrekt-Pferd-Batterie").unwrap();
        apply_password(&pool, "admin", &hash, 1_700_000_000)
            .await
            .unwrap();

        let row = sqlx::query("SELECT actor, action, target, detail, ip FROM audit_log")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(row.get::<String, _>("actor"), ACTOR);
        assert_eq!(row.get::<String, _>("action"), "account_password_reset");
        assert_eq!(row.get::<String, _>("target"), "admin");
        assert!(row.get::<String, _>("detail").contains("0 session(s)"));
        assert!(row.get::<Option<String>, _>("ip").is_none());
    }

    #[tokio::test]
    async fn an_unknown_account_is_an_error_and_writes_no_audit_entry() {
        let (_dir, pool) = pool().await;
        add_user(&pool, "admin").await;

        let err = apply_password(&pool, "gibt-es-nicht", "$argon2id$fake", 0)
            .await
            .unwrap_err();

        assert!(err.to_string().contains("no account"), "{err}");
        let audits: i64 = sqlx::query("SELECT COUNT(*) AS n FROM audit_log")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(audits, 0, "a refused reset leaves no misleading entry");
    }

    #[tokio::test]
    async fn a_missing_database_is_reported_instead_of_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nichts.db");

        let err = open(&path).await.expect_err("must fail");

        assert!(err.to_string().contains("no panel database"), "{err}");
        assert!(!path.exists(), "no empty database is left behind");
    }

    #[tokio::test]
    async fn a_short_password_is_refused_before_the_database_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::for_profile(panel_system::ProfileKind::Production).unwrap();
        config.root = dir.path().join("root");
        config.db = Some(dir.path().join("fehlt.db"));

        let err = set_password(&config, "admin", "kurz").await.unwrap_err();

        assert!(err.to_string().contains("mindestens"), "{err}");
    }
}
