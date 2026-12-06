//! SQLite persistence for the web layer.
//!
//! The schema lives in `migrations/` at the repository root and is embedded at
//! compile time, so building the panel never needs a database. All timestamps
//! are Unix seconds (UTC), matching the schema conventions.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow, SqliteSynchronous,
};
use sqlx::{Row, SqlitePool};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Seconds since the Unix epoch; the single time source of the web layer.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub password_hash: String,
    /// Base32 TOTP secret; `None` until two-factor authentication is set up.
    pub totp_secret: Option<String>,
    /// Set once the first valid code proved the secret. `None` while the setup
    /// is unfinished or 2FA is off, so an interrupted setup cannot lock out.
    pub totp_confirmed_at: Option<i64>,
    /// Last accepted 30-second step; a code at or below it is a replay.
    pub totp_last_step: Option<i64>,
}

/// A site as stored in `sites` plus its domains (primary first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub upstream: Option<String>,
    pub preset: String,
    pub tls: String,
    /// PHP version served by the site's own FPM pool; `None` means `.php`
    /// requests are answered with `404`.
    pub php: Option<String>,
    pub status: String,
    pub docroot: String,
    pub last_error: Option<String>,
    pub domains: Vec<String>,
    /// `https://` or `file://` repository; `None` when the site deploys by ZIP.
    pub git_url: Option<String>,
    /// Branch the daemon checks out; always set together with `git_url`.
    pub git_branch: Option<String>,
    /// Secret path segment of `/hooks/git/<slug>/<token>`.
    ///
    /// `None` until a Git source is configured; rotating it invalidates the old
    /// URL immediately.
    pub hook_token: Option<String>,
    /// Optional secret a forge has to prove it knows (`X-Hub-Signature-256`,
    /// `X-Gitea-Signature` or `X-Gitlab-Token`).
    ///
    /// `None` means the token in the URL is the only credential, which keeps
    /// webhook URLs created before migration 0003 working.
    pub hook_secret: Option<String>,
    /// Access token for a private repository; `None` for public ones.
    ///
    /// Write-only: the deploy page reports only whether one is stored, never
    /// the value, and every log line goes through `GitAuth`, which redacts it.
    pub git_token: Option<String>,
    /// User name that goes with [`Site::git_token`]; `None` means the daemon
    /// default (`x-access-token`).
    pub git_token_user: Option<String>,
    /// WebSocket forwarding, asset cache, upload limit and proxy timeout.
    /// Defaults when the column is NULL (every site from before migration 0009).
    pub vhost: panel_core::VhostOptions,
    /// Path rules of a reverse proxy; empty for a static site and for every
    /// site from before migration 0011.
    pub routes: Vec<panel_core::ProxyRoute>,
    /// The project unit this site runs (Node/Python/Go); `None` for a static
    /// site and for a plain reverse proxy (migration 0010).
    pub project: Option<panel_core::AppProject>,
    /// Monthly traffic allowance in bytes (migration 0015); `None` is
    /// unlimited. The daemon keeps its own copy in `<stats>/<slug>.quota` for
    /// the alert scan; this column is the value the form edits.
    pub quota_bytes: Option<u64>,
    /// `mariadb` or `postgres` (migration 0016). Decides which engine
    /// "Datenbank anlegen" uses for this site. The stored text is passed
    /// through `DatabaseEngine::from_str` where it is used, so a hand-edited
    /// value the parser does not know reads as `mariadb`.
    pub database_engine: String,
}

/// One MariaDB database the panel created for a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteDatabase {
    pub id: i64,
    pub site_id: i64,
    pub site_slug: String,
    pub site_name: String,
    pub name: String,
    pub db_user: String,
    /// Generated password, stored so the operator can look it up again.
    pub password: String,
    pub created_at: i64,
}

/// One PostgreSQL database the panel created (see `migrations/0012`).
///
/// Not necessarily tied to a site: PostgreSQL roles are cluster-wide and a
/// database does not have to be a resource of `/var/www/<slug>`. Since
/// migration 0016 a database the panel created *for* a site carries that site's
/// id; the row is what makes a database *panel-owned* — the page drops only what
/// it can show here, and the site column says whose database it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgDatabase {
    pub id: i64,
    /// Full database name (`site_<stem>`).
    pub name: String,
    /// The cluster-wide role that owns it (`s_<stem>`).
    pub db_role: String,
    /// Generated password, stored so the operator can look it up again.
    pub password: String,
    pub created_at: i64,
    /// The site the database was created for; `None` for a panel-owned one.
    pub site_id: Option<i64>,
    /// Slug of that site, read through a `LEFT JOIN`.
    pub site_slug: Option<String>,
    /// Display name of that site.
    pub site_name: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployRow {
    /// Release directory name, e.g. `0000000001-000000000`.
    pub release: String,
    /// `zip`, `git`, `manual` or `placeholder` (see migration 0001).
    pub source: String,
    /// Git commit the release was built from; `None` for ZIP deploys.
    pub commit_sha: Option<String>,
    /// Uncompressed bytes written; `None` for releases the panel did not see.
    pub size_bytes: Option<i64>,
    pub created_at: i64,
    /// When this release last became the active one.
    ///
    /// A rollback moves this timestamp without touching `created_at`, so the
    /// newest row in the history is not necessarily the active release.
    pub activated_at: Option<i64>,
}

/// Columns of [`Site`]; every query selecting a site uses exactly this list, so
/// [`row_to_site`] can address them by name.
///
/// A macro rather than a `const` so `concat!` can splice it into a `&'static
/// str`; that is the only string type sqlx 0.9 accepts without
/// `AssertSqlSafe` (see `SqlSafeStr`).
macro_rules! site_columns {
    () => {
        "id, slug, name, kind, upstream, preset, tls, status, docroot, \
         last_error, git_url, git_branch, hook_token, hook_secret, \
         git_token, git_token_user, php_version, vhost, project, proxy_routes, \
         quota_bytes, database_engine"
    };
}

/// SQLite has no JSON type; the value is a string column.
fn vhost_json(vhost: &panel_core::VhostOptions) -> String {
    serde_json::to_string(vhost).unwrap_or_else(|_| "{}".to_string())
}

/// Parse the stored JSON. A NULL column, a truncated value or a field the
/// current version does not know falls back to the defaults instead of failing
/// the whole page: a site has to stay editable even after a bad migration.
fn vhost_of(raw: Option<&str>) -> panel_core::VhostOptions {
    raw.and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or_default()
}

/// `sites.proxy_routes` for a write; an empty list clears the column.
///
/// `NULL` rather than `[]` keeps a row without rules byte-identical to one from
/// before migration 0011, which makes a downgrade harmless.
fn routes_json(routes: &[panel_core::ProxyRoute]) -> Option<String> {
    if routes.is_empty() {
        return None;
    }
    serde_json::to_string(routes).ok()
}

/// Parse the stored path rules; a broken value means "no rules" like
/// [`vhost_of`] keeps a site editable.
fn routes_of(raw: Option<&str>) -> Vec<panel_core::ProxyRoute> {
    raw.and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or_default()
}

/// Parse the stored project JSON.
///
/// `None` on a NULL column, on a truncated value and on a shape this version
/// does not understand: the page then offers an empty form instead of failing,
/// exactly like [`vhost_of`] keeps a site editable after a bad migration.
fn project_of(raw: Option<&str>) -> Option<panel_core::AppProject> {
    raw.and_then(|json| serde_json::from_str(json).ok())
}

/// `sites.project` for a write; `None` clears the column.
fn project_json(project: Option<&panel_core::AppProject>) -> Option<String> {
    project.and_then(|project| serde_json::to_string(project).ok())
}

/// Read one `site_databases` row; both queries select the same columns.
fn database_row(row: &SqliteRow) -> Result<SiteDatabase> {
    Ok(SiteDatabase {
        id: row.try_get("id")?,
        site_id: row.try_get("site_id")?,
        site_slug: row.try_get("site_slug")?,
        site_name: row.try_get("site_name")?,
        name: row.try_get("name")?,
        db_user: row.try_get("db_user")?,
        password: row.try_get("password")?,
        created_at: row.try_get("created_at")?,
    })
}

/// Read one `pg_databases` row; both queries select the same columns.
fn pg_database_row(row: &SqliteRow) -> Result<PgDatabase> {
    Ok(PgDatabase {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        db_role: row.try_get("db_role")?,
        password: row.try_get("password")?,
        created_at: row.try_get("created_at")?,
        site_id: row.try_get("site_id")?,
        site_slug: row.try_get("site_slug")?,
        site_name: row.try_get("site_name")?,
    })
}

/// Read one `deploys` row; both queries select the same columns in this order.
fn map_deploy_row(row: &SqliteRow) -> Result<DeployRow> {
    Ok(DeployRow {
        release: row.try_get("release")?,
        source: row.try_get("source")?,
        commit_sha: row.try_get("commit_sha")?,
        size_bytes: row.try_get("size_bytes")?,
        created_at: row.try_get("created_at")?,
        activated_at: row.try_get("activated_at")?,
    })
}

/// Values written by [`Db::save_site`]; `domains[0]` is the primary domain.
#[derive(Debug, Clone)]
pub struct NewSite<'a> {
    pub slug: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub upstream: Option<&'a str>,
    pub preset: &'a str,
    pub tls: &'a str,
    /// `Some("8.3")` for a PHP site; the daemon writes the matching pool.
    pub php: Option<&'a str>,
    pub status: &'a str,
    pub docroot: &'a str,
    pub last_error: Option<&'a str>,
    pub domains: &'a [String],
    /// Written as JSON; see [`Site::vhost`]. Owned, because a caller usually
    /// builds it from a `SiteSpec` and has nothing to borrow it from.
    pub vhost: panel_core::VhostOptions,
    /// Path rules of a reverse proxy; written as JSON, see [`Site::routes`].
    pub routes: &'a [panel_core::ProxyRoute],
    /// Monthly traffic allowance in bytes; `None` is unlimited. Already an
    /// `i64` because that is what SQLite stores — the caller converts once.
    pub quota_bytes: Option<i64>,
    /// `mariadb` or `postgres` — the engine "Datenbank anlegen" uses for this
    /// site (migration 0016). The form writes it, nothing else reads it.
    pub database_engine: &'a str,
}

/// Ein festgehaltener Zustand einer Site (siehe `migrations/0014`).
///
/// Die Felder sind genau die, die ein Mensch über das Formular, das Projekt und
/// den Zertifikatspfad ändern kann. `status`, `docroot` und die Git-Zugangsdaten
/// fehlen absichtlich: sie sind Laufzeit bzw. Deploy-Konfiguration und werden
/// beim Zurückrollen aus der aktuellen Zeile übernommen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteHistoryEntry {
    pub id: i64,
    pub site_id: i64,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub upstream: Option<String>,
    pub preset: String,
    pub tls: String,
    pub php: Option<String>,
    pub vhost: panel_core::VhostOptions,
    pub project: Option<panel_core::AppProject>,
    pub routes: Vec<panel_core::ProxyRoute>,
    /// Domains exactly as they were stored when the snapshot was taken.
    pub domains: Vec<String>,
    /// Monthly traffic allowance at the time of the snapshot (migration 0015).
    ///
    /// `None` in a snapshot means "no allowance then", not "unknown": a revert
    /// that cleared the limit has to clear it again.
    pub quota_bytes: Option<u64>,
    /// Database engine at the time of the snapshot (migration 0016). Old
    /// snapshots say `mariadb`, which is what every site had then.
    pub database_engine: String,
    /// Short token of the change that followed the snapshot.
    pub reason: String,
    /// Account that triggered it.
    pub username: String,
    pub created_at: i64,
}

impl SiteHistoryEntry {
    /// Der Zustand als [`Site`], damit Formular und Revert-Pfad ihn wie eine
    /// gewöhnliche Zeile behandeln.
    ///
    /// `current` liefert, was der Snapshot absichtlich nicht enthält. Ein
    /// Zurückrollen der Konfiguration darf weder das Docroot (dort liegen die
    /// Releases) noch den Git-Deploy noch den Laufzeitstatus ändern.
    pub fn to_site(&self, current: &Site) -> Site {
        Site {
            id: current.id,
            slug: self.slug.clone(),
            name: self.name.clone(),
            kind: self.kind.clone(),
            upstream: self.upstream.clone(),
            preset: self.preset.clone(),
            tls: self.tls.clone(),
            php: self.php.clone(),
            status: current.status.clone(),
            docroot: current.docroot.clone(),
            last_error: current.last_error.clone(),
            domains: self.domains.clone(),
            git_url: current.git_url.clone(),
            git_branch: current.git_branch.clone(),
            hook_token: current.hook_token.clone(),
            hook_secret: current.hook_secret.clone(),
            git_token: current.git_token.clone(),
            git_token_user: current.git_token_user.clone(),
            vhost: self.vhost.clone(),
            routes: self.routes.clone(),
            project: self.project.clone(),
            quota_bytes: self.quota_bytes,
            database_engine: self.database_engine.clone(),
        }
    }
}

/// A user as shown in the admin list; deliberately without the password hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
}

/// One `admin` account and whether its second factor is confirmed.
///
/// The security audit needs exactly these two facts; the password hash and the
/// secret itself never leave the database. `two_factor` counts a confirmed
/// TOTP secret only — an interrupted setup does not protect the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminAccount {
    pub username: String,
    pub two_factor: bool,
}

/// One API token as shown on `/account/tokens`; never the secret itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiToken {
    pub id: i64,
    pub user_id: i64,
    /// Owner name, so an admin's list is readable without a second query.
    pub username: String,
    /// Label the operator chose (`cli-backup`, `monitoring`).
    pub name: String,
    /// `read`, `write`, `admin` — sorted, comma-free when stored.
    pub scopes: Vec<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    /// `None` means the token does not expire.
    pub expires_at: Option<i64>,
}

/// Read one `api_tokens` row joined with its owner.
fn api_token_row(row: &SqliteRow) -> Result<ApiToken> {
    let scopes: String = row.try_get("scopes")?;
    Ok(ApiToken {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        username: row.try_get("username")?,
        name: row.try_get("name")?,
        scopes: scopes
            .split(',')
            .map(str::trim)
            .filter(|scope| !scope.is_empty())
            .map(str::to_string)
            .collect(),
        created_at: row.try_get("created_at")?,
        last_used_at: row.try_get("last_used_at")?,
        expires_at: row.try_get("expires_at")?,
    })
}

/// Columns of [`ApiToken`]; one list for every query, so [`api_token_row`] can
/// address them by name.
macro_rules! api_token_columns {
    () => {
        "t.id, t.user_id, u.username, t.name, t.scopes, t.created_at, \
         t.last_used_at, t.expires_at"
    };
}

/// One live session of a user. `id` is the SHA-256 of the cookie value, so it
/// can be displayed and posted back without leaking a usable credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    pub id: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

/// One entry of `audit_log`, as shown on the audit page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    pub id: i64,
    pub at: i64,
    /// Username; failed logins use the name that was tried.
    pub actor: String,
    /// Action code, e.g. `site_deploy` (see migration 0001).
    pub action: String,
    /// Usually a site slug, a username or a session id.
    pub target: Option<String>,
    pub detail: Option<String>,
    pub ip: Option<String>,
}

/// Filter of the audit page; all fields are optional and AND-combined.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter<'a> {
    /// Exact username.
    pub actor: Option<&'a str>,
    /// Exact action code.
    pub action: Option<&'a str>,
    /// Case-insensitive substring of `target` or `detail`.
    pub query: Option<&'a str>,
}

/// Rows per page of the audit view.
pub const AUDIT_PAGE_SIZE: i64 = 50;

/// Upper bound of one CSV export. The audit page says so when it applies:
/// an export that silently stopped early would be worse than a slow one.
pub const AUDIT_EXPORT_MAX: i64 = 50_000;

/// `WHERE` shared by the count and the page query: `?1` actor, `?2` action,
/// `?3` LIKE pattern. A bound `NULL` disables the respective condition.
///
/// A macro for the same reason as [`site_columns!`] — see there.
macro_rules! audit_from {
    () => {
        "FROM audit_log \
         WHERE (?1 IS NULL OR actor = ?1) \
           AND (?2 IS NULL OR action = ?2) \
           AND (?3 IS NULL OR target LIKE ?3 ESCAPE '\\' OR detail LIKE ?3 ESCAPE '\\')"
    };
}

/// `%needle%` with `\`, `%` and `_` escaped, so user input cannot widen the
/// match into a wildcard expression.
fn like_contains(needle: &str) -> String {
    let mut pattern = String::with_capacity(needle.len() + 2);
    pattern.push('%');
    for ch in needle.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern.push('%');
    pattern
}

#[derive(Debug, Clone)]
pub struct Db {
    pool: SqlitePool,
}

impl Db {
    /// Open (creating if needed) the database and apply pending migrations.
    pub async fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }

        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));

        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .with_context(|| format!("cannot open SQLite database {}", path.display()))?;

        MIGRATOR
            .run(&pool)
            .await
            .context("database migration failed")?;

        // The database holds password hashes and session ids: keep it private.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }

        Ok(Self { pool })
    }

    pub async fn user_count(&self) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM users")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get::<i64, _>("n")?)
    }

    pub async fn find_user(&self, username: &str) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT id, username, role, password_hash, totp_secret, totp_confirmed_at, \
             totp_last_step FROM users WHERE username = ?1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(row_to_user).transpose()
    }

    pub async fn create_user(
        &self,
        username: &str,
        password_hash: &str,
        role: &str,
        now: i64,
    ) -> Result<User> {
        let id = sqlx::query(
            "INSERT INTO users (username, password_hash, role, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?4)",
        )
        .bind(username)
        .bind(password_hash)
        .bind(role)
        .bind(now)
        .execute(&self.pool)
        .await?
        .last_insert_rowid();

        Ok(User {
            id,
            username: username.to_string(),
            role: role.to_string(),
            password_hash: password_hash.to_string(),
            totp_secret: None,
            totp_confirmed_at: None,
            totp_last_step: None,
        })
    }

    /// Store a fresh, unconfirmed TOTP secret; `None` cancels a pending setup.
    pub async fn start_totp(&self, user_id: i64, secret: Option<&str>, now: i64) -> Result<()> {
        sqlx::query(
            "UPDATE users SET totp_secret = ?2, totp_confirmed_at = NULL, \
             totp_last_step = NULL, updated_at = ?3 WHERE id = ?1",
        )
        .bind(user_id)
        .bind(secret)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Trust the pending secret: from now on the account needs a code.
    pub async fn confirm_totp(&self, user_id: i64, now: i64) -> Result<()> {
        sqlx::query(
            "UPDATE users SET totp_confirmed_at = ?2, updated_at = ?2 \
             WHERE id = ?1 AND totp_secret IS NOT NULL",
        )
        .bind(user_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Turn 2FA off and drop every recovery code.
    pub async fn clear_totp(&self, user_id: i64, now: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE users SET totp_secret = NULL, totp_confirmed_at = NULL, \
             totp_last_step = NULL, updated_at = ?2 WHERE id = ?1",
        )
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Replace the recovery codes with fresh hashes.
    pub async fn store_recovery_codes(&self, user_id: i64, hashes: &[String]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        for hash in hashes {
            sqlx::query("INSERT INTO recovery_codes (user_id, hash) VALUES (?1, ?2)")
                .bind(user_id)
                .bind(hash)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Hashes of the unused recovery codes, oldest first.
    pub async fn recovery_codes(&self, user_id: i64) -> Result<Vec<(i64, String)>> {
        let rows = sqlx::query(
            "SELECT id, hash FROM recovery_codes \
             WHERE user_id = ?1 AND used_at IS NULL ORDER BY id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| Ok((row.try_get("id")?, row.try_get("hash")?)))
            .collect()
    }

    /// How many recovery codes the account still has.
    pub async fn recovery_codes_left(&self, user_id: i64) -> Result<i64> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ?1 AND used_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get("n")?)
    }

    /// Burn one recovery code.
    pub async fn use_recovery_code(&self, id: i64, now: i64) -> Result<()> {
        sqlx::query("UPDATE recovery_codes SET used_at = ?2 WHERE id = ?1 AND used_at IS NULL")
            .bind(id)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Remember the last accepted TOTP step (replay protection).
    pub async fn set_totp_step(&self, user_id: i64, step: i64) -> Result<()> {
        sqlx::query("UPDATE users SET totp_last_step = ?2 WHERE id = ?1")
            .bind(user_id)
            .bind(step)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn mark_login(&self, user_id: i64, now: i64) -> Result<()> {
        sqlx::query("UPDATE users SET last_login_at = ?1, updated_at = ?1 WHERE id = ?2")
            .bind(now)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Persist a session; `id` is the SHA-256 of the cookie value, never the
    /// cookie value itself.
    pub async fn create_session(
        &self,
        id: &str,
        user_id: i64,
        now: i64,
        expires_at: i64,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO sessions (id, user_id, created_at, expires_at, ip, user_agent) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(id)
        .bind(user_id)
        .bind(now)
        .bind(expires_at)
        .bind(ip)
        .bind(user_agent)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Resolve a live session to its user; expired sessions yield `None`.
    pub async fn session_user(&self, id: &str, now: i64) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT u.id, u.username, u.role, u.password_hash, u.totp_secret, \
             u.totp_confirmed_at, u.totp_last_step \
             FROM sessions s JOIN users u ON u.id = s.user_id \
             WHERE s.id = ?1 AND s.expires_at > ?2",
        )
        .bind(id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(row_to_user).transpose()
    }

    pub async fn delete_session(&self, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE id = ?1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn purge_expired_sessions(&self, now: i64) -> Result<u64> {
        let done = sqlx::query("DELETE FROM sessions WHERE expires_at <= ?1")
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }

    pub async fn setting(&self, key: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT value FROM settings WHERE key = ?1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;

        match row {
            Some(row) => Ok(Some(row.try_get::<String, _>("value")?)),
            None => Ok(None),
        }
    }

    pub async fn put_setting(&self, key: &str, value: &str, now: i64) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value, \
             updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(value)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn audit(
        &self,
        actor: &str,
        action: &str,
        target: Option<&str>,
        detail: Option<&str>,
        ip: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO audit_log (at, actor, action, target, detail, ip) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(unix_now())
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(detail)
        .bind(ip)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Cheap statistics for the dashboard.
    pub async fn audit_count(&self) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM audit_log")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get::<i64, _>("n")?)
    }

    /// Newest first; `limit`/`offset` page through the filtered log.
    pub async fn audit_page(
        &self,
        filter: &AuditFilter<'_>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditRow>> {
        let pattern = filter.query.map(like_contains);
        let rows = sqlx::query(concat!(
            "SELECT id, at, actor, action, target, detail, ip ",
            audit_from!(),
            " ORDER BY at DESC, id DESC LIMIT ?4 OFFSET ?5"
        ))
        .bind(filter.actor)
        .bind(filter.action)
        .bind(pattern.as_deref())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                Ok(AuditRow {
                    id: row.try_get("id")?,
                    at: row.try_get("at")?,
                    actor: row.try_get("actor")?,
                    action: row.try_get("action")?,
                    target: row.try_get("target")?,
                    detail: row.try_get("detail")?,
                    ip: row.try_get("ip")?,
                })
            })
            .collect()
    }

    /// Number of entries matching `filter`, for the pager.
    pub async fn audit_matches(&self, filter: &AuditFilter<'_>) -> Result<i64> {
        let pattern = filter.query.map(like_contains);
        let row = sqlx::query(concat!("SELECT COUNT(*) AS n ", audit_from!()))
            .bind(filter.actor)
            .bind(filter.action)
            .bind(pattern.as_deref())
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get::<i64, _>("n")?)
    }

    /// Newest first, at most `limit` rows: the whole filtered log for the CSV
    /// export, which has no pager of its own.
    pub async fn audit_export(
        &self,
        filter: &AuditFilter<'_>,
        limit: i64,
    ) -> Result<Vec<AuditRow>> {
        let pattern = filter.query.map(like_contains);
        let rows = sqlx::query(concat!(
            "SELECT id, at, actor, action, target, detail, ip ",
            audit_from!(),
            " ORDER BY at DESC, id DESC LIMIT ?4"
        ))
        .bind(filter.actor)
        .bind(filter.action)
        .bind(pattern.as_deref())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                Ok(AuditRow {
                    id: row.try_get("id")?,
                    at: row.try_get("at")?,
                    actor: row.try_get("actor")?,
                    action: row.try_get("action")?,
                    target: row.try_get("target")?,
                    detail: row.try_get("detail")?,
                    ip: row.try_get("ip")?,
                })
            })
            .collect()
    }

    /// Delete entries older than `before` and return how many rows went away.
    ///
    /// The only `DELETE` on `audit_log` in the code base, and the caller writes
    /// an `audit_prune` entry with the count right after: the log stays the
    /// record of what happened, including that part of it was removed. `before`
    /// is a Unix timestamp computed from the configured retention, never from a
    /// request.
    pub async fn audit_prune(&self, before: i64) -> Result<u64> {
        let result = sqlx::query("DELETE FROM audit_log WHERE at < ?1")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    /// Distinct action codes, i.e. the options of the filter form.
    pub async fn audit_actions(&self) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT DISTINCT action FROM audit_log ORDER BY action")
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok(row.try_get::<String, _>("action")?))
            .collect()
    }

    /// Distinct actors, i.e. the options of the filter form.
    pub async fn audit_actors(&self) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT DISTINCT actor FROM audit_log ORDER BY actor")
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok(row.try_get::<String, _>("actor")?))
            .collect()
    }

    /// Insert or update a site including its domains, atomically.
    ///
    /// Returns the row id. Only the `site_domains` rows of this site are
    /// replaced, so deploy and audit history stay intact.
    pub async fn save_site(&self, site: &NewSite<'_>, now: i64) -> Result<i64> {
        let mut tx = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO sites (slug, name, kind, upstream, preset, tls, php_version, \
                                status, docroot, last_error, vhost, proxy_routes, \
                                quota_bytes, database_engine, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15) \
             ON CONFLICT (slug) DO UPDATE SET name = excluded.name, kind = excluded.kind, \
                 upstream = excluded.upstream, preset = excluded.preset, tls = excluded.tls, \
                 php_version = excluded.php_version, status = excluded.status, \
                 docroot = excluded.docroot, last_error = excluded.last_error, \
                 vhost = excluded.vhost, proxy_routes = excluded.proxy_routes, \
                 quota_bytes = excluded.quota_bytes, \
                 database_engine = excluded.database_engine, \
                 updated_at = excluded.updated_at",
        )
        .bind(site.slug)
        .bind(site.name)
        .bind(site.kind)
        .bind(site.upstream)
        .bind(site.preset)
        .bind(site.tls)
        .bind(site.php)
        .bind(site.status)
        .bind(site.docroot)
        .bind(site.last_error)
        .bind(vhost_json(&site.vhost))
        .bind(routes_json(site.routes))
        .bind(site.quota_bytes)
        .bind(site.database_engine)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        let id: i64 = sqlx::query("SELECT id FROM sites WHERE slug = ?1")
            .bind(site.slug)
            .fetch_one(&mut *tx)
            .await?
            .try_get("id")?;

        sqlx::query("DELETE FROM site_domains WHERE site_id = ?1")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        for (index, domain) in site.domains.iter().enumerate() {
            sqlx::query(
                "INSERT INTO site_domains (site_id, domain, is_primary) VALUES (?1, ?2, ?3)",
            )
            .bind(id)
            .bind(domain)
            .bind(i64::from(index == 0))
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(id)
    }

    pub async fn list_sites(&self) -> Result<Vec<Site>> {
        let rows = sqlx::query(concat!(
            "SELECT ",
            site_columns!(),
            " FROM sites ORDER BY name COLLATE NOCASE, slug"
        ))
        .fetch_all(&self.pool)
        .await?;

        let mut sites: Vec<Site> = rows.iter().map(row_to_site).collect::<Result<_>>()?;

        let domains = sqlx::query(
            "SELECT site_id, domain FROM site_domains ORDER BY is_primary DESC, domain",
        )
        .fetch_all(&self.pool)
        .await?;

        for row in &domains {
            let site_id: i64 = row.try_get("site_id")?;
            let domain: String = row.try_get("domain")?;
            if let Some(site) = sites.iter_mut().find(|site| site.id == site_id) {
                site.domains.push(domain);
            }
        }

        Ok(sites)
    }

    pub async fn site_by_slug(&self, slug: &str) -> Result<Option<Site>> {
        let row = sqlx::query(concat!(
            "SELECT ",
            site_columns!(),
            " FROM sites WHERE slug = ?1"
        ))
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let mut site = row_to_site(&row)?;

        let domains = sqlx::query(
            "SELECT domain FROM site_domains WHERE site_id = ?1 ORDER BY is_primary DESC, domain",
        )
        .bind(site.id)
        .fetch_all(&self.pool)
        .await?;

        for row in &domains {
            site.domains.push(row.try_get("domain")?);
        }

        Ok(Some(site))
    }

    /// Domains that already belong to a *different* site.
    pub async fn domains_taken(
        &self,
        domains: &[String],
        site_id: Option<i64>,
    ) -> Result<Vec<String>> {
        let mut taken = Vec::new();
        for domain in domains {
            let row = sqlx::query("SELECT site_id FROM site_domains WHERE domain = ?1")
                .bind(domain)
                .fetch_optional(&self.pool)
                .await?;
            if let Some(row) = row {
                let owner: i64 = row.try_get("site_id")?;
                if Some(owner) != site_id {
                    taken.push(domain.clone());
                }
            }
        }
        Ok(taken)
    }

    pub async fn set_site_status(
        &self,
        slug: &str,
        status: &str,
        last_error: Option<&str>,
        now: i64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE sites SET status = ?2, last_error = ?3, updated_at = ?4 WHERE slug = ?1",
        )
        .bind(slug)
        .bind(status)
        .bind(last_error)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ------------------------------------------------------- site history --

    /// Wie viele Zustände je Site aufbewahrt werden.
    ///
    /// Fünfzig deckt „ich habe vorhin etwas verstellt“ ab und bleibt klein: ein
    /// Snapshot ist eine Zeile mit einer Handvoll Textspalten, keine Kopie der
    /// Dateien. Ältere fallen beim nächsten Schreiben weg — der Verlauf ist ein
    /// Notizzettel, kein Archiv (dafür gibt es das Backup).
    pub const SITE_HISTORY_KEEP: i64 = 50;

    /// Den Zustand **vor** einer Änderung festhalten.
    ///
    /// Der Aufrufer ruft das auf, bevor er `sites` schreibt. Ein Snapshot nach
    /// der Änderung wäre nur eine Kopie des Gegenwartszustands und könnte nichts
    /// zurückrollen. `reason` ist ein kurzer Token (`site_update`,
    /// `project_save`, …), `username` der Auslöser.
    ///
    /// Nicht enthalten sind `status`, `last_error`, `docroot` und die
    /// Git-Zugangsdaten: das eine ist Laufzeitzustand, das andere gehört nicht
    /// zur Konfiguration, die ein Mensch im Formular ändert.
    pub async fn snapshot_site(
        &self,
        site: &Site,
        reason: &str,
        username: &str,
        now: i64,
    ) -> Result<()> {
        let domains = serde_json::to_string(&site.domains).unwrap_or_else(|_| "[]".to_string());
        let mut tx = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO site_history (site_id, slug, name, kind, upstream, preset, tls, \
                                      php_version, vhost, project, proxy_routes, quota_bytes, \
                                      database_engine, domains, reason, username, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        )
        .bind(site.id)
        .bind(&site.slug)
        .bind(&site.name)
        .bind(&site.kind)
        .bind(&site.upstream)
        .bind(&site.preset)
        .bind(&site.tls)
        .bind(&site.php)
        .bind(vhost_json(&site.vhost))
        .bind(project_json(site.project.as_ref()))
        .bind(routes_json(&site.routes))
        .bind(site.quota_bytes.and_then(|bytes| i64::try_from(bytes).ok()))
        .bind(&site.database_engine)
        .bind(domains)
        .bind(reason)
        .bind(username)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // The trim runs in the same transaction: two writers cannot leave the
        // site one row above the cap.
        sqlx::query(
            "DELETE FROM site_history WHERE site_id = ?1 AND id NOT IN \
             (SELECT id FROM site_history WHERE site_id = ?1 ORDER BY id DESC LIMIT ?2)",
        )
        .bind(site.id)
        .bind(Self::SITE_HISTORY_KEEP)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// The stored states of one site, newest first.
    pub async fn site_history(&self, site_id: i64, limit: i64) -> Result<Vec<SiteHistoryEntry>> {
        let rows = sqlx::query(
            "SELECT id, site_id, slug, name, kind, upstream, preset, tls, php_version, \
                    vhost, project, proxy_routes, quota_bytes, database_engine, domains, \
                    reason, username, created_at \
             FROM site_history WHERE site_id = ?1 ORDER BY id DESC LIMIT ?2",
        )
        .bind(site_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(row_to_history).collect()
    }

    /// One stored state, addressed by its own id *and* the site it belongs to.
    ///
    /// Both in the `WHERE`, so a crafted id cannot read the history of another
    /// site.
    pub async fn site_history_entry(
        &self,
        site_id: i64,
        id: i64,
    ) -> Result<Option<SiteHistoryEntry>> {
        let row = sqlx::query(
            "SELECT id, site_id, slug, name, kind, upstream, preset, tls, php_version, \
                    vhost, project, proxy_routes, quota_bytes, database_engine, domains, \
                    reason, username, created_at \
             FROM site_history WHERE site_id = ?1 AND id = ?2",
        )
        .bind(site_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(row_to_history).transpose()
    }

    /// Store or clear the Git source of a site.
    ///
    /// `url`/`branch` are always written together: `None` disables Git deploys
    /// again but keeps the webhook token, so re-enabling does not change the
    /// URL the forge already posts to.
    pub async fn set_git_config(
        &self,
        slug: &str,
        url: Option<&str>,
        branch: Option<&str>,
        now: i64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE sites SET git_url = ?2, git_branch = ?3, updated_at = ?4 WHERE slug = ?1",
        )
        .bind(slug)
        .bind(url)
        .bind(branch)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Store or clear the project of a site.
    ///
    /// Writing a project also turns the site into a reverse proxy towards the
    /// project's port — the two belong together, and doing them in one statement
    /// keeps the row from describing a proxy to a port nobody listens on.
    /// Clearing (`project = None`) leaves `kind` and `upstream` alone: taking a
    /// project away is not the same as un-proxying the site, which stays an
    /// explicit edit in the site form.
    pub async fn set_site_project(
        &self,
        slug: &str,
        project: Option<&panel_core::AppProject>,
        now: i64,
    ) -> Result<()> {
        let json = project_json(project);
        let upstream = project.map(|project| project.upstream());
        sqlx::query(
            "UPDATE sites SET project = ?2, \
                 kind = CASE WHEN ?2 IS NULL THEN kind ELSE 'reverse_proxy' END, \
                 upstream = CASE WHEN ?2 IS NULL THEN upstream ELSE ?3 END, \
                 updated_at = ?4 \
             WHERE slug = ?1",
        )
        .bind(slug)
        .bind(json)
        .bind(upstream)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Set, change or clear the access token of a private repository.
    ///
    /// Token and user name are always written together: clearing the token
    /// clears the user as well, so no half-configured credential stays behind.
    /// `None` for the token leaves Git deploys without credentials.
    pub async fn set_git_token(
        &self,
        slug: &str,
        user: Option<&str>,
        token: Option<&str>,
        now: i64,
    ) -> Result<()> {
        // The user name belongs to the token: without one there is nothing to
        // send, and an empty string means "the daemon default".
        let user = token.and(user).filter(|user| !user.is_empty());
        sqlx::query(
            "UPDATE sites SET git_token = ?2, git_token_user = ?3, updated_at = ?4 \
             WHERE slug = ?1",
        )
        .bind(slug)
        .bind(token)
        .bind(user)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Set or clear the webhook token of a site.
    pub async fn set_hook_token(&self, slug: &str, token: Option<&str>, now: i64) -> Result<()> {
        sqlx::query("UPDATE sites SET hook_token = ?2, updated_at = ?3 WHERE slug = ?1")
            .bind(slug)
            .bind(token)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Set or clear the webhook secret of a site.
    ///
    /// Unlike the token this is not derived from anything: the operator pastes
    /// the same value into the forge, and an empty value turns the signature
    /// check off again.
    pub async fn set_hook_secret(&self, slug: &str, secret: Option<&str>, now: i64) -> Result<()> {
        sqlx::query("UPDATE sites SET hook_secret = ?2, updated_at = ?3 WHERE slug = ?1")
            .bind(slug)
            .bind(secret)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Record an activated release in the deploy history.
    ///
    /// The daemon owns the release directories; this row is what the UI shows.
    /// Re-recording the same release (a retried request) updates the timestamp
    /// instead of failing on the unique index.
    pub async fn record_deploy(
        &self,
        site_id: i64,
        release: &str,
        source: &str,
        size_bytes: Option<i64>,
        commit_sha: Option<&str>,
        now: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO deploys (site_id, release, source, size_bytes, commit_sha, created_at, \
                                  activated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) \
             ON CONFLICT (site_id, release) DO UPDATE SET source = excluded.source, \
                 size_bytes = excluded.size_bytes, commit_sha = excluded.commit_sha, \
                 activated_at = excluded.activated_at",
        )
        .bind(site_id)
        .bind(release)
        .bind(source)
        .bind(size_bytes)
        .bind(commit_sha)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Deploy history of one site, newest first.
    pub async fn deploys(&self, site_id: i64, limit: i64) -> Result<Vec<DeployRow>> {
        let rows = sqlx::query(
            "SELECT release, source, commit_sha, size_bytes, created_at, activated_at FROM deploys \
             WHERE site_id = ?1 ORDER BY created_at DESC, id DESC LIMIT ?2",
        )
        .bind(site_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(map_deploy_row).collect()
    }

    /// One history entry by release name, used by the delete confirmation page.
    ///
    /// Releases can exist without a row (deployed before the panel knew the
    /// site), so a missing row is not an error.
    pub async fn deploy_row(&self, site_id: i64, release: &str) -> Result<Option<DeployRow>> {
        let row = sqlx::query(
            "SELECT release, source, commit_sha, size_bytes, created_at, activated_at FROM deploys \
             WHERE site_id = ?1 AND release = ?2",
        )
        .bind(site_id)
        .bind(release)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(map_deploy_row).transpose()
    }

    /// Forget a release the daemon has already deleted.
    ///
    /// Returns `false` when the release was never part of the history, which is
    /// what a deploy from before the panel recorded history looks like.
    pub async fn delete_deploy(&self, site_id: i64, release: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM deploys WHERE site_id = ?1 AND release = ?2")
            .bind(site_id)
            .bind(release)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Mark an already known release as active again (rollback).
    ///
    /// Only `activated_at` changes: `source` and `size_bytes` describe the
    /// deploy that created the release and must survive. A release that was
    /// deployed before the history existed gets a `manual` row.
    pub async fn mark_activated(&self, site_id: i64, release: &str, now: i64) -> Result<()> {
        sqlx::query(
            "INSERT INTO deploys (site_id, release, source, size_bytes, created_at, activated_at) \
             VALUES (?1, ?2, 'manual', NULL, ?3, ?3) \
             ON CONFLICT (site_id, release) DO UPDATE SET activated_at = excluded.activated_at",
        )
        .bind(site_id)
        .bind(release)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Remove a site together with its domains and deploy history.
    ///
    /// Both child tables declare `ON DELETE CASCADE`, so the rows disappear with
    /// the site; the migration comment "keep history" never took effect.
    pub async fn delete_site(&self, slug: &str) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let site_id: Option<i64> = sqlx::query("SELECT id FROM sites WHERE slug = ?1")
            .bind(slug)
            .fetch_optional(&mut *tx)
            .await?
            .map(|row| row.try_get("id"))
            .transpose()?;

        let Some(site_id) = site_id else {
            return Ok(false);
        };

        sqlx::query("DELETE FROM site_domains WHERE site_id = ?1")
            .bind(site_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sites WHERE id = ?1")
            .bind(site_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn list_users(&self) -> Result<Vec<UserRow>> {
        let rows = sqlx::query(
            "SELECT id, username, role, created_at, last_login_at FROM users \
             ORDER BY username COLLATE NOCASE",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                Ok(UserRow {
                    id: row.try_get("id")?,
                    username: row.try_get("username")?,
                    role: row.try_get("role")?,
                    created_at: row.try_get("created_at")?,
                    last_login_at: row.try_get("last_login_at")?,
                })
            })
            .collect()
    }

    /// Admin accounts with their second-factor state, sorted by name.
    ///
    /// `panel.db` is the only place that knows the accounts, and `paneld` never
    /// opens it, so the hardening check receives this list instead of reading
    /// the database itself.
    pub async fn admin_accounts(&self) -> Result<Vec<AdminAccount>> {
        let rows = sqlx::query(
            "SELECT username, totp_confirmed_at FROM users WHERE role = 'admin' \
             ORDER BY username COLLATE NOCASE",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                let confirmed: Option<i64> = row.try_get("totp_confirmed_at")?;
                Ok(AdminAccount {
                    username: row.try_get("username")?,
                    two_factor: confirmed.is_some(),
                })
            })
            .collect()
    }

    /// Load one account by id; used by the second login step, whose cookie only
    /// carries the id.
    pub async fn user_by_id(&self, id: i64) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT id, username, role, password_hash, totp_secret, totp_confirmed_at, \
             totp_last_step FROM users WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(row_to_user).transpose()
    }

    /// Change a role; refuses (returns `false`) to demote the last admin.
    ///
    /// The guard lives in the statement, so two concurrent requests cannot
    /// demote both remaining admins.
    pub async fn set_user_role(&self, id: i64, role: &str, now: i64) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET role = ?2, updated_at = ?3 WHERE id = ?1 \
             AND (?2 = 'admin' OR EXISTS \
                  (SELECT 1 FROM users WHERE role = 'admin' AND id <> ?1))",
        )
        .bind(id)
        .bind(role)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    pub async fn set_password(&self, id: i64, password_hash: &str, now: i64) -> Result<()> {
        sqlx::query("UPDATE users SET password_hash = ?2, updated_at = ?3 WHERE id = ?1")
            .bind(id)
            .bind(password_hash)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Delete a user and (via foreign key) their sessions; refuses to delete
    /// the last admin. `false` means "not deleted", see [`Db::user_by_id`].
    pub async fn delete_user(&self, id: i64) -> Result<bool> {
        let done = sqlx::query(
            "DELETE FROM users WHERE id = ?1 \
             AND (role <> 'admin' OR EXISTS \
                  (SELECT 1 FROM users WHERE role = 'admin' AND id <> ?1))",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Live sessions of one user, newest first.
    pub async fn list_sessions(&self, user_id: i64, now: i64) -> Result<Vec<SessionRow>> {
        let rows = sqlx::query(
            "SELECT id, created_at, expires_at, ip, user_agent FROM sessions \
             WHERE user_id = ?1 AND expires_at > ?2 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .bind(now)
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                Ok(SessionRow {
                    id: row.try_get("id")?,
                    created_at: row.try_get("created_at")?,
                    expires_at: row.try_get("expires_at")?,
                    ip: row.try_get("ip")?,
                    user_agent: row.try_get("user_agent")?,
                })
            })
            .collect()
    }

    /// Revoke every session of `user_id` except `keep` (the current one).
    pub async fn delete_other_sessions(&self, user_id: i64, keep: &str) -> Result<u64> {
        let done = sqlx::query("DELETE FROM sessions WHERE user_id = ?1 AND id <> ?2")
            .bind(user_id)
            .bind(keep)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }

    /// All site databases with the site they belong to, by site name.
    pub async fn site_databases(&self) -> Result<Vec<SiteDatabase>> {
        let rows = sqlx::query(
            "SELECT d.id, d.site_id, s.slug AS site_slug, s.name AS site_name, d.name, \
             d.db_user, d.password, d.created_at \
             FROM site_databases d JOIN sites s ON s.id = d.site_id ORDER BY s.name",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(database_row).collect()
    }

    /// Insert or replace the row of one site (create and rotate share it).
    pub async fn save_site_database(
        &self,
        site_id: i64,
        name: &str,
        db_user: &str,
        password: &str,
        now: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO site_databases (site_id, name, db_user, password, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (site_id) DO UPDATE SET name = excluded.name, \
             db_user = excluded.db_user, password = excluded.password",
        )
        .bind(site_id)
        .bind(name)
        .bind(db_user)
        .bind(password)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_site_database(&self, site_id: i64) -> Result<()> {
        sqlx::query("DELETE FROM site_databases WHERE site_id = ?1")
            .bind(site_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // --------------------------------------------------- postgres databases --

    /// Every PostgreSQL database the panel created, oldest first.
    ///
    /// The `LEFT JOIN` brings the owning site along; a database without a site
    /// keeps its row and shows `None`.
    pub async fn pg_databases(&self) -> Result<Vec<PgDatabase>> {
        let rows = sqlx::query(
            "SELECT d.id, d.name, d.db_role, d.password, d.created_at, d.site_id, \
                    s.slug AS site_slug, s.name AS site_name \
             FROM pg_databases d LEFT JOIN sites s ON s.id = d.site_id \
             ORDER BY d.name",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(pg_database_row).collect()
    }

    /// One row by its full database name.
    pub async fn pg_database(&self, name: &str) -> Result<Option<PgDatabase>> {
        let rows = sqlx::query(
            "SELECT d.id, d.name, d.db_role, d.password, d.created_at, d.site_id, \
                    s.slug AS site_slug, s.name AS site_name \
             FROM pg_databases d LEFT JOIN sites s ON s.id = d.site_id \
             WHERE d.name = ?1",
        )
        .bind(name)
        .fetch_all(&self.pool)
        .await?;

        rows.first().map(pg_database_row).transpose()
    }

    /// Record a database the daemon just created (or repaired).
    ///
    /// `name` is the key: a second create for the same name ends in the same
    /// row with the new password, exactly like the MariaDB table keys on the
    /// site. `site_id` is the site the database was created for; `None` for a
    /// panel-owned database. A later create from the PostgreSQL page therefore
    /// does *not* clear the link: `COALESCE` keeps an owner that is already
    /// recorded, and only a site-bound create can set one.
    pub async fn save_pg_database(
        &self,
        name: &str,
        db_role: &str,
        password: &str,
        site_id: Option<i64>,
        now: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO pg_databases (name, db_role, password, site_id, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (name) DO UPDATE SET db_role = excluded.db_role, \
             password = excluded.password, \
             site_id = COALESCE(excluded.site_id, pg_databases.site_id)",
        )
        .bind(name)
        .bind(db_role)
        .bind(password)
        .bind(site_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Forget one database after it was dropped.
    pub async fn delete_pg_database(&self, name: &str) -> Result<()> {
        sqlx::query("DELETE FROM pg_databases WHERE name = ?1")
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Revoke one session, but only if it belongs to `user_id`.
    pub async fn delete_user_session(&self, user_id: i64, id: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM sessions WHERE id = ?1 AND user_id = ?2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    // ------------------------------------------------------------ api tokens --

    /// Store a new token. `hash` is the SHA-256 of the secret, never the secret.
    pub async fn create_api_token(
        &self,
        user_id: i64,
        name: &str,
        hash: &str,
        scopes: &[String],
        now: i64,
        expires_at: Option<i64>,
    ) -> Result<i64> {
        let row = sqlx::query(
            "INSERT INTO api_tokens (user_id, name, hash, scopes, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING id",
        )
        .bind(user_id)
        .bind(name)
        .bind(hash)
        .bind(scopes.join(","))
        .bind(now)
        .bind(expires_at)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get("id")?)
    }

    /// Every token, newest first; `Some(user_id)` narrows it to one account.
    pub async fn api_tokens(&self, user_id: Option<i64>) -> Result<Vec<ApiToken>> {
        let rows = sqlx::query(concat!(
            "SELECT ",
            api_token_columns!(),
            " FROM api_tokens t JOIN users u ON u.id = t.user_id ",
            "WHERE (?1 IS NULL OR t.user_id = ?1) ORDER BY t.created_at DESC, t.id DESC"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(api_token_row).collect()
    }

    /// Resolve a presented secret against a *live* token: unknown, expired and
    /// deleted tokens all answer `None`, so the caller cannot tell them apart.
    pub async fn api_token_by_hash(&self, hash: &str, now: i64) -> Result<Option<ApiToken>> {
        let row = sqlx::query(concat!(
            "SELECT ",
            api_token_columns!(),
            " FROM api_tokens t JOIN users u ON u.id = t.user_id ",
            "WHERE t.hash = ?1 AND (t.expires_at IS NULL OR t.expires_at > ?2)"
        ))
        .bind(hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(api_token_row).transpose()
    }

    /// Record that a token was used; best effort, the caller ignores errors.
    pub async fn touch_api_token(&self, id: i64, now: i64) -> Result<()> {
        sqlx::query("UPDATE api_tokens SET last_used_at = ?1 WHERE id = ?2")
            .bind(now)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Delete one token. `owner` restricts it to that account; `None` is the
    /// admin case and may delete any row.
    pub async fn delete_api_token(&self, id: i64, owner: Option<i64>) -> Result<bool> {
        let done =
            sqlx::query("DELETE FROM api_tokens WHERE id = ?1 AND (?2 IS NULL OR user_id = ?2)")
                .bind(id)
                .bind(owner)
                .execute(&self.pool)
                .await?;
        Ok(done.rows_affected() > 0)
    }
}

fn row_to_site(row: &SqliteRow) -> Result<Site> {
    Ok(Site {
        id: row.try_get("id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        kind: row.try_get("kind")?,
        upstream: row.try_get("upstream")?,
        preset: row.try_get("preset")?,
        tls: row.try_get("tls")?,
        status: row.try_get("status")?,
        docroot: row.try_get("docroot")?,
        last_error: row.try_get("last_error")?,
        domains: Vec::new(),
        git_url: row.try_get("git_url")?,
        git_branch: row.try_get("git_branch")?,
        hook_token: row.try_get("hook_token")?,
        hook_secret: row.try_get("hook_secret")?,
        git_token: row.try_get("git_token")?,
        git_token_user: row.try_get("git_token_user")?,
        php: row.try_get("php_version")?,
        vhost: vhost_of(row.try_get::<Option<String>, _>("vhost")?.as_deref()),
        routes: routes_of(row.try_get::<Option<String>, _>("proxy_routes")?.as_deref()),
        project: project_of(row.try_get::<Option<String>, _>("project")?.as_deref()),
        // SQLite has no unsigned type; a negative value can only come from a
        // hand-edited database and reads as "unlimited", never as a huge
        // allowance.
        quota_bytes: row
            .try_get::<Option<i64>, _>("quota_bytes")?
            .and_then(|bytes| u64::try_from(bytes).ok()),
        database_engine: row.try_get("database_engine")?,
    })
}

fn row_to_history(row: &SqliteRow) -> Result<SiteHistoryEntry> {
    // A truncated domain list means "no domains"; the alternative would be a
    // history page that fails for one broken snapshot and hides the rest.
    let domains: Vec<String> = row
        .try_get::<Option<String>, _>("domains")?
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default();

    Ok(SiteHistoryEntry {
        id: row.try_get("id")?,
        site_id: row.try_get("site_id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        kind: row.try_get("kind")?,
        upstream: row.try_get("upstream")?,
        preset: row.try_get("preset")?,
        tls: row.try_get("tls")?,
        php: row.try_get("php_version")?,
        vhost: vhost_of(row.try_get::<Option<String>, _>("vhost")?.as_deref()),
        project: project_of(row.try_get::<Option<String>, _>("project")?.as_deref()),
        routes: routes_of(row.try_get::<Option<String>, _>("proxy_routes")?.as_deref()),
        quota_bytes: row
            .try_get::<Option<i64>, _>("quota_bytes")?
            .and_then(|bytes| u64::try_from(bytes).ok()),
        database_engine: row.try_get("database_engine")?,
        domains,
        reason: row.try_get("reason")?,
        username: row.try_get("username")?,
        created_at: row.try_get("created_at")?,
    })
}

fn row_to_user(row: &SqliteRow) -> Result<User> {
    Ok(User {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        role: row.try_get("role")?,
        password_hash: row.try_get("password_hash")?,
        totp_secret: row.try_get("totp_secret")?,
        totp_confirmed_at: row.try_get("totp_confirmed_at")?,
        totp_last_step: row.try_get("totp_last_step")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn temp_db() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("panel.db")).await.unwrap();
        (dir, db)
    }

    async fn admins(db: &Db) -> usize {
        db.list_users()
            .await
            .unwrap()
            .into_iter()
            .filter(|user| user.role == "admin")
            .count()
    }

    /// Migration 0013 baut `sites` neu, weil SQLite eine CHECK-Bedingung nicht
    /// ändern kann. Der Test spielt den gefährlichen Teil durch: eine Datenbank
    /// auf Stand 0012 mit Zeilen in *allen* Kindtabellen, dann 0013. Ohne die
    /// `PRAGMA foreign_keys = OFF`-Klammer in der Migration würde der
    /// `DROP TABLE sites` über `ON DELETE CASCADE` alles darunter mitlöschen —
    /// ohne Fehlermeldung.
    #[tokio::test]
    async fn migration_0013_keeps_domains_deploys_and_databases() {
        let dir = tempfile::tempdir().unwrap();
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("panel.db"))
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();

        // Stand 0012: alles bis zur neuen Migration einzeln einspielen.
        for migration in MIGRATOR.iter() {
            if migration.version >= 13 {
                break;
            }
            sqlx::raw_sql(migration.sql.clone())
                .execute(&pool)
                .await
                .unwrap();
        }

        sqlx::raw_sql(
            "INSERT INTO sites (id, slug, name, kind, preset, tls, status, docroot, \
             created_at, updated_at, hook_token) \
             VALUES (7, 'demo', 'Demo', 'static', 'none', 'acme', 'active', \
             '/var/www/demo', 1, 2, 'hook'); \
             INSERT INTO site_domains (site_id, domain, is_primary) \
             VALUES (7, 'example.com', 1); \
             INSERT INTO deploys (site_id, release, source, created_at) \
             VALUES (7, 'r1', 'manual', 3); \
             INSERT INTO site_databases (site_id, name, db_user, password, created_at) \
             VALUES (7, 'site_demo', 's_demo', 'secret', 4);",
        )
        .execute(&pool)
        .await
        .unwrap();

        // Wie der Migrator: die Datei als Ganzes, ohne äußere Transaktion.
        sqlx::raw_sql(sqlx::AssertSqlSafe(
            include_str!("../../../migrations/0013_site_tls_imported.sql").to_string(),
        ))
        .execute(&pool)
        .await
        .unwrap();

        // Die Site hat den Umbau samt Id überlebt.
        let (slug, tls): (String, String) =
            sqlx::query_as("SELECT slug, tls FROM sites WHERE id = 7")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(slug, "demo");
        assert_eq!(tls, "acme");

        // Und die Kindtabellen zeigen weiter auf `sites`, nicht auf `sites_new`.
        for (table, count_sql) in [
            (
                "site_domains",
                "SELECT COUNT(*) FROM site_domains WHERE site_id = 7",
            ),
            ("deploys", "SELECT COUNT(*) FROM deploys WHERE site_id = 7"),
            (
                "site_databases",
                "SELECT COUNT(*) FROM site_databases WHERE site_id = 7",
            ),
        ] {
            let rows: i64 = sqlx::query_scalar(count_sql)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(rows, 1, "{table} hat den Umbau nicht überlebt");

            let sql: String = sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name = ?1")
                .bind(table)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert!(
                sql.contains("REFERENCES sites ("),
                "{table} zeigt nach der Migration auf die falsche Tabelle: {sql}"
            );
        }

        let violations = sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(violations.is_empty(), "Fremdschlüssel sind kaputt");

        // Der neue Zustand ist erlaubt, Unsinn bleibt verboten.
        sqlx::query("UPDATE sites SET tls = 'imported' WHERE id = 7")
            .execute(&pool)
            .await
            .unwrap();
        let rejected = sqlx::query("UPDATE sites SET tls = 'bogus' WHERE id = 7")
            .execute(&pool)
            .await;
        assert!(rejected.is_err(), "die CHECK-Bedingung fehlt");

        // Das AUTOINCREMENT läuft hinter der übernommenen Id weiter und der
        // Teilindex aus 0002 ist wieder da.
        let next: i64 = sqlx::query_scalar(
            "INSERT INTO sites (slug, name, kind, preset, tls, status, docroot, \
             created_at, updated_at) \
             VALUES ('zwei', 'Zwei', 'static', 'none', 'plain', 'pending', '/var/www/zwei', 5, 5) \
             RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(next, 8);

        let duplicate = sqlx::query("UPDATE sites SET hook_token = 'hook' WHERE id = 8")
            .execute(&pool)
            .await;
        assert!(
            duplicate.is_err(),
            "idx_sites_hook_token wurde nicht neu angelegt"
        );
    }

    #[tokio::test]
    async fn migrations_create_an_empty_schema() {
        let (_dir, db) = temp_db().await;
        assert_eq!(db.user_count().await.unwrap(), 0);
        assert_eq!(db.audit_count().await.unwrap(), 0);
        assert!(db.setting("web.secret").await.unwrap().is_none());
        // 0012 legt `pg_databases` an; ohne die Tabelle scheitert die Abfrage.
        assert!(db.pg_databases().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn settings_roundtrip_and_overwrite() {
        let (_dir, db) = temp_db().await;
        db.put_setting("web.secret", "abc", 1).await.unwrap();
        assert_eq!(
            db.setting("web.secret").await.unwrap().as_deref(),
            Some("abc")
        );
        db.put_setting("web.secret", "def", 2).await.unwrap();
        assert_eq!(
            db.setting("web.secret").await.unwrap().as_deref(),
            Some("def")
        );
    }

    #[tokio::test]
    async fn creates_users_and_finds_them_by_name() {
        let (_dir, db) = temp_db().await;
        let user = db
            .create_user("admin", "$argon2id$hash", "admin", 100)
            .await
            .unwrap();

        assert_eq!(user.id, 1);
        assert_eq!(user.role, "admin");
        assert_eq!(db.user_count().await.unwrap(), 1);

        let found = db.find_user("admin").await.unwrap().unwrap();
        assert_eq!(found, user);
        assert!(db.find_user("nobody").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn duplicate_usernames_are_rejected() {
        let (_dir, db) = temp_db().await;
        db.create_user("admin", "hash", "admin", 1).await.unwrap();
        assert!(db.create_user("admin", "hash", "admin", 2).await.is_err());
    }

    #[tokio::test]
    async fn session_lifecycle_respects_expiry() {
        let (_dir, db) = temp_db().await;
        let user = db.create_user("admin", "hash", "admin", 1).await.unwrap();

        db.create_session("sid", user.id, 100, 1_000, Some("127.0.0.1"), Some("test"))
            .await
            .unwrap();
        assert!(db.session_user("sid", 100).await.unwrap().is_some());
        assert!(db.session_user("sid", 1_001).await.unwrap().is_none());
        assert!(db.session_user("other", 100).await.unwrap().is_none());

        db.delete_session("sid").await.unwrap();
        assert!(db.session_user("sid", 100).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn expired_sessions_can_be_purged() {
        let (_dir, db) = temp_db().await;
        let user = db.create_user("admin", "hash", "admin", 1).await.unwrap();
        db.create_session("old", user.id, 0, 10, None, None)
            .await
            .unwrap();
        db.create_session("new", user.id, 0, 10_000, None, None)
            .await
            .unwrap();

        assert_eq!(db.purge_expired_sessions(1_000).await.unwrap(), 1);
        assert!(db.session_user("new", 1_000).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn audit_log_accepts_entries() {
        let (_dir, db) = temp_db().await;
        db.audit("admin", "login", None, Some("ok"), Some("127.0.0.1"))
            .await
            .unwrap();
        assert_eq!(db.audit_count().await.unwrap(), 1);
    }

    /// Four entries written in one go (same timestamp), so ordering must fall
    /// back to the id and every filter can be checked independently.
    async fn audit_fixture(db: &Db) {
        db.audit("admin", "login", None, Some("ok"), Some("10.0.0.1"))
            .await
            .unwrap();
        db.audit("ops", "site_apply", Some("demo"), None, Some("10.0.0.2"))
            .await
            .unwrap();
        db.audit("ops", "site_deploy", Some("shop"), Some("4 KiB"), None)
            .await
            .unwrap();
        db.audit("ops", "site_apply", Some("shop"), Some("100% sicher"), None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn audit_page_returns_newest_first() {
        let (_dir, db) = temp_db().await;
        audit_fixture(&db).await;

        let rows = db
            .audit_page(&AuditFilter::default(), AUDIT_PAGE_SIZE, 0)
            .await
            .unwrap();
        let actions: Vec<&str> = rows.iter().map(|row| row.action.as_str()).collect();
        assert_eq!(
            actions,
            vec!["site_apply", "site_deploy", "site_apply", "login"]
        );
        assert_eq!(rows[0].actor, "ops");
        assert_eq!(rows[0].target.as_deref(), Some("shop"));
        assert_eq!(rows[0].ip, None);
        assert_eq!(rows[3].ip.as_deref(), Some("10.0.0.1"));
    }

    #[tokio::test]
    async fn audit_page_filters_by_actor_and_action() {
        let (_dir, db) = temp_db().await;
        audit_fixture(&db).await;

        let ops = AuditFilter {
            actor: Some("ops"),
            ..AuditFilter::default()
        };
        assert_eq!(db.audit_matches(&ops).await.unwrap(), 3);
        let rows = db.audit_page(&ops, AUDIT_PAGE_SIZE, 0).await.unwrap();
        assert!(rows.iter().all(|row| row.actor == "ops"));

        let applies = AuditFilter {
            actor: Some("ops"),
            action: Some("site_apply"),
            ..AuditFilter::default()
        };
        assert_eq!(db.audit_matches(&applies).await.unwrap(), 2);
        assert_eq!(
            db.audit_actions().await.unwrap(),
            vec!["login", "site_apply", "site_deploy"]
        );
        assert_eq!(db.audit_actors().await.unwrap(), vec!["admin", "ops"]);

        let nothing = AuditFilter {
            action: Some("site_remove"),
            ..AuditFilter::default()
        };
        assert_eq!(db.audit_matches(&nothing).await.unwrap(), 0);
        assert!(db
            .audit_page(&nothing, AUDIT_PAGE_SIZE, 0)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn audit_page_searches_target_and_detail() {
        let (_dir, db) = temp_db().await;
        audit_fixture(&db).await;

        let by_target = AuditFilter {
            query: Some("SHO"),
            ..AuditFilter::default()
        };
        assert_eq!(db.audit_matches(&by_target).await.unwrap(), 2);

        let by_detail = AuditFilter {
            query: Some("4 kib"),
            ..AuditFilter::default()
        };
        let rows = db.audit_page(&by_detail, AUDIT_PAGE_SIZE, 0).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].action, "site_deploy");

        // `%` and `_` are literals, not wildcards.
        let literal = AuditFilter {
            query: Some("100%"),
            ..AuditFilter::default()
        };
        assert_eq!(db.audit_matches(&literal).await.unwrap(), 1);
        let wildcard_only = AuditFilter {
            query: Some("%"),
            ..AuditFilter::default()
        };
        assert_eq!(db.audit_matches(&wildcard_only).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn audit_page_pages_through_the_log() {
        let (_dir, db) = temp_db().await;
        audit_fixture(&db).await;

        let all = AuditFilter::default();
        let first = db.audit_page(&all, 2, 0).await.unwrap();
        let second = db.audit_page(&all, 2, 2).await.unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(second.len(), 2);
        assert_eq!(first[0].id, 4);
        assert_eq!(second[1].id, 1);
        assert!(db.audit_page(&all, 2, 4).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn audit_export_respects_filter_limit_and_order() {
        let (_dir, db) = temp_db().await;
        audit_fixture(&db).await;

        // Same filter as the page: `actor = ops` yields three entries, newest
        // first, regardless of paging.
        let ops = AuditFilter {
            actor: Some("ops"),
            ..AuditFilter::default()
        };
        let rows = db.audit_export(&ops, AUDIT_EXPORT_MAX).await.unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].id, 4);
        assert_eq!(rows[2].id, 2);

        // The limit is the export's only bound; it never adds an offset.
        let two = db.audit_export(&AuditFilter::default(), 2).await.unwrap();
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].id, 4);

        // The substring filter works here too, and `%` stays a literal.
        let safe = AuditFilter {
            query: Some("100%"),
            ..AuditFilter::default()
        };
        assert_eq!(
            db.audit_export(&safe, AUDIT_EXPORT_MAX)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn audit_prune_deletes_only_entries_older_than_the_cutoff() {
        let (_dir, db) = temp_db().await;
        audit_fixture(&db).await;
        assert_eq!(db.audit_count().await.unwrap(), 4);

        // The cutoff is exclusive: one second before "now" keeps every row.
        let now = unix_now();
        assert_eq!(db.audit_prune(now - 1).await.unwrap(), 0);
        assert_eq!(db.audit_count().await.unwrap(), 4);

        // One second after "now" removes all four, and nothing else.
        assert_eq!(db.audit_prune(now + 1).await.unwrap(), 4);
        assert_eq!(db.audit_count().await.unwrap(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn database_file_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.db");
        let _db = Db::open(&path).await.unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    fn demo_domains() -> Vec<String> {
        vec!["example.com".to_string(), "www.example.com".to_string()]
    }

    fn demo_site<'a>(domains: &'a [String]) -> NewSite<'a> {
        NewSite {
            slug: "demo",
            name: "Demo",
            kind: "static",
            upstream: None,
            preset: "none",
            tls: "plain",
            database_engine: "mariadb",
            php: None,
            status: "active",
            docroot: "/srv/demo/current",
            last_error: None,
            domains,
            vhost: Default::default(),
            routes: &[],
            quota_bytes: None,
        }
    }

    #[tokio::test]
    async fn the_path_rules_round_trip_through_their_column() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        let mut record = demo_site(&domains);

        // Without rules the column stays NULL.
        db.save_site(&record, 10).await.unwrap();
        let stored = db.site_by_slug("demo").await.unwrap().unwrap();
        assert!(stored.routes.is_empty());

        let routes = vec![panel_core::ProxyRoute::parse("/api/", "127.0.0.1:9000").unwrap()];
        record.routes = &routes;
        db.save_site(&record, 20).await.unwrap();
        let stored = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(stored.routes, routes);

        // Clearing the list removes them again.
        record.routes = &[];
        db.save_site(&record, 30).await.unwrap();
        let stored = db.site_by_slug("demo").await.unwrap().unwrap();
        assert!(stored.routes.is_empty());
    }

    #[tokio::test]
    async fn a_broken_routes_column_means_no_rules() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();

        sqlx::query("UPDATE sites SET proxy_routes = '{kaputt' WHERE slug = 'demo'")
            .execute(&db.pool)
            .await
            .unwrap();

        // The site stays editable instead of failing the page.
        let stored = db.site_by_slug("demo").await.unwrap().unwrap();
        assert!(stored.routes.is_empty());
    }

    #[tokio::test]
    async fn the_project_column_roundtrips_and_wires_the_proxy() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();

        // A site without a project has no row value and keeps its kind.
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert!(site.project.is_none());
        assert_eq!(site.kind, "static");

        let project = panel_core::AppProject::new(
            panel_core::Runtime::Python,
            "3.12",
            "python3 app.py",
            8000,
            vec![panel_core::EnvVar::new("DEBUG", "0")],
        );
        db.set_site_project("demo", Some(&project), 20)
            .await
            .unwrap();

        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.kind, "reverse_proxy");
        assert_eq!(site.upstream.as_deref(), Some("127.0.0.1:8000"));
        assert_eq!(site.project.as_ref(), Some(&project));

        // Clearing the project leaves the proxy alone: un-proxying stays an
        // explicit edit in the site form.
        db.set_site_project("demo", None, 30).await.unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert!(site.project.is_none());
        assert_eq!(site.kind, "reverse_proxy");
        assert_eq!(site.upstream.as_deref(), Some("127.0.0.1:8000"));
    }

    #[tokio::test]
    async fn a_broken_project_column_does_not_break_the_site() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();
        // What an interrupted write or an older version could leave behind.
        sqlx::query("UPDATE sites SET project = '{not json' WHERE slug = 'demo'")
            .execute(&db.pool)
            .await
            .unwrap();

        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert!(
            site.project.is_none(),
            "a bad value reads as \"no project\""
        );
    }

    #[tokio::test]
    async fn saves_and_lists_sites_with_domains() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();

        let sites = db.list_sites().await.unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].slug, "demo");
        assert_eq!(sites[0].status, "active");
        assert_eq!(sites[0].domains, domains);

        let found = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(found, sites[0]);
        assert!(db.site_by_slug("gibtsnicht").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn vhost_options_round_trip_through_the_column() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        let vhost = panel_core::VhostOptions {
            websocket: false,
            assets_cache: true,
            max_body_mb: Some(64),
            timeout_secs: Some(120),
            bandwidth_kbps: Some(2048),
            ..panel_core::VhostOptions::default()
        };
        let mut record = demo_site(&domains);
        record.vhost = vhost.clone();
        db.save_site(&record, 10).await.unwrap();

        let stored = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(stored.vhost, vhost);

        // An update replaces the value, it does not merge it.
        let plain = panel_core::VhostOptions::default();
        let mut record = demo_site(&domains);
        record.vhost = plain.clone();
        db.save_site(&record, 20).await.unwrap();
        assert_eq!(db.site_by_slug("demo").await.unwrap().unwrap().vhost, plain);
    }

    #[tokio::test]
    async fn a_broken_vhost_json_falls_back_to_the_defaults() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();
        // Simulates a hand-edited or truncated value.
        sqlx::query("UPDATE sites SET vhost = '{kaputt' WHERE slug = 'demo'")
            .execute(&db.pool)
            .await
            .unwrap();

        let stored = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(stored.vhost, panel_core::VhostOptions::default());
    }

    #[tokio::test]
    async fn upsert_replaces_domains_and_keeps_the_id() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        let id = db.save_site(&demo_site(&domains), 10).await.unwrap();

        let renamed = vec!["shop.example.com".to_string()];
        let mut site = demo_site(&renamed);
        site.status = "error";
        site.last_error = Some("nginx -t failed");
        let again = db.save_site(&site, 20).await.unwrap();

        assert_eq!(id, again);
        let sites = db.list_sites().await.unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].domains, renamed);
        assert_eq!(sites[0].status, "error");
        assert_eq!(sites[0].last_error.as_deref(), Some("nginx -t failed"));
    }

    #[tokio::test]
    async fn domains_taken_respects_the_owner() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        let id = db.save_site(&demo_site(&domains), 10).await.unwrap();

        let taken = db.domains_taken(&domains, None).await.unwrap();
        assert_eq!(taken, domains);

        assert!(db
            .domains_taken(&domains, Some(id))
            .await
            .unwrap()
            .is_empty());

        let free = vec!["frei.example.com".to_string()];
        assert!(db.domains_taken(&free, None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn delete_site_removes_site_and_domains() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();

        assert!(db.delete_site("demo").await.unwrap());
        assert!(!db.delete_site("demo").await.unwrap());
        assert!(db.list_sites().await.unwrap().is_empty());
        assert!(db.domains_taken(&domains, None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_domain_cannot_belong_to_two_sites() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();

        let clash = vec!["example.com".to_string()];
        let mut other = demo_site(&clash);
        other.slug = "other";
        other.name = "Other";

        // The unique index on site_domains.domain makes this fail loudly
        // instead of silently re-assigning the domain.
        assert!(db.save_site(&other, 20).await.is_err());
        assert_eq!(db.list_sites().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn users_are_listed_with_dates_and_role_changes() {
        let (_dir, db) = temp_db().await;
        db.create_user("admin", "hash", "admin", 100).await.unwrap();
        let ops = db
            .create_user("ops", "hash", "operator", 200)
            .await
            .unwrap();
        db.mark_login(ops.id, 300).await.unwrap();

        let users = db.list_users().await.unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].username, "admin");
        assert_eq!(users[0].created_at, 100);
        assert_eq!(users[0].last_login_at, None);
        assert_eq!(users[1].username, "ops");
        assert_eq!(users[1].last_login_at, Some(300));

        assert!(db.set_user_role(ops.id, "viewer", 400).await.unwrap());
        assert_eq!(db.user_by_id(ops.id).await.unwrap().unwrap().role, "viewer");
        assert_eq!(admins(&db).await, 1);

        assert!(db.delete_user(ops.id).await.unwrap());
        assert!(db.user_by_id(ops.id).await.unwrap().is_none());
        assert!(!db.delete_user(ops.id).await.unwrap());
    }

    #[tokio::test]
    async fn the_last_admin_survives_demotion_and_deletion() {
        let (_dir, db) = temp_db().await;
        let first = db.create_user("chef", "hash", "admin", 1).await.unwrap();
        let second = db.create_user("zweiter", "hash", "admin", 1).await.unwrap();

        // Two admins: demoting one is fine.
        assert!(db.set_user_role(second.id, "operator", 2).await.unwrap());
        assert_eq!(admins(&db).await, 1);

        // `first` is now the last admin and must stay one.
        assert!(!db.set_user_role(first.id, "viewer", 3).await.unwrap());
        assert_eq!(
            db.user_by_id(first.id).await.unwrap().unwrap().role,
            "admin"
        );
        assert!(!db.delete_user(first.id).await.unwrap());
        assert!(db.user_by_id(first.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn sessions_are_listed_and_revoked_one_by_one() {
        let (_dir, db) = temp_db().await;
        let user = db.create_user("admin", "hash", "admin", 1).await.unwrap();
        let other = db.create_user("ops", "hash", "operator", 1).await.unwrap();

        db.create_session("s1", user.id, 10, 1_000, Some("127.0.0.1"), Some("Browser"))
            .await
            .unwrap();
        db.create_session("s2", user.id, 20, 1_000, None, None)
            .await
            .unwrap();
        db.create_session("s3", other.id, 20, 1_000, None, None)
            .await
            .unwrap();
        db.create_session("expired", user.id, 5, 10, None, None)
            .await
            .unwrap();

        let sessions = db.list_sessions(user.id, 100).await.unwrap();
        let ids: Vec<&str> = sessions.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ids, vec!["s2", "s1"]);
        assert_eq!(sessions[1].ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(sessions[1].user_agent.as_deref(), Some("Browser"));

        // Foreign sessions stay out of reach.
        assert!(!db.delete_user_session(user.id, "s3").await.unwrap());
        assert!(db.session_user("s3", 100).await.unwrap().is_some());

        assert!(db.delete_user_session(user.id, "s1").await.unwrap());
        assert!(db.session_user("s1", 100).await.unwrap().is_none());

        // Everything but the kept session goes, expired rows included.
        assert_eq!(db.delete_other_sessions(user.id, "s2").await.unwrap(), 1);
        assert!(db.session_user("s2", 100).await.unwrap().is_some());
        assert!(db.session_user("s3", 100).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn deploy_history_rows_can_be_read_and_deleted() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        let site_id = db.save_site(&demo_site(&domains), 10).await.unwrap();

        db.record_deploy(site_id, "0000000001-000000000", "zip", Some(64), None, 100)
            .await
            .unwrap();
        db.record_deploy(site_id, "0000000002-000000000", "zip", Some(32), None, 200)
            .await
            .unwrap();
        // A rollback only moves `activated_at`.
        db.mark_activated(site_id, "0000000001-000000000", 300)
            .await
            .unwrap();

        let row = db
            .deploy_row(site_id, "0000000001-000000000")
            .await
            .unwrap()
            .expect("the release is in the history");
        assert_eq!(row.source, "zip");
        assert_eq!(row.size_bytes, Some(64));
        assert_eq!(row.created_at, 100);
        assert_eq!(row.activated_at, Some(300));
        assert!(db
            .deploy_row(site_id, "gibt-es-nicht")
            .await
            .unwrap()
            .is_none());

        assert!(db
            .delete_deploy(site_id, "0000000001-000000000")
            .await
            .unwrap());
        assert!(!db
            .delete_deploy(site_id, "0000000001-000000000")
            .await
            .unwrap());
        let left = db.deploys(site_id, 5).await.unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].release, "0000000002-000000000");
    }

    #[tokio::test]
    async fn git_source_and_webhook_token_survive_a_site_save() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();

        // A fresh site has no Git source and no webhook.
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.git_url, None);
        assert_eq!(site.git_branch, None);
        assert_eq!(site.hook_token, None);

        db.set_git_config(
            "demo",
            Some("https://example.com/repo.git"),
            Some("main"),
            20,
        )
        .await
        .unwrap();
        db.set_hook_token("demo", Some("t0ken"), 21).await.unwrap();

        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(
            site.git_url.as_deref(),
            Some("https://example.com/repo.git")
        );
        assert_eq!(site.git_branch.as_deref(), Some("main"));
        assert_eq!(site.hook_token.as_deref(), Some("t0ken"));
        assert_eq!(db.list_sites().await.unwrap()[0], site);

        // Re-saving the site (a rename, a status change) must not drop the Git
        // configuration: the upsert never names those columns.
        let mut again = demo_site(&domains);
        again.name = "Umbenannt";
        db.save_site(&again, 30).await.unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.name, "Umbenannt");
        assert_eq!(
            site.git_url.as_deref(),
            Some("https://example.com/repo.git")
        );
        assert_eq!(site.hook_token.as_deref(), Some("t0ken"));

        // Clearing the repository keeps the token, so the forge URL stays valid.
        db.set_git_config("demo", None, None, 40).await.unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.git_url, None);
        assert_eq!(site.git_branch, None);
        assert_eq!(site.hook_token.as_deref(), Some("t0ken"));

        // Two rows can never share a token.
        let other_domains = vec!["other.example.com".to_string()];
        let mut other = demo_site(&other_domains);
        other.slug = "other";
        other.name = "Other";
        db.save_site(&other, 50).await.unwrap();
        assert!(db.set_hook_token("other", Some("t0ken"), 60).await.is_err());
        assert!(
            db.set_hook_token("other", Some("anderer"), 61)
                .await
                .is_ok(),
            "a unique token is accepted"
        );
    }

    #[tokio::test]
    async fn a_git_token_is_stored_with_its_user_and_can_be_cleared() {
        let (_dir, db) = temp_db().await;
        db.save_site(&demo_site(&demo_domains()), 10).await.unwrap();

        // A fresh site has no credential.
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.git_token, None);
        assert_eq!(site.git_token_user, None);

        db.set_git_token("demo", Some("oauth2"), Some("ghp_s3cret"), 20)
            .await
            .unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.git_token.as_deref(), Some("ghp_s3cret"));
        assert_eq!(site.git_token_user.as_deref(), Some("oauth2"));
        assert_eq!(db.list_sites().await.unwrap()[0], site);

        // An empty user means "the daemon default", not an empty string.
        db.set_git_token("demo", Some(""), Some("ghp_other"), 30)
            .await
            .unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.git_token_user, None);

        // Re-saving the site must not drop the credential (the upsert never
        // names the column), the same rule as for the webhook token.
        let domains = demo_domains();
        let mut again = demo_site(&domains);
        again.name = "Umbenannt";
        db.save_site(&again, 40).await.unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.git_token.as_deref(), Some("ghp_other"));

        // Clearing the token clears the user with it: a name without a token
        // would be shown as "stored" on a page that has nothing to send.
        db.set_git_token("demo", None, None, 50).await.unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.git_token, None);
        assert_eq!(site.git_token_user, None);
    }

    #[tokio::test]
    async fn deploy_rows_keep_the_git_commit() {
        let (_dir, db) = temp_db().await;
        let site_id = db.save_site(&demo_site(&demo_domains()), 10).await.unwrap();

        let commit = "0123456789abcdef0123456789abcdef01234567";
        db.record_deploy(
            site_id,
            "0000000001-000000000",
            "git",
            Some(512),
            Some(commit),
            100,
        )
        .await
        .unwrap();
        db.record_deploy(site_id, "0000000002-000000000", "zip", Some(64), None, 200)
            .await
            .unwrap();

        let history = db.deploys(site_id, 5).await.unwrap();
        assert_eq!(history[0].source, "zip");
        assert_eq!(history[0].commit_sha, None);
        assert_eq!(history[1].source, "git");
        assert_eq!(history[1].commit_sha.as_deref(), Some(commit));

        // The rollback keeps the commit: only `activated_at` moves.
        db.mark_activated(site_id, "0000000001-000000000", 300)
            .await
            .unwrap();
        let row = db
            .deploy_row(site_id, "0000000001-000000000")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.commit_sha.as_deref(), Some(commit));
        assert_eq!(row.activated_at, Some(300));
    }

    /// The change log is a note, not an archive: writing beyond the cap drops
    /// the oldest states instead of growing without bound.
    #[tokio::test]
    async fn the_change_log_keeps_the_newest_states() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();

        let extra = Db::SITE_HISTORY_KEEP + 5;
        for step in 0..extra {
            db.snapshot_site(&site, "site_update", "admin", 100 + step)
                .await
                .unwrap();
        }

        let entries = db
            .site_history(site.id, Db::SITE_HISTORY_KEEP + 10)
            .await
            .unwrap();
        assert_eq!(entries.len() as i64, Db::SITE_HISTORY_KEEP);
        // Newest first, so the oldest remaining row is the sixth one written.
        assert_eq!(entries[0].created_at, 100 + extra - 1);
        assert_eq!(
            entries.last().unwrap().created_at,
            100 + extra - Db::SITE_HISTORY_KEEP
        );
    }

    /// The snapshot carries what the form writes and nothing that belongs to
    /// the runtime; a restore can therefore rebuild the row from it.
    #[tokio::test]
    async fn a_snapshot_round_trips_into_a_site() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();
        let before = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(before.quota_bytes, None, "no allowance by default");

        db.snapshot_site(&before, "site_update", "admin", 20)
            .await
            .unwrap();
        let entry = db.site_history(before.id, 1).await.unwrap().remove(0);

        // The row moves on; the snapshot keeps the old state.
        let mut record = demo_site(&domains);
        record.name = "Neuer Name";
        record.tls = "acme";
        record.quota_bytes = Some(50 * 1024 * 1024 * 1024);
        db.save_site(&record, 30).await.unwrap();
        let after = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(after.name, "Neuer Name");
        assert_eq!(after.quota_bytes, Some(50 * 1024 * 1024 * 1024));

        let restored = entry.to_site(&after);
        assert_eq!(restored.name, "Demo");
        assert_eq!(restored.tls, "plain");
        assert_eq!(restored.domains, domains);
        // The allowance is part of the snapshot: reverting an edit that set it
        // has to remove it again (migration 0015).
        assert_eq!(restored.quota_bytes, None);
        // Runtime and deploy data stay those of the current row.
        assert_eq!(restored.id, after.id);
        assert_eq!(restored.docroot, after.docroot);
        assert_eq!(restored.status, after.status);
    }

    #[tokio::test]
    async fn a_negative_quota_in_the_row_reads_as_unlimited() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();

        // Only a hand-edited database can hold this; the page must not turn it
        // into a huge allowance.
        sqlx::query("UPDATE sites SET quota_bytes = -1 WHERE slug = 'demo'")
            .execute(&db.pool)
            .await
            .unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(site.quota_bytes, None);
    }

    /// Die Engine ist eine Spalte mit Vorgabe (0016), der Verlauf hält sie fest,
    /// und eine PostgreSQL-Datenbank merkt sich ihre Site.
    #[tokio::test]
    async fn the_database_engine_is_stored_snapshotted_and_linked_back() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();

        // A site from before the migration belongs to MariaDB.
        let before = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(before.database_engine, "mariadb");

        let mut record = demo_site(&domains);
        record.database_engine = "postgres";
        db.save_site(&record, 20).await.unwrap();
        let after = db.site_by_slug("demo").await.unwrap().unwrap();
        assert_eq!(after.database_engine, "postgres");

        // The snapshot holds the engine, so a revert to this state puts the
        // choice back instead of keeping whatever the form says today.
        db.snapshot_site(&after, "site_update", "admin", 30)
            .await
            .unwrap();
        let entry = db.site_history(after.id, 1).await.unwrap().remove(0);
        assert_eq!(entry.database_engine, "postgres");
        assert_eq!(entry.to_site(&after).database_engine, "postgres");

        // A database created for the site carries the link; the site is read
        // through the LEFT JOIN, so the page can name it.
        db.save_pg_database("site_demo", "s_demo", "geheim", Some(after.id), 40)
            .await
            .unwrap();
        let rows = db.pg_databases().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].site_id, Some(after.id));
        assert_eq!(rows[0].site_slug.as_deref(), Some("demo"));
        assert_eq!(rows[0].site_name.as_deref(), Some("Demo"));

        // A later create from the PostgreSQL page (no site) keeps the link and
        // only replaces the password.
        db.save_pg_database("site_demo", "s_demo", "neues", None, 50)
            .await
            .unwrap();
        let row = db.pg_database("site_demo").await.unwrap().unwrap();
        assert_eq!(row.password, "neues");
        assert_eq!(row.site_id, Some(after.id), "COALESCE keeps the owner");

        // A database without a site stays visible and panel-owned.
        db.save_pg_database("site_extra", "s_extra", "geheim", None, 60)
            .await
            .unwrap();
        let row = db.pg_database("site_extra").await.unwrap().unwrap();
        assert_eq!(row.site_id, None);
        assert!(row.site_slug.is_none());
    }

    /// A removed site takes its log with it: no rows that belong to nothing.
    #[tokio::test]
    async fn deleting_a_site_removes_its_change_log() {
        let (_dir, db) = temp_db().await;
        let domains = demo_domains();
        db.save_site(&demo_site(&domains), 10).await.unwrap();
        let site = db.site_by_slug("demo").await.unwrap().unwrap();
        db.snapshot_site(&site, "site_update", "admin", 20)
            .await
            .unwrap();

        assert!(db.delete_site("demo").await.unwrap());
        let left: i64 = sqlx::query("SELECT COUNT(*) AS n FROM site_history")
            .fetch_one(&db.pool)
            .await
            .unwrap()
            .try_get("n")
            .unwrap();
        assert_eq!(left, 0);
    }
}
