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

/// One table of a site database, with its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableStat {
    pub name: String,
    /// `TABLE_ROWS` from InnoDB is an estimate, which the page says.
    pub rows: i64,
    pub data_bytes: u64,
    pub index_bytes: u64,
}

impl TableStat {
    pub fn total_bytes(&self) -> u64 {
        self.data_bytes.saturating_add(self.index_bytes)
    }
}

/// One connection of the server (`information_schema.PROCESSLIST`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRow {
    pub id: u64,
    pub user: String,
    pub host: String,
    pub db: Option<String>,
    pub command: String,
    /// Seconds the connection has been in this state.
    pub time: u64,
    pub state: Option<String>,
    /// The statement the connection is running, if any.
    ///
    /// Shown on the kill confirmation page: the operator has to recognise the
    /// query before ending it. `mysql --batch` escapes tabs and line breaks, so
    /// one connection stays one line even for a multi-line statement.
    pub info: Option<String>,
}

/// `SELECT` for the tables of one database, ordered by name.
///
/// The schema name is quoted, not interpolated: it comes from [`SqlId`], which
/// already allows only `[a-z0-9_]`, but the query is the place where a mistake
/// would matter.
pub fn tables_sql(db: &SqlId) -> String {
    format!(
        "SELECT TABLE_NAME, TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH \
         FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{}' \
         ORDER BY TABLE_NAME;",
        quote(db.as_str())
    )
}

/// Every connection of the server, longest running first.
///
/// Deliberately *not* filtered by database: a site's queries can be blocked by
/// a lock held elsewhere, and that is exactly the row an operator needs to see.
pub const PROCESSLIST_SQL: &str = "SELECT ID, USER, HOST, DB, COMMAND, TIME, STATE, INFO \
     FROM information_schema.PROCESSLIST ORDER BY TIME DESC, ID;";

/// Parse `mysql --batch` output: one row per line, `\t` between columns, `NULL`
/// for a NULL value.
pub fn parse_tables(stdout: &str) -> Vec<TableStat> {
    stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let name = parts.next()?.trim().to_string();
            let rows = parts.next().and_then(parse_i64).unwrap_or(0);
            let data_bytes = parts.next().and_then(parse_u64).unwrap_or(0);
            let index_bytes = parts.next().and_then(parse_u64).unwrap_or(0);
            (!name.is_empty()).then_some(TableStat {
                name,
                rows,
                data_bytes,
                index_bytes,
            })
        })
        .collect()
}

pub fn parse_processes(stdout: &str) -> Vec<ProcessRow> {
    stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let id = parts.next().and_then(parse_u64)?;
            let user = parts.next().unwrap_or_default().to_string();
            let host = parts.next().unwrap_or_default().to_string();
            let db = parts.next().and_then(nullable);
            let command = parts.next().unwrap_or_default().to_string();
            let time = parts.next().and_then(parse_u64).unwrap_or(0);
            let state = parts.next().and_then(nullable);
            let info = parts.next().and_then(nullable);
            Some(ProcessRow {
                id,
                user,
                host,
                db,
                command,
                time,
                state,
                info,
            })
        })
        .collect()
}

/// `NULL` (as printed by `--batch`) becomes `None`; an empty field stays `None`
/// too, because the client prints an empty string for a NULL it cannot spell.
fn nullable(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("NULL") {
        None
    } else {
        Some(raw.to_string())
    }
}

fn parse_i64(raw: &str) -> Option<i64> {
    nullable(raw)?.parse().ok()
}

fn parse_u64(raw: &str) -> Option<u64> {
    nullable(raw)?.parse().ok()
}

/// Does `name` belong to a database the panel created?
///
/// The only thing the kill feature needs to know about a connection's `db`: a
/// site database carries [`DATABASE_PREFIX`]. Everything else on the server —
/// `mysql`, `information_schema`, `performance_schema`, a database an operator
/// made by hand — is none of the panel's business, and killing such a
/// connection could take down something the panel does not even know about.
pub fn is_panel_database(name: &str) -> bool {
    name.starts_with(DATABASE_PREFIX) && name.len() > DATABASE_PREFIX.len()
}

/// End the connection with `id` (`KILL CONNECTION`).
///
/// `id` is a `u64` that came from MariaDB's own process list, so there is
/// nothing to quote or escape here — and that is the point: a request that
/// carried the id as a string would be the one place where a kill could name
/// something else than a number.
pub fn kill_sql(id: u64) -> String {
    format!("KILL {id};")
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

/// One privilege the panel can hand to a site's database account.
///
/// A closed enum and not a string from the form: `GRANT` is one word away from
/// `GRANT ALL PRIVILEGES ON *.*` and from `GRANT OPTION`, and the panel
/// deliberately cannot express anything outside this list. Everything a
/// WordPress or shop installation needs is here; `TRIGGER`, `EXECUTE`, `CREATE
/// USER` and `GRANT OPTION` stay out, so a compromised site cannot reach past
/// its own schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    Select,
    Insert,
    Update,
    Delete,
    Create,
    Drop,
    Alter,
    Index,
    LockTables,
    References,
}

impl Privilege {
    /// Every privilege, in the order the page shows them.
    pub const ALL: [Privilege; 10] = [
        Privilege::Select,
        Privilege::Insert,
        Privilege::Update,
        Privilege::Delete,
        Privilege::Create,
        Privilege::Drop,
        Privilege::Alter,
        Privilege::Index,
        Privilege::LockTables,
        Privilege::References,
    ];

    /// The spelling in forms and in the IPC report (`lock_tables`).
    pub fn key(self) -> &'static str {
        match self {
            Privilege::Select => "select",
            Privilege::Insert => "insert",
            Privilege::Update => "update",
            Privilege::Delete => "delete",
            Privilege::Create => "create",
            Privilege::Drop => "drop",
            Privilege::Alter => "alter",
            Privilege::Index => "index",
            Privilege::LockTables => "lock_tables",
            Privilege::References => "references",
        }
    }

    /// The SQL spelling, as MariaDB prints it in `SHOW GRANTS`.
    pub fn sql(self) -> &'static str {
        match self {
            Privilege::Select => "SELECT",
            Privilege::Insert => "INSERT",
            Privilege::Update => "UPDATE",
            Privilege::Delete => "DELETE",
            Privilege::Create => "CREATE",
            Privilege::Drop => "DROP",
            Privilege::Alter => "ALTER",
            Privilege::Index => "INDEX",
            Privilege::LockTables => "LOCK TABLES",
            Privilege::References => "REFERENCES",
        }
    }

    /// Parse a form value or a `SHOW GRANTS` word; `None` for everything else.
    ///
    /// Both spellings are accepted (`lock_tables` from the form, `LOCK TABLES`
    /// from MariaDB), so there is one table and not two that can drift apart.
    pub fn parse(raw: &str) -> Option<Self> {
        let key = raw.trim().to_ascii_lowercase().replace(' ', "_");
        Self::ALL
            .into_iter()
            .find(|privilege| privilege.key() == key)
    }
}

/// Deduplicate and order a set of privileges the way the page lists them.
///
/// The result is what both the script and the report use, so a form that sends
/// `select,select,insert` cannot produce a duplicated `GRANT` word.
pub fn canonical(privileges: &[Privilege]) -> Vec<Privilege> {
    Privilege::ALL
        .into_iter()
        .filter(|privilege| privileges.contains(privilege))
        .collect()
}

/// `SHOW GRANTS` for the site account.
pub fn grants_sql(account: &SqlId) -> String {
    format!(
        "SHOW GRANTS FOR '{account}'@'localhost';",
        account = account.as_str()
    )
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

/// Which of the panel's privileges `SHOW GRANTS` reports for `db`.
///
/// Only lines whose `ON` clause covers *this* database count (`*.*` does, a
/// grant on another schema does not): a checkbox must not tick a privilege the
/// account cannot use here. `USAGE` means "no privileges" and is skipped,
/// `ALL PRIVILEGES` ticks the whole list, and anything MariaDB prints that the
/// panel cannot hand out (`TRIGGER`, `EXECUTE`, …) is left out — the form could
/// not express it anyway.
pub fn parse_grants(stdout: &str, db: &SqlId) -> Vec<Privilege> {
    let mut found = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        // MariaDB prints its statements in upper case; the prefix check is what
        // keeps a table called `grant` from being read as a grant.
        let Some(rest) = line
            .get(..6)
            .filter(|head| head.eq_ignore_ascii_case("GRANT "))
            .map(|_| &line[6..])
        else {
            continue;
        };
        let Some((words, target)) = rest.split_once(" ON ") else {
            continue;
        };
        if !covers(target, db) || words.trim().eq_ignore_ascii_case("USAGE") {
            continue;
        }
        for word in words.split(',') {
            let word = word.trim();
            if word.eq_ignore_ascii_case("ALL PRIVILEGES") || word.eq_ignore_ascii_case("ALL") {
                found.extend(Privilege::ALL);
            } else if let Some(privilege) = Privilege::parse(word) {
                found.push(privilege);
            }
        }
    }
    canonical(&found)
}

/// Does the `ON` part of a `GRANT` line cover `db`?
///
/// `*.*` covers every database, `` `site_demo`.* `` and a table-level
/// `` `site_demo`.`wp_posts` `` cover this one. The panel hands out neither the
/// host-wide nor the table-level grant; they are read correctly only so the page
/// does not lie about what the account can do.
fn covers(target: &str, db: &SqlId) -> bool {
    let schema = target
        .split('.')
        .next()
        .unwrap_or_default()
        .trim()
        .trim_matches('`');
    schema == db.as_str() || schema == "*"
}

/// Replace the account's privileges on `db` — and only there.
///
/// Three statements, in this order:
/// * `GRANT USAGE` creates the database-level grant row, so the `REVOKE` below
///   always has something to revoke. MySQL ≥ 8.0.16 answers a missing grant
///   with an error, and the panel must not depend on the account having been
///   made by [`create_script`].
/// * `REVOKE ALL PRIVILEGES ON db.*` drops what was there — scoped to the
///   database. A host-wide grant (`ON *.*`) is never touched: the panel did not
///   hand it out and cannot take it back.
/// * `GRANT` sets exactly the chosen list. An empty list is refused instead of
///   revoking everything, which would take the site offline without a word.
///
/// [`create_script`] keeps granting `ALL PRIVILEGES`: a site that exists must
/// not change its behaviour because the panel learned a new form.
pub fn grant_script(db: &SqlId, account: &SqlId, privileges: &[Privilege]) -> Result<String> {
    let chosen = canonical(privileges);
    if chosen.is_empty() {
        return Err(SystemError::Invalid(
            "Mindestens ein Recht muss bleiben — ohne Recht kommt die Site nicht mehr an ihre \
             Datenbank."
                .into(),
        ));
    }
    let list = chosen
        .iter()
        .map(|privilege| privilege.sql())
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "GRANT USAGE ON `{db}`.* TO '{account}'@'localhost';\n\
         REVOKE ALL PRIVILEGES ON `{db}`.* FROM '{account}'@'localhost';\n\
         GRANT {list} ON `{db}`.* TO '{account}'@'localhost';\n\
         FLUSH PRIVILEGES;",
        db = db.as_str(),
        account = account.as_str(),
    ))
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

    /// Privileges the account has on `db`, from `SHOW GRANTS`.
    ///
    /// A provided method: there is one way to ask MariaDB ([`grants_sql`]) and
    /// one parser ([`parse_grants`]), so an implementation of its own would only
    /// be a way to get the two out of step.
    fn grants(&self, db: &SqlId, account: &SqlId) -> Result<Vec<Privilege>> {
        let stdout = self.run(&grants_sql(account))?;
        Ok(parse_grants(&stdout, db))
    }
    /// `mysqldump` output of one database.
    ///
    /// Separate from [`Runner::run`] because it is a different binary with a
    /// different contract: `run` sends SQL on stdin, the dump reads a database
    /// name from argv and writes a script. The name is a [`SqlId`], so it cannot
    /// start with `-` or contain a shell metacharacter.
    fn dump(&self, db: &SqlId) -> Result<String>;

    /// Write a `mysqldump` of `db` straight into `path` and return the bytes
    /// written.
    ///
    /// Separate from [`Runner::dump`], which builds a `String` for a download
    /// and stops at [`MAX_DUMP_BYTES`]. A safety copy taken before a restore has
    /// no such cap: a production database can be far larger than what fits in a
    /// web page, and `paneld` is a small root daemon — buffering gigabytes of
    /// SQL to write them out again would take the panel down exactly when
    /// somebody needs it. `path` must not exist and is created `0600`; on every
    /// error the partial file is removed, because a truncated dump that looks
    /// like a backup is worse than none.
    fn dump_to(&self, db: &SqlId, path: &Path) -> Result<u64>;

    /// Feed the SQL file at `path` to `mysql <db>` on stdin.
    ///
    /// Separate from [`Runner::run`] for the same reason as `dump`, plus one
    /// of its own: an uploaded dump is up to 64 MiB, so it is streamed from the
    /// file instead of being built as a string. And it never goes to argv: a
    /// dump contains the site's data and often credentials.
    fn import(&self, db: &SqlId, path: &Path) -> Result<()>;

    /// Run one read-only statement against `db` and return its rows.
    ///
    /// Separate from [`Runner::run`] because the console needs three things the
    /// fixed statements do not: the column names, a wall-clock limit and a
    /// database named in `argv`. `sql` has passed
    /// [`check_read_only_query`] before it reaches an implementation; the
    /// command line itself never runs a second guard of its own.
    fn query(&self, db: &SqlId, sql: &str) -> Result<QueryOutput>;
}

/// Longest statement the read-only console accepts.
///
/// A console is not an editor: a statement that does not fit into a page cannot
/// be read there, and every byte is one more thing the guard has to parse.
pub const MAX_QUERY_LEN: usize = 8 * 1024;

/// Rows the console shows; the rest is cut off and marked.
pub const MAX_QUERY_ROWS: usize = 200;

/// Bytes of `mysql` output the daemon keeps for one query.
///
/// A `SELECT *` on a wide table produces megabytes of text; the page can show a
/// few hundred rows, and buffering more would put a database-sized string into
/// a small root daemon. 128 KiB is also a *frame* limit in disguise: the report
/// travels as one JSON line, and JSON escapes a control byte inside a cell as
/// six bytes (`\u0000`), so an eighth of the 1 MiB frame keeps even a
/// worst-case result inside one frame.
pub const MAX_QUERY_BYTES: usize = 128 * 1024;

/// Wall-clock limit of one statement, enforced by `timeout(1)`.
///
/// A console that can hang on `SELECT SLEEP(3600)` blocks a worker of the daemon
/// and the page that waits for it, so the statement is killed instead.
pub const QUERY_TIMEOUT_SECS: u64 = 10;

/// Result of one console statement.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryOutput {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    /// More rows existed than [`MAX_QUERY_ROWS`] — or more bytes than
    /// [`MAX_QUERY_BYTES`].
    pub truncated: bool,
}

/// Split a client's batch output into columns and rows.
///
/// `mysql --batch` writes a header line, then one line per row, fields separated
/// by a tab and `NULL` for a SQL NULL. An empty result still has a header (the
/// column names), so the page can show "0 Zeilen" under the right headers.
pub fn parse_query_output(stdout: &str) -> QueryOutput {
    let mut lines = stdout.lines();
    let Some(header) = lines.next() else {
        return QueryOutput::default();
    };

    let columns: Vec<String> = header.split('\t').map(str::to_string).collect();
    let mut rows = Vec::new();
    let mut truncated = false;

    for line in lines {
        if rows.len() == MAX_QUERY_ROWS {
            truncated = true;
            break;
        }
        rows.push(line.split('\t').map(str::to_string).collect());
    }

    QueryOutput {
        columns,
        rows,
        truncated,
    }
}

/// The words of a statement, with string literals removed.
///
/// Used by [`check_read_only_query`] so that
/// `SELECT * FROM log WHERE action = 'delete'` is not mistaken for a `DELETE`.
/// A doubled quote is an escaped quote; backslashes never reach this point
/// because the guard refuses them.
fn query_tokens(sql: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = sql.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current).to_ascii_lowercase());
                }
                let quote = c;
                while let Some(inner) = chars.next() {
                    if inner == quote {
                        if chars.peek() == Some(&quote) {
                            chars.next();
                            continue;
                        }
                        break;
                    }
                }
            }
            c if c.is_alphanumeric() || c == '_' => current.push(c),
            _ => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current).to_ascii_lowercase());
                }
            }
        }
    }
    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens
}

/// Accept one read-only statement and return it trimmed, ready for the client.
///
/// The console is the one place where a browser hands SQL to `paneld`, and
/// `paneld` runs as root, so the guard is deliberately conservative:
///
/// * exactly one statement (no `;` inside),
/// * no comments (`/*`, `--`, `#`) — they could hide the real start of a
///   statement from this check while the server still executes it,
/// * no backslash at all: the `mysql` client interprets `\` at the start of a
///   line as a client command, and `\!` runs a shell command **as root**,
/// * a leading `SELECT`, `SHOW`, `DESCRIBE`/`DESC`, `EXPLAIN`, `TABLE` or a CTE
///   (`WITH … SELECT`),
/// * no `OUTFILE`/`DUMPFILE` (a `SELECT` that writes files) and no
///   `FOR UPDATE` (a read that takes write locks).
pub fn check_read_only_query(raw: &str) -> Result<String> {
    let text = raw.trim();
    let text = text.strip_suffix(';').unwrap_or(text).trim();

    if text.is_empty() {
        return Err(SystemError::Other("Die Abfrage ist leer.".into()));
    }
    if text.len() > MAX_QUERY_LEN {
        return Err(SystemError::Other(format!(
            "Die Abfrage ist länger als {MAX_QUERY_LEN} Zeichen."
        )));
    }
    if text.contains(';') {
        return Err(SystemError::Other(
            "Bitte nur ein Statement pro Abfrage (kein `;` im Text).".into(),
        ));
    }
    if text.contains('\\') {
        return Err(SystemError::Other(
            "Backslashes sind nicht erlaubt: der `mysql`-Client wertet sie als Client-Kommando aus."
                .into(),
        ));
    }
    if text.contains("/*") || text.contains("--") || text.contains('#') {
        return Err(SystemError::Other(
            "Kommentare (`/*`, `--`, `#`) sind in der Konsole nicht erlaubt.".into(),
        ));
    }

    let tokens = query_tokens(text);
    let Some(first) = tokens.first() else {
        return Err(SystemError::Other("Die Abfrage ist leer.".into()));
    };

    match first.as_str() {
        "select" | "show" | "describe" | "desc" | "explain" | "table" => {}
        // A CTE may precede SELECT, but MySQL also allows `WITH … UPDATE` and
        // `WITH … DELETE`; only the reading form is accepted.
        "with" => {
            let writing = tokens
                .iter()
                .any(|token| matches!(token.as_str(), "insert" | "update" | "delete" | "replace"));
            if writing || !tokens.iter().any(|token| token == "select") {
                return Err(SystemError::Other(
                    "Ein `WITH`-Statement ist nur lesend erlaubt (`WITH … SELECT`).".into(),
                ));
            }
        }
        other => {
            return Err(SystemError::Other(format!(
                "Nur lesende Abfragen sind erlaubt (SELECT, SHOW, DESCRIBE, EXPLAIN, TABLE); \
                 `{other}` ist es nicht."
            )))
        }
    }

    for token in &tokens {
        if matches!(token.as_str(), "outfile" | "dumpfile") {
            return Err(SystemError::Other(
                "`INTO OUTFILE`/`INTO DUMPFILE` schreibt Dateien und ist nicht erlaubt.".into(),
            ));
        }
    }
    for pair in tokens.windows(2) {
        if pair[0] == "for" && pair[1] == "update" {
            return Err(SystemError::Other(
                "`FOR UPDATE` nimmt Schreibsperren und ist nicht erlaubt.".into(),
            ));
        }
    }

    Ok(text.to_string())
}

/// Largest dump the panel hands to a browser.
///
/// A bigger database is dumped on the server (`mysqldump … | gzip > …`): the
/// panel would otherwise hold the whole script in RAM and then in one HTTP
/// response, twice.
pub const MAX_DUMP_BYTES: usize = 16 * 1024 * 1024;

/// How much of a failed import's stderr the panel keeps.
///
/// A broken dump usually fails on its first statement and then once per
/// following line, so the first message is the useful one and the rest is
/// noise that would end up in a web page.
pub const MAX_IMPORT_STDERR: usize = 2048;

/// Cut a failing client's output down to what a page can show.
///
/// Truncates at a UTF-8 boundary and marks the cut, so the message never ends
/// mid-character.
pub fn clamp_stderr(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_IMPORT_STDERR {
        return trimmed.to_string();
    }
    let mut end = MAX_IMPORT_STDERR;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &trimmed[..end])
}

/// File name of the safety copy taken before a restore: `<db>-restore-<unix>.sql`.
///
/// The nightly job writes `<db>-<date>.sql` into the same directory, so the
/// backup page lists both, and the Unix stamp keeps two restores on one day
/// apart without a parsing assumption about the host's locale.
pub fn backup_name(db: &SqlId, unix: u64) -> String {
    format!("{}-restore-{unix}.sql", db.as_str())
}

/// Seconds since the Unix epoch; `0` on a clock before 1970.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// Calls the `mysql` client. `socket` is passed explicitly: `paneld` runs in a
/// sandbox where the default socket path may not be discoverable.
pub struct CommandRunner {
    bin: PathBuf,
    socket: Option<PathBuf>,
    /// `mysqldump`; `None` disables the download button with a clear message.
    dump_bin: Option<PathBuf>,
}

impl CommandRunner {
    pub fn new(bin: impl Into<PathBuf>, socket: Option<PathBuf>) -> Self {
        Self {
            bin: bin.into(),
            socket,
            dump_bin: None,
        }
    }

    /// Use `path` as `mysqldump`. The daemon sets this from `database_dump_bin`.
    pub fn with_dump_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.dump_bin = Some(path.into());
        self
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }

    /// `(bin, args)` common to both clients.
    fn base_args(&self) -> Vec<std::ffi::OsString> {
        let mut args: Vec<std::ffi::OsString> = Vec::new();
        if let Some(socket) = &self.socket {
            args.push("--socket".into());
            args.push(socket.clone().into_os_string());
        }
        args
    }

    /// The configured `mysqldump`, or the message that explains why there is
    /// none. Both dump paths start here, so they fail the same way.
    fn dump_bin(&self) -> Result<&Path> {
        match &self.dump_bin {
            Some(bin) => Ok(bin),
            None => Err(SystemError::Other(
                "`database_dump_bin` ist nicht gesetzt; der Dump ist nicht verfügbar.".into(),
            )),
        }
    }

    /// `mysqldump` for `db` with the flags a live site needs.
    ///
    /// Shared by the download and the safety copy: a dump of a running shop
    /// must not block the application for its duration, and two call sites that
    /// disagree about `--single-transaction` would be a trap.
    fn dump_command(&self, bin: &Path, db: &SqlId) -> Command {
        let mut command = Command::new(bin);
        for arg in self.base_args() {
            command.arg(arg);
        }
        command
            .arg("--single-transaction")
            .arg("--skip-lock-tables")
            .arg("--no-tablespaces")
            .arg(db.as_str());
        command
    }
}

/// A missing client is a state the pages explain, not an I/O error on a path.
fn spawn_error(bin: &Path, err: std::io::Error) -> SystemError {
    if err.kind() == std::io::ErrorKind::NotFound {
        SystemError::Other(format!(
            "`{}` ist nicht installiert oder nicht im PATH.",
            bin.display()
        ))
    } else {
        SystemError::io(bin, err)
    }
}

impl Runner for CommandRunner {
    fn run(&self, sql: &str) -> Result<String> {
        let mut command = Command::new(&self.bin);
        command.arg("--batch").arg("--skip-column-names");
        for arg in self.base_args() {
            command.arg(arg);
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

    fn dump(&self, db: &SqlId) -> Result<String> {
        let bin = self.dump_bin()?;

        let output = self
            .dump_command(bin, db)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| spawn_error(bin, err))?;

        if !output.status.success() {
            return Err(SystemError::Command {
                cmd: format!("{} (dump)", bin.display()),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        if output.stdout.len() > MAX_DUMP_BYTES {
            return Err(SystemError::Other(format!(
                "Der Dump ist größer als {} MiB. Bitte auf dem Server mit mysqldump sichern.",
                MAX_DUMP_BYTES / (1024 * 1024)
            )));
        }

        String::from_utf8(output.stdout)
            .map_err(|_| SystemError::Other("Der Dump enthält Bytes, die kein UTF-8 sind.".into()))
    }

    fn dump_to(&self, db: &SqlId, path: &Path) -> Result<u64> {
        use std::os::unix::fs::OpenOptionsExt;

        let bin = self.dump_bin()?;
        // `create_new` and the mode are set in one syscall: a copy of the whole
        // database must not be readable for the time between create and chmod.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| SystemError::io(path, err))?;

        let output = self
            .dump_command(bin, db)
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::piped())
            .output();

        let output = match output {
            Ok(output) => output,
            Err(err) => {
                let _ = std::fs::remove_file(path);
                return Err(spawn_error(bin, err));
            }
        };
        if !output.status.success() {
            // A partial dump is a file that looks like a backup and is not one;
            // the restore reports "nichts geändert" and that must be the truth.
            let _ = std::fs::remove_file(path);
            return Err(SystemError::Command {
                cmd: format!("{} (dump)", bin.display()),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        std::fs::metadata(path)
            .map(|meta| meta.len())
            .map_err(|err| SystemError::io(path, err))
    }

    fn import(&self, db: &SqlId, path: &Path) -> Result<()> {
        let file = std::fs::File::open(path).map_err(|err| SystemError::io(path, err))?;

        let mut command = Command::new(&self.bin);
        for arg in self.base_args() {
            command.arg(arg);
        }
        // The database name comes from argv (it is a `SqlId`), the script does
        // not: stdin is the whole point of this method.
        command.arg(db.as_str());

        let output = command
            .stdin(Stdio::from(file))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| spawn_error(&self.bin, err))?;

        if output.status.success() {
            return Ok(());
        }
        let stderr = clamp_stderr(&String::from_utf8_lossy(&output.stderr));
        Err(SystemError::Command {
            cmd: format!("{} (import)", self.bin.display()),
            stderr: if stderr.is_empty() {
                "mysql hat das Skript ohne Meldung abgelehnt.".into()
            } else {
                stderr
            },
        })
    }

    fn query(&self, db: &SqlId, sql: &str) -> Result<QueryOutput> {
        let statement = check_read_only_query(sql)?;

        // `timeout(1)` is the wall-clock limit: the client is killed when the
        // statement runs longer, and the pipe cannot deadlock because
        // `wait_with_output` drains stdout while the child runs.
        let mut command = Command::new("timeout");
        command
            .arg("--signal=TERM")
            .arg(format!("{QUERY_TIMEOUT_SECS}s"))
            .arg(&self.bin)
            .arg("--batch");
        for arg in self.base_args() {
            command.arg(arg);
        }
        command.arg(db.as_str());

        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| spawn_error(Path::new("timeout"), err))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(statement.as_bytes())
                .map_err(|err| SystemError::io(&self.bin, err))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|err| SystemError::io(&self.bin, err))?;

        if !output.status.success() {
            // 124 is `timeout`'s "I had to kill it"; the client itself reports
            // a syntax or privilege error with anything else.
            if output.status.code() == Some(124) {
                return Err(SystemError::Other(format!(
                    "Die Abfrage wurde nach {QUERY_TIMEOUT_SECS} Sekunden abgebrochen."
                )));
            }
            let stderr = clamp_stderr(&String::from_utf8_lossy(&output.stderr));
            return Err(SystemError::Command {
                cmd: format!("{} (query)", self.bin.display()),
                stderr: if stderr.is_empty() {
                    "mysql hat die Abfrage ohne Meldung abgelehnt.".into()
                } else {
                    stderr
                },
            });
        }

        let mut stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let mut truncated = false;
        if stdout.len() > MAX_QUERY_BYTES {
            let mut end = MAX_QUERY_BYTES;
            while end > 0 && !stdout.is_char_boundary(end) {
                end -= 1;
            }
            // Never show half a row: cut at the last complete line instead.
            if let Some(newline) = stdout[..end].rfind('\n') {
                end = newline + 1;
            }
            stdout.truncate(end);
            truncated = true;
        }

        let mut parsed = parse_query_output(&stdout);
        parsed.truncated |= truncated;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_reading_statements_reach_the_console() {
        for ok in [
            "SELECT * FROM wp_posts",
            "  select 1  ",
            "SELECT 1;",
            "SHOW TABLES",
            "SHOW CREATE TABLE wp_posts",
            "DESCRIBE wp_posts",
            "desc wp_posts",
            "EXPLAIN SELECT * FROM wp_posts",
            "TABLE wp_posts",
            "WITH recent AS (SELECT ID FROM wp_posts) SELECT * FROM recent",
            // The word `delete` inside a string literal is data, not a statement.
            "SELECT * FROM log WHERE action = 'delete'",
            "SELECT 'it''s fine' AS text",
        ] {
            assert!(check_read_only_query(ok).is_ok(), "`{ok}` must pass");
        }

        for bad in [
            "",
            "   ",
            "DELETE FROM wp_posts",
            "DROP TABLE wp_posts",
            "UPDATE wp_posts SET post_title = 'x'",
            "INSERT INTO wp_posts VALUES (1)",
            "CREATE TABLE t (id INT)",
            "TRUNCATE wp_posts",
            "GRANT ALL ON *.* TO s_demo",
            "SET GLOBAL max_connections = 1000",
            "CALL some_procedure()",
            "USE mysql",
            "HANDLER wp_posts OPEN",
        ] {
            assert!(
                check_read_only_query(bad).is_err(),
                "`{bad}` must be refused"
            );
        }
    }

    #[test]
    fn the_console_refuses_a_shell_escape_and_a_second_statement() {
        // `\!` is a client command that runs a shell as root.
        let err = check_read_only_query("SELECT 1\n\\! id").unwrap_err();
        assert!(err.to_string().contains("Backslash"), "{err}");

        let err = check_read_only_query("SELECT 1; DROP TABLE wp_posts").unwrap_err();
        assert!(err.to_string().contains("Statement"), "{err}");

        for comment in ["SELECT 1 /* hint */", "SELECT 1 -- rest", "SELECT 1 # rest"] {
            assert!(check_read_only_query(comment).is_err(), "`{comment}`");
        }
    }

    #[test]
    fn a_select_cannot_write_files_or_take_write_locks() {
        for bad in [
            "SELECT * FROM wp_posts INTO OUTFILE '/tmp/x'",
            "SELECT 'x' INTO DUMPFILE '/tmp/x'",
            "SELECT * FROM wp_posts FOR UPDATE",
            "WITH a AS (SELECT 1) DELETE FROM wp_posts",
        ] {
            assert!(
                check_read_only_query(bad).is_err(),
                "`{bad}` must be refused"
            );
        }

        // `for` and `update` in other places stay allowed.
        assert!(check_read_only_query("SELECT * FROM wp_posts WHERE note = 'for update'").is_ok());
        assert!(check_read_only_query("SELECT updated_at FROM wp_posts").is_ok());
    }

    #[test]
    fn a_statement_longer_than_the_limit_is_refused() {
        let long = format!("SELECT {}", "1".repeat(MAX_QUERY_LEN));
        assert!(check_read_only_query(&long).is_err());
    }

    #[test]
    fn query_output_keeps_headers_and_marks_a_truncation() {
        let out = parse_query_output("ID\tpost_title\n1\tHallo\n2\tNULL\n");
        assert_eq!(out.columns, vec!["ID", "post_title"]);
        assert_eq!(out.rows.len(), 2);
        assert_eq!(out.rows[0], vec!["1", "Hallo"]);
        // NULL is shown as the client writes it, not silently emptied.
        assert_eq!(out.rows[1], vec!["2", "NULL"]);
        assert!(!out.truncated);

        // An empty result still names its columns.
        let empty = parse_query_output("ID\tpost_title\n");
        assert_eq!(empty.columns, vec!["ID", "post_title"]);
        assert!(empty.rows.is_empty());
        assert!(!empty.truncated);

        let many: String = format!(
            "n\n{}",
            (0..MAX_QUERY_ROWS + 5)
                .map(|i| format!("{i}\n"))
                .collect::<String>()
        );
        let out = parse_query_output(&many);
        assert_eq!(out.rows.len(), MAX_QUERY_ROWS);
        assert!(out.truncated);
    }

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
    fn table_output_is_parsed_into_rows_and_sizes() {
        let stdout = "wp_posts\t42\t8192\t1024\nwp_options\tNULL\tNULL\tNULL\n\n";
        let tables = parse_tables(stdout);

        assert_eq!(tables.len(), 2);
        assert_eq!(tables[0].name, "wp_posts");
        assert_eq!(tables[0].rows, 42);
        assert_eq!(tables[0].total_bytes(), 9216);
        // A NULL size is 0, not a parse failure: the row still exists.
        assert_eq!(tables[1].name, "wp_options");
        assert_eq!(tables[1].rows, 0);
        assert_eq!(tables[1].total_bytes(), 0);
    }

    #[test]
    fn process_output_keeps_nullable_columns_empty() {
        let stdout =
            "4711\ts_demo\tlocalhost\tsite_demo\tQuery\t3\tSending data\tSELECT * FROM wp_posts\n\
                      4712\troot\tlocalhost\tNULL\tSleep\t120\tNULL\tNULL\n";
        let processes = parse_processes(stdout);

        assert_eq!(processes.len(), 2);
        assert_eq!(processes[0].db.as_deref(), Some("site_demo"));
        assert_eq!(processes[0].state.as_deref(), Some("Sending data"));
        assert_eq!(processes[0].info.as_deref(), Some("SELECT * FROM wp_posts"));
        assert_eq!(processes[1].db, None);
        assert_eq!(processes[1].state, None);
        assert_eq!(processes[1].time, 120);
        // A sleeping connection runs nothing: the page must not invent a query.
        assert_eq!(processes[1].info, None);
    }

    /// The kill is the one write behind a read-only page, so it must not be
    /// able to name anything but a number MariaDB handed out itself.
    #[test]
    fn the_kill_statement_is_a_bare_number() {
        assert_eq!(kill_sql(4711), "KILL 4711;");
        assert_eq!(kill_sql(u64::MAX), format!("KILL {};", u64::MAX));
    }

    #[test]
    fn only_site_databases_belong_to_the_panel() {
        assert!(is_panel_database("site_demo"));
        assert!(is_panel_database("site_my_shop"));
        // A bare prefix names no database, and every other schema on the host
        // belongs to somebody else (or to MariaDB itself).
        assert!(!is_panel_database("site_"));
        assert!(!is_panel_database("mysql"));
        assert!(!is_panel_database("information_schema"));
        assert!(!is_panel_database("sitedemo"));
        assert!(!is_panel_database(""));
    }

    #[test]
    fn a_garbage_line_is_skipped_not_panicked_at() {
        // No name at all: nothing to show.
        assert!(parse_tables("\t42\t8192\n").is_empty());
        // Without a numeric id the process row is useless.
        assert!(parse_processes("keine-id\ts_demo\tlocalhost\n").is_empty());
    }

    #[test]
    fn the_tables_query_names_the_schema_as_a_string() {
        let db = SqlId::parse("site_demo").unwrap();
        let sql = tables_sql(&db);
        assert!(sql.contains("TABLE_SCHEMA = 'site_demo'"), "{sql}");
        assert!(sql.contains("information_schema.TABLES"), "{sql}");
        assert!(PROCESSLIST_SQL.contains("information_schema.PROCESSLIST"));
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

    /// `SHOW GRANTS` is the only source of truth for the checkboxes, and it
    /// prints several lines: the implicit `USAGE`, the grant for the site
    /// database, and possibly one for another schema.
    #[test]
    fn grant_lines_become_the_closed_list() {
        let db = SqlId::parse("site_demo").unwrap();

        let all = "GRANT USAGE ON *.* TO `s_demo`@`localhost`\n\
                   GRANT ALL PRIVILEGES ON `site_demo`.* TO `s_demo`@`localhost`\n";
        assert_eq!(parse_grants(all, &db), Privilege::ALL.to_vec());

        let some = "GRANT SELECT, INSERT, LOCK TABLES ON `site_demo`.* TO `s_demo`@`localhost`";
        assert_eq!(
            parse_grants(some, &db),
            vec![Privilege::Select, Privilege::Insert, Privilege::LockTables]
        );

        // Another schema and a privilege the panel cannot hand out: neither may
        // tick a box, `TRIGGER` is not part of the form.
        let other = "GRANT SELECT ON `site_other`.* TO `s_demo`@`localhost`\n\
                     GRANT TRIGGER, SELECT ON `site_demo`.* TO `s_demo`@`localhost`\n";
        assert_eq!(parse_grants(other, &db), vec![Privilege::Select]);

        assert!(parse_grants("", &db).is_empty());
    }

    /// The script revokes and grants in one run, and never sends a privilege
    /// twice: a form with two boxes ticked twice must not produce `GRANT
    /// SELECT, SELECT`.
    #[test]
    fn the_grant_script_revokes_first_and_only_touches_the_database() {
        let db = SqlId::parse("site_demo").unwrap();
        let account = SqlId::parse("s_demo").unwrap();

        let script = grant_script(&db, &account, &[Privilege::Index, Privilege::Select]).unwrap();
        let lines: Vec<&str> = script.lines().collect();
        assert_eq!(
            lines[0], "GRANT USAGE ON `site_demo`.* TO 's_demo'@'localhost';",
            "the usage row is what the revoke below can find"
        );
        assert_eq!(
            lines[1], "REVOKE ALL PRIVILEGES ON `site_demo`.* FROM 's_demo'@'localhost';",
            "{script}"
        );
        assert_eq!(
            lines[2], "GRANT SELECT, INDEX ON `site_demo`.* TO 's_demo'@'localhost';",
            "canonical order, each privilege once: {script}"
        );
        assert_eq!(lines[3], "FLUSH PRIVILEGES;");
        assert!(
            !script.contains("*.*"),
            "a host-wide grant is not the panel's to touch: {script}"
        );

        // Revoking everything would take the site offline without a word.
        let err = grant_script(&db, &account, &[]).unwrap_err();
        assert!(err.to_string().contains("Mindestens ein Recht"), "{err}");
    }

    /// The two spellings of the same privilege must stay in step; the report
    /// sends `lock_tables`, MariaDB answers `LOCK TABLES`.
    #[test]
    fn keys_and_sql_names_round_trip() {
        for privilege in Privilege::ALL {
            assert_eq!(Privilege::parse(privilege.key()), Some(privilege));
            assert_eq!(Privilege::parse(privilege.sql()), Some(privilege));
        }
        assert_eq!(Privilege::parse(" grant_option "), None);
        assert_eq!(Privilege::parse(""), None);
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

    #[test]
    fn backup_names_carry_the_panel_prefix_and_stay_sortable() {
        let db = SqlId::parse("site_demo").unwrap();
        let name = backup_name(&db, 1_767_961_200);
        assert_eq!(name, "site_demo-restore-1767961200.sql");
        // Two restores on the same day must not collide.
        assert_ne!(name, backup_name(&db, 1_767_961_201));
    }

    #[test]
    fn a_failing_client_output_is_clamped_at_a_character_boundary() {
        assert_eq!(clamp_stderr("  ERROR 1064\n"), "ERROR 1064");

        // Longer than the cap, with a multi-byte character right at the cut.
        let mut long = "x".repeat(MAX_IMPORT_STDERR - 1);
        long.push('ä');
        long.push_str(&"y".repeat(100));
        let clamped = clamp_stderr(&long);
        assert!(clamped.ends_with('…'), "the cut is marked");
        assert_eq!(
            clamped.chars().count(),
            MAX_IMPORT_STDERR,
            "the ä must not be split"
        );
    }

    #[test]
    fn an_import_sends_the_file_on_stdin_and_clamps_the_error() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("mysql");
        let script = dir.path().join("dump.sql");
        std::fs::write(&script, "SELECT 1;\n").unwrap();
        std::fs::write(
            &stub,
            "#!/bin/sh\ncat >/dev/null\necho 'ERROR 1064: kaputt' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let runner = CommandRunner::new(&stub, None);
        let db = SqlId::parse("site_demo").unwrap();
        let err = runner
            .import(&db, &script)
            .expect_err("a non-zero exit is an error");
        let message = err.to_string();
        assert!(message.contains("ERROR 1064"), "{message}");
        assert!(message.contains("(import)"), "{message}");

        // And the happy path: a stub that accepts the script.
        std::fs::write(&stub, "#!/bin/sh\ncat >/dev/null\nexit 0\n").unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        runner.import(&db, &script).expect("stub exits 0");
    }

    /// The safety copy before a restore: streamed into the file, `0600`, and
    /// never overwritten — a second restore in the same second must not clobber
    /// the first copy.
    #[test]
    fn a_dump_goes_straight_into_a_private_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("mysqldump");
        std::fs::write(&stub, "#!/bin/sh\nprintf '%s\\n' '-- dump of site_demo'\n").unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let runner = CommandRunner::new("/nonexistent/mysql", None).with_dump_bin(&stub);
        let db = SqlId::parse("site_demo").unwrap();
        let target = dir.path().join("site_demo-restore-1.sql");

        let bytes = runner.dump_to(&db, &target).expect("stub exits 0");
        assert_eq!(bytes, 21);
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "-- dump of site_demo\n"
        );
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "a database copy must not be world-readable");

        // `create_new`: an existing name is refused instead of truncated.
        assert!(runner.dump_to(&db, &target).is_err());
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "-- dump of site_demo\n",
            "the first copy must survive the second attempt"
        );
    }

    /// A failed dump must leave no file: the restore says "nichts geändert",
    /// and a truncated file would contradict that on the next look.
    #[test]
    fn a_failed_dump_removes_the_partial_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("mysqldump");
        std::fs::write(
            &stub,
            "#!/bin/sh\nprintf '%s\\n' '-- half a dump'\nexit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let runner = CommandRunner::new("/nonexistent/mysql", None).with_dump_bin(&stub);
        let db = SqlId::parse("site_demo").unwrap();
        let target = dir.path().join("site_demo-restore-2.sql");

        let err = runner
            .dump_to(&db, &target)
            .expect_err("a non-zero exit is an error");
        assert!(err.to_string().contains("(dump)"), "{err}");
        assert!(!target.exists(), "no half-written backup may stay behind");
    }

    /// Without `database_dump_bin` there is no safety copy, so the restore has
    /// to stop before it touches anything.
    #[test]
    fn a_missing_dump_binary_names_the_setting() {
        let dir = tempfile::tempdir().unwrap();
        let runner = CommandRunner::new("/nonexistent/mysql", None);
        let db = SqlId::parse("site_demo").unwrap();
        let target = dir.path().join("site_demo-restore-3.sql");

        let err = runner
            .dump_to(&db, &target)
            .expect_err("no dump binary configured");
        assert!(err.to_string().contains("database_dump_bin"), "{err}");
        assert!(!target.exists());
    }
}
