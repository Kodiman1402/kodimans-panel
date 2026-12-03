//! The slow-query log: the panel's own drop-in for MariaDB.
//!
//! The panel never edits `my.cnf`. It writes one file of its own,
//! `<mysql_etc>/conf.d/kodimans-slow.cnf`, which every Debian/Ubuntu MariaDB
//! already loads — *if* `my.cnf` carries the `!includedir` line the package
//! ships. That is the one thing the panel only reads: a missing include is a
//! state the page explains (`available: false` plus a reason), not a reason to
//! rewrite a file the distribution owns.
//!
//! Changes take effect in two places, on purpose. The file is what survives a
//! restart; `SET GLOBAL` (see [`set_script`]) is what makes the change visible
//! *now*, without a reload — a reload would drop every connection of every
//! site, and a slow-query setting is not worth that.

use std::path::{Path, PathBuf};

use crate::{Result, SystemError};

/// File the panel owns inside the distribution's `conf.d`.
pub const CONFIG_NAME: &str = "kodimans-slow.cnf";

/// `long_query_time` bounds, in seconds. Below 0,1 s the log fills with normal
/// queries; above 60 s it never fills at all.
pub const MIN_SECONDS: f64 = 0.1;
pub const MAX_SECONDS: f64 = 60.0;

/// A value every MariaDB administrator recognises as "look at this".
pub const DEFAULT_SECONDS: f64 = 0.5;

/// Entries the page shows. A slow log is a file that grows until somebody
/// truncates it, so the panel reads the last entries, not all of them.
pub const MAX_ENTRIES: usize = 20;

/// How much of one statement the page keeps. A slow query is usually long, and
/// the page is a summary, not a SQL editor.
pub const MAX_STATEMENT: usize = 400;

/// What the panel's drop-in says.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    /// Seconds; `long_query_time` is a float in MariaDB.
    pub long_query_time: f64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            long_query_time: DEFAULT_SECONDS,
        }
    }
}

impl Settings {
    /// The value as the hundredths the IPC layer carries: `0.5` seconds is
    /// `50`. Floats in a JSON report would only invite rounding questions.
    pub fn hundredths(&self) -> u16 {
        to_hundredths(self.long_query_time)
    }
}

/// Seconds to hundredths, rounded and clamped into the allowed range.
pub fn to_hundredths(seconds: f64) -> u16 {
    if !seconds.is_finite() {
        return to_hundredths(DEFAULT_SECONDS);
    }
    let clamped = seconds.clamp(MIN_SECONDS, MAX_SECONDS);
    (clamped * 100.0).round() as u16
}

/// Hundredths as seconds.
pub fn from_hundredths(hundredths: u16) -> f64 {
    f64::from(hundredths) / 100.0
}

/// Validate a value from a form, in hundredths.
///
/// The range is the whole point of the field: `long_query_time = 0` would log
/// every statement, and a value above a minute would log nothing at all.
pub fn check_hundredths(hundredths: u16) -> Result<f64> {
    let seconds = from_hundredths(hundredths);
    if !(MIN_SECONDS..=MAX_SECONDS).contains(&seconds) {
        return Err(SystemError::Invalid(format!(
            "Die Zeitgrenze muss zwischen {MIN_SECONDS} und {MAX_SECONDS} Sekunden liegen \
             (angekommen: {seconds} s)."
        )));
    }
    Ok(seconds)
}

/// Render the drop-in the panel owns.
///
/// `enabled: false` keeps the file (and the path) but switches the log off, so
/// a page can say "configured, currently off" instead of having to guess what a
/// missing file means.
pub fn render(settings: &Settings, log_file: &Path) -> String {
    format!(
        "# Angelegt von Kodimans Server Panel (/databases/slow).\n\
         # Nicht von Hand ändern: die Seite schreibt diese Datei bei jeder Änderung neu.\n\
         [mysqld]\n\
         slow_query_log = {on}\n\
         slow_query_log_file = {log}\n\
         long_query_time = {time}\n",
        on = if settings.enabled { 1 } else { 0 },
        log = log_file.display(),
        time = format_seconds(settings.long_query_time),
    )
}

/// `0.5` rather than `0.5000000001`: MariaDB prints and accepts plain decimals.
fn format_seconds(seconds: f64) -> String {
    format!("{:.2}", to_hundredths(seconds) as f64 / 100.0)
}

/// Read back what [`render`] wrote; a missing or broken file is the default.
pub fn parse(raw: &str) -> Settings {
    let mut settings = Settings::default();
    for line in raw.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        match key.trim() {
            "slow_query_log" => {
                settings.enabled = matches!(
                    value.to_ascii_lowercase().as_str(),
                    "1" | "on" | "true" | "yes"
                );
            }
            "long_query_time" => {
                if let Ok(seconds) = value.parse::<f64>() {
                    if seconds.is_finite() {
                        settings.long_query_time = from_hundredths(to_hundredths(seconds));
                    }
                }
            }
            _ => {}
        }
    }
    settings
}

/// Does `my.cnf` include `conf_dir`?
///
/// MariaDB's own syntax: `!include <file>` and `!includedir <dir>`. Only those
/// two lines make a drop-in take effect, so only those two count — a
/// `#!includedir` in a comment must not talk the page into promising something
/// that will not happen.
pub fn includes(my_cnf: &str, conf_dir: &Path) -> bool {
    my_cnf.lines().any(|line| {
        let line = line.trim();
        for prefix in ["!includedir", "!include"] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let rest = rest.trim();
                // A relative path would be resolved against the working
                // directory of the daemon, not against `my.cnf`.
                if rest.starts_with('/') && Path::new(rest) == conf_dir {
                    return true;
                }
            }
        }
        false
    })
}

/// One statement from the slow log.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub at: Option<String>,
    pub user: Option<String>,
    pub host: Option<String>,
    pub query_time: f64,
    pub lock_time: f64,
    pub rows_sent: u64,
    pub rows_examined: u64,
    pub statement: String,
}

impl Default for Entry {
    fn default() -> Self {
        Self {
            at: None,
            user: None,
            host: None,
            query_time: 0.0,
            lock_time: 0.0,
            rows_sent: 0,
            rows_examined: 0,
            statement: String::new(),
        }
    }
}

/// Paths a report needs to name, so the page can point at the files.
#[derive(Debug, Clone, PartialEq)]
pub struct Paths {
    /// `<mysql_etc>/my.cnf`.
    pub my_cnf: PathBuf,
    /// `<mysql_etc>/conf.d` — where the drop-in belongs.
    pub conf_dir: PathBuf,
    /// The drop-in itself.
    pub config: PathBuf,
    /// `slow_query_log_file` as configured.
    pub log_file: PathBuf,
}

impl Paths {
    pub fn new(mysql_etc: &Path, log_file: &Path) -> Self {
        let conf_dir = mysql_etc.join("conf.d");
        Self {
            my_cnf: mysql_etc.join("my.cnf"),
            config: conf_dir.join(CONFIG_NAME),
            conf_dir,
            log_file: log_file.to_path_buf(),
        }
    }
}

/// Write the drop-in.
///
/// `0644`: MariaDB opens the file as its own user, and the daemon runs as root
/// — a `0600` file would be readable for the panel and for nobody else.
/// Atomic (`<file>.tmp` then rename) so a crash cannot leave half a
/// configuration that MariaDB would refuse to start with.
///
/// The log directory is checked first: MariaDB opens `slow_query_log_file`
/// while it starts and refuses to come up when the directory is missing, so a
/// drop-in written into a host without `/var/log/mysql` would turn a panel
/// setting into a database outage. Enabling fails here instead (and says why);
/// disabling is always allowed, because its drop-in only switches the log off.
pub fn write(paths: &Paths, settings: &Settings) -> Result<()> {
    if settings.enabled {
        if let Some(dir) = paths.log_file.parent() {
            if !dir.is_dir() {
                return Err(SystemError::Invalid(format!(
                    "{} fehlt, das Slow-Log ließe sich dort nicht schreiben und MariaDB käme \
                     nach dem nächsten Start nicht mehr hoch. Verzeichnis anlegen \
                     (mariadb-server installieren) oder database_slow_log auf ein vorhandenes \
                     Verzeichnis zeigen lassen.",
                    dir.display()
                )));
            }
        }
    }
    std::fs::create_dir_all(&paths.conf_dir)
        .map_err(|err| SystemError::io(&paths.conf_dir, err))?;
    let body = render(settings, &paths.log_file);
    let tmp = paths.config.with_extension("cnf.tmp");
    std::fs::write(&tmp, body).map_err(|err| SystemError::io(&tmp, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
            .map_err(|err| SystemError::io(&tmp, err))?;
    }
    std::fs::rename(&tmp, &paths.config).map_err(|err| SystemError::io(&paths.config, err))
}

/// What the panel wrote last time (`Settings::default()` for a fresh install).
pub fn read(paths: &Paths) -> Settings {
    std::fs::read_to_string(&paths.config)
        .map(|raw| parse(&raw))
        .unwrap_or_default()
}

/// The statements that make the change take effect without a reload.
///
/// `SET GLOBAL` is not persistent, and that is why the drop-in is written first:
/// the file survives the next restart, this script covers the time until then.
/// A reload would drop every connection of every site — far too much for a
/// setting that can be changed at runtime.
pub fn set_script(settings: &Settings, log_file: &Path) -> String {
    // `slow_query_log_file` is only assigned while switching on: MariaDB opens
    // the path when the variable is set, and on a host whose log directory is
    // missing it answers `ERROR 1231 … Variable 'slow_query_log_file' can't be
    // set to the value of …`. Switching the log *off* has to work there — that
    // is the one thing an operator still wants — and a server with the log off
    // never opens the file, so the path can wait until it is needed.
    let mut script = format!(
        "SET GLOBAL slow_query_log = {on};\n\
         SET GLOBAL long_query_time = {time};\n",
        on = if settings.enabled { 1 } else { 0 },
        time = format_seconds(settings.long_query_time),
    );
    if settings.enabled {
        script.push_str(&format!(
            "SET GLOBAL slow_query_log_file = '{log}';\n",
            log = escape(&log_file.display().to_string()),
        ));
    }
    script
}

/// MariaDB's default escaping for a string literal.
fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "''")
}

/// Turn a slow log (or the tail of one) into entries, in file order.
///
/// The format is MariaDB's: a `# Time:` line opens an entry, `# User@Host:` and
/// `# Query_time:` carry the facts, and the statement follows until the next
/// header. A tail that starts in the middle of an entry yields nothing for that
/// entry — a statement without its time is not a slow query, it is a line of
/// SQL.
pub fn parse_log(raw: &str) -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut current: Option<Entry> = None;

    for line in raw.lines() {
        if let Some(at) = line.strip_prefix("# Time: ") {
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            current = Some(Entry {
                at: Some(at.trim().to_string()),
                ..Entry::default()
            });
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("# User@Host: ") {
            let (user, host) = split_user_host(rest);
            entry.user = user;
            entry.host = host;
        } else if let Some(rest) = line.strip_prefix("# Query_time:") {
            entry.query_time = leading_f64(rest);
            entry.lock_time = field(rest, "Lock_time:")
                .and_then(|value| value.parse().ok())
                .unwrap_or_default();
            entry.rows_sent = field(rest, "Rows_sent:")
                .and_then(|value| value.parse().ok())
                .unwrap_or_default();
            entry.rows_examined = field(rest, "Rows_examined:")
                .and_then(|value| value.parse().ok())
                .unwrap_or_default();
        } else if line.trim().is_empty()
            || line.starts_with('#')
            || line.starts_with("SET timestamp=")
            || line.starts_with("use ")
        {
            continue;
        } else if entry.statement.is_empty() {
            entry.statement = clip(line.trim(), MAX_STATEMENT);
        }
    }
    if let Some(entry) = current.take() {
        entries.push(entry);
    }
    entries
}

/// The number a `# Query_time:` line starts with.
fn leading_f64(raw: &str) -> f64 {
    raw.split_whitespace()
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or_default()
}

/// `s_demo[s_demo] @ localhost [127.0.0.1]  Id: 4711` → user and host.
fn split_user_host(raw: &str) -> (Option<String>, Option<String>) {
    let clean = |value: &str| {
        let value = value.trim();
        (!value.is_empty()).then(|| value.to_string())
    };
    let user = clean(raw.split('[').next().unwrap_or(raw));
    let host = raw.split_once('@').and_then(|(_, rest)| {
        let rest = rest.trim();
        let host = rest.split('[').next().unwrap_or(rest);
        let host = host.split("Id:").next().unwrap_or(host);
        clean(host)
    });
    (user, host)
}

/// Find `value` that follows `key` in a header line.
fn field<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    raw.split_once(key)?.1.split_whitespace().next()
}

/// Cut at a character boundary and mark the cut.
fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_drop_in_round_trips() {
        let settings = Settings {
            enabled: true,
            long_query_time: 1.25,
        };
        let body = render(&settings, Path::new("/var/log/mysql/kodimans-slow.log"));

        assert!(body.contains("slow_query_log = 1"), "{body}");
        assert!(body.contains("long_query_time = 1.25"), "{body}");
        assert!(
            body.contains("slow_query_log_file = /var/log/mysql/kodimans-slow.log"),
            "{body}"
        );
        assert_eq!(parse(&body), settings);

        // Switched off keeps the path: the page can still say where the log is.
        let off = Settings {
            enabled: false,
            long_query_time: 0.1,
        };
        let body = render(&off, Path::new("/var/log/mysql/slow.log"));
        assert!(body.contains("slow_query_log = 0"), "{body}");
        assert!(body.contains("long_query_time = 0.10"), "{body}");
        assert_eq!(parse(&body), off);
    }

    /// MariaDB only reads the drop-in when `my.cnf` says so, and a comment is
    /// not an include.
    #[test]
    fn only_a_real_includedir_counts() {
        let conf = Path::new("/etc/mysql/conf.d");
        assert!(includes("!includedir /etc/mysql/conf.d/", conf));
        assert!(includes("[mysqld]\n!includedir /etc/mysql/conf.d\n", conf));
        assert!(!includes("#!includedir /etc/mysql/conf.d", conf));
        assert!(!includes("!includedir conf.d", conf));
        assert!(!includes("!includedir /etc/mysql/mariadb.conf.d/", conf));
        assert!(!includes("", conf));
    }

    /// The field is the whole point: 0 s would log everything, 120 s nothing.
    #[test]
    fn the_time_window_is_clamped_and_checked() {
        assert_eq!(to_hundredths(0.0), 10);
        assert_eq!(to_hundredths(0.5), 50);
        assert_eq!(to_hundredths(120.0), 6000);
        assert_eq!(to_hundredths(f64::NAN), 50);
        assert_eq!(from_hundredths(50), 0.5);

        assert!(check_hundredths(0).is_err());
        assert!(check_hundredths(9).is_err());
        assert_eq!(check_hundredths(10).unwrap(), 0.1);
        assert_eq!(check_hundredths(6000).unwrap(), 60.0);
        assert!(check_hundredths(6001).is_err());
    }

    #[test]
    fn a_slow_log_entry_is_parsed() {
        let raw = "\
# Time: 2026-12-01T10:00:00.123456Z
# User@Host: s_demo[s_demo] @ localhost [127.0.0.1]  Id: 4711
# Query_time: 1.234567  Lock_time: 0.000123 Rows_sent: 10  Rows_examined: 20000
SET timestamp=1764576000;
SELECT * FROM wp_posts
  WHERE post_type = 'shop_order';
# Time: 2026-12-01T10:01:00.000001Z
# User@Host: root[root] @ localhost []  Id: 4712
# Query_time: 0.500000  Lock_time: 0.000000 Rows_sent: 1  Rows_examined: 1
SELECT 1;
";
        let entries = parse_log(raw);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0].at.as_deref(),
            Some("2026-12-01T10:00:00.123456Z")
        );
        assert_eq!(entries[0].user.as_deref(), Some("s_demo"));
        assert_eq!(entries[0].host.as_deref(), Some("localhost"));
        assert!((entries[0].query_time - 1.234567).abs() < f64::EPSILON);
        assert_eq!(entries[0].rows_examined, 20_000);
        assert_eq!(
            entries[0].statement, "SELECT * FROM wp_posts",
            "a multi-line statement is shown by its first line"
        );
        assert_eq!(entries[1].user.as_deref(), Some("root"));
        assert_eq!(entries[1].statement, "SELECT 1;");
    }

    /// A tail that starts in the middle of an entry has no time and no user:
    /// it is a line of SQL, not a slow query.
    #[test]
    fn a_tail_without_a_header_yields_nothing() {
        let raw = "SELECT * FROM wp_posts\n# Query_time: 2.0\n";
        assert!(parse_log(raw).is_empty());
        assert!(parse_log("").is_empty());
    }

    #[test]
    fn writing_the_drop_in_is_atomic_and_readable_for_mariadb() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mysql_etc = dir.path().join("mysql");
        // Enabling checks the log directory, so the test needs one.
        let log_dir = dir.path().join("log");
        std::fs::create_dir_all(&log_dir).unwrap();
        let paths = Paths::new(&mysql_etc, &log_dir.join("kodimans-slow.log"));

        // A fresh host has no `conf.d`; writing creates it.
        write(
            &paths,
            &Settings {
                enabled: true,
                long_query_time: 0.5,
            },
        )
        .unwrap();
        assert!(paths.config.exists());
        assert_eq!(
            std::fs::metadata(&paths.config)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644,
            "MariaDB reads the file as its own user"
        );
        assert_eq!(
            read(&paths),
            Settings {
                enabled: true,
                long_query_time: 0.5
            }
        );
        assert!(
            !paths.config.with_extension("cnf.tmp").exists(),
            "no temporary file is left behind"
        );
    }

    /// MariaDB opens the log file while it starts, so a drop-in that points
    /// into a missing directory would keep the database down. Enabling has to
    /// fail before the file lands; disabling stays possible.
    #[test]
    fn enabling_refuses_a_missing_log_directory() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(
            &dir.path().join("mysql"),
            &dir.path().join("nirgends/kodimans-slow.log"),
        );

        let err = write(
            &paths,
            &Settings {
                enabled: true,
                long_query_time: 1.0,
            },
        )
        .expect_err("a missing log directory is an error, not a doc note");
        let message = err.to_string();
        assert!(message.contains("nirgends"), "{message}");
        assert!(
            message.contains("MariaDB"),
            "the message names the consequence: {message}"
        );
        assert!(
            !paths.config.exists(),
            "nothing may be written when the check fails"
        );

        write(
            &paths,
            &Settings {
                enabled: false,
                long_query_time: 1.0,
            },
        )
        .expect("switching the log off needs no log directory");
        assert!(paths.config.exists());
    }

    /// `SET GLOBAL` carries the same values as the file, so the two cannot
    /// drift apart, and the path is escaped like any other SQL literal.
    #[test]
    fn the_live_script_matches_the_file() {
        let settings = Settings {
            enabled: true,
            long_query_time: 2.5,
        };
        let script = set_script(&settings, Path::new("/var/log/mysql/it's-slow.log"));
        assert!(
            script.contains("SET GLOBAL slow_query_log = 1;"),
            "{script}"
        );
        assert!(
            script.contains("SET GLOBAL long_query_time = 2.50;"),
            "{script}"
        );
        assert!(
            script.contains("slow_query_log_file = '/var/log/mysql/it''s-slow.log';"),
            "{script}"
        );
        assert!(script.is_ascii(), "no timezone trickery in a SQL script");
    }

    /// Switching the log off must work on a host whose log directory is gone —
    /// that is exactly the situation the operator is in when a drop-in pointing
    /// into nowhere kept MariaDB down. Assigning `slow_query_log_file` would
    /// fail there (`ERROR 1231`), and it is pointless while the log is off.
    #[test]
    fn the_live_script_leaves_the_path_alone_when_disabling() {
        let settings = Settings {
            enabled: false,
            long_query_time: 1.0,
        };
        let script = set_script(&settings, Path::new("/var/log/mysql/kodimans-slow.log"));
        assert!(!script.contains("slow_query_log_file"), "{script}");
        assert!(
            script.contains("SET GLOBAL slow_query_log = 0;"),
            "{script}"
        );
        assert!(
            script.contains("SET GLOBAL long_query_time = 1.00;"),
            "{script}"
        );
    }
}
