//! `/databases/slow`: the daemon side of the slow-query log.
//!
//! Two things are checked before anything is written: `my.cnf` must exist and
//! must include `conf.d`. Without that include the panel's drop-in is a file
//! nobody reads, and a switch that pretends to work is worse than a message
//! that explains why it cannot.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use panel_ipc::{DatabaseSlowReport, Response, RpcError, SlowQueryReport};
use panel_system::database::Runner;
use panel_system::slowlog::{self, Paths, Settings};
use panel_system::Config;

use crate::error_code;

/// How much of the end of the log the daemon reads.
///
/// A slow log grows until somebody truncates it (Debian rotates it at 10 MiB),
/// and the page shows the newest entries: reading the whole file would make the
/// daemon's memory depend on how slow the site is.
const TAIL_BYTES: u64 = 256 * 1024;

/// Can MariaDB read the panel's drop-in at all?
fn availability(paths: &Paths) -> (bool, Option<String>) {
    match std::fs::read_to_string(&paths.my_cnf) {
        Ok(my_cnf) => {
            if slowlog::includes(&my_cnf, &paths.conf_dir) {
                (true, None)
            } else {
                (
                    false,
                    Some(format!(
                        "`{my_cnf}` enthält kein `!includedir {dir}`. MariaDB liest die Datei des \
                         Panels deshalb nicht — der Eintrag `!includedir {dir}` gehört in `my.cnf`, \
                         und das ist eine Änderung an der Konfiguration der Distribution, die das \
                         Panel nicht selbst vornimmt.",
                        my_cnf = paths.my_cnf.display(),
                        dir = paths.conf_dir.display(),
                    )),
                )
            }
        }
        Err(err) => (
            false,
            Some(format!(
                "`{}` ist nicht lesbar ({err}). Ohne `my.cnf` weiß das Panel nicht, ob MariaDB \
                 `conf.d` einliest — und ein Schalter, der nichts bewirkt, wäre schlimmer als \
                 keiner.",
                paths.my_cnf.display()
            )),
        ),
    }
}

/// The tail of the log as text; an entry cut off at the front is dropped by
/// [`slowlog::parse_log`], because it has no `# Time:` header.
fn read_tail(path: &Path) -> Option<String> {
    let len = std::fs::metadata(path).ok()?.len();
    let mut file = std::fs::File::open(path).ok()?;
    if len > TAIL_BYTES {
        file.seek(SeekFrom::Start(len - TAIL_BYTES)).ok()?;
    }
    let mut buffer = Vec::new();
    file.take(TAIL_BYTES).read_to_end(&mut buffer).ok()?;
    Some(String::from_utf8_lossy(&buffer).into_owned())
}

/// The newest entries, at most [`slowlog::MAX_ENTRIES`].
fn entries(path: &Path) -> (bool, Vec<SlowQueryReport>) {
    let Some(raw) = read_tail(path) else {
        // No file (nobody was slow yet) or no permission; the page shows the
        // path either way.
        return (path.exists(), Vec::new());
    };
    let mut parsed: Vec<SlowQueryReport> = slowlog::parse_log(&raw)
        .into_iter()
        .map(|entry| SlowQueryReport {
            at: entry.at,
            user: entry.user,
            host: entry.host,
            query_time_hundredths: seconds_to_hundredths(entry.query_time),
            lock_time_hundredths: seconds_to_hundredths(entry.lock_time),
            rows_sent: entry.rows_sent,
            rows_examined: entry.rows_examined,
            statement: entry.statement,
        })
        .collect();
    if parsed.len() > slowlog::MAX_ENTRIES {
        parsed.drain(..parsed.len() - slowlog::MAX_ENTRIES);
    }
    (true, parsed)
}

/// Rounded hundredths, saturating: a query that ran for hours is still one row.
fn seconds_to_hundredths(seconds: f64) -> u32 {
    if !seconds.is_finite() || seconds <= 0.0 {
        return 0;
    }
    (seconds * 100.0).round().min(f64::from(u32::MAX)) as u32
}

fn build(
    paths: &Paths,
    settings: Settings,
    available: bool,
    reason: Option<String>,
    log_present: bool,
    entries: Vec<SlowQueryReport>,
) -> DatabaseSlowReport {
    DatabaseSlowReport {
        available,
        reason,
        my_cnf: paths.my_cnf.display().to_string(),
        conf_dir: paths.conf_dir.display().to_string(),
        config: paths.config.display().to_string(),
        log_file: paths.log_file.display().to_string(),
        enabled: settings.enabled,
        long_query_time_hundredths: settings.hundredths(),
        log_present,
        entries,
    }
}

/// `Request::DatabaseSlow`: what the drop-in says and what MariaDB logged.
pub fn status(config: &Config) -> Response {
    let paths = Paths::new(&config.database_etc, &config.database_slow_log);
    let settings = slowlog::read(&paths);
    let (available, reason) = availability(&paths);
    let (log_present, listed) = entries(&paths.log_file);
    Response::DatabaseSlow(build(
        &paths,
        settings,
        available,
        reason,
        log_present,
        listed,
    ))
}

/// `Request::DatabaseSlowSave`: write the drop-in and switch the log live.
///
/// Order matters: the file first (it is what survives a restart), then
/// `SET GLOBAL` (it is what the running server uses until then). A failed
/// `SET GLOBAL` does not undo the file, and the message says so — the value is
/// in effect after the next start either way.
pub fn save(runner: &dyn Runner, config: &Config, enabled: bool, hundredths: u16) -> Response {
    let seconds = match slowlog::check_hundredths(hundredths) {
        Ok(seconds) => seconds,
        Err(err) => return Response::Error(RpcError::new("validation", err.to_string())),
    };
    let paths = Paths::new(&config.database_etc, &config.database_slow_log);
    let (available, reason) = availability(&paths);
    if !available {
        return Response::Error(RpcError::new(
            "config",
            reason.unwrap_or_else(|| "MariaDB liest die Konfiguration des Panels nicht.".into()),
        ));
    }

    let settings = Settings {
        enabled,
        long_query_time: seconds,
    };
    if let Err(err) = slowlog::write(&paths, &settings) {
        return Response::Error(RpcError::new(
            error_code(&err),
            format!(
                "`{}` ließ sich nicht schreiben, nichts geändert: {err}",
                paths.config.display()
            ),
        ));
    }
    if let Err(err) = runner.run(&slowlog::set_script(&settings, &paths.log_file)) {
        return Response::Error(RpcError::new(
            error_code(&err),
            format!(
                "`{}` ist geschrieben (der Wert gilt beim nächsten Start), aber `SET GLOBAL` ist \
                 gescheitert: {err}",
                paths.config.display()
            ),
        ));
    }

    tracing::info!(
        enabled,
        long_query_time = seconds,
        config = %paths.config.display(),
        log = %paths.log_file.display(),
        "slow query log saved"
    );
    status(config)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use panel_system::database::{QueryOutput, SqlId};
    use panel_system::{ProfileKind, Result as SysResult, SystemError};

    struct Fake {
        fail: bool,
        calls: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                fail: false,
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl Runner for Fake {
        fn run(&self, sql: &str) -> SysResult<String> {
            if self.fail {
                return Err(SystemError::Command {
                    cmd: "mysql".into(),
                    stderr: "Access denied for user 'root'@'localhost'".into(),
                });
            }
            self.calls.lock().unwrap().push(sql.to_string());
            Ok(String::new())
        }

        fn available(&self) -> bool {
            true
        }

        fn dump(&self, _db: &SqlId) -> SysResult<String> {
            Ok(String::new())
        }

        fn dump_to(&self, _db: &SqlId, _path: &Path) -> SysResult<u64> {
            Ok(0)
        }

        fn import(&self, _db: &SqlId, _path: &Path) -> SysResult<()> {
            Ok(())
        }

        fn query(&self, _db: &SqlId, sql: &str) -> SysResult<QueryOutput> {
            self.calls.lock().unwrap().push(sql.to_string());
            Ok(QueryOutput::default())
        }
    }

    fn slow(response: Response) -> DatabaseSlowReport {
        match response {
            Response::DatabaseSlow(report) => report,
            other => panic!("unexpected response: {other:?}"),
        }
    }

    /// A MariaDB tree in a temporary directory; `include` decides whether
    /// `my.cnf` has the line Debian ships.
    fn config(dir: &Path, include: bool) -> Config {
        let mut config = Config::for_profile(ProfileKind::Dev).unwrap();
        config.root = dir.to_path_buf();
        config.database_etc = dir.join("mysql");
        config.database_slow_log = dir.join("log/kodimans-slow.log");
        let conf_dir = config.database_etc.join("conf.d");
        std::fs::create_dir_all(&conf_dir).unwrap();
        // Enabling checks the log directory, because MariaDB opens the file
        // while it starts; the temporary root needs the same shape.
        std::fs::create_dir_all(config.database_slow_log.parent().unwrap()).unwrap();
        let mut my_cnf = String::from("[mysqld]\ndatadir = /var/lib/mysql\n");
        if include {
            my_cnf.push_str(&format!("!includedir {}\n", conf_dir.display()));
        }
        std::fs::write(config.database_etc.join("my.cnf"), my_cnf).unwrap();
        config
    }

    #[test]
    fn a_missing_include_is_a_state_with_a_reason() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), false);

        let report = slow(status(&config));
        assert!(!report.available);
        let reason = report.reason.expect("a reason");
        assert!(reason.contains("!includedir"), "{reason}");
        assert!(reason.contains("conf.d"), "{reason}");
        // The paths are part of the answer: they are what has to be changed.
        assert_eq!(
            report.my_cnf,
            config.database_etc.join("my.cnf").display().to_string()
        );
        assert!(!report.log_present);
        assert!(report.entries.is_empty());
    }

    #[test]
    fn saving_writes_the_drop_in_and_sets_the_globals() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), true);
        let fake = Fake::new();

        let report = slow(save(&fake, &config, true, 50));
        assert!(report.available);
        assert!(report.enabled);
        assert_eq!(report.long_query_time_hundredths, 50);

        let written = std::fs::read_to_string(&report.config).unwrap();
        assert!(written.contains("slow_query_log = 1"), "{written}");
        assert!(written.contains("long_query_time = 0.50"), "{written}");
        assert!(
            written.contains(&report.log_file),
            "the drop-in names the log: {written}"
        );

        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "one run, one script: {calls:?}");
        assert!(
            calls[0].contains("SET GLOBAL slow_query_log = 1;"),
            "{}",
            calls[0]
        );
        assert!(
            calls[0].contains("SET GLOBAL long_query_time = 0.50;"),
            "{}",
            calls[0]
        );
        assert!(
            calls[0].contains(&format!("slow_query_log_file = '{}';", report.log_file)),
            "{}",
            calls[0]
        );
    }

    #[test]
    fn saving_refuses_a_value_outside_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), true);
        let fake = Fake::new();

        for hundredths in [0, 9, 6001] {
            match save(&fake, &config, true, hundredths) {
                Response::Error(error) => assert_eq!(error.code, "validation", "{}", error.message),
                other => panic!("unexpected response: {other:?}"),
            }
        }
        assert!(fake.calls.lock().unwrap().is_empty());
        assert!(
            !config
                .database_etc
                .join("conf.d")
                .join(slowlog::CONFIG_NAME)
                .exists(),
            "a rejected value must not leave a file"
        );
    }

    /// Without the include the file would be written and never read: the
    /// daemon refuses instead of pretending.
    #[test]
    fn saving_refuses_without_the_include() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), false);
        let fake = Fake::new();

        match save(&fake, &config, true, 50) {
            Response::Error(error) => {
                assert_eq!(error.code, "config");
                assert!(error.message.contains("!includedir"), "{}", error.message);
            }
            other => panic!("unexpected response: {other:?}"),
        }
        assert!(fake.calls.lock().unwrap().is_empty());
        assert!(!config
            .database_etc
            .join("conf.d")
            .join(slowlog::CONFIG_NAME)
            .exists());
    }

    /// A failed `SET GLOBAL` does not undo the file — and the message says so,
    /// because the value applies from the next start.
    #[test]
    fn a_failed_set_global_keeps_the_file_and_says_it() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), true);
        let fake = Fake {
            fail: true,
            ..Fake::new()
        };

        match save(&fake, &config, true, 50) {
            Response::Error(error) => {
                assert!(error.message.contains("geschrieben"), "{}", error.message);
                assert!(error.message.contains("SET GLOBAL"), "{}", error.message);
            }
            other => panic!("unexpected response: {other:?}"),
        }
        assert!(config
            .database_etc
            .join("conf.d")
            .join(slowlog::CONFIG_NAME)
            .exists());
    }

    #[test]
    fn the_log_tail_is_parsed_and_capped() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), true);
        std::fs::create_dir_all(config.database_slow_log.parent().unwrap()).unwrap();

        let mut raw = String::new();
        for id in 0..25 {
            raw.push_str(&format!(
                "# Time: 2026-12-01T10:00:{id:02}.000000Z\n\
                 # User@Host: s_demo[s_demo] @ localhost [127.0.0.1]  Id: {id}\n\
                 # Query_time: 1.500000  Lock_time: 0.000100 Rows_sent: 3  Rows_examined: 900\n\
                 SELECT {id};\n"
            ));
        }
        std::fs::write(&config.database_slow_log, raw).unwrap();

        let report = slow(status(&config));
        assert!(report.log_present);
        assert_eq!(report.entries.len(), slowlog::MAX_ENTRIES);
        let last = report.entries.last().unwrap();
        assert_eq!(
            last.statement, "SELECT 24;",
            "the newest entry is shown last"
        );
        assert_eq!(last.query_time_hundredths, 150);
        assert_eq!(last.user.as_deref(), Some("s_demo"));
        assert_eq!(last.rows_examined, 900);
    }

    /// A fresh installation has neither the file nor a log: that is a page
    /// with a switch, not an error.
    #[test]
    fn without_a_log_file_the_page_still_reports_the_settings() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), true);

        let report = slow(status(&config));
        assert!(report.available);
        assert!(!report.enabled, "the default is off");
        assert_eq!(report.long_query_time_hundredths, 50);
        assert!(!report.log_present);
        assert!(report.entries.is_empty());
    }
}
