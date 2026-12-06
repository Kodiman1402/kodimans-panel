//! Per-site MariaDB databases: the daemon side of `Database*`.
//!
//! The database and account names are derived from the already validated slug,
//! and the prefix check (`site_`, `s_`) is what keeps `DROP DATABASE mysql` out
//! of reach even if a future change altered
//! [`panel_system::database::names_for`].

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use panel_core::Slug;
use panel_ipc::{
    DatabaseAccessReport, DatabaseDumpReport, DatabaseGrantsReport, DatabaseKilledReport,
    DatabaseProcessReport, DatabaseProcessesReport, DatabaseQueryReport, DatabaseRestoreReport,
    DatabaseStatusReport, DatabaseTableReport, DatabaseTablesReport, Response, RpcError,
};
use panel_system::database::{self, Privilege, Runner, SqlId};
use panel_system::{Result, SystemError};

use crate::deploy::Staged;
use crate::error_code;

/// Availability of the `mysql` client, for the page and `panelctl doctor`.
pub fn status(runner: &dyn Runner, client: &Path) -> Response {
    Response::Database(DatabaseStatusReport {
        available: runner.available(),
        client: client.display().to_string(),
    })
}

/// Validate the slug-derived identifiers.
fn ids(slug: &Slug) -> Result<(SqlId, SqlId)> {
    let (name, user) = database::names_for(slug.as_str());
    let db = SqlId::parse(&name)?;
    let account = SqlId::parse(&user)?;
    if !db.as_str().starts_with(database::DATABASE_PREFIX)
        || !account.as_str().starts_with(database::ACCOUNT_PREFIX)
    {
        return Err(SystemError::Other(
            "generated database name lacks the site prefix".into(),
        ));
    }
    Ok((db, account))
}

fn parse(site: &str) -> std::result::Result<Slug, Box<Response>> {
    Slug::parse(site).map_err(|err| Box::new(Response::Error(RpcError::from_validation(&err))))
}

/// Validate the slug *and* require that it names a site the daemon knows.
///
/// A database is a resource of a site. Without this check a write user could
/// create any number of databases and MariaDB accounts by inventing slugs -
/// the panel would have no row for them (the `site_databases` foreign key
/// rejects one) and no way to show or drop them again.
fn resolve(site: &str, exists: &dyn Fn(&Slug) -> bool) -> std::result::Result<Slug, Box<Response>> {
    let slug = parse(site)?;
    if !exists(&slug) {
        return Err(Box::new(Response::Error(RpcError::new(
            "not_found",
            format!("site `{slug}` does not exist"),
        ))));
    }
    Ok(slug)
}

fn failure(err: SystemError) -> Response {
    Response::Error(RpcError::new(error_code(&err), format!("MariaDB: {err}")))
}

/// Create the database, the account and the grant; idempotent, so "repair"
/// and "create" are the same request.
pub fn create(runner: &dyn Runner, exists: &dyn Fn(&Slug) -> bool, site: &str) -> Response {
    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    let (db, account) = match ids(&slug) {
        Ok(ids) => ids,
        Err(err) => return failure(err),
    };

    let password = database::new_password();
    if let Err(err) = runner.run(&database::create_script(&db, &account, &password)) {
        return failure(err);
    }

    Response::DatabaseCreated(DatabaseAccessReport {
        site: slug.as_str().to_string(),
        name: db.as_str().to_string(),
        user: account.as_str().to_string(),
        password,
    })
}

/// A new password for the existing account.
pub fn rotate(runner: &dyn Runner, exists: &dyn Fn(&Slug) -> bool, site: &str) -> Response {
    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    let (db, account) = match ids(&slug) {
        Ok(ids) => ids,
        Err(err) => return failure(err),
    };

    let password = database::new_password();
    if let Err(err) = runner.run(&database::rotate_script(&account, &password)) {
        return failure(err);
    }

    Response::DatabaseRotated(DatabaseAccessReport {
        site: slug.as_str().to_string(),
        name: db.as_str().to_string(),
        user: account.as_str().to_string(),
        password,
    })
}

/// Drop database and account. `IF EXISTS`, so a retry after a half-finished
/// deletion still answers with success.
pub fn drop_database(runner: &dyn Runner, exists: &dyn Fn(&Slug) -> bool, site: &str) -> Response {
    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    let (db, account) = match ids(&slug) {
        Ok(ids) => ids,
        Err(err) => return failure(err),
    };

    if let Err(err) = runner.run(&database::drop_script(&db, &account)) {
        return failure(err);
    }

    Response::DatabaseDropped {
        site: slug.as_str().to_string(),
    }
}

/// Tables and sizes of the site's database.
pub fn tables(runner: &dyn Runner, exists: &dyn Fn(&Slug) -> bool, site: &str) -> Response {
    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    let (db, _) = match ids(&slug) {
        Ok(ids) => ids,
        Err(err) => return failure(err),
    };

    match runner.run(&database::tables_sql(&db)) {
        Ok(stdout) => Response::DatabaseTables(DatabaseTablesReport {
            database: db.as_str().to_string(),
            tables: database::parse_tables(&stdout)
                .into_iter()
                .map(|table| DatabaseTableReport {
                    name: table.name,
                    rows: table.rows,
                    data_bytes: table.data_bytes,
                    index_bytes: table.index_bytes,
                })
                .collect(),
        }),
        Err(err) => failure(err),
    }
}

/// One read-only statement from the console (see `Request::DatabaseQuery`).
///
/// The statement is checked *before* the client runs, and the daemon answers a
/// refusal with the guard's own message so the page can show it: the request
/// carries free text, and `paneld` is root.
pub fn query(
    runner: &dyn Runner,
    exists: &dyn Fn(&Slug) -> bool,
    site: &str,
    sql: &str,
) -> Response {
    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    let (db, _) = match ids(&slug) {
        Ok(ids) => ids,
        Err(err) => return failure(err),
    };

    let statement = match database::check_read_only_query(sql) {
        Ok(statement) => statement,
        Err(err) => return Response::Error(RpcError::new("query_refused", err.to_string())),
    };

    let started = std::time::Instant::now();
    match runner.query(&db, &statement) {
        Ok(output) => Response::DatabaseQuery(DatabaseQueryReport {
            site: slug.as_str().to_string(),
            database: db.as_str().to_string(),
            sql: statement,
            columns: output.columns,
            rows: output.rows,
            truncated: output.truncated,
            milliseconds: started.elapsed().as_millis() as u64,
        }),
        Err(err) => failure(err),
    }
}

/// Every connection of the server; no slug, because a lock is host-wide.
pub fn processes(runner: &dyn Runner) -> Response {
    match runner.run(database::PROCESSLIST_SQL) {
        Ok(stdout) => Response::DatabaseProcesses(DatabaseProcessesReport {
            processes: database::parse_processes(&stdout)
                .into_iter()
                .map(|process| DatabaseProcessReport {
                    panel_database: process
                        .db
                        .as_deref()
                        .is_some_and(database::is_panel_database),
                    id: process.id,
                    user: process.user,
                    host: process.host,
                    db: process.db,
                    command: process.command,
                    time: process.time,
                    state: process.state,
                    info: process.info,
                })
                .collect(),
        }),
        Err(err) => failure(err),
    }
}

/// `Request::DatabaseKill`: end one connection of a panel database.
///
/// The list is read again instead of trusting the page: the id in the request
/// is seconds old, and a session that ended in the meantime frees its id for
/// the next client. Only a connection attached to a panel database may be
/// ended — the same rule the list uses for its button, decided here so that no
/// page can widen it.
pub fn kill(runner: &dyn Runner, id: u64) -> Response {
    let stdout = match runner.run(database::PROCESSLIST_SQL) {
        Ok(stdout) => stdout,
        Err(err) => return failure(err),
    };
    let Some(process) = database::parse_processes(&stdout)
        .into_iter()
        .find(|process| process.id == id)
    else {
        return Response::Error(RpcError::new(
            "not_found",
            format!("Die Verbindung {id} gibt es nicht mehr."),
        ));
    };
    let Some(db) = process
        .db
        .as_deref()
        .filter(|db| database::is_panel_database(db))
    else {
        let where_ = match process.db.as_deref() {
            Some(db) => format!(" (Datenbank `{db}`)"),
            None => String::new(),
        };
        return Response::Error(RpcError::new(
            "validation",
            format!(
                "Die Verbindung {id} gehört zu keiner Datenbank des Panels{where_}. \
                 Sie wird nicht beendet — `mysql`, `information_schema` und fremde Schemata \
                 sind nicht Sache des Panels."
            ),
        ));
    };

    if let Err(err) = runner.run(&database::kill_sql(id)) {
        return failure(err);
    }
    tracing::info!(
        id,
        database = db,
        seconds = process.time,
        "database connection killed"
    );

    Response::DatabaseKilled(DatabaseKilledReport {
        id,
        database: db.to_string(),
        seconds: process.time,
    })
}

/// `mysqldump` of the site's database, for the download button.
pub fn dump(runner: &dyn Runner, exists: &dyn Fn(&Slug) -> bool, site: &str) -> Response {
    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    let (db, _) = match ids(&slug) {
        Ok(ids) => ids,
        Err(err) => return failure(err),
    };

    match runner.dump(&db) {
        Ok(script) => Response::DatabaseDump(DatabaseDumpReport {
            database: db.as_str().to_string(),
            script,
        }),
        Err(err) => failure(err),
    }
}

/// Which privileges the site account has on the site database.
pub fn grants(runner: &dyn Runner, exists: &dyn Fn(&Slug) -> bool, site: &str) -> Response {
    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    let (db, account) = match ids(&slug) {
        Ok(ids) => ids,
        Err(err) => return failure(err),
    };

    match runner.grants(&db, &account) {
        Ok(granted) => Response::DatabaseGrants(grants_report(&db, &account, &granted)),
        Err(err) => failure(err),
    }
}

/// Replace the account's privileges; the list is closed and must not be empty.
pub fn grant_save(
    runner: &dyn Runner,
    exists: &dyn Fn(&Slug) -> bool,
    site: &str,
    privileges: &[String],
) -> Response {
    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    let (db, account) = match ids(&slug) {
        Ok(ids) => ids,
        Err(err) => return failure(err),
    };

    let mut chosen = Vec::with_capacity(privileges.len());
    for raw in privileges {
        let Some(privilege) = Privilege::parse(raw) else {
            return Response::Error(RpcError::new(
                "validation",
                format!("`{raw}` ist kein Recht, das das Panel vergeben kann."),
            ));
        };
        chosen.push(privilege);
    }
    let script = match database::grant_script(&db, &account, &chosen) {
        Ok(script) => script,
        Err(err) => {
            return Response::Error(RpcError::new(error_code(&err), err.to_string()));
        }
    };
    if let Err(err) = runner.run(&script) {
        return failure(err);
    }

    // The answer is the canonical list, not the form's order: the page that
    // follows the redirect asks for `SHOW GRANTS` again and shows the truth.
    Response::DatabaseGrants(grants_report(&db, &account, &database::canonical(&chosen)))
}

/// The report both the read and the save answer with.
fn grants_report(
    db: &SqlId,
    account: &SqlId,
    granted: &[database::Privilege],
) -> DatabaseGrantsReport {
    DatabaseGrantsReport {
        database: db.as_str().to_string(),
        account: account.as_str().to_string(),
        granted: granted
            .iter()
            .map(|privilege| privilege.key().to_string())
            .collect(),
        available: database::Privilege::ALL
            .iter()
            .map(|privilege| privilege.key().to_string())
            .collect(),
    }
}

/// `Request::DatabaseRestore`: import an uploaded dump into the site database.
///
/// The order is the point. A full dump of the *current* state is written to
/// `dumps` first, and a failed dump aborts the restore: `mysqldump` is the only
/// way back from "the upload replaced a working shop with a stale copy", so the
/// panel refuses to trade one unknown state for another.
///
/// `staged` is the finished upload from [`crate::deploy::Uploads::take`]. It is
/// removed by its `Drop` on every path out of this function.
pub fn restore(
    runner: &dyn Runner,
    exists: &dyn Fn(&Slug) -> bool,
    dumps: &Path,
    site: &str,
    staged: Option<Staged>,
) -> Response {
    let Some(staged) = staged else {
        return Response::Error(RpcError::new(
            "not_found",
            "Der Upload ist unbekannt oder wurde bereits verarbeitet.",
        ));
    };

    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    if staged.slug.as_ref() != Some(&slug) {
        let message = match &staged.slug {
            Some(owner) => format!("Der Upload gehört zu Site `{owner}`, nicht zu `{slug}`."),
            None => format!(
                "Der Upload wurde ohne Site geöffnet und lässt sich nicht als Dump für `{slug}` \
                 einspielen."
            ),
        };
        return Response::Error(RpcError::new("not_found", message));
    }
    let (db, _) = match ids(&slug) {
        Ok(ids) => ids,
        Err(err) => return failure(err),
    };

    // The safety copy goes into `<dumps>/`. Allocating the name first and then
    // streaming the dump into it keeps `paneld`'s memory flat: a production
    // database is not a download button, and buffering it would be the one
    // moment the panel is guaranteed to be under memory pressure.
    //
    // `0700`, because `paneld.service` runs with `UMask=0022`: the files are
    // `0600`, and the directory must not tell a local user which database was
    // restored when either.
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    if let Err(err) = builder.create(dumps) {
        return Response::Error(RpcError::new(
            "io",
            format!(
                "Das Verzeichnis für Sicherungen `{}` konnte nicht angelegt werden, nichts geändert: {err}",
                dumps.display()
            ),
        ));
    }
    let (backup, backup_path) = free_backup_name(dumps, &db, database::unix_now());
    let backup_bytes = match runner.dump_to(&db, &backup_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Response::Error(RpcError::new(
                error_code(&err),
                format!("Sicherung vor dem Einspielen fehlgeschlagen, nichts geändert: {err}"),
            ))
        }
    };

    if let Err(err) = runner.import(&db, &staged.path) {
        return Response::Error(RpcError::new(
            error_code(&err),
            format!("Import fehlgeschlagen; die Sicherung liegt als `{backup}`: {err}"),
        ));
    }

    tracing::info!(
        site = %slug,
        database = %db.as_str(),
        bytes = staged.bytes,
        backup = %backup,
        backup_bytes,
        "database restored"
    );

    Response::DatabaseRestored(DatabaseRestoreReport {
        database: db.as_str().to_string(),
        backup,
        bytes: staged.bytes,
    })
}

/// A name for the safety copy that is still free.
///
/// [`database::backup_name`] stamps whole seconds, so two restores of a small
/// database can land in the same second — and [`Runner::dump_to`] refuses to
/// overwrite an existing file, because the older copy is the one further back
/// in time. A restore without a safety copy must not happen at all, so the name
/// gets a counter instead of an error. `unix` is a parameter so the collision
/// is testable without waiting for a clock.
fn free_backup_name(dir: &Path, db: &SqlId, unix: u64) -> (String, PathBuf) {
    let stamp = database::backup_name(db, unix);
    let stem = stamp.trim_end_matches(".sql");
    for attempt in 1..=99u32 {
        let name = if attempt == 1 {
            stamp.clone()
        } else {
            format!("{stem}-{attempt}.sql")
        };
        let path = dir.join(&name);
        if !path.exists() {
            return (name, path);
        }
    }
    // Ninety-nine restores inside one second do not happen; returning the plain
    // name lets `dump_to` report the collision instead of spinning here.
    (stamp.clone(), dir.join(stamp))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use panel_system::database::QueryOutput;

    struct Fake {
        fail: bool,
        /// Only the import fails; the dump that precedes it still works.
        import_fails: bool,
        /// Only the `KILL` fails; the list that precedes it still works.
        kill_fails: bool,
        available: bool,
        /// What `SHOW GRANTS` prints, as `create_script` would leave it.
        grant_lines: String,
        /// What `information_schema.PROCESSLIST` prints.
        process_lines: String,
        calls: Mutex<Vec<String>>,
        imports: Mutex<Vec<(String, PathBuf)>>,
        /// Statements the console ran, with the database they addressed.
        queries: Mutex<Vec<(String, String)>>,
        /// Whether the last console answer claims a truncation.
        truncated: bool,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                fail: false,
                import_fails: false,
                kill_fails: false,
                available: true,
                grant_lines: "GRANT USAGE ON *.* TO `s_demo`@`localhost`\n\
                              GRANT SELECT, INSERT ON `site_demo`.* TO `s_demo`@`localhost`\n"
                    .to_string(),
                process_lines: "4711\ts_demo\tlocalhost\tsite_demo\tQuery\t132\tSending data\tSELECT SLEEP(600)\n\
                                4712\troot\tlocalhost\tmysql\tQuery\t1\texecuting\tSELECT 1\n\
                                4713\troot\tlocalhost\tinformation_schema\tQuery\t0\texecuting\tSELECT 2\n\
                                4714\troot\tlocalhost\tNULL\tSleep\t9\tNULL\tNULL\n"
                    .to_string(),
                calls: Mutex::new(Vec::new()),
                imports: Mutex::new(Vec::new()),
                queries: Mutex::new(Vec::new()),
                truncated: false,
            }
        }
    }

    impl Runner for Fake {
        fn run(&self, sql: &str) -> Result<String> {
            if self.fail {
                return Err(SystemError::Command {
                    cmd: "mysql".into(),
                    stderr: "Access denied for user 'root'@'localhost'".into(),
                });
            }
            self.calls.lock().unwrap().push(sql.to_string());
            if sql.starts_with("SHOW GRANTS") {
                return Ok(self.grant_lines.clone());
            }
            if sql == database::PROCESSLIST_SQL {
                return Ok(self.process_lines.clone());
            }
            if self.kill_fails && sql.starts_with("KILL ") {
                return Err(SystemError::Command {
                    cmd: "mysql".into(),
                    stderr: "Access denied for user 'root'@'localhost'".into(),
                });
            }
            Ok(String::new())
        }

        fn available(&self) -> bool {
            self.available
        }

        fn dump(&self, db: &SqlId) -> Result<String> {
            if self.fail {
                return Err(SystemError::Command {
                    cmd: "mysqldump".into(),
                    stderr: "Access denied".into(),
                });
            }
            Ok(format!("-- dump of {}\n", db.as_str()))
        }

        /// Mirrors `CommandRunner::dump_to`: a non-zero exit leaves no file.
        fn dump_to(&self, db: &SqlId, path: &Path) -> Result<u64> {
            if self.fail {
                return Err(SystemError::Command {
                    cmd: "mysqldump (dump)".into(),
                    stderr: "Access denied".into(),
                });
            }
            let script = format!("-- dump of {}\n", db.as_str());
            std::fs::write(path, &script).map_err(|err| SystemError::io(path, err))?;
            Ok(script.len() as u64)
        }

        fn import(&self, db: &SqlId, path: &Path) -> Result<()> {
            if self.fail || self.import_fails {
                return Err(SystemError::Command {
                    cmd: "mysql (import)".into(),
                    stderr: "ERROR 1064 (42000) at line 7: You have an error in your SQL syntax"
                        .into(),
                });
            }
            self.imports
                .lock()
                .unwrap()
                .push((db.as_str().to_string(), path.to_path_buf()));
            Ok(())
        }

        fn query(&self, db: &SqlId, sql: &str) -> Result<QueryOutput> {
            if self.fail {
                return Err(SystemError::Command {
                    cmd: "mysql (query)".into(),
                    stderr: "Access denied for user 'root'@'localhost'".into(),
                });
            }
            self.queries
                .lock()
                .unwrap()
                .push((db.as_str().to_string(), sql.to_string()));
            Ok(QueryOutput {
                columns: vec!["ID".into(), "post_title".into()],
                rows: vec![vec!["1".into(), "Hallo".into()]],
                truncated: self.truncated,
            })
        }
    }

    fn access(response: Response) -> DatabaseAccessReport {
        match response {
            Response::DatabaseCreated(report) | Response::DatabaseRotated(report) => report,
            other => panic!("unexpected response: {other:?}"),
        }
    }

    /// Every site the tests name exists.
    fn known(_: &Slug) -> bool {
        true
    }

    #[test]
    fn creates_a_prefixed_database_and_account() {
        let fake = Fake::new();
        let report = access(create(&fake, &known, "demo"));

        assert_eq!(report.site, "demo");
        assert_eq!(report.name, "site_demo");
        assert_eq!(report.user, "s_demo");
        assert_eq!(report.password.len(), 24);

        let sql = fake.calls.lock().unwrap()[0].clone();
        assert!(
            sql.contains("CREATE DATABASE IF NOT EXISTS `site_demo`"),
            "{sql}"
        );
        assert!(
            sql.contains("CREATE USER IF NOT EXISTS 's_demo'@'localhost'"),
            "{sql}"
        );
        assert!(
            sql.contains(&format!("IDENTIFIED BY '{}'", report.password)),
            "{sql}"
        );
        assert!(
            sql.contains("GRANT ALL PRIVILEGES ON `site_demo`.* TO 's_demo'@'localhost'"),
            "{sql}"
        );
    }

    #[test]
    fn rotates_and_drops_the_same_names() {
        let fake = Fake::new();
        let rotated = access(rotate(&fake, &known, "my-shop"));
        assert_eq!(rotated.name, "site_my_shop");
        assert_eq!(rotated.user, "s_my_shop");

        match drop_database(&fake, &known, "my-shop") {
            Response::DatabaseDropped { site } => assert_eq!(site, "my-shop"),
            other => panic!("unexpected response: {other:?}"),
        }

        let calls = fake.calls.lock().unwrap();
        assert!(calls[0].starts_with("ALTER USER 's_my_shop'@'localhost'"));
        assert!(calls[1].contains("DROP DATABASE IF EXISTS `site_my_shop`"));
        assert!(calls[1].contains("DROP USER IF EXISTS 's_my_shop'@'localhost'"));
    }

    #[test]
    fn a_long_slug_keeps_the_prefix_and_the_limit() {
        let fake = Fake::new();
        let long = "a".repeat(40);
        let report = access(create(&fake, &known, &long));
        assert_eq!(report.name, format!("site_{long}"));
        assert!(report.user.len() <= 32, "{}", report.user);
        assert!(report.user.starts_with("s_"));
    }

    #[test]
    fn rejects_an_invalid_slug_before_touching_the_database() {
        let fake = Fake::new();
        match create(&fake, &known, "Demo") {
            Response::Error(error) => assert_eq!(error.code, "validation"),
            other => panic!("unexpected response: {other:?}"),
        }
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    /// The bug this guard exists for: a slug that parses fine but names no
    /// site must not reach MariaDB, or the panel leaves an orphan database
    /// behind that it can never show or drop.
    #[test]
    fn a_site_that_does_not_exist_creates_nothing() {
        let fake = Fake::new();
        let unknown = |_: &Slug| false;
        for response in [
            create(&fake, &unknown, "gibtsnicht"),
            rotate(&fake, &unknown, "gibtsnicht"),
            drop_database(&fake, &unknown, "gibtsnicht"),
        ] {
            match response {
                Response::Error(error) => {
                    assert_eq!(error.code, "not_found", "{}", error.message);
                    assert!(error.message.contains("gibtsnicht"), "{}", error.message);
                }
                other => panic!("unexpected response: {other:?}"),
            }
        }
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn reports_the_client_error_without_echoing_the_sql() {
        let fake = Fake {
            fail: true,
            ..Fake::new()
        };
        match create(&fake, &known, "demo") {
            Response::Error(error) => {
                assert!(error.message.contains("MariaDB"), "{}", error.message);
                assert!(error.message.contains("Access denied"), "{}", error.message);
                assert!(
                    !error.message.contains("IDENTIFIED BY"),
                    "the password must never appear in an error: {}",
                    error.message
                );
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn status_names_the_client() {
        let fake = Fake::new();
        match status(&fake, Path::new("/usr/bin/mysql")) {
            Response::Database(report) => {
                assert!(report.available);
                assert_eq!(report.client, "/usr/bin/mysql");
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    /// The page shows what MariaDB says, not what the panel once granted: a
    /// hand-edited account is the case this read exists for.
    #[test]
    fn grants_report_what_show_grants_prints() {
        let fake = Fake::new();
        match grants(&fake, &known, "demo") {
            Response::DatabaseGrants(report) => {
                assert_eq!(report.database, "site_demo");
                assert_eq!(report.account, "s_demo");
                assert_eq!(report.granted, vec!["select", "insert"]);
                assert_eq!(report.available.len(), 10, "the form's fixed list");
                assert_eq!(report.available[8], "lock_tables");
            }
            other => panic!("unexpected response: {other:?}"),
        }
        assert_eq!(
            fake.calls.lock().unwrap()[0],
            "SHOW GRANTS FOR 's_demo'@'localhost';"
        );
    }

    /// One run, not two: a crash between revoke and grant would leave the site
    /// without any privilege at all.
    #[test]
    fn saving_grants_sends_one_script_in_canonical_order() {
        let fake = Fake::new();
        let form = vec![
            "insert".to_string(),
            "select".to_string(),
            "insert".to_string(),
        ];
        match grant_save(&fake, &known, "demo", &form) {
            Response::DatabaseGrants(report) => {
                assert_eq!(report.granted, vec!["select", "insert"]);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let calls = fake.calls.lock().unwrap();
        assert_eq!(
            calls.len(),
            1,
            "revoke and grant travel together: {calls:?}"
        );
        assert!(
            calls[0].contains("REVOKE ALL PRIVILEGES ON `site_demo`.* FROM 's_demo'@'localhost';"),
            "{}",
            calls[0]
        );
        assert!(
            calls[0].contains("GRANT SELECT, INSERT ON `site_demo`.* TO 's_demo'@'localhost';"),
            "{}",
            calls[0]
        );
        assert!(
            !calls[0].contains("*.*"),
            "a host-wide grant is not the panel's: {}",
            calls[0]
        );
    }

    /// Nothing is sent when the form cannot be honoured: no empty grant list,
    /// no word that is not on the panel's list — and no SQL injection attempt
    /// travelling as a "privilege".
    #[test]
    fn saving_grants_refuses_an_empty_or_unknown_list() {
        let fake = Fake::new();
        for form in [
            Vec::new(),
            vec!["grant_option".to_string()],
            vec!["ALL PRIVILEGES".to_string()],
            vec!["select; DROP DATABASE mysql; --".to_string()],
        ] {
            match grant_save(&fake, &known, "demo", &form) {
                Response::Error(error) => {
                    assert_eq!(error.code, "validation", "{}", error.message);
                }
                other => panic!("unexpected response: {other:?}"),
            }
        }
        assert!(
            fake.calls.lock().unwrap().is_empty(),
            "MariaDB must not see a rejected form"
        );
    }

    /// The kill button appears where the daemon says it belongs. The page has
    /// no opinion of its own about what a panel database is.
    #[test]
    fn the_process_list_marks_only_panel_databases() {
        let fake = Fake::new();
        match processes(&fake) {
            Response::DatabaseProcesses(report) => {
                let flags: Vec<bool> = report
                    .processes
                    .iter()
                    .map(|process| process.panel_database)
                    .collect();
                assert_eq!(flags, vec![true, false, false, false]);
                assert_eq!(
                    report.processes[0].info.as_deref(),
                    Some("SELECT SLEEP(600)")
                );
                // A sleeping connection runs nothing, and a NULL database is
                // not a database name.
                assert_eq!(report.processes[3].info, None);
                assert_eq!(report.processes[3].db, None);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    /// Two statements: the list is read again, then exactly one `KILL`.
    #[test]
    fn kills_a_connection_of_a_panel_database() {
        let fake = Fake::new();
        match kill(&fake, 4711) {
            Response::DatabaseKilled(report) => {
                assert_eq!(report.id, 4711);
                assert_eq!(report.database, "site_demo");
                assert_eq!(report.seconds, 132);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "list, then kill: {calls:?}");
        assert_eq!(calls[0], database::PROCESSLIST_SQL);
        assert_eq!(calls[1], "KILL 4711;");
    }

    /// The rule of the feature: `mysql`, `information_schema` and a connection
    /// without a database are not the panel's — and an id from a stale page
    /// must not end whichever session has it now.
    #[test]
    fn refuses_a_foreign_database_and_an_id_that_is_gone() {
        let fake = Fake::new();
        for (id, code) in [
            (4712, "validation"),
            (4713, "validation"),
            (4714, "validation"),
            (9999, "not_found"),
        ] {
            match kill(&fake, id) {
                Response::Error(error) => assert_eq!(error.code, code, "{}", error.message),
                other => panic!("unexpected response: {other:?}"),
            }
        }

        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 4, "each attempt reads the list: {calls:?}");
        assert!(
            calls.iter().all(|sql| sql == database::PROCESSLIST_SQL),
            "nothing may be killed that the panel does not own: {calls:?}"
        );
    }

    #[test]
    fn a_kill_that_mariadb_refuses_is_reported_without_the_statement() {
        let fake = Fake {
            kill_fails: true,
            ..Fake::new()
        };
        match kill(&fake, 4711) {
            Response::Error(error) => {
                assert!(error.message.contains("MariaDB"), "{}", error.message);
                assert!(error.message.contains("Access denied"), "{}", error.message);
                assert!(
                    !error.message.contains("KILL 4711"),
                    "the statement is not what the operator needs: {}",
                    error.message
                );
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    /// A finished upload, as `Uploads::take` hands it over.
    fn upload_at(dir: &Path, site: &str, bytes: u64) -> Staged {
        let path = dir.join("staged.upload");
        std::fs::write(&path, "-- restored state\n").unwrap();
        Staged {
            slug: Some(Slug::parse(site).unwrap()),
            path,
            bytes,
        }
    }

    #[test]
    fn a_restore_writes_the_backup_before_it_imports() {
        let fake = Fake::new();
        let dumps = tempfile::tempdir().unwrap();
        let uploads = tempfile::tempdir().unwrap();
        let staged = upload_at(uploads.path(), "demo", 12);

        let report = match restore(&fake, &known, dumps.path(), "demo", Some(staged)) {
            Response::DatabaseRestored(report) => report,
            other => panic!("unexpected response: {other:?}"),
        };

        assert_eq!(report.database, "site_demo");
        assert_eq!(report.bytes, 12);
        assert!(
            report.backup.starts_with("site_demo-restore-"),
            "{}",
            report.backup
        );

        let backup = dumps.path().join(&report.backup);
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            "-- dump of site_demo\n",
            "the copy must hold the state before the import"
        );

        let imports = fake.imports.lock().unwrap();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].0, "site_demo");
        assert!(
            !imports[0].1.exists(),
            "the staged copy must be gone once the import is over"
        );
    }

    /// The dumps directory is created on first use: a fresh install has none,
    /// and "keine Sicherung, kein Import" must not turn into a setup error.
    #[test]
    fn a_missing_dump_directory_is_created() {
        let fake = Fake::new();
        let root = tempfile::tempdir().unwrap();
        let dumps = root.path().join("var/backups/dumps");
        let uploads = tempfile::tempdir().unwrap();
        let staged = upload_at(uploads.path(), "demo", 12);

        let report = match restore(&fake, &known, &dumps, "demo", Some(staged)) {
            Response::DatabaseRestored(report) => report,
            other => panic!("unexpected response: {other:?}"),
        };
        assert!(
            dumps.join(&report.backup).exists(),
            "the copy belongs into the created directory"
        );
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&dumps).unwrap().permissions(),
        ) & 0o777;
        assert_eq!(
            mode, 0o700,
            "the directory name alone says which database was restored when"
        );
    }

    /// Two restores inside the same second must produce two files: the second
    /// safety copy is the one closer to the state the operator wants back.
    #[test]
    fn a_second_restore_in_the_same_second_gets_its_own_name() {
        let dir = tempfile::tempdir().unwrap();
        let (db, _) = ids(&Slug::parse("demo").unwrap()).unwrap();
        let unix = 1_767_961_200;

        let (first, first_path) = free_backup_name(dir.path(), &db, unix);
        std::fs::write(&first_path, "-- first\n").unwrap();
        let (second, second_path) = free_backup_name(dir.path(), &db, unix);

        assert_eq!(first, "site_demo-restore-1767961200.sql");
        assert_eq!(second, "site_demo-restore-1767961200-2.sql");
        assert!(!second_path.exists(), "the name is reserved, not created");
        assert_eq!(std::fs::read_to_string(&first_path).unwrap(), "-- first\n");
    }

    #[test]
    fn a_failed_backup_aborts_before_the_import() {
        let fake = Fake {
            fail: true,
            ..Fake::new()
        };
        let dumps = tempfile::tempdir().unwrap();
        let uploads = tempfile::tempdir().unwrap();
        let staged = upload_at(uploads.path(), "demo", 12);

        match restore(&fake, &known, dumps.path(), "demo", Some(staged)) {
            Response::Error(error) => {
                assert!(
                    error.message.contains("fehlgeschlagen"),
                    "{}",
                    error.message
                );
                assert!(
                    error.message.contains("nichts geändert"),
                    "{}",
                    error.message
                );
            }
            other => panic!("unexpected response: {other:?}"),
        }
        assert!(
            fake.imports.lock().unwrap().is_empty(),
            "no import without a backup"
        );
        assert_eq!(
            std::fs::read_dir(dumps.path()).unwrap().count(),
            0,
            "no half-written backup file"
        );
    }

    #[test]
    fn a_failed_import_keeps_the_backup_and_names_it() {
        let fake = Fake {
            import_fails: true,
            ..Fake::new()
        };
        let dumps = tempfile::tempdir().unwrap();
        let uploads = tempfile::tempdir().unwrap();
        let staged = upload_at(uploads.path(), "demo", 12);

        match restore(&fake, &known, dumps.path(), "demo", Some(staged)) {
            Response::Error(error) => {
                assert!(
                    error.message.contains("Sicherung liegt als"),
                    "{}",
                    error.message
                );
                assert!(error.message.contains("ERROR 1064"), "{}", error.message);
            }
            other => panic!("unexpected response: {other:?}"),
        }
        assert_eq!(
            std::fs::read_dir(dumps.path()).unwrap().count(),
            1,
            "the backup is the way back and must survive"
        );
    }

    /// The upload id is opaque, so a client could try it on another site. The
    /// staging file is discarded either way: it holds data of the first site.
    #[test]
    fn an_upload_of_another_site_is_refused_and_discarded() {
        let fake = Fake::new();
        let dumps = tempfile::tempdir().unwrap();
        let uploads = tempfile::tempdir().unwrap();
        let staged = upload_at(uploads.path(), "shop", 12);
        let path = staged.path.clone();

        match restore(&fake, &known, dumps.path(), "demo", Some(staged)) {
            Response::Error(error) => {
                assert_eq!(error.code, "not_found");
                assert!(error.message.contains("shop"), "{}", error.message);
            }
            other => panic!("unexpected response: {other:?}"),
        }
        assert!(!path.exists(), "the foreign upload must not stay on disk");
        assert!(fake.imports.lock().unwrap().is_empty());
        assert_eq!(
            std::fs::read_dir(dumps.path()).unwrap().count(),
            0,
            "no dump is taken for the wrong site"
        );
    }

    #[test]
    fn an_unknown_upload_is_refused() {
        let fake = Fake::new();
        let dumps = tempfile::tempdir().unwrap();
        match restore(&fake, &known, dumps.path(), "demo", None) {
            Response::Error(error) => assert_eq!(error.code, "not_found"),
            other => panic!("unexpected response: {other:?}"),
        }
        assert!(fake.imports.lock().unwrap().is_empty());
    }

    #[test]
    fn the_console_runs_a_select_against_the_site_database() {
        let fake = Fake::new();
        match query(
            &fake,
            &known,
            "demo",
            "  SELECT ID, post_title FROM wp_posts;  ",
        ) {
            Response::DatabaseQuery(report) => {
                assert_eq!(report.site, "demo");
                assert_eq!(report.database, "site_demo");
                // The statement reaches the client normalised, without `;`.
                assert_eq!(report.sql, "SELECT ID, post_title FROM wp_posts");
                assert_eq!(report.columns, vec!["ID", "post_title"]);
                assert_eq!(
                    report.rows,
                    vec![vec!["1".to_string(), "Hallo".to_string()]]
                );
                assert!(!report.truncated);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let queries = fake.queries.lock().unwrap();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].0, "site_demo");
        assert_eq!(queries[0].1, "SELECT ID, post_title FROM wp_posts");
    }

    /// A write never reaches the client: the guard answers, the fake sees
    /// nothing.
    #[test]
    fn the_console_refuses_a_writing_statement() {
        let fake = Fake::new();
        for bad in [
            "DELETE FROM wp_posts",
            "DROP TABLE wp_posts",
            "SELECT 1\n\\! id",
            "SELECT 1; DROP TABLE wp_posts",
        ] {
            match query(&fake, &known, "demo", bad) {
                Response::Error(error) => assert_eq!(error.code, "query_refused", "{bad}"),
                other => panic!("unexpected response for `{bad}`: {other:?}"),
            }
        }
        assert!(fake.queries.lock().unwrap().is_empty());
    }

    #[test]
    fn a_truncated_result_is_flagged() {
        let mut fake = Fake::new();
        fake.truncated = true;
        match query(&fake, &known, "demo", "SELECT * FROM wp_posts") {
            Response::DatabaseQuery(report) => assert!(report.truncated),
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
