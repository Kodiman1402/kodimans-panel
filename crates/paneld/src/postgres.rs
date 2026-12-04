//! `Request::Postgres*`: PostgreSQL als zweite Engine.
//!
//! Das Panel **verwaltet** MariaDB (`crate::database`) site-gebunden; PostgreSQL
//! wird seit Welle 13 als eigene Fläche verwaltet — eigenständige Datenbanken
//! mit eigenem Eintrag in `pg_databases`, nicht an eine Site gebunden. Der
//! lesende Teil (`status`) ist absichtlich fehlertolerant: ein fehlendes `psql`
//! und ein nicht antwortender Server sind zwei verschiedene Zustände im Bericht.
//!
//! Jeder Aufruf läuft als Systembenutzer `postgres` über `runuser`, weil die
//! Peer-Authentifizierung des Sockets nur den akzeptiert — als `root` bekäme
//! das Panel „Peer authentication failed“, egal welches Passwort es mitgäbe.
//!
//! Die Namensgrenze liegt in `pgsql::pair`: eine Datenbank heißt `site_<stem>`,
//! ihre Rolle `s_<stem>`, und beide müssen zusammenpassen. Damit ist
//! `DROP DATABASE postgres` aus einem Formular unerreichbar — auch dann, wenn
//! jemand den Request von Hand schickt.

use panel_ipc::{
    PostgresAccessReport, PostgresActivityReport, PostgresDatabaseReport, PostgresDumpReport,
    PostgresProcessReport, PostgresReport, PostgresTableReport, PostgresTablesReport, Response,
    RpcError,
};
use panel_system::database;
use panel_system::pgsql::{self, Runner};
use panel_system::SystemError;

use crate::error_code;

/// Read the state of the local PostgreSQL cluster.
pub fn status(runner: &dyn Runner) -> Response {
    if !runner.available() {
        return Response::Postgres(PostgresReport {
            available: false,
            reachable: false,
            version: None,
            databases: Vec::new(),
            note: Some(
                "`psql` ist auf diesem Server nicht installiert — ohne den Client kann das \
                 Panel PostgreSQL nicht lesen."
                    .into(),
            ),
        });
    }

    // Erst die Version, dann die Datenbanken: Scheitert der erste Aufruf, ist
    // der Server nicht erreichbar, und der zweite Fehler wäre nur eine
    // Wiederholung derselben Ursache.
    let version = match runner.version() {
        Ok(version) => version,
        Err(err) => {
            return Response::Postgres(PostgresReport {
                available: true,
                reachable: false,
                version: None,
                databases: Vec::new(),
                note: Some(format!("Der PostgreSQL-Server antwortet nicht: {err}")),
            })
        }
    };

    let databases = match runner.databases() {
        Ok(databases) => databases,
        Err(err) => {
            return Response::Postgres(PostgresReport {
                available: true,
                reachable: true,
                version,
                databases: Vec::new(),
                note: Some(format!("Die Datenbanken ließen sich nicht lesen: {err}")),
            })
        }
    };

    tracing::debug!(databases = databases.len(), "postgres state read");
    Response::Postgres(PostgresReport {
        available: true,
        reachable: true,
        version,
        databases: databases
            .into_iter()
            .map(|database| PostgresDatabaseReport {
                name: database.name,
                owner: database.owner,
                bytes: database.bytes,
            })
            .collect(),
        note: None,
    })
}

/// Der gemeinsame Weg für alles, was einen Namen trägt: Prüfen, ableiten,
/// ausführen. Ein Fehler in der Prüfung ist ein `validation`-Fehler (das Web
/// zeigt ihn als 422 mit der Meldung von hier).
fn checked(
    database: &str,
    role: &str,
) -> std::result::Result<(pgsql::PgId, pgsql::PgId), Box<Response>> {
    pgsql::pair(database, role).map_err(|err| {
        Box::new(Response::Error(RpcError::new(
            error_code(&err),
            err.to_string(),
        )))
    })
}

fn failure(err: SystemError) -> Response {
    Response::Error(RpcError::new(
        error_code(&err),
        format!("PostgreSQL: {err}"),
    ))
}

/// Create the database, its role and the grants; idempotent, so "repair" and
/// "create" are the same request.
///
/// `name` is the short name from the form; the daemon derives `site_<stem>` and
/// `s_<stem>` and refuses anything a `CREATE DATABASE` could turn into a
/// different name than the page shows.
pub fn create(runner: &dyn Runner, name: &str) -> Response {
    let (db, role) = match pgsql::ids_for(name) {
        Ok(ids) => ids,
        Err(err) => return Response::Error(RpcError::new(error_code(&err), err.to_string())),
    };

    let password = database::new_password();
    if let Err(err) = runner.run(&pgsql::create_script(&db, &role, &password)) {
        return failure(err);
    }

    Response::PostgresCreated(PostgresAccessReport {
        database: db.as_str().to_string(),
        role: role.as_str().to_string(),
        password,
    })
}

/// A new password for the existing role.
///
/// `role` is checked against `database` (see `pgsql::pair`): the request cannot
/// give a foreign role a new password, and `s_<stem>` is the only role a
/// `site_<stem>` database can be paired with.
pub fn rotate(runner: &dyn Runner, database: &str, role: &str) -> Response {
    let (db, role) = match checked(database, role) {
        Ok(ids) => ids,
        Err(response) => return *response,
    };

    let password = database::new_password();
    if let Err(err) = runner.run(&pgsql::rotate_script(&role, &password)) {
        return failure(err);
    }

    Response::PostgresRotated(PostgresAccessReport {
        database: db.as_str().to_string(),
        role: role.as_str().to_string(),
        password,
    })
}

/// Drop database **and** role, in the only order that works.
pub fn drop_database(runner: &dyn Runner, database: &str, role: &str) -> Response {
    let (db, role) = match checked(database, role) {
        Ok(ids) => ids,
        Err(response) => return *response,
    };

    if let Err(err) = runner.run(&pgsql::drop_script(&db, &role)) {
        return failure(err);
    }

    Response::PostgresDropped {
        database: db.as_str().to_string(),
    }
}

/// Prüft einen **einzelnen** Datenbanknamen (Tabellen, Dump).
///
/// Dieselbe Grenze wie [`checked`], nur ohne Rolle im Request: Die Rolle wird
/// aus dem Namen abgeleitet und das Paar trotzdem geprüft — sonst wäre `tables`
/// der Weg, einen fremden Namen bis in eine Abfrage zu tragen. `verb` steht in
/// der Meldung, damit sie sagt, was verweigert wurde.
fn single(database: &str, verb: &str) -> std::result::Result<pgsql::PgId, Box<Response>> {
    let stem = database
        .trim()
        .strip_prefix(pgsql::DATABASE_PREFIX)
        .filter(|stem| !stem.is_empty());
    let Some(stem) = stem else {
        return Err(Box::new(Response::Error(RpcError::new(
            "validation",
            format!(
                "`{database}` beginnt nicht mit `{}` — das Panel {verb} nur eigene Datenbanken.",
                pgsql::DATABASE_PREFIX
            ),
        ))));
    };
    let role = format!("{}{stem}", pgsql::ROLE_PREFIX);
    checked(database, &role).map(|(db, _)| db)
}

/// Tables and sizes of one panel-owned database.
pub fn tables(runner: &dyn Runner, database: &str) -> Response {
    let db = match single(database, "liest") {
        Ok(db) => db,
        Err(response) => return *response,
    };

    match runner.tables(&db) {
        Ok(tables) => Response::PostgresTables(PostgresTablesReport {
            database: db.as_str().to_string(),
            tables: tables
                .into_iter()
                .map(|table| PostgresTableReport {
                    name: table.name,
                    rows: table.rows,
                    bytes: table.bytes,
                })
                .collect(),
        }),
        Err(err) => failure(err),
    }
}

/// Connections of the whole cluster.
pub fn activity(runner: &dyn Runner) -> Response {
    match runner.activity() {
        Ok(activity) => Response::PostgresActivity(PostgresActivityReport {
            processes: activity
                .into_iter()
                .map(|process| PostgresProcessReport {
                    pid: process.pid,
                    user: process.user,
                    database: process.database,
                    state: process.state,
                    client: process.client,
                    seconds: process.seconds,
                    query: process.query,
                })
                .collect(),
        }),
        Err(err) => failure(err),
    }
}

/// `pg_dump` of one panel-owned database.
pub fn dump(runner: &dyn Runner, database: &str) -> Response {
    let db = match single(database, "sichert") {
        Ok(db) => db,
        Err(response) => return *response,
    };

    match runner.dump(&db) {
        Ok(script) => Response::PostgresDump(PostgresDumpReport {
            database: db.as_str().to_string(),
            script,
        }),
        Err(err) => failure(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgsql::PgId;
    use std::sync::Mutex;

    struct Fake {
        installed: bool,
        version: bool,
        databases: Option<&'static str>,
        /// Antwort auf [`pgsql::TABLES_SQL`]; `None` = Fehler.
        tables: Option<&'static str>,
        /// Antwort auf [`pgsql::ACTIVITY_SQL`]; `None` = Fehler.
        activity: Option<&'static str>,
        /// Antwort auf `pg_dump`; `None` = Fehler.
        dump: Option<&'static str>,
        /// Lässt jeden Schreibaufruf scheitern (`CREATE`, `ALTER`, `DROP`).
        broken: bool,
        calls: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(version: bool, databases: Option<&'static str>) -> Self {
            Self {
                installed: true,
                version,
                databases,
                tables: None,
                activity: None,
                dump: None,
                broken: false,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    fn command_error(stderr: &str) -> SystemError {
        SystemError::Command {
            cmd: "psql -d postgres".into(),
            stderr: stderr.into(),
        }
    }

    impl Runner for Fake {
        fn run(&self, sql: &str) -> panel_system::Result<String> {
            self.calls.lock().unwrap().push(sql.to_string());
            if sql.contains("version()") {
                return if self.version {
                    Ok("PostgreSQL 16.4 (Ubuntu 16.4-1) on x86_64-pc-linux-gnu\n".to_string())
                } else {
                    Err(command_error("psql: error: connection to server failed"))
                };
            }
            if self.broken {
                return Err(command_error("ERROR:  role \"s_demo\" does not exist"));
            }
            if sql == pgsql::ACTIVITY_SQL {
                return match self.activity {
                    Some(stdout) => Ok(stdout.to_string()),
                    None => Err(command_error("permission denied for view pg_stat_activity")),
                };
            }
            if sql == pgsql::DATABASES_SQL {
                return match self.databases {
                    Some(stdout) => Ok(stdout.to_string()),
                    None => Err(command_error("permission denied")),
                };
            }
            Ok(String::new())
        }

        fn run_in(&self, _db: &PgId, sql: &str) -> panel_system::Result<String> {
            self.calls.lock().unwrap().push(sql.to_string());
            if sql == pgsql::TABLES_SQL {
                return match self.tables {
                    Some(stdout) => Ok(stdout.to_string()),
                    None => Err(command_error("permission denied for schema public")),
                };
            }
            Ok(String::new())
        }

        fn available(&self) -> bool {
            self.installed
        }

        fn dump(&self, _db: &PgId) -> panel_system::Result<String> {
            match self.dump {
                Some(script) => Ok(script.to_string()),
                None => Err(command_error("pg_dump: error: connection to server failed")),
            }
        }
    }

    fn report(response: Response) -> PostgresReport {
        match response {
            Response::Postgres(report) => report,
            other => panic!("expected a postgres report, got {other:?}"),
        }
    }

    #[test]
    fn a_host_without_psql_is_a_state_not_an_error() {
        let fake = Fake {
            installed: false,
            ..Fake::new(false, None)
        };

        let report = report(status(&fake));
        assert!(!report.available);
        assert!(!report.reachable);
        assert!(report.note.unwrap().contains("psql"));
        assert!(fake.calls().is_empty(), "ohne Client wird nicht gefragt");
    }

    #[test]
    fn a_server_that_does_not_answer_says_why() {
        let fake = Fake::new(false, None);

        let report = report(status(&fake));
        assert!(report.available);
        assert!(!report.reachable);
        assert!(report.note.unwrap().contains("antwortet nicht"));
        assert_eq!(fake.calls().len(), 1, "nur die Version, keine Datenbanken");
    }

    #[test]
    fn a_running_server_reports_version_and_databases() {
        let fake = Fake::new(
            true,
            Some("postgres|postgres|8123456\nsite_demo|s_demo|163840\n"),
        );

        let report = report(status(&fake));
        assert!(report.available);
        assert!(report.reachable);
        assert_eq!(report.version.as_deref(), Some("16.4"));
        assert_eq!(report.databases.len(), 2);
        assert_eq!(report.databases[1].name, "site_demo");
        assert_eq!(report.databases[1].owner, "s_demo");
        assert_eq!(report.databases[1].bytes, 163840);
        assert!(report.note.is_none());
    }

    #[test]
    fn a_permission_problem_on_the_database_list_is_reported() {
        let fake = Fake::new(true, None);

        let report = report(status(&fake));
        assert!(report.reachable, "die Version kam ja");
        assert!(report.databases.is_empty());
        assert!(report.note.unwrap().contains("nicht lesen"));
    }

    // ------------------------------------------------------------ Schreiben --

    fn access(response: Response) -> PostgresAccessReport {
        match response {
            Response::PostgresCreated(report) | Response::PostgresRotated(report) => report,
            other => panic!("expected an access report, got {other:?}"),
        }
    }

    fn rpc(response: Response) -> RpcError {
        match response {
            Response::Error(error) => error,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    #[test]
    fn create_derives_the_names_and_runs_one_script() {
        let fake = Fake::new(true, Some(""));

        let report = access(create(&fake, "Shop"));
        assert_eq!(report.database, "site_shop");
        assert_eq!(report.role, "s_shop");
        assert!(!report.password.is_empty());

        let calls = fake.calls();
        assert_eq!(calls.len(), 1, "ein Skript, nicht drei Aufrufe");
        let script = &calls[0];
        assert!(script.contains("CREATE ROLE \"s_shop\" LOGIN PASSWORD "));
        assert!(script.contains("CREATE DATABASE \"site_shop\" OWNER \"s_shop\""));
        // Das Passwort steht im Skript, das `psql` auf stdin bekommt — nie in
        // einem Argument, das in `ps` stünde.
        assert!(script.contains(&report.password));
    }

    #[test]
    fn create_refuses_a_name_postgres_would_truncate() {
        let fake = Fake::new(true, Some(""));
        let error = rpc(create(&fake, &"a".repeat(80)));

        assert_eq!(error.code, "validation");
        assert!(error.message.contains("zu lang"), "{}", error.message);
        assert!(
            fake.calls().is_empty(),
            "kein SQL für einen ungültigen Namen"
        );
    }

    #[test]
    fn create_prepends_the_prefix_to_a_reserved_word() {
        let fake = Fake::new(true, Some(""));
        // `postgres` ist reserved — aber der Nutzer will vielleicht genau so
        // eine Anwendungsdatenbank heißen. Das Präfix macht daraus ein eigenes
        // Paar, das den echten Cluster nicht berührt.
        let report = access(create(&fake, "postgres"));
        assert_eq!(report.database, "site_postgres");
        assert_eq!(report.role, "s_postgres");
    }

    #[test]
    fn rotate_needs_a_matching_role() {
        let fake = Fake::new(true, Some(""));

        let error = rpc(rotate(&fake, "site_shop", "s_other"));
        assert_eq!(error.code, "validation");
        assert!(error.message.contains("passt nicht"), "{}", error.message);
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn rotate_sets_a_new_password_for_the_pair() {
        let fake = Fake::new(true, Some(""));

        let report = access(rotate(&fake, "site_shop", "s_shop"));
        assert_eq!(report.database, "site_shop");
        assert_eq!(report.role, "s_shop");

        let calls = fake.calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].contains("ALTER ROLE \"s_shop\" WITH LOGIN PASSWORD "));
    }

    #[test]
    fn drop_disconnects_then_drops_database_and_role() {
        let fake = Fake::new(true, Some(""));

        match drop_database(&fake, "site_shop", "s_shop") {
            Response::PostgresDropped { database } => assert_eq!(database, "site_shop"),
            other => panic!("expected a drop report, got {other:?}"),
        }

        let calls = fake.calls();
        assert_eq!(calls.len(), 1);
        let script = &calls[0];
        let force = script.find("pg_terminate_backend").unwrap();
        let drop = script.find("DROP DATABASE").unwrap();
        assert!(force < drop, "{script}");
    }

    #[test]
    fn a_broken_script_is_a_command_error_with_the_server_text() {
        let fake = Fake {
            broken: true,
            ..Fake::new(true, Some(""))
        };

        let error = rpc(create(&fake, "shop"));
        assert_eq!(error.code, "command");
        assert!(
            error.message.starts_with("PostgreSQL: "),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("does not exist"),
            "die Servermeldung fehlt: {}",
            error.message
        );
    }

    #[test]
    fn a_foreign_database_never_reaches_the_server() {
        let fake = Fake::new(true, Some(""));
        for database in ["postgres", "template1", "mysql", "site_"] {
            let error = rpc(tables(&fake, database));
            assert_eq!(error.code, "validation", "`{database}` kam durch");
            assert!(error.message.contains("eigene Datenbanken"), "{database}");
        }
        for database in ["postgres", "mysql"] {
            let error = rpc(dump(&fake, database));
            assert_eq!(error.code, "validation", "`{database}` kam durch");
        }
        assert!(fake.calls().is_empty(), "kein SQL für fremde Namen");
    }

    #[test]
    fn tables_are_read_from_the_site_database() {
        let fake = Fake {
            tables: Some("orders|42|16384\nproducts|7|8192\n"),
            ..Fake::new(true, Some(""))
        };

        match tables(&fake, "site_shop") {
            Response::PostgresTables(report) => {
                assert_eq!(report.database, "site_shop");
                assert_eq!(report.tables.len(), 2);
                assert_eq!(report.tables[0].name, "orders");
                assert_eq!(report.tables[0].rows, 42);
                assert_eq!(report.tables[0].bytes, 16384);
            }
            other => panic!("expected a tables report, got {other:?}"),
        }
    }

    #[test]
    fn activity_lists_the_cluster_connections() {
        let fake = Fake {
            activity: Some("4711|s_shop|site_shop|active|10.0.0.5|3|SELECT 1;\n"),
            ..Fake::new(true, Some(""))
        };

        match activity(&fake) {
            Response::PostgresActivity(report) => {
                assert_eq!(report.processes.len(), 1);
                assert_eq!(report.processes[0].pid, 4711);
                assert_eq!(report.processes[0].database, "site_shop");
                assert_eq!(report.processes[0].seconds, 3);
            }
            other => panic!("expected an activity report, got {other:?}"),
        }
    }

    #[test]
    fn a_dump_comes_back_as_the_script_the_page_downloads() {
        let fake = Fake {
            dump: Some("--\n-- PostgreSQL database dump\n--\n"),
            ..Fake::new(true, Some(""))
        };

        match dump(&fake, "site_shop") {
            Response::PostgresDump(report) => {
                assert_eq!(report.database, "site_shop");
                assert!(report.script.contains("PostgreSQL database dump"));
            }
            other => panic!("expected a dump report, got {other:?}"),
        }
    }
}
