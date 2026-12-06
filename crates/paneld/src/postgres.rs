//! `Request::Postgres*`: PostgreSQL als zweite Engine.
//!
//! Das Panel **verwaltet** MariaDB (`crate::database`) site-gebunden; PostgreSQL
//! wird seit Welle 13 als eigene Fläche verwaltet — eigenständige Datenbanken
//! mit eigenem Eintrag in `pg_databases`. Seit Welle 24 kann eine Site an
//! PostgreSQL gebunden sein: dann legt [`create_for_site`] ihre Datenbank aus
//! dem Slug an, und die Web-Schicht merkt sich die Site in der Zeile. Der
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

use panel_core::Slug;
use panel_ipc::{
    PostgresAccessReport, PostgresActivityReport, PostgresDatabaseReport, PostgresDumpReport,
    PostgresProcessReport, PostgresReport, PostgresRestoreReport, PostgresTableReport,
    PostgresTablesReport, Response, RpcError,
};
use panel_system::database;
use panel_system::pgsql::{self, Runner};
use panel_system::SystemError;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use crate::deploy::Staged;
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

/// Create the database, its role and the grants.
///
/// `name` is the short name from the form; the daemon derives `site_<stem>` and
/// `s_<stem>` and refuses anything a `CREATE DATABASE` could turn into a
/// different name than the page shows.
///
/// **Repeatable since Welle 25**, like MariaDB's `create_script`: the script
/// asks `pg_roles`/`pg_database` before it creates and always sets `LOGIN` and
/// the password, so a second click repairs a half-created pair instead of
/// answering 422 (see `pgsql::create_script`).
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

/// Validate the slug *and* require that it names a site the daemon knows.
///
/// The mirror image of `crate::database::resolve`: a database of a site is a
/// resource of that site, and a slug without a site directory must not create
/// one on the cluster. `MAX_SLUG_LEN` is 40 and `pgsql` has room for 58, so
/// `names_for` never truncates here — the name in the answer is the whole stem.
fn resolve(site: &str, exists: &dyn Fn(&Slug) -> bool) -> std::result::Result<Slug, Box<Response>> {
    let slug = Slug::parse(site)
        .map_err(|err| Box::new(Response::Error(RpcError::from_validation(&err))))?;
    if !exists(&slug) {
        return Err(Box::new(Response::Error(RpcError::new(
            "not_found",
            format!("site `{slug}` does not exist"),
        ))));
    }
    Ok(slug)
}

/// Create the PostgreSQL database of **one site** (`site_<stamm>`/`s_<stamm>`).
///
/// This is what „Datenbank anlegen“ calls for a site whose `database_engine` is
/// `postgres`: the names come from the slug, so the page never has to know the
/// naming rule and a manipulated request cannot create a database next to the
/// site's own.
pub fn create_for_site(
    runner: &dyn Runner,
    exists: &dyn Fn(&Slug) -> bool,
    site: &str,
) -> Response {
    let slug = match resolve(site, exists) {
        Ok(slug) => slug,
        Err(response) => return *response,
    };
    let (database, role) = pgsql::names_for(slug.as_str());
    let (db, role) = match checked(&database, &role) {
        Ok(ids) => ids,
        Err(response) => return *response,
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

/// `Request::PostgresRestore`: play an uploaded dump into a panel database.
///
/// The order is the whole point: a `pg_dump` safety copy first, and **no**
/// import when that copy fails. A restore that half-succeeds has no way back,
/// and the file that would have been the way back is exactly the one that just
/// failed to exist.
///
/// `staged` must come from a site-free upload ([`crate::deploy::Uploads::begin_detached`]):
/// a dump staged for a deploy belongs to a site, and importing it here would
/// make `DatabaseRestore` and this function addressable with the same file.
/// The [`Staged`] value deletes the staging file on the way out, so the copy
/// of the data does not survive in `uploads/` — imported or refused.
pub fn restore(
    runner: &dyn Runner,
    dumps: &Path,
    database: &str,
    staged: Option<Staged>,
) -> Response {
    let Some(staged) = staged else {
        return Response::Error(RpcError::new(
            "not_found",
            "Der Upload ist unbekannt oder wurde bereits verarbeitet.",
        ));
    };
    if staged.slug.is_some() {
        return Response::Error(RpcError::new(
            "not_found",
            "Der Upload gehört zu einer Site und lässt sich nicht als PostgreSQL-Dump einspielen.",
        ));
    }
    let db = match single(database, "sichert") {
        Ok(db) => db,
        Err(response) => return *response,
    };

    // `0700`, weil `paneld.service` mit `UMask=0022` läuft: die Dateien sind
    // `0600`, und das Verzeichnis soll einem lokalen Benutzer auch nicht
    // verraten, welche Datenbank wann eingespielt wurde.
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

    let (backup, backup_path) = free_backup_name(dumps, db.as_str(), database::unix_now());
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
            format!("Einspielen fehlgeschlagen; die Sicherung liegt als `{backup}`: {err}"),
        ));
    }

    tracing::info!(
        database = %db.as_str(),
        bytes = staged.bytes,
        backup = %backup,
        backup_bytes,
        "postgres database restored"
    );

    Response::PostgresRestored(PostgresRestoreReport {
        database: db.as_str().to_string(),
        backup,
        bytes: staged.bytes,
    })
}

/// A name for the safety copy that is still free.
///
/// Two restores in the same second must not overwrite each other's way back.
/// The file is created with `create_new`, so even the last resort in this loop
/// cannot silently replace a backup — it fails instead.
fn free_backup_name(dir: &Path, db: &str, unix: u64) -> (String, PathBuf) {
    let stem = format!("{db}-sicherung-{unix}");
    for attempt in 1..=999u32 {
        let name = if attempt == 1 {
            format!("{stem}.sql")
        } else {
            format!("{stem}-{attempt}.sql")
        };
        let path = dir.join(&name);
        if !path.exists() {
            return (name, path);
        }
    }
    let name = format!("{stem}-999.sql");
    let path = dir.join(&name);
    (name, path)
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
        /// Lässt `pg_dump_to` scheitern (die Sicherung vor dem Restore).
        dump_fails: bool,
        /// Lässt das Einspielen scheitern.
        import_fails: bool,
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
                dump_fails: false,
                import_fails: false,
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

        fn dump_to(&self, db: &PgId, path: &Path) -> panel_system::Result<u64> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("dump_to:{}", db.as_str()));
            match self.dump {
                Some(script) if !self.dump_fails => {
                    std::fs::write(path, script.as_bytes())
                        .map_err(|err| SystemError::io(path, err))?;
                    Ok(script.len() as u64)
                }
                _ => Err(command_error("pg_dump: error: connection to server failed")),
            }
        }

        fn import(&self, db: &PgId, _path: &Path) -> panel_system::Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("import:{}", db.as_str()));
            if self.import_fails {
                return Err(command_error("psql: error: syntax error at line 7"));
            }
            Ok(())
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
        assert!(
            script.contains("format('CREATE ROLE %I LOGIN PASSWORD %L', 's_shop', "),
            "{script}"
        );
        assert!(
            script.contains("format('CREATE DATABASE %I OWNER %I', 'site_shop', 's_shop')"),
            "{script}"
        );
        // Das Passwort steht im Skript, das `psql` auf stdin bekommt — nie in
        // einem Argument, das in `ps` stünde.
        assert!(script.contains(&report.password));
    }

    #[test]
    fn a_second_create_is_a_repair_and_not_an_error() {
        // Der Fake zählt nur Aufrufe; die Wiederholbarkeit steckt im Skript
        // (`WHERE NOT EXISTS` + `\gexec`, siehe `pgsql::create_script`). Hier
        // steht, dass ein zweiter Klick denselben Weg geht und ein neues
        // Passwort zurückgibt, statt an einer Prüfung zu scheitern.
        let fake = Fake::new(true, Some(""));
        let first = access(create(&fake, "Shop"));
        let second = access(create(&fake, "Shop"));

        assert_eq!(fake.calls().len(), 2, "zwei Klicks, zwei Skripte");
        assert_eq!(first.database, second.database);
        assert_ne!(
            first.password, second.password,
            "jeder Lauf setzt ein neues Passwort — das letzte gilt"
        );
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
    fn create_for_a_site_derives_both_names_from_the_slug() {
        let fake = Fake::new(true, Some(""));

        let report = access(create_for_site(
            &fake,
            &|slug| slug.as_str() == "shop",
            "shop",
        ));
        assert_eq!(report.database, "site_shop");
        assert_eq!(report.role, "s_shop");

        let calls = fake.calls();
        assert_eq!(calls.len(), 1);
        assert!(
            calls[0].contains("format('CREATE DATABASE %I OWNER %I', 'site_shop', 's_shop')"),
            "{}",
            calls[0]
        );
        assert!(
            calls[0].contains("\\gexec"),
            "die Site-Datenbank entsteht im selben wiederholbaren Skript"
        );
    }

    #[test]
    fn create_for_a_site_refuses_a_slug_without_a_site() {
        let fake = Fake::new(true, Some(""));

        // Ein Verzeichnis, das nicht mehr existiert, ist keine Site: sonst
        // könnte ein Schreibbenutzer beliebig viele `site_*`-Datenbanken
        // anlegen, die keine Seite je zeigt.
        let error = rpc(create_for_site(&fake, &|_| false, "weg"));
        assert_eq!(error.code, "not_found");
        assert!(error.message.contains("weg"), "{}", error.message);
        assert!(fake.calls().is_empty(), "kein SQL ohne Site");

        // Und ein Slug, der gar keiner ist, scheitert an der Validierung.
        let error = rpc(create_for_site(&fake, &|_| true, "../etc"));
        assert_eq!(error.code, "validation");
        assert!(fake.calls().is_empty());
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

    /// Ein fertiger Upload ohne Site, wie `Uploads::begin_detached` ihn liefert.
    fn upload(dir: &Path, bytes: u64) -> Staged {
        let path = dir.join("staged.upload");
        std::fs::write(&path, "-- eingespielter Stand\n").unwrap();
        Staged {
            slug: None,
            path,
            bytes,
        }
    }

    #[test]
    fn a_restore_takes_the_safety_copy_first_and_says_where_it_is() {
        let fake = Fake {
            dump: Some("-- vorher\n"),
            ..Fake::new(true, Some(""))
        };
        let dumps = tempfile::tempdir().unwrap();
        let uploaded = tempfile::tempdir().unwrap();
        let staged = upload(uploaded.path(), 21);

        match restore(&fake, dumps.path(), "site_shop", Some(staged)) {
            Response::PostgresRestored(report) => {
                assert_eq!(report.database, "site_shop");
                assert_eq!(report.bytes, 21);
                assert!(
                    report.backup.starts_with("site_shop-sicherung-"),
                    "{}",
                    report.backup
                );
                let copy = dumps.path().join(&report.backup);
                assert!(copy.is_file(), "die Sicherung liegt im Dump-Verzeichnis");
                assert_eq!(
                    std::fs::read_to_string(&copy).unwrap(),
                    "-- vorher\n",
                    "die Sicherung ist der Stand *vor* dem Einspielen"
                );
            }
            other => panic!("expected a restore report, got {other:?}"),
        }

        assert_eq!(
            fake.calls(),
            vec![
                "dump_to:site_shop".to_string(),
                "import:site_shop".to_string()
            ],
            "erst sichern, dann einspielen"
        );
    }

    #[test]
    fn a_failed_safety_copy_stops_before_the_import() {
        let fake = Fake {
            dump: Some("-- vorher\n"),
            dump_fails: true,
            ..Fake::new(true, Some(""))
        };
        let dumps = tempfile::tempdir().unwrap();
        let uploaded = tempfile::tempdir().unwrap();

        let response = restore(
            &fake,
            dumps.path(),
            "site_shop",
            Some(upload(uploaded.path(), 21)),
        );
        match response {
            Response::Error(error) => {
                assert_eq!(error.code, "command");
                assert!(
                    error.message.contains("nichts geändert"),
                    "{}",
                    error.message
                );
            }
            other => panic!("expected an error, got {other:?}"),
        }
        assert!(
            !fake.calls().iter().any(|call| call.starts_with("import:")),
            "ohne Sicherung wird nichts eingespielt: {:?}",
            fake.calls()
        );
    }

    #[test]
    fn a_failed_import_names_the_safety_copy() {
        let fake = Fake {
            dump: Some("-- vorher\n"),
            import_fails: true,
            ..Fake::new(true, Some(""))
        };
        let dumps = tempfile::tempdir().unwrap();
        let uploaded = tempfile::tempdir().unwrap();

        match restore(
            &fake,
            dumps.path(),
            "site_shop",
            Some(upload(uploaded.path(), 21)),
        ) {
            Response::Error(error) => {
                assert!(
                    error.message.contains("site_shop-sicherung-"),
                    "der Weg zurück steht in der Meldung: {}",
                    error.message
                );
                assert!(error.message.contains("syntax error"), "{}", error.message);
            }
            other => panic!("expected an error, got {other:?}"),
        }
    }

    #[test]
    fn an_upload_opened_for_a_site_is_not_a_database_dump() {
        let fake = Fake::new(true, Some(""));
        let dumps = tempfile::tempdir().unwrap();
        let uploaded = tempfile::tempdir().unwrap();
        let path = uploaded.path().join("staged.upload");
        std::fs::write(&path, "PK\u{3}\u{4}").unwrap();
        let staged = Staged {
            slug: Some(panel_core::Slug::parse("demo").unwrap()),
            path,
            bytes: 4,
        };

        match restore(&fake, dumps.path(), "site_shop", Some(staged)) {
            Response::Error(error) => {
                assert_eq!(error.code, "not_found");
                assert!(error.message.contains("Site"), "{}", error.message);
            }
            other => panic!("expected an error, got {other:?}"),
        }
        assert!(fake.calls().is_empty(), "kein Dump, kein Import");
    }

    #[test]
    fn a_missing_upload_is_not_found_and_changes_nothing() {
        let fake = Fake::new(true, Some(""));
        let dumps = tempfile::tempdir().unwrap();

        match restore(&fake, dumps.path(), "site_shop", None) {
            Response::Error(error) => assert_eq!(error.code, "not_found"),
            other => panic!("expected an error, got {other:?}"),
        }
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn only_panel_databases_can_be_restored() {
        let fake = Fake::new(true, Some(""));
        let dumps = tempfile::tempdir().unwrap();
        let uploaded = tempfile::tempdir().unwrap();

        match restore(
            &fake,
            dumps.path(),
            "postgres",
            Some(upload(uploaded.path(), 21)),
        ) {
            Response::Error(error) => {
                assert_eq!(error.code, "validation");
                assert!(error.message.contains("site_"), "{}", error.message);
            }
            other => panic!("expected an error, got {other:?}"),
        }
        assert!(
            fake.calls().is_empty(),
            "ein fremder Name erreicht kein SQL"
        );
    }
}
