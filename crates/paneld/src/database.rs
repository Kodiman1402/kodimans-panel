//! Per-site MariaDB databases: the daemon side of `Database*`.
//!
//! The database and account names are derived from the already validated slug,
//! and the prefix check (`site_`, `s_`) is what keeps `DROP DATABASE mysql` out
//! of reach even if a future change altered
//! [`panel_system::database::names_for`].

use std::path::Path;

use panel_core::Slug;
use panel_ipc::{DatabaseAccessReport, DatabaseStatusReport, Response, RpcError};
use panel_system::database::{self, Runner, SqlId};
use panel_system::{Result, SystemError};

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

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct Fake {
        fail: bool,
        available: bool,
        calls: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                fail: false,
                available: true,
                calls: Mutex::new(Vec::new()),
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
            Ok(String::new())
        }

        fn available(&self) -> bool {
            self.available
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
}
