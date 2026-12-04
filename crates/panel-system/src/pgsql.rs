//! PostgreSQL als zweite Engine — der lesende Kern.
//!
//! MariaDB spricht das Panel über den `mysql`-Client auf einem Socket an; für
//! PostgreSQL gibt es beides nicht. `psql` verbindet sich über den Unix-Socket
//! mit **Peer-Authentifizierung**, und die akzeptiert nur den Systembenutzer
//! `postgres` — deshalb läuft jeder Aufruf über `runuser -u postgres --`.
//!
//! Drei Regeln, die dieses Modul von `database` unterscheiden:
//!
//! * **Namen sind 63 Byte lang, nicht 32.** Postgres schneidet längere
//!   Bezeichner stillschweigend ab ([`MAX_NAME_LEN`]), also muss die Prüfung
//!   vorher greifen — sonst zeigt die Seite einen Namen, den es nicht gibt.
//! * **Rollen sind clusterweit, Datenbanken nicht.** Ein `DROP DATABASE` lässt
//!   die Rolle zurück; [`drop_script`] räumt beide auf, in dieser Reihenfolge.
//! * **`CREATE DATABASE` läuft nicht in einer Transaktion.** Die Skripte
//!   verzichten deshalb auf `BEGIN`; `psql` führt sie mit `ON_ERROR_STOP` aus.
//!
//! Was hier steht, liest und schreibt SQL-Text und prüft Bezeichner. Die
//! Verdrahtung in IPC und Seite ist der nächste Schritt; solange sie fehlt,
//! ändert dieses Modul nichts am Verhalten des Panels.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Result, SystemError};

/// Längster Bezeichner, den PostgreSQL speichert (`NAMEDATALEN - 1`).
///
/// Längere Namen werden vom Server **abgeschnitten** statt abgelehnt — ein
/// `CREATE DATABASE` mit 70 Zeichen legt also eine andere Datenbank an, als das
/// Formular anzeigt. Deshalb ist das hier eine harte Grenze.
pub const MAX_NAME_LEN: usize = 63;

/// Präfix der vom Panel angelegten Datenbanken (wie bei MariaDB).
pub const DATABASE_PREFIX: &str = "site_";
/// Präfix der zugehörigen Rollen.
pub const ROLE_PREFIX: &str = "s_";

/// Namen, die PostgreSQL selbst vergibt oder die eine Sonderrolle haben.
const RESERVED: &[&str] = &[
    "postgres",
    "template0",
    "template1",
    "public",
    "none",
    "root",
];

/// Ein geprüfter Bezeichner (Datenbank oder Rolle).
///
/// Nur Kleinbuchstaben, Ziffern und `_`, Anfang ein Buchstabe, höchstens
/// [`MAX_NAME_LEN`] Zeichen. Damit kann ein Name nie ein SQL-Literal öffnen;
/// er wird trotzdem immer in Anführungszeichen gesetzt, aber die Prüfung ist
/// die Grenze, nicht das Quoting.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PgId(String);

impl PgId {
    pub fn parse(raw: &str) -> Result<Self> {
        let text = raw.trim();
        if text.is_empty() {
            return Err(SystemError::Invalid(
                "Der Name darf nicht leer sein — erlaubt sind Kleinbuchstaben, Ziffern und `_`."
                    .into(),
            ));
        }
        if text.len() > MAX_NAME_LEN {
            return Err(SystemError::Invalid(format!(
                "`{text}` ist zu lang: PostgreSQL speichert höchstens {MAX_NAME_LEN} Zeichen \
                 und schneidet längere Namen ab — das Panel lehnt sie stattdessen ab."
            )));
        }
        let starts_ok = text.starts_with(|c: char| c.is_ascii_lowercase());
        let chars_ok = text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !starts_ok || !chars_ok {
            return Err(SystemError::Invalid(format!(
                "`{text}` ist kein gültiger Name — erlaubt sind Kleinbuchstaben, Ziffern und `_`, \
                 und der Name muss mit einem Buchstaben beginnen."
            )));
        }
        if RESERVED.contains(&text) {
            return Err(SystemError::Invalid(format!(
                "`{text}` gehört PostgreSQL selbst — dafür legt das Panel nichts an."
            )));
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Immer in Anführungszeichen: Der Name ist geprüft, aber ein Bezeichner,
    /// der zufällig ein Schlüsselwort ist (`user`, `order`), bliebe sonst eins.
    fn quoted(&self) -> String {
        format!("\"{}\"", self.0)
    }
}

/// Wie viele Zeichen der Stamm höchstens haben darf, damit `site_<stamm>` und
/// `s_<stamm>` beide in [`MAX_NAME_LEN`] passen.
fn room() -> usize {
    MAX_NAME_LEN - DATABASE_PREFIX.len().max(ROLE_PREFIX.len())
}

/// Der Stamm, wie ihn SQL sehen soll: klein, nur `[a-z0-9_]`, ohne führende
/// oder folgende Unterstriche, nie leer.
fn stem_of(raw: &str) -> String {
    let cleaned: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "site".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Datenbank- und Rollenname einer Site.
///
/// Dieselbe Konvention wie bei MariaDB, damit ein späterer Umzug beide Engines
/// gleich benennt. Postgres ist strenger: `-` und `.` sind in Slugs erlaubt,
/// hier nicht, also werden sie zu `_`. Großbuchstaben werden **klein**
/// geschrieben, nicht zu `_`: Wer `Shop` tippt, will `site_shop`, nicht
/// `site_hop`.
///
/// Ein langer Slug wird gekürzt, damit ein Slug immer einen Namen ergibt. Für
/// eine Eingabe aus dem Formular ist das falsch — dort lehnt [`ids_for`] ab.
pub fn names_for(slug: &str) -> (String, String) {
    let base = stem_of(slug);
    let stem: String = base.chars().take(room()).collect();
    (
        format!("{DATABASE_PREFIX}{stem}"),
        format!("{ROLE_PREFIX}{stem}"),
    )
}

/// Ein SQL-Literal: `'` wird verdoppelt. Der Backslash bleibt stehen, weil
/// PostgreSQL mit `standard_conforming_strings` (seit 9.1 standardmäßig an) ihn
/// in normalen Literalen nicht als Escape liest.
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Prüft ein **Paar** aus Datenbank und Rolle, wie es in `pg_databases` steht.
///
/// Der Daemon bekommt beide Namen im Request und prüft hier, dass sie
/// zusammenpassen: Datenbank `site_<stem>`, Rolle `s_<stem>`. Damit kann ein
/// Request keine fremde Rolle mit einer Panel-Datenbank mischen — und ein
/// `site_`-Name ohne passende Rolle kommt gar nicht erst durch.
pub fn pair(database: &str, role: &str) -> Result<(PgId, PgId)> {
    let stem = database
        .trim()
        .strip_prefix(DATABASE_PREFIX)
        .ok_or_else(|| {
            SystemError::Invalid(format!(
                "`{database}` beginnt nicht mit `{DATABASE_PREFIX}` — das Panel verwaltet nur \
             eigene Datenbanken."
            ))
        })?;
    if stem.is_empty() {
        return Err(SystemError::Invalid(
            "Der Name nach dem Präfix fehlt.".into(),
        ));
    }
    let expected = format!("{ROLE_PREFIX}{stem}");
    let db = PgId::parse(database)?;
    let role = PgId::parse(role)?;
    if role.as_str() != expected {
        return Err(SystemError::Invalid(format!(
            "Die Rolle `{role}` passt nicht zur Datenbank `{database}` (erwartet `{expected}`).",
            role = role.as_str(),
            database = db.as_str(),
        )));
    }
    Ok((db, role))
}

/// Namen für ein **neues** Paar: Der Nutzer tippt einen kurzen Namen, das
/// Panel setzt die Präfixe.
///
/// Anders als [`names_for`] wird hier **nicht** gekürzt: Ein zu langer Name ist
/// ein Fehler, weil der Nutzer sonst eine andere Datenbank bekäme, als er
/// getippt hat — genau das, was PostgreSQLs stilles Abschneiden so gefährlich
/// macht.
pub fn ids_for(input: &str) -> Result<(PgId, PgId)> {
    let base = stem_of(input);
    if base.chars().count() > room() {
        return Err(SystemError::Invalid(format!(
            "`{}` ist zu lang: Nach dem Präfix `{DATABASE_PREFIX}` sind höchstens {room} \
             Zeichen erlaubt, weil PostgreSQL längere Namen abschneidet — das Panel lehnt sie \
             stattdessen ab.",
            input.trim(),
            room = room(),
        )));
    }
    let (database, role) = names_for(input);
    pair(&database, &role)
}

/// Das Skript, das eine Datenbank samt Rolle anlegt.
///
/// Die Rolle bekommt `LOGIN` und ein Passwort, aber **kein** `SUPERUSER`,
/// `CREATEDB` oder `CREATEROLE`. Die Rechte sind der Standardzugriff einer
/// Anwendung: verbinden, Schema lesen, Tabellen und Sequenzen schreiben.
///
/// `ALTER DEFAULT PRIVILEGES` gilt für Tabellen, die **später** entstehen —
/// ohne die Zeilen scheitert die erste Tabelle nach einer Migration am
/// fehlenden Recht, und zwar erst im Betrieb.
pub fn create_script(db: &PgId, role: &PgId, password: &str) -> String {
    format!(
        "CREATE ROLE {role} LOGIN PASSWORD {password};\n\
         CREATE DATABASE {db} OWNER {role};\n\
         GRANT CONNECT ON DATABASE {db} TO {role};\n\
         \\connect {db}\n\
         GRANT USAGE ON SCHEMA public TO {role};\n\
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role};\n\
         GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role};\n\
         ALTER DEFAULT PRIVILEGES IN SCHEMA public \
         GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role};\n\
         ALTER DEFAULT PRIVILEGES IN SCHEMA public \
         GRANT USAGE, SELECT ON SEQUENCES TO {role};\n",
        role = role.quoted(),
        db = db.quoted(),
        password = quote(password),
    )
}

/// Neues Passwort für eine bestehende Rolle.
///
/// `LOGIN` wird mitgesetzt: Eine Rolle, die jemand versehentlich auf
/// `NOLOGIN` gestellt hat, ist danach wieder benutzbar — das ist der Sinn
/// eines „Passwort erneuern“.
pub fn rotate_script(role: &PgId, password: &str) -> String {
    format!(
        "ALTER ROLE {role} WITH LOGIN PASSWORD {password};\n",
        role = role.quoted(),
        password = quote(password),
    )
}

/// Räumt Datenbank **und** Rolle ab.
///
/// Die Reihenfolge ist nicht beliebig: `DROP ROLE` scheitert, solange die Rolle
/// Eigentümerin von Objekten ist, und `DROP OWNED` wirkt nur in der Datenbank,
/// in der es läuft. Erst die Datenbank, dann die verbliebenen Rechte, dann die
/// Rolle.
/// Räumt Datenbank **und** Rolle ab.
///
/// Die Reihenfolge ist nicht beliebig: `DROP ROLE` scheitert, solange die Rolle
/// Eigentümerin von Objekten ist, und `DROP OWNED` wirkt nur in der Datenbank,
/// in der es läuft. Erst die Datenbank, dann die verbliebenen Rechte, dann die
/// Rolle.
///
/// Der erste Schritt trennt offene Verbindungen: `DROP DATABASE` scheitert,
/// solange ein Client verbunden ist — und eine Anwendung, die gerade läuft, ist
/// genau der Normalfall. `WITH (FORCE)` gäbe es erst ab PostgreSQL 13, deshalb
/// steht das `pg_terminate_backend` davor.
pub fn drop_script(db: &PgId, role: &PgId) -> String {
    format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = {literal} AND pid <> pg_backend_pid();\n\
         DROP DATABASE IF EXISTS {db};\n\
         DROP OWNED BY {role};\n\
         DROP ROLE IF EXISTS {role};\n",
        literal = quote(db.as_str()),
        db = db.quoted(),
        role = role.quoted(),
    )
}

/// Alle Datenbanken mit Eigentümer und Größe.
///
/// `datallowconn` lässt `template0` weg (dort ist keine Verbindung erlaubt).
pub const DATABASES_SQL: &str = "SELECT d.datname, pg_get_userbyid(d.datdba), \
                                 pg_database_size(d.datname) \
                                 FROM pg_database d WHERE d.datallowconn ORDER BY d.datname;";

/// Eine Datenbank, wie die Übersicht sie zeigt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    pub name: String,
    pub owner: String,
    pub bytes: u64,
}

/// Liest [`DATABASES_SQL`]: eine Zeile je Datensatz, `|` als Trenner
/// (`psql -A -t`).
pub fn parse_databases(stdout: &str) -> Vec<Database> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut fields = line.split('|');
        let (Some(name), Some(owner), Some(bytes)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || !seen.insert(name.to_string()) {
            continue;
        }
        out.push(Database {
            name: name.to_string(),
            owner: owner.trim().to_string(),
            bytes: bytes.trim().parse().unwrap_or(0),
        });
    }
    out
}

/// Tabellen im Schema `public` mit Zeilenschätzung und Größe.
///
/// `reltuples` stammt aus dem letzten `ANALYZE` — eine Schätzung, die nichts
/// kostet. Ein `count(*)` je Tabelle würde bei einer großen Datenbank genau die
/// Seite blockieren, auf der man nachsieht, warum etwas langsam ist.
pub const TABLES_SQL: &str = "SELECT c.relname, GREATEST(c.reltuples, 0)::bigint, \
                              pg_total_relation_size(c.oid) \
                              FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                              WHERE c.relkind = 'r' AND n.nspname = 'public' \
                              ORDER BY pg_total_relation_size(c.oid) DESC, c.relname;";

/// Eine Tabelle, wie die Detailseite sie zeigt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    pub rows: u64,
    pub bytes: u64,
}

/// Liest [`TABLES_SQL`].
pub fn parse_tables(stdout: &str) -> Vec<Table> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('-') {
            continue;
        }
        let mut fields = line.split('|');
        let (Some(name), Some(rows), Some(bytes)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        out.push(Table {
            name: name.to_string(),
            rows: rows.trim().parse().unwrap_or(0),
            bytes: bytes.trim().parse().unwrap_or(0),
        });
    }
    out
}

/// Laufende Verbindungen (nur echte Client-Verbindungen, nicht die eigenen
/// Hintergrundprozesse des Servers).
///
/// `query` steht **zuletzt**: In einem Ausdruck kann ein `|` vorkommen, und ein
/// Trenner in der Mitte würde die Zeile zerlegen.
pub const ACTIVITY_SQL: &str = "SELECT pid, COALESCE(usename, ''), COALESCE(datname, ''), \
                                COALESCE(state, ''), COALESCE(client_addr::text, ''), \
                                COALESCE(EXTRACT(EPOCH FROM (now() - query_start))::bigint, 0), \
                                COALESCE(query, '') \
                                FROM pg_stat_activity \
                                WHERE backend_type = 'client backend' AND pid <> pg_backend_pid() \
                                ORDER BY query_start NULLS LAST;";

/// Eine laufende Verbindung.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activity {
    /// Prozess-ID, wie `pg_terminate_backend` sie braucht.
    pub pid: u32,
    pub user: String,
    pub database: String,
    pub state: String,
    /// Leer bei einer lokalen Verbindung über den Unix-Socket.
    pub client: String,
    /// Laufzeit der aktuellen Anweisung in Sekunden.
    pub seconds: u64,
    pub query: String,
}

/// Liest [`ACTIVITY_SQL`].
pub fn parse_activity(stdout: &str) -> Vec<Activity> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.splitn(7, '|').collect();
        if fields.len() < 7 {
            continue;
        }
        let Ok(pid) = fields[0].trim().parse::<u32>() else {
            continue;
        };
        out.push(Activity {
            pid,
            user: fields[1].trim().to_string(),
            database: fields[2].trim().to_string(),
            state: fields[3].trim().to_string(),
            client: fields[4].trim().to_string(),
            seconds: fields[5].trim().parse().unwrap_or(0),
            query: fields[6].trim().to_string(),
        });
    }
    out
}

/// Beendet eine Verbindung — `pg_terminate_backend` wartet nicht auf ein
/// sauberes Ende, genau wie `KILL` in MariaDB.
pub fn kill_sql(pid: u32) -> String {
    format!("SELECT pg_terminate_backend({pid});")
}

/// Liest die Serverversion aus `SELECT version()`.
///
/// Die Antwort ist eine lange Zeile (`PostgreSQL 16.4 (Ubuntu 16.4-1) on
/// x86_64-pc-linux-gnu, compiled by gcc …`); die Seite braucht daraus nur
/// `16.4`.
pub fn parse_version(stdout: &str) -> Option<String> {
    let first = stdout.lines().next()?.trim();
    let rest = first.strip_prefix("PostgreSQL ")?;
    let version = rest.split_whitespace().next()?;
    if version.is_empty() {
        None
    } else {
        Some(version.to_string())
    }
}

/// Wie der Daemon mit PostgreSQL spricht. Als Trait, damit Tests das SQL
/// festhalten können, ohne einen Server zu brauchen.
pub trait Runner: Send + Sync {
    /// SQL gegen die Wartungsdatenbank `postgres`.
    fn run(&self, sql: &str) -> Result<String>;
    /// SQL gegen `db` — nötig für alles, was nur in der Datenbank wirkt
    /// (`\connect`, `DROP OWNED`).
    fn run_in(&self, db: &PgId, sql: &str) -> Result<String>;
    /// `true`, wenn `psql` vorhanden ist. Ob der **Server** antwortet, sagt
    /// erst ein Aufruf; beides zu vermischen hieße, einen fehlenden Dienst als
    /// fehlendes Werkzeug zu melden.
    fn available(&self) -> bool;
    /// `pg_dump` einer Datenbank.
    fn dump(&self, db: &PgId) -> Result<String>;

    /// Serverversion, oder `None`, wenn die Antwort nicht lesbar ist.
    fn version(&self) -> Result<Option<String>> {
        Ok(parse_version(&self.run("SELECT version();")?))
    }

    /// Alle Datenbanken.
    fn databases(&self) -> Result<Vec<Database>> {
        Ok(parse_databases(&self.run(DATABASES_SQL)?))
    }

    /// Tabellen einer Datenbank.
    fn tables(&self, db: &PgId) -> Result<Vec<Table>> {
        Ok(parse_tables(&self.run_in(db, TABLES_SQL)?))
    }

    /// Laufende Verbindungen des ganzen Clusters.
    fn activity(&self) -> Result<Vec<Activity>> {
        Ok(parse_activity(&self.run(ACTIVITY_SQL)?))
    }
}

/// Ruft `psql` als Systembenutzer `postgres` auf.
///
/// Peer-Authentifizierung prüft den **Systembenutzer** der Verbindung, nicht
/// den Postgres-Benutzer: Ein `psql` als `root` wird abgelehnt, egal welches
/// Passwort man mitgibt. `runuser` (util-linux, auf jedem Ubuntu vorhanden)
/// wechselt ohne Shell und ohne Passwort — `su` würde hier nach einem Passwort
/// fragen und hängen.
#[derive(Debug, Clone)]
pub struct CommandRunner {
    psql: PathBuf,
    /// `pg_dump`; `None` deaktiviert den Download mit einer klaren Meldung.
    dump_bin: Option<PathBuf>,
    /// Systembenutzer, dem der Socket gehört (`postgres`).
    user: String,
    /// `runuser`; eigenes Feld, damit ein Test einen Ersatz einsetzen kann.
    runuser: PathBuf,
}

impl CommandRunner {
    pub fn new(psql: impl Into<PathBuf>) -> Self {
        Self {
            psql: psql.into(),
            dump_bin: None,
            user: "postgres".to_string(),
            runuser: PathBuf::from("runuser"),
        }
    }

    pub fn with_dump_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.dump_bin = Some(path.into());
        self
    }

    pub fn with_user(mut self, user: impl Into<String>) -> Self {
        self.user = user.into();
        self
    }

    pub fn bin(&self) -> &Path {
        &self.psql
    }

    /// `runuser -u <user> -- <bin>` — der gemeinsame Anfang beider Clients.
    fn prefix(&self, bin: &Path) -> Command {
        let mut command = Command::new(&self.runuser);
        command.arg("-u").arg(&self.user).arg("--").arg(bin);
        command
    }

    fn psql_command(&self, db: &str) -> Command {
        let mut command = self.prefix(&self.psql);
        command
            // `-X`: keine `~/.psqlrc`. Die Datei gehört `postgres` und könnte
            // `\timing` oder Schlimmeres setzen; ihre Ausgabe würde jeden
            // Parser hier zerlegen.
            .arg("-X")
            .arg("-q")
            .arg("-t")
            .arg("-A")
            .arg("-v")
            .arg("ON_ERROR_STOP=1")
            .arg("-d")
            .arg(db)
            .arg("-f")
            .arg("-");
        command
    }

    /// `psql` mit SQL auf **stdin**.
    ///
    /// Nie `-c`: Das Skript enthält das erzeugte Passwort, und `-c`-Argumente
    /// stehen für jeden lokalen Benutzer in `ps`.
    fn exec(&self, db: &str, sql: &str) -> Result<String> {
        let mut child = self
            .psql_command(db)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| spawn_error(&self.psql, err))?;

        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            // Ein geschlossener stdin ist ein Serverfehler, kein Grund, die
            // Diagnose zu verlieren — `wait_with_output` liefert sie gleich.
            let _ = stdin.write_all(sql.as_bytes());
        }
        let output = child
            .wait_with_output()
            .map_err(|err| SystemError::io(&self.psql, err))?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if output.status.success() {
            return Ok(stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("psql -d {db}"),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        })
    }
}

/// Ein fehlendes `psql` ist ein Zustand, den die Seite erklärt — kein
/// I/O-Fehler auf einem Pfad.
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
        self.exec("postgres", sql)
    }

    fn run_in(&self, db: &PgId, sql: &str) -> Result<String> {
        self.exec(db.as_str(), sql)
    }

    fn available(&self) -> bool {
        Command::new(&self.psql)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    fn dump(&self, db: &PgId) -> Result<String> {
        let Some(bin) = &self.dump_bin else {
            return Err(SystemError::Other(
                "`pg_dump` ist nicht konfiguriert; der Dump ist nicht verfügbar.".into(),
            ));
        };
        let output = self
            .prefix(bin)
            // `--no-owner`/`--no-acl`: Der Dump soll in eine frische Datenbank
            // passen, in der es die Rollen von damals vielleicht nicht mehr gibt.
            .arg("--no-owner")
            .arg("--no-acl")
            .arg(db.as_str())
            .stdin(Stdio::null())
            .output()
            .map_err(|err| spawn_error(bin, err))?;

        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).to_string());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("pg_dump {}", db.as_str()),
            stderr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn id(raw: &str) -> PgId {
        PgId::parse(raw).unwrap()
    }

    #[test]
    fn a_name_must_be_lowercase_and_start_with_a_letter() {
        assert!(PgId::parse("site_demo").is_ok());
        assert!(PgId::parse("a1_b2").is_ok());
        for bad in [
            "",
            " Site",
            "site-demo",
            "site.demo",
            "1site",
            "site demo",
            "SITE",
        ] {
            assert!(
                PgId::parse(bad).is_err(),
                "{bad} hätte abgelehnt werden müssen"
            );
        }
    }

    #[test]
    fn a_name_longer_than_postgres_stores_is_refused() {
        // Postgres schneidet ab 64 Byte ab, statt abzulehnen — ein Name, der
        // stillschweigend zu einem anderen wird, ist schlimmer als ein Fehler.
        let long = "a".repeat(MAX_NAME_LEN + 1);
        let err = PgId::parse(&long).unwrap_err();
        assert!(err.to_string().contains("zu lang"), "{err}");
        assert!(PgId::parse(&"a".repeat(MAX_NAME_LEN)).is_ok());
    }

    #[test]
    fn reserved_names_are_refused() {
        for bad in ["postgres", "template1", "public"] {
            assert!(PgId::parse(bad).is_err(), "{bad} gehört Postgres");
        }
    }

    #[test]
    fn a_slug_becomes_a_pair_of_names() {
        let (db, role) = names_for("demo-shop");
        assert_eq!(db, "site_demo_shop");
        assert_eq!(role, "s_demo_shop");
        // Beides muss die Prüfung bestehen, sonst könnte die Seite Namen
        // anzeigen, die kein SQL erreicht.
        assert!(PgId::parse(&db).is_ok());
        assert!(PgId::parse(&role).is_ok());
    }

    #[test]
    fn a_very_long_slug_still_fits() {
        let (db, role) = names_for(&"a".repeat(120));
        assert!(db.len() <= MAX_NAME_LEN, "{db}");
        assert!(role.len() <= MAX_NAME_LEN, "{role}");
        assert!(PgId::parse(&db).is_ok());
    }

    #[test]
    fn an_empty_slug_falls_back_to_a_name() {
        let (db, _) = names_for("---");
        assert_eq!(db, "site_site");
    }

    #[test]
    fn the_create_script_grants_the_application_its_rights() {
        let script = create_script(&id("site_demo"), &id("s_demo"), "geheim");

        assert!(script.contains("CREATE ROLE \"s_demo\" LOGIN PASSWORD 'geheim';"));
        assert!(script.contains("CREATE DATABASE \"site_demo\" OWNER \"s_demo\";"));
        assert!(script.contains("\\connect \"site_demo\""));
        assert!(script.contains("GRANT USAGE ON SCHEMA public"));
        assert!(
            script.contains("ALTER DEFAULT PRIVILEGES"),
            "ohne Default-Privileges scheitert die erste Migration"
        );
        // Eine Anwendungsrolle ist kein Administrator.
        assert!(!script.contains("SUPERUSER"));
        assert!(!script.contains("CREATEDB"));
        assert!(!script.contains("CREATEROLE"));
    }

    #[test]
    fn a_password_cannot_end_the_literal() {
        let script = rotate_script(&id("s_demo"), "a'b");
        assert!(script.contains("PASSWORD 'a''b';"), "{script}");
    }

    #[test]
    fn the_drop_script_removes_the_database_before_the_role() {
        let script = drop_script(&id("site_demo"), &id("s_demo"));
        let db_at = script.find("DROP DATABASE").unwrap();
        let owned_at = script.find("DROP OWNED").unwrap();
        let role_at = script.find("DROP ROLE").unwrap();
        assert!(db_at < owned_at && owned_at < role_at, "{script}");
    }

    #[test]
    fn the_drop_script_disconnects_clients_first() {
        // Eine laufende Anwendung hält eine Verbindung; ohne das hier scheitert
        // `DROP DATABASE` mit „database is being accessed by other users“.
        let script = drop_script(&id("site_demo"), &id("s_demo"));
        let force_at = script.find("pg_terminate_backend").unwrap();
        let drop_at = script.find("DROP DATABASE").unwrap();
        assert!(force_at < drop_at, "{script}");
        assert!(script.contains("datname = 'site_demo'"), "{script}");
    }

    #[test]
    fn a_pair_has_to_match_itself() {
        let (db, role) = pair("site_demo", "s_demo").unwrap();
        assert_eq!(db.as_str(), "site_demo");
        assert_eq!(role.as_str(), "s_demo");

        // Ein fremder Name kommt nicht durch — das ist die Grenze, die
        // `DROP DATABASE postgres` aus dem Formular unerreichbar macht.
        assert!(pair("postgres", "postgres").is_err());
        assert!(pair("mysql", "s_mysql").is_err());
        // Und eine Rolle, die nicht zur Datenbank gehört, auch nicht.
        let err = pair("site_demo", "s_other").unwrap_err();
        assert!(err.to_string().contains("passt nicht"), "{err}");
        assert!(pair("site_demo", "postgres").is_err());
        assert!(pair("site_", "s_").is_err());
    }

    #[test]
    fn ids_for_turns_what_the_operator_typed_into_a_pair() {
        let (db, role) = ids_for("Shop-2026").unwrap();
        assert_eq!(db.as_str(), "site_shop_2026");
        assert_eq!(role.as_str(), "s_shop_2026");
        // Ein Name, der nur aus Sonderzeichen besteht, fällt auf `site` zurück
        // statt zu scheitern — die Seite zeigt den erzeugten Namen.
        let (db, _) = ids_for("---").unwrap();
        assert_eq!(db.as_str(), "site_site");
    }

    #[test]
    fn databases_are_parsed_with_owner_and_size() {
        let stdout = "postgres|postgres|8123456\nsite_demo|s_demo|163840\n\
                      template1|postgres|7995392\n";
        let databases = parse_databases(stdout);

        assert_eq!(databases.len(), 3);
        assert_eq!(databases[1].name, "site_demo");
        assert_eq!(databases[1].owner, "s_demo");
        assert_eq!(databases[1].bytes, 163840);
    }

    #[test]
    fn a_garbage_line_is_skipped_not_panicked_at() {
        let databases = parse_databases("nonsense\n\nsite_demo|s_demo|0\n");
        assert_eq!(databases.len(), 1);
        assert_eq!(databases[0].name, "site_demo");
    }

    #[test]
    fn tables_are_parsed_with_rows_and_size() {
        let stdout = "orders|42|16384\nproducts|7|8192\n";
        let tables = parse_tables(stdout);

        assert_eq!(tables.len(), 2);
        assert_eq!(tables[0].name, "orders");
        assert_eq!(tables[0].rows, 42);
        assert_eq!(tables[0].bytes, 16384);
    }

    #[test]
    fn a_query_with_a_pipe_stays_in_one_field() {
        // `query` ist das letzte Feld, ein `|` darin darf die Zeile nicht teilen.
        let stdout = "4711|s_demo|site_demo|active|10.0.0.5|3|SELECT a || b FROM t;\n";
        let activity = parse_activity(stdout);

        assert_eq!(activity.len(), 1);
        assert_eq!(activity[0].pid, 4711);
        assert_eq!(activity[0].database, "site_demo");
        assert_eq!(activity[0].seconds, 3);
        assert_eq!(activity[0].query, "SELECT a || b FROM t;");
    }

    #[test]
    fn a_client_address_may_be_missing() {
        let stdout = "42|s_demo|site_demo|idle||0|SELECT 1;\n";
        let activity = parse_activity(stdout);
        assert_eq!(activity[0].client, "");
    }

    #[test]
    fn the_kill_statement_carries_a_number() {
        assert_eq!(kill_sql(4711), "SELECT pg_terminate_backend(4711);");
    }

    #[test]
    fn the_version_line_becomes_a_number() {
        let stdout = "PostgreSQL 16.4 (Ubuntu 16.4-1.pgdg22.04+1) on \
                      x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0) 11.4.0, 64-bit\n";
        assert_eq!(parse_version(stdout).as_deref(), Some("16.4"));
        assert_eq!(parse_version("keine Antwort"), None);
        assert_eq!(parse_version(""), None);
    }

    /// Hält jede Anweisung fest, die der Daemon absetzen würde.
    struct Fake {
        installed: bool,
        responses: Mutex<Vec<String>>,
        sql: Mutex<Vec<(String, String)>>,
    }

    impl Fake {
        fn new(responses: &[&str]) -> Self {
            Self {
                installed: true,
                responses: Mutex::new(responses.iter().rev().map(|s| s.to_string()).collect()),
                sql: Mutex::new(Vec::new()),
            }
        }

        fn sql(&self) -> Vec<(String, String)> {
            self.sql.lock().unwrap().clone()
        }
    }

    impl Runner for Fake {
        fn run(&self, sql: &str) -> Result<String> {
            self.sql
                .lock()
                .unwrap()
                .push(("postgres".to_string(), sql.to_string()));
            Ok(self.responses.lock().unwrap().pop().unwrap_or_default())
        }

        fn run_in(&self, db: &PgId, sql: &str) -> Result<String> {
            self.sql
                .lock()
                .unwrap()
                .push((db.as_str().to_string(), sql.to_string()));
            Ok(self.responses.lock().unwrap().pop().unwrap_or_default())
        }

        fn available(&self) -> bool {
            self.installed
        }

        fn dump(&self, db: &PgId) -> Result<String> {
            Ok(format!("-- dump of {}\n", db.as_str()))
        }
    }

    #[test]
    fn the_runner_reads_databases_from_the_maintenance_database() {
        let fake = Fake::new(&["postgres|postgres|0\nsite_demo|s_demo|1024\n"]);
        let databases = fake.databases().unwrap();

        assert_eq!(databases.len(), 2);
        let (db, sql) = &fake.sql()[0];
        assert_eq!(db, "postgres");
        assert!(sql.contains("pg_database"));
    }

    #[test]
    fn tables_are_read_in_the_target_database() {
        let fake = Fake::new(&["orders|1|1024\n"]);
        let tables = fake.tables(&id("site_demo")).unwrap();

        assert_eq!(tables.len(), 1);
        let (db, sql) = &fake.sql()[0];
        assert_eq!(db, "site_demo");
        assert!(sql.contains("pg_class"));
    }

    #[test]
    fn a_command_runner_without_pg_dump_says_so() {
        let runner = CommandRunner::new("/usr/bin/psql");
        let err = runner.dump(&id("site_demo")).unwrap_err();
        assert!(err.to_string().contains("pg_dump"), "{err}");
    }

    #[test]
    fn the_psql_command_never_puts_sql_on_argv() {
        // `-c` würde das Passwort in `ps` sichtbar machen; `-f -` liest stdin.
        let runner = CommandRunner::new("/usr/bin/psql");
        let command = runner.psql_command("postgres");
        let args: Vec<String> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().to_string())
            .collect();

        assert_eq!(args[0], "-u");
        assert_eq!(args[1], "postgres");
        assert_eq!(args[2], "--");
        assert_eq!(args[3], "/usr/bin/psql");
        assert!(args.contains(&"-X".to_string()), "psqlrc muss aus bleiben");
        assert!(args.contains(&"ON_ERROR_STOP=1".to_string()));
        assert_eq!(args.last().map(String::as_str), Some("-"));
        assert!(!args.iter().any(|arg| arg == "-c"));
    }
}
