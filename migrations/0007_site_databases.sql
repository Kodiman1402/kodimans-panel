-- rustpanel schema, migration 0007
-- One MariaDB database and account per site.
--
-- The panel only records what it created: name, account and the generated
-- password (so the operator can look it up again). Dropping a site removes the
-- row, but *not* the database — a silent `DROP DATABASE` during site removal
-- would be data loss without a second confirmation.

CREATE TABLE site_databases (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    -- One database per site; a second create repairs the existing row.
    site_id    INTEGER NOT NULL UNIQUE REFERENCES sites (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL UNIQUE,
    db_user    TEXT    NOT NULL UNIQUE,
    password   TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
