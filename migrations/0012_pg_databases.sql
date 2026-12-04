-- rustpanel schema, migration 0012
-- Standalone PostgreSQL databases created by the panel.
--
-- Unlike `site_databases`, these do not belong to a site: PostgreSQL roles are
-- cluster-wide and a database is not a resource of `/var/www/<slug>`. The panel
-- only records what it created — name, role and the generated password, so the
-- operator can look it up again. Dropping the row never drops the database.
--
-- The names keep the `site_`/`s_` prefixes from `pgsql::names_for`: that is how
-- the page and the daemon tell panel-owned databases from `postgres` and
-- whatever else lives on the cluster.

CREATE TABLE pg_databases (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Full database name (`site_<stem>`).
    name       TEXT    NOT NULL UNIQUE,
    -- The cluster-wide role that owns it (`s_<stem>`).
    db_role    TEXT    NOT NULL UNIQUE,
    password   TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
