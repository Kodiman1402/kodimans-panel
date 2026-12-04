-- no-transaction
--
-- rustpanel schema, migration 0013
-- `sites.tls` bekommt den vierten Zustand `imported`.
--
-- SQLite kann eine CHECK-Bedingung nicht ändern, also wird die Tabelle nach dem
-- dokumentierten Muster neu gebaut (create, copy, drop, rename). Drei Punkte
-- entscheiden hier über Datenverlust:
--
--   * `PRAGMA foreign_keys = OFF` muss gelten, *bevor* `DROP TABLE sites`
--     läuft — sonst löscht das implizite `DELETE FROM sites` über
--     `ON DELETE CASCADE` jede Domain, jedes Deployment und jede
--     Datenbankzuordnung mit.
--   * `PRAGMA foreign_keys` ist innerhalb einer Transaktion wirkungslos. sqlx
--     führt Migrationen normalerweise in einer aus, deshalb steht oben
--     `-- no-transaction`; die eigentliche Arbeit kapseln die expliziten
--     `BEGIN`/`COMMIT` unten trotzdem in einer Transaktion.
--   * Die Kindtabellen `site_domains`, `deploys` und `site_databases` behalten
--     ihren Text `REFERENCES sites` unverändert: umbenannt wird `sites_new`,
--     und darauf zeigt keine Fremdschlüsselspalte. Nach dem `RENAME` löst der
--     Name also wieder auf. Solange `sites` zwischen `DROP` und `RENAME` fehlt,
--     zeigen sie ins Leere — SQLite prüft das nicht von selbst, und im SQL-Text
--     lässt sich ein Fehlschlag nicht erzwingen, weil `PRAGMA
--     foreign_key_check` Verstöße nur als Zeilen zurückgibt. Die Prüfung steht
--     deshalb als Test in `db.rs`
--     (`migration_0013_keeps_domains_deploys_and_databases`): er baut 0012 mit
--     Zeilen in allen Kindtabellen nach, wendet 0013 an und vergleicht.
--
-- Läuft die Migration nicht durch, rollt SQLite die Transaktion zurück; 0012
-- bleibt samt Daten stehen und `Db::open` meldet den Fehler.

PRAGMA foreign_keys = OFF;

BEGIN;

CREATE TABLE sites_new (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    slug           TEXT    NOT NULL UNIQUE,
    name           TEXT    NOT NULL,
    kind           TEXT    NOT NULL CHECK (kind IN ('static', 'reverse_proxy')),
    upstream       TEXT,
    preset         TEXT    NOT NULL DEFAULT 'none'
                           CHECK (preset IN ('none', 'wordpress', 'laravel', 'spa')),
    tls            TEXT    NOT NULL DEFAULT 'plain'
                           CHECK (tls IN ('plain', 'self_signed', 'acme', 'imported')),
    status         TEXT    NOT NULL DEFAULT 'pending'
                           CHECK (status IN ('pending', 'active', 'error', 'disabled')),
    docroot        TEXT    NOT NULL,
    nginx_conf     TEXT,
    last_error     TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    git_url        TEXT,
    git_branch     TEXT,
    hook_token     TEXT,
    hook_secret    TEXT,
    git_token      TEXT,
    git_token_user TEXT,
    php_version    TEXT,
    vhost          TEXT,
    project        TEXT,
    proxy_routes   TEXT,
    CHECK (kind <> 'reverse_proxy' OR upstream IS NOT NULL)
);

-- Spaltenliste statt `SELECT *`: die Reihenfolge ist damit egal und ein
-- künftiger Spaltenzuwachs fällt als Fehler auf, statt still zu verrutschen.
INSERT INTO sites_new (
    id, slug, name, kind, upstream, preset, tls, status, docroot, nginx_conf,
    last_error, created_at, updated_at, git_url, git_branch, hook_token,
    hook_secret, git_token, git_token_user, php_version, vhost, project,
    proxy_routes
)
SELECT
    id, slug, name, kind, upstream, preset, tls, status, docroot, nginx_conf,
    last_error, created_at, updated_at, git_url, git_branch, hook_token,
    hook_secret, git_token, git_token_user, php_version, vhost, project,
    proxy_routes
FROM sites;

DROP TABLE sites;

ALTER TABLE sites_new RENAME TO sites;

-- Der Teilindex hing an der alten Tabelle und ist mit ihr verschwunden.
CREATE UNIQUE INDEX idx_sites_hook_token ON sites (hook_token) WHERE hook_token IS NOT NULL;

COMMIT;

PRAGMA foreign_keys = ON;
