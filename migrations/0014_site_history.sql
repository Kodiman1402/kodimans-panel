-- rustpanel schema, migration 0014
-- Der Verlauf einer Site: eine Zeile je Änderung, die den Zustand *davor*
-- festhält.
--
-- Warum eine Kopie der Spalten und kein JSON-Blob: der Verlauf wird gelesen,
-- um zwei Zustände zu vergleichen („was hat sich geändert?“) und um einen
-- Zustand zurückzuschreiben. Beides braucht die Felder einzeln; ein Blob
-- müsste bei jeder Schemaänderung neu geparst werden, und ein Feld, das eine
-- künftige Migration hinzufügt, wäre in alten Snapshots schlicht nicht
-- vorhanden.
--
-- `domains` ist ein JSON-Array und keine Kindtabelle: `site_domains` wird bei
-- jedem Speichern gelöscht und neu geschrieben, ein Snapshot braucht die Liste
-- aber genau zu dem Zeitpunkt, an dem er entsteht. Ein zweiter Fremdschlüssel
-- auf `site_domains` würde nichts halten, was nicht schon in `site_id` steckt.
--
-- `ON DELETE CASCADE`: verschwindet die Site, verschwindet ihr Verlauf. Das ist
-- gewollt (kein Waisenverlauf, kein Fremdtext in einer Liste, die einer
-- gelöschten Site gehört) und der Grund, warum eine künftige Migration, die
-- `sites` neu baut, die `PRAGMA foreign_keys = OFF`-Klammer aus 0013 braucht —
-- sonst löscht das implizite `DELETE FROM sites` den Verlauf mit.
--
-- `reason` und `username` sind die einzigen Felder, die nicht aus der
-- Site-Zeile stammen: sie sagen, *warum* der Snapshot entstand und *wer* die
-- Änderung ausgelöst hat. Der Audit-Log bleibt trotzdem die Quelle für „wer
-- hat was getan“ — der Verlauf ist eine Zustands-, keine Aktionsliste.
CREATE TABLE site_history (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id      INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    slug         TEXT    NOT NULL,
    name         TEXT    NOT NULL,
    kind         TEXT    NOT NULL,
    upstream     TEXT,
    preset       TEXT    NOT NULL,
    tls          TEXT    NOT NULL,
    php_version  TEXT,
    vhost        TEXT,
    project      TEXT,
    proxy_routes TEXT,
    domains      TEXT    NOT NULL,
    reason       TEXT    NOT NULL,
    username     TEXT    NOT NULL,
    created_at   INTEGER NOT NULL
);

-- Every query reads one site's rows newest first; the index carries both
-- columns, so the trim (keep the newest N) is an index range too.
CREATE INDEX site_history_site ON site_history (site_id, id DESC);
