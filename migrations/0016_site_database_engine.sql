-- rustpanel schema, migration 0016
-- Die Datenbank-Engine einer Site und der Rückweg zu den Sites.
--
-- `sites.database_engine` sagt, in welcher Engine „Datenbank anlegen“ die
-- Datenbank *dieser* Site anlegt: `mariadb` (Vorgabe und der Zustand jeder Site
-- aus der Zeit vor dieser Migration) oder `postgres`. Die Wahl ist eine Angabe
-- über die Site, keine Berechtigung — sie entscheidet nur, welcher Weg benutzt
-- wird. In den Vhost wandert sie nicht: nginx kennt keine Datenbanken.
--
-- `site_history` bekommt die Spalte mit, aus demselben Grund wie in 0015: ein
-- Snapshot, der die Engine nicht festhält, ließe beim Zurückschreiben eine Wahl
-- stehen, die zum festgehaltenen Zeitpunkt anders war. Der alte Zustand heißt
-- in einem alten Snapshot `mariadb` und nicht „unbekannt“.
--
-- `pg_databases.site_id` ist der Rückweg: eine PostgreSQL-Datenbank, die das
-- Panel für eine Site angelegt hat, kennt jetzt ihren Besitzer. NULL bleibt
-- erlaubt und ist der Normalfall für eine panel-eigene Datenbank ohne Site.
-- `ON DELETE SET NULL`, nicht `CASCADE`: die Zeile ist der einzige Beleg dafür,
-- dass es die Datenbank gibt. Verschwindet die Site, bleibt die Datenbank auf
-- dem Cluster — ihr Eintrag muss weiter sichtbar und löschbar sein.
--
-- Ein Wechsel der Engine verschiebt keine Daten. Die alte Datenbank bleibt
-- stehen (samt Zeile), bis jemand sie nach einem Dump löscht; der Weg hinüber
-- ist ein Dump und ein Restore, für beide Engines vorhanden.

ALTER TABLE sites ADD COLUMN database_engine TEXT NOT NULL DEFAULT 'mariadb';

ALTER TABLE site_history ADD COLUMN database_engine TEXT NOT NULL DEFAULT 'mariadb';

ALTER TABLE pg_databases ADD COLUMN site_id INTEGER REFERENCES sites (id) ON DELETE SET NULL;
