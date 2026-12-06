-- rustpanel schema, migration 0015
-- Das Traffic-Kontingent einer Site.
--
-- `quota_bytes` ist die monatliche Obergrenze für das, was eine Site an
-- Antwortkörpern ausliefert; NULL heißt „unbegrenzt“ und ist der Zustand jeder
-- Site aus der Zeit vor dieser Migration. Die Zahl steht in Bytes, weil sie so
-- in `stathistory` anfällt — die Seite rechnet sie für die Anzeige in GiB um,
-- gespeichert wird die Einheit, in der gerechnet wird.
--
-- Warum keine CHECK-Bedingung: SQLite kann eine CHECK-Bedingung nicht ändern,
-- jede spätere Grenzenanpassung wäre also ein Tabellen-Neubau (das Muster aus
-- 0013 mit `PRAGMA foreign_keys = OFF`). Die Grenzen (1 MiB bis 1 PiB) prüft
-- `SiteSpec::validate` in `panel-core`, und zwar auf beiden Seiten des Sockets:
-- im Formular und noch einmal im Daemon.
--
-- `site_history` bekommt die Spalte mit. Ein Snapshot, der die Quota nicht
-- festhält, wäre ein Zustand, der beim Zurückschreiben eine Einstellung
-- stehen lässt, die zum festgehaltenen Zeitpunkt anders war — genau das, was
-- 0014 verhindern wollte. NULL in einem alten Snapshot heißt hier ebenfalls
-- „unbegrenzt“ und nicht „unbekannt“.
ALTER TABLE sites ADD COLUMN quota_bytes INTEGER;

ALTER TABLE site_history ADD COLUMN quota_bytes INTEGER;
