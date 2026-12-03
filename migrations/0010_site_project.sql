-- rustpanel schema, migration 0010
-- Application project of one site (Node, Python or Go).
--
-- The project is one JSON object, like `vhost` in migration 0009: runtime,
-- version, start command, environment and port are written together by one
-- form, read together by the unit renderer and validated by exactly one
-- function (`panel_core::AppProject::validate`).
--
-- A NULL column means "this site runs no application", which is what every
-- site created before this migration gets — a static site and a plain reverse
-- proxy keep working unchanged.

ALTER TABLE sites ADD COLUMN project TEXT;
