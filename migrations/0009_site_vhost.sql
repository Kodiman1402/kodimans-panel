-- rustpanel schema, migration 0009
-- Per-site vhost options.
--
-- WebSocket forwarding, the asset cache, `client_max_body_size` and the proxy
-- timeout are one JSON object, not four columns: they are written together by
-- the site form, read together by the nginx renderer and validated by exactly
-- one function (`panel_core::VhostOptions::validate`). A NULL column means
-- "defaults", which is what every site created before this migration gets.
--
-- Storing JSON here is safe because the value never reaches a shell or a file
-- name: it is deserialised into a typed struct in the web layer *and* again in
-- the daemon.

ALTER TABLE sites ADD COLUMN vhost TEXT;
