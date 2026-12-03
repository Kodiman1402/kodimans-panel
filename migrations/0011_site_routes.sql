-- Path rules of a reverse proxy: a JSON array of {"path": "/api/", "upstream":
-- {"host": "127.0.0.1", "port": 9000}}.
--
-- NULL for every site from before this migration and for a static site; the
-- panel then uses an empty list, exactly like `vhost` falls back to its
-- defaults. A column of its own instead of a key inside `vhost` because these
-- rules are topology, not tuning: renaming the site or switching the main
-- upstream must not lose them.
ALTER TABLE sites ADD COLUMN proxy_routes TEXT;
