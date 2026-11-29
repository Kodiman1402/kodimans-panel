-- rustpanel schema, migration 0005
-- PHP version per site.
--
-- NULL keeps the pre-0.1.8 behaviour: every `.php` request is answered with
-- `404` and the sources are never served. A value such as `8.3` makes the
-- daemon write `/etc/php/8.3/fpm/pool.d/<slug>.conf` and point the vhost at
-- the pool's socket.
--
-- Stored as text, not as a number: `8.10` is a valid version and `8.1` must
-- not become `8.10`. `panel_core::PhpVersion` validates the shape
-- (`MAJOR.MINOR`) in the web layer *and* again inside the daemon, because the
-- value becomes part of a filesystem path.

ALTER TABLE sites ADD COLUMN php_version TEXT;
