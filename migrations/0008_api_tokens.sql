-- rustpanel schema, migration 0008
-- API tokens for machine callers.
--
-- A token authenticates one account with a subset of its rights: `read`
-- (every GET), `write` (sites, cron, deploys) and `admin` (accounts, settings).
-- The scope list can never exceed the role of the owner — the web layer clamps
-- it on creation and `Session::can_write`/`is_admin` enforce it afterwards.
--
-- Only the SHA-256 of the secret is stored: the token is shown exactly once, in
-- the answer that creates it. A token is therefore not recoverable, which is
-- the point — the database file alone is not a set of credentials.
--
-- `expires_at` NULL means "no expiry"; `last_used_at` is written by the web
-- layer on every authenticated call, so an unused token can be spotted.

CREATE TABLE api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    hash         TEXT    NOT NULL UNIQUE,
    scopes       TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER,
    expires_at   INTEGER
);

CREATE INDEX idx_api_tokens_user ON api_tokens (user_id);
