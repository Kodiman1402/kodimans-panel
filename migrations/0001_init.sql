-- rustpanel schema, migration 0001
-- Conventions:
--   * timestamps are Unix seconds (INTEGER), UTC
--   * slugs and domains are stored canonicalised (validator output)
--   * no ON DELETE CASCADE for sites -> deploys/domains so that an accidental
--     delete fails loudly instead of silently dropping history

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------- accounts --
CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'admin'
                          CHECK (role IN ('admin', 'operator', 'viewer')),
    totp_secret   TEXT,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    last_login_at INTEGER
);

CREATE TABLE sessions (
    id         TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ip         TEXT,
    user_agent TEXT
);

CREATE INDEX idx_sessions_user ON sessions (user_id);
CREATE INDEX idx_sessions_expires ON sessions (expires_at);

-- ---------------------------------------------------------------- settings --
CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- ------------------------------------------------------------------- sites --
CREATE TABLE sites (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    slug           TEXT    NOT NULL UNIQUE,
    name           TEXT    NOT NULL,
    kind           TEXT    NOT NULL CHECK (kind IN ('static', 'reverse_proxy')),
    upstream       TEXT,
    preset         TEXT    NOT NULL DEFAULT 'none'
                           CHECK (preset IN ('none', 'wordpress', 'laravel', 'spa')),
    tls            TEXT    NOT NULL DEFAULT 'plain'
                           CHECK (tls IN ('plain', 'self_signed', 'acme')),
    status         TEXT    NOT NULL DEFAULT 'pending'
                           CHECK (status IN ('pending', 'active', 'error', 'disabled')),
    docroot        TEXT    NOT NULL,
    nginx_conf     TEXT,
    last_error     TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    CHECK (kind <> 'reverse_proxy' OR upstream IS NOT NULL)
);

CREATE TABLE site_domains (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id    INTEGER NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    domain     TEXT    NOT NULL UNIQUE,
    is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1))
);

CREATE INDEX idx_site_domains_site ON site_domains (site_id);
CREATE UNIQUE INDEX idx_site_domains_primary ON site_domains (site_id) WHERE is_primary = 1;

-- ----------------------------------------------------------------- deploys --
CREATE TABLE deploys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id      INTEGER NOT NULL REFERENCES sites (id) ON DELETE CASCADE,
    release      TEXT    NOT NULL,
    source       TEXT    NOT NULL CHECK (source IN ('zip', 'git', 'manual', 'placeholder')),
    commit_sha   TEXT,
    size_bytes   INTEGER,
    created_at   INTEGER NOT NULL,
    activated_at INTEGER,
    UNIQUE (site_id, release)
);

CREATE INDEX idx_deploys_site ON deploys (site_id, created_at DESC);

-- --------------------------------------------------------------- audit log --
CREATE TABLE audit_log (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     INTEGER NOT NULL,
    actor  TEXT    NOT NULL,
    action TEXT    NOT NULL,
    target TEXT,
    detail TEXT,
    ip     TEXT
);

CREATE INDEX idx_audit_at ON audit_log (at DESC);
