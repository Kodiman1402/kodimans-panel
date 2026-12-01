-- rustpanel schema, migration 0006
-- Two-factor authentication.
--
-- `users.totp_secret` has existed since 0001; it is Base32 (RFC 4648, 160 bit),
-- written when the setup starts and only trusted once `totp_confirmed_at` is
-- set. That way an interrupted setup can never lock the operator out.
--
-- `totp_last_step` remembers the last accepted 30-second step, so a code that
-- was observed once cannot be replayed inside its validity window.

ALTER TABLE users ADD COLUMN totp_confirmed_at INTEGER;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER;

-- Single-use recovery codes. Only the Argon2 hash is stored; a code is shown
-- exactly once, in the answer to the confirmation request.
CREATE TABLE recovery_codes (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    hash    TEXT    NOT NULL,
    used_at INTEGER
);

CREATE INDEX idx_recovery_codes_user ON recovery_codes (user_id);
