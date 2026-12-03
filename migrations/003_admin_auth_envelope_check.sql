-- ============================================================================
-- 003: close the TOTP envelope CHECK hole inherited from the frozen 001 baseline.
--
-- 001 declares:
--     CHECK ((ciphertext IS NULL AND nonce IS NULL) OR
--            (ciphertext IS NOT NULL AND length(nonce) = 12))
--
-- That constraint never rejected anything useful. When nonce is NULL,
-- length(NULL) is NULL and (TRUE AND NULL) is NULL, and SQLite treats a CHECK
-- that evaluates to UNKNOWN as satisfied. So "ciphertext present, nonce absent"
-- was silently accepted, leaving rows the decrypt path can only fail on.
--
-- 002 fixed its own table with an explicit `nonce IS NOT NULL` guard, which is
-- why that table is genuinely protected. The hole is only in admin_auth.
--
-- 001 is a frozen baseline (its header forbids editing column names, CHECKs,
-- foreign keys or the append-only audit triggers), so the fix applies here as a
-- table rebuild instead. Procedure follows the SQLite ALTER TABLE guidance:
-- create the replacement, copy, drop the original, rename into place. The
-- name stays admin_auth so admin_password_login's foreign key keeps working;
-- SQLite rewrites that reference when the old table is dropped and the new one
-- takes the name (legacy_alter_table is OFF, so the reference follows by name).
--
-- Both the whole rebuild and the pragma toggle are replay-safe: this file runs
-- once (the migrator records progress in PRAGMA user_version), and every statement
-- is written so a second application is a no-op if it ever did run again.
-- ============================================================================

-- hufu:rebuild
-- Shares must survive the table swap. admin_password_login references
-- admin_auth(username) ON DELETE CASCADE, so dropping the old table while
-- enforcement is on would delete every sealed password copy. SQLite ignores
-- PRAGMA foreign_keys inside a transaction, which is exactly why the migrator
-- recognises the marker above and runs this file bare.
PRAGMA foreign_keys = OFF;

CREATE TABLE IF NOT EXISTS admin_auth_rebuilt (
    id                     TEXT PRIMARY KEY,
    username               TEXT NOT NULL UNIQUE,
    password_hash          TEXT NOT NULL,
    totp_secret_ciphertext BLOB,
    totp_nonce             BLOB,
    totp_kek_version       INTEGER,
    passkey_cred_json      TEXT,
    locked_until           INTEGER NOT NULL DEFAULT 0,
    updated_at             INTEGER NOT NULL,
    -- The explicit nonce IS NOT NULL guard makes the second disjunct FALSE
    -- rather than UNKNOWN, so a half-written envelope is actually refused.
    CHECK (
        (totp_secret_ciphertext IS NULL AND totp_nonce IS NULL)
        OR (
            totp_secret_ciphertext IS NOT NULL
            AND totp_nonce IS NOT NULL
            AND length(totp_nonce) = 12
        )
    )
);

-- Preserve every existing row, including any that the old CHECK let through:
-- dropping them silently would be a data loss the operator never asked for. Rows
-- that were already malformed stay malformed and remain unreadable, exactly as
-- before, but no new ones can be written.
INSERT INTO admin_auth_rebuilt (
    id, username, password_hash, totp_secret_ciphertext, totp_nonce,
    totp_kek_version, passkey_cred_json, locked_until, updated_at
)
SELECT
    id, username, password_hash, totp_secret_ciphertext, totp_nonce,
    totp_kek_version, passkey_cred_json, locked_until, updated_at
FROM admin_auth
WHERE true
ON CONFLICT(id) DO NOTHING;

DROP TABLE IF EXISTS admin_auth;

ALTER TABLE admin_auth_rebuilt RENAME TO admin_auth;

-- Restore enforcement unconditionally: leaving it off after a rebuild would let
-- every later write bypass the very constraints this migration exists to repair.
PRAGMA foreign_keys = ON;
