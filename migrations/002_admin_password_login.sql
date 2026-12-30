-- ============================================================================
-- 002: optional password login and a recoverable copy of the generated password.
--
-- The desktop build creates the first administrator without asking the operator
-- to run a command, so the password cannot be shown at creation time and must be
-- re-readable from the console afterwards. A one-way Argon2id hash cannot serve
-- that purpose, so this migration adds a second, KEK-sealed copy of the password
-- beside the existing TOTP envelope. The Argon2id hash in admin_auth stays
-- authoritative for verification; the sealed copy is never used to authenticate.
--
-- Storage shape: this file creates its own table instead of altering the frozen
-- admin_auth definition, for two reasons.
--   1. The migrator replays every embedded *.sql file on each boot, and SQLite
--      refuses a second ALTER TABLE ADD COLUMN. A CREATE TABLE IF NOT EXISTS
--      statement is replay-safe on its own, whichever migrator version runs it.
--   2. A missing row means "password login never configured": the desktop window
--      opens without a password, exactly as a brand-new install should behave.
--      No backfill is needed for databases created before this migration.
--
-- Security boundaries:
--   * The sealed copy uses the SAME AAD table/record/principal as the TOTP
--     envelope with a distinct purpose ("password"), so a TOTP ciphertext cannot
--     be swapped into the password column or vice versa.
--   * password_login_enabled defaults to 0: only an authenticated administrator
--     can turn it on, and it never unlocks passwordless access on the --web
--     listener.
--   * The envelope CHECK mirrors the frozen 001 TOTP rule: ciphertext and the
--     96-bit nonce are either both absent or both present.
--   * No index is created: the table is keyed by the administrator's username and
--     holds at most one row per account.
-- ============================================================================
CREATE TABLE IF NOT EXISTS admin_password_login (
    username               TEXT PRIMARY KEY REFERENCES admin_auth(username) ON DELETE CASCADE,
    password_login_enabled INTEGER NOT NULL DEFAULT 0 CHECK (password_login_enabled IN (0,1)),
    password_ciphertext    BLOB,
    password_nonce         BLOB,
    password_kek_version   INTEGER,
    created_at             INTEGER NOT NULL DEFAULT 0,
    -- The frozen 001 TOTP CHECK has a three-valued-logic hole: when the nonce
    -- is NULL, length(NULL) is NULL, and SQLite treats a CHECK evaluating to
    -- NULL as satisfied. That silently admits a ciphertext without a nonce.
    -- The explicit IS NOT NULL guard makes the second disjunct FALSE rather than
    -- UNKNOWN, so a half-written envelope is actually refused.
    CHECK (
        (password_ciphertext IS NULL AND password_nonce IS NULL)
        OR (
            password_ciphertext IS NOT NULL
            AND password_nonce IS NOT NULL
            AND length(password_nonce) = 12
        )
    )
);
