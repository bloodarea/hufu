-- ============================================================================
-- Hufu (虎符) SQLite Schema DDL (Architecture Baseline v2.1)
-- Driver: modernc.org/sqlite (pure Go, no CGO)
-- NOTE: PRAGMA foreign_keys must be enabled for EVERY database connection.
-- ============================================================================
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

-- 1. Non-secret system metadata. KEK material is provided externally.
CREATE TABLE IF NOT EXISTS meta_config (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);

-- 2. Admin authentication. TOTP seed is encrypted; Passkey stores public material.
CREATE TABLE IF NOT EXISTS admin_auth (
    id                     TEXT PRIMARY KEY,
    username               TEXT NOT NULL UNIQUE,
    password_hash          TEXT NOT NULL,
    totp_secret_ciphertext BLOB,
    totp_nonce             BLOB,
    totp_kek_version       INTEGER,
    passkey_cred_json      TEXT,
    locked_until           INTEGER NOT NULL DEFAULT 0,
    updated_at             INTEGER NOT NULL,
    CHECK ((totp_secret_ciphertext IS NULL AND totp_nonce IS NULL) OR
           (totp_secret_ciphertext IS NOT NULL AND length(totp_nonce) = 12))
);

-- 3. Provider metadata and encrypted upstream credentials.
-- AAD is domain-separated and binds provider id, kind, field purpose and version.
CREATE TABLE IF NOT EXISTS providers (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    kind                TEXT NOT NULL CHECK (kind IN ('githubapp','genericgit','registry','oauth2git','vaultdyn')),
    base_url            TEXT NOT NULL DEFAULT '',
    config_json         TEXT NOT NULL DEFAULT '{}',
    secret_backend      TEXT NOT NULL DEFAULT 'sqlite' CHECK (secret_backend IN ('sqlite','vault_kv')),
    secret_ref          TEXT NOT NULL DEFAULT '',
    dek_wrapped         BLOB,
    dek_wrapped_nonce   BLOB,
    secrets_ciphertext  BLOB,
    secrets_nonce       BLOB,
    crypto_version      INTEGER NOT NULL DEFAULT 1,
    kek_version         INTEGER NOT NULL DEFAULT 1,
    token_expires_at    INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','error')),
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    CHECK (
      (secret_backend = 'sqlite' AND secret_ref = '') OR
      (secret_backend = 'vault_kv' AND secret_ref <> '')
    ),
    CHECK (
      (secrets_ciphertext IS NULL AND secrets_nonce IS NULL AND dek_wrapped IS NULL AND dek_wrapped_nonce IS NULL) OR
      (secrets_ciphertext IS NOT NULL AND length(secrets_nonce) = 12 AND dek_wrapped IS NOT NULL AND length(dek_wrapped_nonce) = 12)
    )
);

-- 4. Device identity registry. Devices are soft-revoked; do not physically delete.
CREATE TABLE IF NOT EXISTS devices (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    hostname        TEXT NOT NULL DEFAULT '',
    os              TEXT NOT NULL DEFAULT '',
    arch            TEXT NOT NULL DEFAULT '',
    pubkey_ed25519  BLOB NOT NULL UNIQUE CHECK (length(pubkey_ed25519) = 32),
    fingerprint     TEXT NOT NULL UNIQUE,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','paused','revoked','expired')),
    expires_at      INTEGER NOT NULL DEFAULT 0,
    last_seen_at    INTEGER NOT NULL DEFAULT 0,
    last_ip         TEXT NOT NULL DEFAULT '',
    revoked_at      INTEGER,
    created_at      INTEGER NOT NULL
);

-- 5. Device bind queue. Never store the one-time code in plaintext.
CREATE TABLE IF NOT EXISTS device_bind_requests (
    id                    TEXT PRIMARY KEY,
    code_hash             BLOB NOT NULL UNIQUE CHECK (length(code_hash) = 32), -- HMAC-SHA256(server_bind_pepper, code)
    challenge_nonce_hash  BLOB NOT NULL CHECK (length(challenge_nonce_hash) = 32),
    pubkey_ed25519        BLOB NOT NULL,
    fingerprint           TEXT NOT NULL,
    hostname              TEXT NOT NULL DEFAULT '',
    os                    TEXT NOT NULL DEFAULT '',
    arch                  TEXT NOT NULL DEFAULT '',
    client_ip             TEXT NOT NULL DEFAULT '',
    status                TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','expired')),
    approved_device_id    TEXT REFERENCES devices(id) ON DELETE SET NULL,
    expires_at            INTEGER NOT NULL,
    created_at            INTEGER NOT NULL,
    consumed_at           INTEGER,
    CHECK (expires_at > created_at)
);

-- 6. Explicit allow-list policies. New device approval does NOT create policies.
CREATE TABLE IF NOT EXISTS policies (
    id                TEXT PRIMARY KEY,
    device_id         TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    provider_id       TEXT NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    resource_pattern  TEXT NOT NULL,
    actions_json      TEXT NOT NULL DEFAULT '[]',
    route_mode        TEXT NOT NULL CHECK (route_mode IN ('proxy','short_token','vault_lease')),
    max_ttl_sec       INTEGER NOT NULL DEFAULT 3600 CHECK (max_ttl_sec >= 0),
    enabled           INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    UNIQUE (device_id, provider_id, resource_pattern)
);

-- 7. Short token + Vault lease lifecycle. Encrypted handle is token or lease_id.
-- Non-revocable tokens may have no handle and remain tracked until expires_at.
CREATE TABLE IF NOT EXISTS active_credentials (
    id                    TEXT PRIMARY KEY,
    credential_type       TEXT NOT NULL CHECK (credential_type IN ('short_token','vault_lease')),
    device_id             TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    provider_id           TEXT NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    resource              TEXT NOT NULL,
    revoke_supported      INTEGER NOT NULL DEFAULT 0 CHECK (revoke_supported IN (0,1)),
    dek_wrapped           BLOB,
    dek_wrapped_nonce     BLOB,
    handle_ciphertext     BLOB,
    handle_nonce          BLOB,
    crypto_version        INTEGER NOT NULL DEFAULT 1,
    kek_version           INTEGER NOT NULL DEFAULT 1,
    status                TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoke_pending','revoked','expired','revoke_unsupported')),
    issued_at             INTEGER NOT NULL,
    expires_at            INTEGER NOT NULL,
    revoked_at            INTEGER,
    retry_count           INTEGER NOT NULL DEFAULT 0,
    next_retry_at         INTEGER NOT NULL DEFAULT 0,
    last_error            TEXT NOT NULL DEFAULT '',
    CHECK (expires_at >= issued_at),
    CHECK (credential_type <> 'vault_lease' OR revoke_supported = 1),
    CHECK (revoke_supported = 0 OR
           (dek_wrapped IS NOT NULL AND length(dek_wrapped_nonce) = 12 AND
            handle_ciphertext IS NOT NULL AND length(handle_nonce) = 12))
);

-- 8. Application-level append-only audit events. Not cryptographically immutable.
CREATE TABLE IF NOT EXISTS audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              INTEGER NOT NULL,
    correlation_id  TEXT NOT NULL DEFAULT '',
    actor_type      TEXT NOT NULL DEFAULT 'system' CHECK (actor_type IN ('device','admin','system')),
    device_id       TEXT REFERENCES devices(id) ON DELETE SET NULL,
    provider_id     TEXT REFERENCES providers(id) ON DELETE SET NULL,
    action          TEXT NOT NULL,
    resource        TEXT NOT NULL DEFAULT '',
    route_mode      TEXT NOT NULL DEFAULT '',
    decision        TEXT NOT NULL CHECK (decision IN ('ALLOW','DENY','ERROR','INFO')),
    http_status     INTEGER NOT NULL DEFAULT 0,
    bytes_in        INTEGER NOT NULL DEFAULT 0,
    bytes_out       INTEGER NOT NULL DEFAULT 0,
    latency_ms      INTEGER NOT NULL DEFAULT 0,
    client_ip       TEXT NOT NULL DEFAULT '',
    reason          TEXT NOT NULL DEFAULT ''
);

-- Query indexes
CREATE INDEX IF NOT EXISTS idx_providers_kind_status ON providers(kind, status);
CREATE INDEX IF NOT EXISTS idx_devices_status_exp ON devices(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_bind_req_status_exp ON device_bind_requests(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_policies_lookup ON policies(device_id, provider_id, enabled);
CREATE INDEX IF NOT EXISTS idx_credentials_device_status ON active_credentials(device_id, status);
CREATE INDEX IF NOT EXISTS idx_credentials_expiry ON active_credentials(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_credentials_retry ON active_credentials(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_device_ts ON audit_logs(device_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_decision_ts ON audit_logs(decision, ts DESC);

-- Guard against accidental in-app mutation. Retention/archive is a privileged
-- maintenance operation. A DB owner can still alter the file or drop triggers.
CREATE TRIGGER IF NOT EXISTS audit_logs_no_update
BEFORE UPDATE ON audit_logs BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete
BEFORE DELETE ON audit_logs BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;
