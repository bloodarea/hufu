-- Preserve the effective policy for every existing administrator. New account
-- creation always writes an explicit policy.
ALTER TABLE admin_auth ADD COLUMN totp_required INTEGER NOT NULL DEFAULT 1 CHECK (totp_required IN (0, 1));
