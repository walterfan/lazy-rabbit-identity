-- 007_fix_auth_schema.up.sql
-- Aligns Authentication BC schema with repository/runtime expectations.

ALTER TABLE oauth_clients
    ADD COLUMN IF NOT EXISTS client_secret TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

ALTER TABLE auth_sessions
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
