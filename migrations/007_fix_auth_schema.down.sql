-- 007_fix_auth_schema.down.sql
-- Reverts auth schema alignment changes.

ALTER TABLE auth_sessions
    DROP COLUMN IF EXISTS updated_at;

ALTER TABLE oauth_clients
    DROP COLUMN IF EXISTS updated_at,
    DROP COLUMN IF EXISTS client_secret;
