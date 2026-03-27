-- 004_create_credentials.down.sql
-- Drops the client_secrets and api_keys tables.

DROP TABLE IF EXISTS client_secrets;
DROP INDEX IF EXISTS idx_api_keys_owner;
DROP INDEX IF EXISTS idx_api_keys_prefix;
DROP TABLE IF EXISTS api_keys;
