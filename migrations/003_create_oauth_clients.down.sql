-- 003_create_oauth_clients.down.sql
-- Drops the auth_sessions and oauth_clients tables.

DROP INDEX IF EXISTS idx_auth_sessions_code;
DROP TABLE IF EXISTS auth_sessions;
DROP TABLE IF EXISTS oauth_clients;
