-- 001_create_users.down.sql
-- Drops the users table and associated indexes.

DROP INDEX IF EXISTS idx_users_status;
DROP INDEX IF EXISTS idx_users_email;
DROP TABLE IF EXISTS users;
