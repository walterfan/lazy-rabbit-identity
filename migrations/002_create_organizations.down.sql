-- 002_create_organizations.down.sql
-- Drops the memberships and organizations tables.

DROP INDEX IF EXISTS idx_memberships_user;
DROP INDEX IF EXISTS idx_memberships_org;
DROP TABLE IF EXISTS memberships;
DROP TABLE IF EXISTS organizations;
