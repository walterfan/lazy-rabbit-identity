-- 005_create_audit_events.down.sql
-- Drops the audit_events table and associated indexes.

DROP INDEX IF EXISTS idx_audit_timestamp;
DROP INDEX IF EXISTS idx_audit_org;
DROP INDEX IF EXISTS idx_audit_actor;
DROP INDEX IF EXISTS idx_audit_resource;
DROP TABLE IF EXISTS audit_events;
