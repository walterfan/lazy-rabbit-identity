-- 005_create_audit_events.up.sql
-- Creates the audit_events table for the Audit bounded context.
-- Stores all security-relevant actions with JSONB details for flexible metadata.

CREATE TABLE IF NOT EXISTS audit_events (
    id VARCHAR(64) PRIMARY KEY,
    action VARCHAR(100) NOT NULL,
    actor_id VARCHAR(64) NOT NULL DEFAULT '',
    actor_type VARCHAR(20) NOT NULL DEFAULT 'system',
    resource_id VARCHAR(64) NOT NULL DEFAULT '',
    resource_type VARCHAR(50) NOT NULL DEFAULT '',
    org_id VARCHAR(64) NOT NULL DEFAULT '',
    result VARCHAR(20) NOT NULL DEFAULT 'success',
    details JSONB NOT NULL DEFAULT '{}',
    source_ip VARCHAR(45) DEFAULT '',
    user_agent TEXT DEFAULT '',
    timestamp TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_resource ON audit_events(resource_type, resource_id);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_events(org_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
