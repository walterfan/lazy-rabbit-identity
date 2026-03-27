-- 006_create_workload_entries.up.sql
-- Creates the workload_entries and trust_domains tables for the Workload Identity bounded context.
-- Manages SPIFFE workload registrations and trust domain configuration.

CREATE TABLE IF NOT EXISTS trust_domains (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE,
    description TEXT DEFAULT '',
    bundle_endpoint TEXT DEFAULT '',
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS workload_entries (
    id VARCHAR(64) PRIMARY KEY,
    spiffe_id TEXT NOT NULL,
    parent_id TEXT NOT NULL,
    selectors JSONB NOT NULL DEFAULT '[]',
    trust_domain VARCHAR(255) NOT NULL,
    ttl_seconds INTEGER NOT NULL DEFAULT 3600,
    dns_names JSONB NOT NULL DEFAULT '[]',
    org_id VARCHAR(64) NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL DEFAULT 'active',
    spire_entry_id VARCHAR(255) DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_workload_entries_spiffe_id ON workload_entries(spiffe_id);
CREATE INDEX IF NOT EXISTS idx_workload_entries_org_id ON workload_entries(org_id);
CREATE INDEX IF NOT EXISTS idx_workload_entries_trust_domain ON workload_entries(trust_domain);

-- Insert default trust domain
INSERT INTO trust_domains (id, name, description, status)
VALUES ('td-001', 'lazy-rabbit-studio.top', 'Default trust domain for Lazy Rabbit Identity', 'active')
ON CONFLICT (name) DO NOTHING;
