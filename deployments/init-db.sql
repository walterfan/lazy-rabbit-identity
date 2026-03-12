-- Initialize databases for SPIRE and Identity Server
-- The 'spire' database is created automatically by POSTGRES_DB env var

-- Create workload_entries table for the Identity Server
CREATE TABLE IF NOT EXISTS workload_entries (
    id              VARCHAR(64) PRIMARY KEY,
    spiffe_id       VARCHAR(512) NOT NULL,
    parent_id       VARCHAR(512) NOT NULL,
    selectors       JSONB NOT NULL DEFAULT '[]',
    trust_domain    VARCHAR(255) NOT NULL,
    ttl_seconds     INTEGER NOT NULL DEFAULT 3600,
    dns_names       JSONB NOT NULL DEFAULT '[]',
    org_id          VARCHAR(64) NOT NULL DEFAULT 'default',
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    spire_entry_id  VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_workload_entries_spiffe_id ON workload_entries(spiffe_id);
CREATE INDEX IF NOT EXISTS idx_workload_entries_org_id ON workload_entries(org_id);
CREATE INDEX IF NOT EXISTS idx_workload_entries_status ON workload_entries(status);

-- Create trust_domains table
CREATE TABLE IF NOT EXISTS trust_domains (
    id              VARCHAR(64) PRIMARY KEY,
    name            VARCHAR(255) NOT NULL UNIQUE,
    description     TEXT,
    bundle_endpoint VARCHAR(512),
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Insert default trust domain
INSERT INTO trust_domains (id, name, description, status)
VALUES ('td-001', 'lazy-rabbit-studio.top', 'Default trust domain for Lazy Rabbit Identity', 'active')
ON CONFLICT (name) DO NOTHING;
