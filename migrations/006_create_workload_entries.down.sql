-- 006_create_workload_entries.down.sql
-- Drops the workload_entries and trust_domains tables.

DROP INDEX IF EXISTS idx_workload_entries_trust_domain;
DROP INDEX IF EXISTS idx_workload_entries_org_id;
DROP INDEX IF EXISTS idx_workload_entries_spiffe_id;
DROP TABLE IF EXISTS workload_entries;
DROP TABLE IF EXISTS trust_domains;
