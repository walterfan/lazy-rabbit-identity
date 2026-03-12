package postgres

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/walterfan/lazy-rabbit-identity/internal/workload/domain"
)

// WorkloadEntryRepo implements domain.WorkloadEntryRepository using PostgreSQL
type WorkloadEntryRepo struct {
	db *sql.DB
}

// NewWorkloadEntryRepo creates a new PostgreSQL-backed workload entry repository
func NewWorkloadEntryRepo(db *sql.DB) *WorkloadEntryRepo {
	return &WorkloadEntryRepo{db: db}
}

func (r *WorkloadEntryRepo) Create(entry *domain.WorkloadEntry) error {
	selectorsJSON, err := json.Marshal(entry.Selectors)
	if err != nil {
		return fmt.Errorf("marshal selectors: %w", err)
	}
	dnsNamesJSON, err := json.Marshal(entry.DnsNames)
	if err != nil {
		return fmt.Errorf("marshal dns_names: %w", err)
	}

	query := `
		INSERT INTO workload_entries (id, spiffe_id, parent_id, selectors, trust_domain, ttl_seconds, dns_names, org_id, status, spire_entry_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	_, err = r.db.Exec(query,
		entry.ID,
		string(entry.SpiffeId),
		string(entry.ParentId),
		selectorsJSON,
		string(entry.TrustDomain),
		int(entry.TTL.Seconds()),
		dnsNamesJSON,
		entry.OrgId,
		string(entry.Status),
		entry.SpireEntryId,
		entry.CreatedAt,
		entry.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert workload entry: %w", err)
	}
	return nil
}

func (r *WorkloadEntryRepo) FindByID(id string) (*domain.WorkloadEntry, error) {
	query := `
		SELECT id, spiffe_id, parent_id, selectors, trust_domain, ttl_seconds, dns_names, org_id, status, spire_entry_id, created_at, updated_at
		FROM workload_entries WHERE id = $1
	`
	return r.scanOne(r.db.QueryRow(query, id))
}

func (r *WorkloadEntryRepo) FindBySpiffeId(spiffeId domain.SpiffeId) (*domain.WorkloadEntry, error) {
	query := `
		SELECT id, spiffe_id, parent_id, selectors, trust_domain, ttl_seconds, dns_names, org_id, status, spire_entry_id, created_at, updated_at
		FROM workload_entries WHERE spiffe_id = $1 AND status = 'active'
	`
	return r.scanOne(r.db.QueryRow(query, string(spiffeId)))
}

func (r *WorkloadEntryRepo) FindByOrgId(orgId string) ([]*domain.WorkloadEntry, error) {
	query := `
		SELECT id, spiffe_id, parent_id, selectors, trust_domain, ttl_seconds, dns_names, org_id, status, spire_entry_id, created_at, updated_at
		FROM workload_entries WHERE org_id = $1 ORDER BY created_at DESC
	`
	return r.scanMany(query, orgId)
}

func (r *WorkloadEntryRepo) FindAll() ([]*domain.WorkloadEntry, error) {
	query := `
		SELECT id, spiffe_id, parent_id, selectors, trust_domain, ttl_seconds, dns_names, org_id, status, spire_entry_id, created_at, updated_at
		FROM workload_entries ORDER BY created_at DESC
	`
	return r.scanMany(query)
}

func (r *WorkloadEntryRepo) Update(entry *domain.WorkloadEntry) error {
	query := `
		UPDATE workload_entries SET status = $1, spire_entry_id = $2, updated_at = $3 WHERE id = $4
	`
	result, err := r.db.Exec(query, string(entry.Status), entry.SpireEntryId, entry.UpdatedAt, entry.ID)
	if err != nil {
		return fmt.Errorf("update workload entry: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("workload entry %s not found", entry.ID)
	}
	return nil
}

func (r *WorkloadEntryRepo) Delete(id string) error {
	query := `DELETE FROM workload_entries WHERE id = $1`
	result, err := r.db.Exec(query, id)
	if err != nil {
		return fmt.Errorf("delete workload entry: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("workload entry %s not found", id)
	}
	return nil
}

// ─── Internal helpers ───

func (r *WorkloadEntryRepo) scanOne(row *sql.Row) (*domain.WorkloadEntry, error) {
	var (
		entry         domain.WorkloadEntry
		spiffeId      string
		parentId      string
		selectorsJSON []byte
		trustDomain   string
		ttlSeconds    int
		dnsNamesJSON  []byte
		status        string
		spireEntryId  sql.NullString
	)

	err := row.Scan(
		&entry.ID,
		&spiffeId,
		&parentId,
		&selectorsJSON,
		&trustDomain,
		&ttlSeconds,
		&dnsNamesJSON,
		&entry.OrgId,
		&status,
		&spireEntryId,
		&entry.CreatedAt,
		&entry.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan workload entry: %w", err)
	}

	entry.SpiffeId = domain.SpiffeId(spiffeId)
	entry.ParentId = domain.SpiffeId(parentId)
	entry.TrustDomain = domain.TrustDomain(trustDomain)
	entry.TTL = time.Duration(ttlSeconds) * time.Second
	entry.Status = domain.EntryStatus(status)
	if spireEntryId.Valid {
		entry.SpireEntryId = spireEntryId.String
	}

	if err := json.Unmarshal(selectorsJSON, &entry.Selectors); err != nil {
		return nil, fmt.Errorf("unmarshal selectors: %w", err)
	}
	if err := json.Unmarshal(dnsNamesJSON, &entry.DnsNames); err != nil {
		return nil, fmt.Errorf("unmarshal dns_names: %w", err)
	}

	return &entry, nil
}

func (r *WorkloadEntryRepo) scanMany(query string, args ...interface{}) ([]*domain.WorkloadEntry, error) {
	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query workload entries: %w", err)
	}
	defer rows.Close()

	var entries []*domain.WorkloadEntry
	for rows.Next() {
		var (
			entry         domain.WorkloadEntry
			spiffeId      string
			parentId      string
			selectorsJSON []byte
			trustDomain   string
			ttlSeconds    int
			dnsNamesJSON  []byte
			status        string
			spireEntryId  sql.NullString
		)

		err := rows.Scan(
			&entry.ID,
			&spiffeId,
			&parentId,
			&selectorsJSON,
			&trustDomain,
			&ttlSeconds,
			&dnsNamesJSON,
			&entry.OrgId,
			&status,
			&spireEntryId,
			&entry.CreatedAt,
			&entry.UpdatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("scan workload entry row: %w", err)
		}

		entry.SpiffeId = domain.SpiffeId(spiffeId)
		entry.ParentId = domain.SpiffeId(parentId)
		entry.TrustDomain = domain.TrustDomain(trustDomain)
		entry.TTL = time.Duration(ttlSeconds) * time.Second
		entry.Status = domain.EntryStatus(status)
		if spireEntryId.Valid {
			entry.SpireEntryId = spireEntryId.String
		}

		if err := json.Unmarshal(selectorsJSON, &entry.Selectors); err != nil {
			return nil, fmt.Errorf("unmarshal selectors: %w", err)
		}
		if err := json.Unmarshal(dnsNamesJSON, &entry.DnsNames); err != nil {
			return nil, fmt.Errorf("unmarshal dns_names: %w", err)
		}

		entries = append(entries, &entry)
	}

	return entries, rows.Err()
}
