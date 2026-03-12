package postgres

import (
	"database/sql"
	"fmt"

	"github.com/walterfan/lazy-rabbit-identity/internal/workload/domain"
)

// TrustDomainRepo implements domain.TrustDomainRepository using PostgreSQL
type TrustDomainRepo struct {
	db *sql.DB
}

// NewTrustDomainRepo creates a new PostgreSQL-backed trust domain repository
func NewTrustDomainRepo(db *sql.DB) *TrustDomainRepo {
	return &TrustDomainRepo{db: db}
}

func (r *TrustDomainRepo) Create(entry *domain.TrustDomainEntry) error {
	query := `
		INSERT INTO trust_domains (id, name, description, bundle_endpoint, status, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, err := r.db.Exec(query,
		entry.ID,
		string(entry.Name),
		entry.Description,
		entry.BundleEndpoint,
		entry.Status,
		entry.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert trust domain: %w", err)
	}
	return nil
}

func (r *TrustDomainRepo) FindByID(id string) (*domain.TrustDomainEntry, error) {
	query := `SELECT id, name, description, bundle_endpoint, status, created_at FROM trust_domains WHERE id = $1`
	return r.scanOne(r.db.QueryRow(query, id))
}

func (r *TrustDomainRepo) FindByName(name domain.TrustDomain) (*domain.TrustDomainEntry, error) {
	query := `SELECT id, name, description, bundle_endpoint, status, created_at FROM trust_domains WHERE name = $1`
	return r.scanOne(r.db.QueryRow(query, string(name)))
}

func (r *TrustDomainRepo) FindAll() ([]*domain.TrustDomainEntry, error) {
	query := `SELECT id, name, description, bundle_endpoint, status, created_at FROM trust_domains ORDER BY created_at DESC`
	rows, err := r.db.Query(query)
	if err != nil {
		return nil, fmt.Errorf("query trust domains: %w", err)
	}
	defer rows.Close()

	var entries []*domain.TrustDomainEntry
	for rows.Next() {
		entry, err := r.scanRow(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (r *TrustDomainRepo) Delete(id string) error {
	query := `DELETE FROM trust_domains WHERE id = $1`
	result, err := r.db.Exec(query, id)
	if err != nil {
		return fmt.Errorf("delete trust domain: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("trust domain %s not found", id)
	}
	return nil
}

func (r *TrustDomainRepo) scanOne(row *sql.Row) (*domain.TrustDomainEntry, error) {
	var (
		entry          domain.TrustDomainEntry
		name           string
		bundleEndpoint sql.NullString
	)
	err := row.Scan(&entry.ID, &name, &entry.Description, &bundleEndpoint, &entry.Status, &entry.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan trust domain: %w", err)
	}
	entry.Name = domain.TrustDomain(name)
	if bundleEndpoint.Valid {
		entry.BundleEndpoint = bundleEndpoint.String
	}
	return &entry, nil
}

func (r *TrustDomainRepo) scanRow(rows *sql.Rows) (*domain.TrustDomainEntry, error) {
	var (
		entry          domain.TrustDomainEntry
		name           string
		bundleEndpoint sql.NullString
	)
	err := rows.Scan(&entry.ID, &name, &entry.Description, &bundleEndpoint, &entry.Status, &entry.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("scan trust domain row: %w", err)
	}
	entry.Name = domain.TrustDomain(name)
	if bundleEndpoint.Valid {
		entry.BundleEndpoint = bundleEndpoint.String
	}
	return &entry, nil
}
