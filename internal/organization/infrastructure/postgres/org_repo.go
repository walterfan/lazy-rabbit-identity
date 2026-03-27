// Package postgres provides PostgreSQL implementations of organization repositories.
package postgres

import (
	"database/sql"
	"fmt"

	"github.com/walterfan/lazy-rabbit-identity/internal/organization/domain"
)

// OrgRepo implements domain.OrganizationRepository using PostgreSQL.
type OrgRepo struct {
	db *sql.DB
}

// NewOrgRepo creates a new PostgreSQL-backed organization repository.
func NewOrgRepo(db *sql.DB) *OrgRepo {
	return &OrgRepo{db: db}
}

// Create persists a new organization.
func (r *OrgRepo) Create(org *domain.Organization) error {
	query := `
		INSERT INTO organizations (id, name, slug, description, parent_id, status, plan, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err := r.db.Exec(query,
		org.ID,
		org.Name,
		org.Slug,
		org.Description,
		nullString(org.ParentID),
		string(org.Status),
		org.Plan,
		org.CreatedAt,
		org.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert organization: %w", err)
	}
	return nil
}

// FindByID retrieves an organization by its unique ID.
func (r *OrgRepo) FindByID(id string) (*domain.Organization, error) {
	query := `
		SELECT id, name, slug, description, parent_id, status, plan, created_at, updated_at
		FROM organizations WHERE id = $1
	`
	return r.scanOne(r.db.QueryRow(query, id))
}

// FindBySlug retrieves an organization by its URL-friendly slug.
func (r *OrgRepo) FindBySlug(slug string) (*domain.Organization, error) {
	query := `
		SELECT id, name, slug, description, parent_id, status, plan, created_at, updated_at
		FROM organizations WHERE slug = $1
	`
	return r.scanOne(r.db.QueryRow(query, slug))
}

// Update persists changes to an existing organization.
func (r *OrgRepo) Update(org *domain.Organization) error {
	query := `
		UPDATE organizations
		SET name = $1, description = $2, status = $3, plan = $4, updated_at = $5
		WHERE id = $6
	`
	result, err := r.db.Exec(query,
		org.Name,
		org.Description,
		string(org.Status),
		org.Plan,
		org.UpdatedAt,
		org.ID,
	)
	if err != nil {
		return fmt.Errorf("update organization: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("organization %s not found", org.ID)
	}
	return nil
}

// Delete removes an organization by ID.
func (r *OrgRepo) Delete(id string) error {
	query := `DELETE FROM organizations WHERE id = $1`
	result, err := r.db.Exec(query, id)
	if err != nil {
		return fmt.Errorf("delete organization: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("organization %s not found", id)
	}
	return nil
}

// List returns a page of organizations using cursor-based pagination.
func (r *OrgRepo) List(cursor string, limit int) ([]*domain.Organization, string, error) {
	var (
		rows *sql.Rows
		err  error
	)

	if cursor == "" {
		query := `
			SELECT id, name, slug, description, parent_id, status, plan, created_at, updated_at
			FROM organizations
			ORDER BY created_at DESC, id DESC
			LIMIT $1
		`
		rows, err = r.db.Query(query, limit+1)
	} else {
		query := `
			SELECT id, name, slug, description, parent_id, status, plan, created_at, updated_at
			FROM organizations
			WHERE id < $1
			ORDER BY created_at DESC, id DESC
			LIMIT $2
		`
		rows, err = r.db.Query(query, cursor, limit+1)
	}
	if err != nil {
		return nil, "", fmt.Errorf("query organizations: %w", err)
	}
	defer rows.Close()

	var orgs []*domain.Organization
	for rows.Next() {
		org, err := r.scanRow(rows)
		if err != nil {
			return nil, "", err
		}
		orgs = append(orgs, org)
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("iterate organizations: %w", err)
	}

	var nextCursor string
	if len(orgs) > limit {
		nextCursor = orgs[limit].ID
		orgs = orgs[:limit]
	}

	return orgs, nextCursor, nil
}

// ─── Internal helpers ───

func (r *OrgRepo) scanOne(row *sql.Row) (*domain.Organization, error) {
	var (
		org      domain.Organization
		parentID sql.NullString
		status   string
	)

	err := row.Scan(
		&org.ID,
		&org.Name,
		&org.Slug,
		&org.Description,
		&parentID,
		&status,
		&org.Plan,
		&org.CreatedAt,
		&org.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan organization: %w", err)
	}

	org.Status = domain.OrgStatus(status)
	if parentID.Valid {
		org.ParentID = parentID.String
	}

	return &org, nil
}

func (r *OrgRepo) scanRow(rows *sql.Rows) (*domain.Organization, error) {
	var (
		org      domain.Organization
		parentID sql.NullString
		status   string
	)

	err := rows.Scan(
		&org.ID,
		&org.Name,
		&org.Slug,
		&org.Description,
		&parentID,
		&status,
		&org.Plan,
		&org.CreatedAt,
		&org.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("scan organization row: %w", err)
	}

	org.Status = domain.OrgStatus(status)
	if parentID.Valid {
		org.ParentID = parentID.String
	}

	return &org, nil
}

// nullString converts an empty string to sql.NullString.
func nullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}
