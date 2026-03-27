// Package postgres provides the PostgreSQL implementation of the MembershipRepository.
package postgres

import (
	"database/sql"
	"fmt"

	"github.com/walterfan/lazy-rabbit-identity/internal/organization/domain"
)

// MembershipRepo implements domain.MembershipRepository using PostgreSQL.
type MembershipRepo struct {
	db *sql.DB
}

// NewMembershipRepo creates a new PostgreSQL-backed membership repository.
func NewMembershipRepo(db *sql.DB) *MembershipRepo {
	return &MembershipRepo{db: db}
}

// Create persists a new membership.
func (r *MembershipRepo) Create(m *domain.Membership) error {
	query := `
		INSERT INTO memberships (id, org_id, user_id, role, status, joined_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, err := r.db.Exec(query,
		m.ID,
		m.OrgID,
		m.UserID,
		string(m.Role),
		string(m.Status),
		m.JoinedAt,
	)
	if err != nil {
		return fmt.Errorf("insert membership: %w", err)
	}
	return nil
}

// FindByID retrieves a membership by its unique ID.
func (r *MembershipRepo) FindByID(id string) (*domain.Membership, error) {
	query := `
		SELECT id, org_id, user_id, role, status, joined_at
		FROM memberships WHERE id = $1
	`
	return r.scanOne(r.db.QueryRow(query, id))
}

// FindByOrgAndUser retrieves a membership by organization and user IDs.
func (r *MembershipRepo) FindByOrgAndUser(orgID, userID string) (*domain.Membership, error) {
	query := `
		SELECT id, org_id, user_id, role, status, joined_at
		FROM memberships WHERE org_id = $1 AND user_id = $2 AND status != 'removed'
	`
	return r.scanOne(r.db.QueryRow(query, orgID, userID))
}

// FindByOrg retrieves all active memberships for a given organization.
func (r *MembershipRepo) FindByOrg(orgID string) ([]*domain.Membership, error) {
	query := `
		SELECT id, org_id, user_id, role, status, joined_at
		FROM memberships WHERE org_id = $1 AND status != 'removed'
		ORDER BY joined_at ASC
	`
	return r.scanMany(query, orgID)
}

// FindByUser retrieves all active memberships for a given user.
func (r *MembershipRepo) FindByUser(userID string) ([]*domain.Membership, error) {
	query := `
		SELECT id, org_id, user_id, role, status, joined_at
		FROM memberships WHERE user_id = $1 AND status != 'removed'
		ORDER BY joined_at ASC
	`
	return r.scanMany(query, userID)
}

// Update persists changes to an existing membership.
func (r *MembershipRepo) Update(m *domain.Membership) error {
	query := `
		UPDATE memberships SET role = $1, status = $2 WHERE id = $3
	`
	result, err := r.db.Exec(query, string(m.Role), string(m.Status), m.ID)
	if err != nil {
		return fmt.Errorf("update membership: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("membership %s not found", m.ID)
	}
	return nil
}

// Delete removes a membership by ID.
func (r *MembershipRepo) Delete(id string) error {
	query := `DELETE FROM memberships WHERE id = $1`
	result, err := r.db.Exec(query, id)
	if err != nil {
		return fmt.Errorf("delete membership: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("membership %s not found", id)
	}
	return nil
}

// CountOwnersByOrg returns the number of active owners in an organization.
func (r *MembershipRepo) CountOwnersByOrg(orgID string) (int, error) {
	query := `
		SELECT COUNT(*) FROM memberships
		WHERE org_id = $1 AND role = 'owner' AND status = 'active'
	`
	var count int
	err := r.db.QueryRow(query, orgID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count owners: %w", err)
	}
	return count, nil
}

// ─── Internal helpers ───

func (r *MembershipRepo) scanOne(row *sql.Row) (*domain.Membership, error) {
	var (
		m      domain.Membership
		role   string
		status string
	)

	err := row.Scan(
		&m.ID,
		&m.OrgID,
		&m.UserID,
		&role,
		&status,
		&m.JoinedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan membership: %w", err)
	}

	m.Role = domain.MemberRole(role)
	m.Status = domain.MembershipStatus(status)
	return &m, nil
}

func (r *MembershipRepo) scanMany(query string, args ...interface{}) ([]*domain.Membership, error) {
	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query memberships: %w", err)
	}
	defer rows.Close()

	var memberships []*domain.Membership
	for rows.Next() {
		var (
			m      domain.Membership
			role   string
			status string
		)

		err := rows.Scan(
			&m.ID,
			&m.OrgID,
			&m.UserID,
			&role,
			&status,
			&m.JoinedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("scan membership row: %w", err)
		}

		m.Role = domain.MemberRole(role)
		m.Status = domain.MembershipStatus(status)
		memberships = append(memberships, &m)
	}

	return memberships, rows.Err()
}
