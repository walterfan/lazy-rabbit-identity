// Package postgres provides the PostgreSQL implementation of AuthSessionRepository
// for the Authentication bounded context.
package postgres

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/walterfan/lazy-rabbit-identity/internal/authentication/domain"
)

// AuthSessionRepo implements domain.AuthSessionRepository using PostgreSQL.
type AuthSessionRepo struct {
	db *sql.DB
}

// NewAuthSessionRepo creates a new AuthSessionRepo.
func NewAuthSessionRepo(db *sql.DB) *AuthSessionRepo {
	return &AuthSessionRepo{db: db}
}

// Create persists a new AuthSession.
func (r *AuthSessionRepo) Create(session *domain.AuthSession) error {
	scopes, err := json.Marshal(session.Scopes)
	if err != nil {
		return fmt.Errorf("marshal scopes: %w", err)
	}
	query := `
		INSERT INTO auth_sessions (id, client_id, user_id, redirect_uri, scopes, state, code_challenge, code_method, auth_code, status, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`

	_, err = r.db.Exec(query,
		session.ID,
		session.ClientID,
		session.UserID,
		session.RedirectURI,
		scopes,
		session.State,
		session.CodeChallenge,
		session.CodeMethod,
		session.AuthCode,
		session.Status,
		session.ExpiresAt,
		session.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert auth session: %w", err)
	}
	return nil
}

// FindByID retrieves an AuthSession by its unique identifier.
func (r *AuthSessionRepo) FindByID(id string) (*domain.AuthSession, error) {
	return r.findByColumn("id", id)
}

// FindByAuthCode retrieves an AuthSession by its authorization code.
func (r *AuthSessionRepo) FindByAuthCode(code string) (*domain.AuthSession, error) {
	return r.findByColumn("auth_code", code)
}

// findByColumn is a helper that retrieves an AuthSession by a given column value.
func (r *AuthSessionRepo) findByColumn(column, value string) (*domain.AuthSession, error) {
	query := fmt.Sprintf(`
		SELECT id, client_id, user_id, redirect_uri, scopes, state, code_challenge, code_method, auth_code, status, expires_at, created_at
		FROM auth_sessions WHERE %s = $1`, column)

	var session domain.AuthSession
	var scopes []byte

	err := r.db.QueryRow(query, value).Scan(
		&session.ID,
		&session.ClientID,
		&session.UserID,
		&session.RedirectURI,
		&scopes,
		&session.State,
		&session.CodeChallenge,
		&session.CodeMethod,
		&session.AuthCode,
		&session.Status,
		&session.ExpiresAt,
		&session.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query auth session by %s: %w", column, err)
	}

	if len(scopes) > 0 {
		if err := json.Unmarshal(scopes, &session.Scopes); err != nil {
			return nil, fmt.Errorf("unmarshal scopes: %w", err)
		}
	}

	return &session, nil
}

// Update persists changes to an existing AuthSession.
func (r *AuthSessionRepo) Update(session *domain.AuthSession) error {
	scopes, err := json.Marshal(session.Scopes)
	if err != nil {
		return fmt.Errorf("marshal scopes: %w", err)
	}
	query := `
		UPDATE auth_sessions
		SET client_id = $2, user_id = $3, redirect_uri = $4, scopes = $5,
		    state = $6, code_challenge = $7, code_method = $8, auth_code = $9,
		    status = $10, expires_at = $11
		WHERE id = $1`

	_, err = r.db.Exec(query,
		session.ID,
		session.ClientID,
		session.UserID,
		session.RedirectURI,
		scopes,
		session.State,
		session.CodeChallenge,
		session.CodeMethod,
		session.AuthCode,
		session.Status,
		session.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("update auth session: %w", err)
	}
	return nil
}

// DeleteExpired removes all expired sessions.
func (r *AuthSessionRepo) DeleteExpired() error {
	query := `DELETE FROM auth_sessions WHERE expires_at < NOW()`
	_, err := r.db.Exec(query)
	if err != nil {
		return fmt.Errorf("delete expired auth sessions: %w", err)
	}
	return nil
}
