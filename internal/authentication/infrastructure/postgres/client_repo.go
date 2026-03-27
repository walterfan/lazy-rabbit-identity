// Package postgres provides PostgreSQL implementations of the Authentication
// bounded context repository interfaces.
package postgres

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/walterfan/lazy-rabbit-identity/internal/authentication/domain"
)

// OAuthClientRepo implements domain.OAuthClientRepository using PostgreSQL.
type OAuthClientRepo struct {
	db *sql.DB
}

// NewOAuthClientRepo creates a new OAuthClientRepo.
func NewOAuthClientRepo(db *sql.DB) *OAuthClientRepo {
	return &OAuthClientRepo{db: db}
}

// Create persists a new OAuthClient.
func (r *OAuthClientRepo) Create(client *domain.OAuthClient) error {
	redirectURIs, err := json.Marshal(client.RedirectURIs)
	if err != nil {
		return fmt.Errorf("marshal redirect_uris: %w", err)
	}
	scopes, err := json.Marshal(client.Scopes)
	if err != nil {
		return fmt.Errorf("marshal scopes: %w", err)
	}
	grantTypes, err := marshalGrantTypes(client.GrantTypes)
	if err != nil {
		return fmt.Errorf("marshal grant_types: %w", err)
	}
	query := `
		INSERT INTO oauth_clients (id, name, client_secret, client_type, redirect_uris, scopes, grant_types, org_id, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`

	_, err = r.db.Exec(query,
		client.ID,
		client.Name,
		client.ClientSecret,
		string(client.ClientType),
		redirectURIs,
		scopes,
		grantTypes,
		client.OrgID,
		client.Status,
		client.CreatedAt,
		client.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert oauth client: %w", err)
	}
	return nil
}

// FindByID retrieves an OAuthClient by its unique identifier.
func (r *OAuthClientRepo) FindByID(id string) (*domain.OAuthClient, error) {
	query := `
		SELECT id, name, client_secret, client_type, redirect_uris, scopes, grant_types, org_id, status, created_at, updated_at
		FROM oauth_clients WHERE id = $1`

	var client domain.OAuthClient
	var redirectURIs, scopes, grantTypes []byte
	var clientType string

	err := r.db.QueryRow(query, id).Scan(
		&client.ID,
		&client.Name,
		&client.ClientSecret,
		&clientType,
		&redirectURIs,
		&scopes,
		&grantTypes,
		&client.OrgID,
		&client.Status,
		&client.CreatedAt,
		&client.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query oauth client: %w", err)
	}

	client.ClientType = domain.ClientType(clientType)
	if err := json.Unmarshal(redirectURIs, &client.RedirectURIs); err != nil {
		return nil, fmt.Errorf("unmarshal redirect_uris: %w", err)
	}
	if err := json.Unmarshal(scopes, &client.Scopes); err != nil {
		return nil, fmt.Errorf("unmarshal scopes: %w", err)
	}
	if err := unmarshalGrantTypes(grantTypes, &client.GrantTypes); err != nil {
		return nil, fmt.Errorf("unmarshal grant_types: %w", err)
	}

	return &client, nil
}

// FindByOrgID retrieves all OAuthClients belonging to an organization.
func (r *OAuthClientRepo) FindByOrgID(orgID string) ([]*domain.OAuthClient, error) {
	query := `
		SELECT id, name, client_secret, client_type, redirect_uris, scopes, grant_types, org_id, status, created_at, updated_at
		FROM oauth_clients WHERE org_id = $1 ORDER BY created_at DESC`

	rows, err := r.db.Query(query, orgID)
	if err != nil {
		return nil, fmt.Errorf("query oauth clients by org: %w", err)
	}
	defer rows.Close()

	var clients []*domain.OAuthClient
	for rows.Next() {
		var client domain.OAuthClient
		var redirectURIs, scopes, grantTypes []byte
		var clientType string

		if err := rows.Scan(
			&client.ID,
			&client.Name,
			&client.ClientSecret,
			&clientType,
			&redirectURIs,
			&scopes,
			&grantTypes,
			&client.OrgID,
			&client.Status,
			&client.CreatedAt,
			&client.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan oauth client row: %w", err)
		}

		client.ClientType = domain.ClientType(clientType)
		if err := json.Unmarshal(redirectURIs, &client.RedirectURIs); err != nil {
			return nil, fmt.Errorf("unmarshal redirect_uris: %w", err)
		}
		if err := json.Unmarshal(scopes, &client.Scopes); err != nil {
			return nil, fmt.Errorf("unmarshal scopes: %w", err)
		}
		if err := unmarshalGrantTypes(grantTypes, &client.GrantTypes); err != nil {
			return nil, fmt.Errorf("unmarshal grant_types: %w", err)
		}
		clients = append(clients, &client)
	}

	return clients, rows.Err()
}

// Update persists changes to an existing OAuthClient.
func (r *OAuthClientRepo) Update(client *domain.OAuthClient) error {
	redirectURIs, err := json.Marshal(client.RedirectURIs)
	if err != nil {
		return fmt.Errorf("marshal redirect_uris: %w", err)
	}
	scopes, err := json.Marshal(client.Scopes)
	if err != nil {
		return fmt.Errorf("marshal scopes: %w", err)
	}
	grantTypes, err := marshalGrantTypes(client.GrantTypes)
	if err != nil {
		return fmt.Errorf("marshal grant_types: %w", err)
	}
	client.UpdatedAt = time.Now().UTC()

	query := `
		UPDATE oauth_clients
		SET name = $2, client_secret = $3, client_type = $4, redirect_uris = $5,
		    scopes = $6, grant_types = $7, org_id = $8, status = $9, updated_at = $10
		WHERE id = $1`

	_, err = r.db.Exec(query,
		client.ID,
		client.Name,
		client.ClientSecret,
		string(client.ClientType),
		redirectURIs,
		scopes,
		grantTypes,
		client.OrgID,
		client.Status,
		client.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("update oauth client: %w", err)
	}
	return nil
}

// Delete removes an OAuthClient by its unique identifier.
func (r *OAuthClientRepo) Delete(id string) error {
	query := `DELETE FROM oauth_clients WHERE id = $1`
	_, err := r.db.Exec(query, id)
	if err != nil {
		return fmt.Errorf("delete oauth client: %w", err)
	}
	return nil
}

// ─── Helpers ───

func marshalGrantTypes(gts []domain.GrantType) ([]byte, error) {
	strs := make([]string, len(gts))
	for i, gt := range gts {
		strs[i] = string(gt)
	}
	return json.Marshal(strs)
}

func unmarshalGrantTypes(data []byte, dst *[]domain.GrantType) error {
	if len(data) == 0 {
		*dst = nil
		return nil
	}
	var parts []string
	if err := json.Unmarshal(data, &parts); err != nil {
		return err
	}
	gts := make([]domain.GrantType, len(parts))
	for i, p := range parts {
		gts[i] = domain.GrantType(p)
	}
	*dst = gts
	return nil
}
