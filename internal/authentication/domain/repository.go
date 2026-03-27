// Package domain defines repository interfaces for the Authentication bounded context.
// Implementations are provided in the infrastructure layer.
package domain

// OAuthClientRepository defines persistence operations for OAuthClient aggregates.
type OAuthClientRepository interface {
	// Create persists a new OAuthClient.
	Create(client *OAuthClient) error

	// FindByID retrieves an OAuthClient by its unique identifier.
	FindByID(id string) (*OAuthClient, error)

	// FindByOrgID retrieves all OAuthClients belonging to an organization.
	FindByOrgID(orgID string) ([]*OAuthClient, error)

	// Update persists changes to an existing OAuthClient.
	Update(client *OAuthClient) error

	// Delete removes an OAuthClient by its unique identifier.
	Delete(id string) error
}

// AuthSessionRepository defines persistence operations for AuthSession entities.
type AuthSessionRepository interface {
	// Create persists a new AuthSession.
	Create(session *AuthSession) error

	// FindByID retrieves an AuthSession by its unique identifier.
	FindByID(id string) (*AuthSession, error)

	// FindByAuthCode retrieves an AuthSession by its authorization code.
	FindByAuthCode(code string) (*AuthSession, error)

	// Update persists changes to an existing AuthSession.
	Update(session *AuthSession) error

	// DeleteExpired removes all expired sessions.
	DeleteExpired() error
}
