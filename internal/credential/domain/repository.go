// Package domain defines repository interfaces for the credential bounded context.
package domain

// PasswordRepository defines the persistence interface for password credentials.
type PasswordRepository interface {
	// Upsert stores or updates a hashed password for a user.
	Upsert(userID string, password *HashedPassword) error
	// FindByUserID retrieves the hashed password for a user.
	FindByUserID(userID string) (*HashedPassword, error)
	// Delete removes the password for a user.
	Delete(userID string) error
}

// ApiKeyRepository defines the persistence interface for API keys.
type ApiKeyRepository interface {
	// Create persists a new API key.
	Create(key *ApiKey) error
	// FindByID retrieves an API key by its unique ID.
	FindByID(id string) (*ApiKey, error)
	// FindByPrefix retrieves all API keys matching the given prefix.
	FindByPrefix(prefix string) ([]*ApiKey, error)
	// FindByOwner retrieves all API keys for a given owner.
	FindByOwner(ownerID string) ([]*ApiKey, error)
	// Update persists changes to an existing API key.
	Update(key *ApiKey) error
	// Delete removes an API key by ID.
	Delete(id string) error
}

// ClientSecretRepository defines the persistence interface for client secrets.
type ClientSecretRepository interface {
	// Create persists a new client secret.
	Create(secret *ClientSecret) error
	// FindByID retrieves a client secret by its unique ID.
	FindByID(id string) (*ClientSecret, error)
	// FindByAppID retrieves all client secrets for a given application.
	FindByAppID(appID string) ([]*ClientSecret, error)
	// FindActiveByAppID retrieves the active client secret for a given application.
	FindActiveByAppID(appID string) (*ClientSecret, error)
	// Update persists changes to an existing client secret.
	Update(secret *ClientSecret) error
	// Delete removes a client secret by ID.
	Delete(id string) error
}
