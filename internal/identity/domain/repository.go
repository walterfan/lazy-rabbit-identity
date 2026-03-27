// repository.go defines the repository interfaces for the Identity bounded context.
// These interfaces follow the Repository pattern from DDD and have no external dependencies.
package domain

import "context"

// PageRequest represents a cursor-based pagination request.
type PageRequest struct {
	Cursor string
	Limit  int
}

// PageResponse represents cursor-based pagination metadata.
type PageResponse struct {
	NextCursor string
	HasMore    bool
}

// UserListResult holds a paginated list of users.
type UserListResult struct {
	Users []*User
	Page  PageResponse
}

// UserRepository defines the persistence interface for User aggregates.
type UserRepository interface {
	// Create persists a new user.
	Create(ctx context.Context, user *User) error

	// FindByID retrieves a user by their unique ID.
	FindByID(ctx context.Context, id string) (*User, error)

	// FindByEmail retrieves a user by their email address.
	FindByEmail(ctx context.Context, email string) (*User, error)

	// Update persists changes to an existing user.
	Update(ctx context.Context, user *User) error

	// Delete removes a user by their ID.
	Delete(ctx context.Context, id string) error

	// List retrieves a paginated list of users.
	List(ctx context.Context, page PageRequest) (*UserListResult, error)
}

// MachineAccountRepository defines the persistence interface for MachineAccount entities.
type MachineAccountRepository interface {
	// Create persists a new machine account.
	Create(ctx context.Context, account *MachineAccount) error

	// FindByID retrieves a machine account by its unique ID.
	FindByID(ctx context.Context, id string) (*MachineAccount, error)

	// FindByOrgID retrieves all machine accounts belonging to an organization.
	FindByOrgID(ctx context.Context, orgID string) ([]*MachineAccount, error)

	// Update persists changes to an existing machine account.
	Update(ctx context.Context, account *MachineAccount) error

	// Delete removes a machine account by its ID.
	Delete(ctx context.Context, id string) error
}
