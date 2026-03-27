// Package domain defines repository interfaces for the organization bounded context.
package domain

// OrganizationRepository defines the persistence interface for organizations.
type OrganizationRepository interface {
	// Create persists a new organization.
	Create(org *Organization) error
	// FindByID retrieves an organization by its unique ID.
	FindByID(id string) (*Organization, error)
	// FindBySlug retrieves an organization by its URL-friendly slug.
	FindBySlug(slug string) (*Organization, error)
	// Update persists changes to an existing organization.
	Update(org *Organization) error
	// Delete removes an organization by ID.
	Delete(id string) error
	// List returns a page of organizations using cursor-based pagination.
	// Returns the list, the next cursor, and any error.
	List(cursor string, limit int) ([]*Organization, string, error)
}

// MembershipRepository defines the persistence interface for memberships.
type MembershipRepository interface {
	// Create persists a new membership.
	Create(m *Membership) error
	// FindByID retrieves a membership by its unique ID.
	FindByID(id string) (*Membership, error)
	// FindByOrgAndUser retrieves a membership by organization and user IDs.
	FindByOrgAndUser(orgID, userID string) (*Membership, error)
	// FindByOrg retrieves all memberships for a given organization.
	FindByOrg(orgID string) ([]*Membership, error)
	// FindByUser retrieves all memberships for a given user.
	FindByUser(userID string) ([]*Membership, error)
	// Update persists changes to an existing membership.
	Update(m *Membership) error
	// Delete removes a membership by ID.
	Delete(id string) error
	// CountOwnersByOrg returns the number of owners in an organization.
	CountOwnersByOrg(orgID string) (int, error)
}
