// Package kernel provides shared value objects and identifiers used across bounded contexts.
package kernel

// UserID uniquely identifies a user.
type UserID string

// OrgID uniquely identifies an organization.
type OrgID string

// AppID uniquely identifies an application.
type AppID string

// CredentialID uniquely identifies a credential.
type CredentialID string

// String returns the string representation of UserID.
func (id UserID) String() string { return string(id) }

// String returns the string representation of OrgID.
func (id OrgID) String() string { return string(id) }

// String returns the string representation of AppID.
func (id AppID) String() string { return string(id) }

// String returns the string representation of CredentialID.
func (id CredentialID) String() string { return string(id) }

// IsEmpty returns true if the UserID is empty.
func (id UserID) IsEmpty() bool { return string(id) == "" }

// IsEmpty returns true if the OrgID is empty.
func (id OrgID) IsEmpty() bool { return string(id) == "" }

// PageRequest represents a cursor-based pagination request.
type PageRequest struct {
	Cursor string
	Limit  int
}

// DefaultLimit is the default page size when none is specified.
const DefaultLimit = 20

// MaxLimit is the maximum allowed page size.
const MaxLimit = 100

// Normalize ensures the PageRequest has valid values.
func (p *PageRequest) Normalize() {
	if p.Limit <= 0 {
		p.Limit = DefaultLimit
	}
	if p.Limit > MaxLimit {
		p.Limit = MaxLimit
	}
}

// PageResponse represents cursor-based pagination metadata in a response.
type PageResponse struct {
	NextCursor string `json:"next_cursor,omitempty"`
	HasMore    bool   `json:"has_more"`
}
