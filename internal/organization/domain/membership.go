// Package domain defines the Membership entity for organization member management.
package domain

import (
	"fmt"
	"time"
)

// MemberRole represents the role of a member within an organization.
type MemberRole string

const (
	// RoleOwner is the owner role with full control.
	RoleOwner MemberRole = "owner"
	// RoleAdmin is the admin role with management capabilities.
	RoleAdmin MemberRole = "admin"
	// RoleMember is the standard member role.
	RoleMember MemberRole = "member"
	// RoleViewer is the read-only viewer role.
	RoleViewer MemberRole = "viewer"
)

// MembershipStatus represents the status of a membership.
type MembershipStatus string

const (
	// MembershipStatusActive indicates the membership is active.
	MembershipStatusActive MembershipStatus = "active"
	// MembershipStatusInvited indicates the user has been invited but not yet joined.
	MembershipStatusInvited MembershipStatus = "invited"
	// MembershipStatusRemoved indicates the membership has been removed.
	MembershipStatusRemoved MembershipStatus = "removed"
)

// Membership represents a user's membership in an organization.
type Membership struct {
	ID       string
	OrgID    string
	UserID   string
	Role     MemberRole
	Status   MembershipStatus
	JoinedAt time.Time
}

// NewMembership creates a new active Membership with validation.
func NewMembership(id, orgID, userID string, role MemberRole) (*Membership, error) {
	if id == "" {
		return nil, fmt.Errorf("membership ID is required")
	}
	if orgID == "" {
		return nil, fmt.Errorf("organization ID is required")
	}
	if userID == "" {
		return nil, fmt.Errorf("user ID is required")
	}
	if err := validateRole(role); err != nil {
		return nil, err
	}

	return &Membership{
		ID:       id,
		OrgID:    orgID,
		UserID:   userID,
		Role:     role,
		Status:   MembershipStatusActive,
		JoinedAt: time.Now().UTC(),
	}, nil
}

// ChangeRole updates the member's role.
func (m *Membership) ChangeRole(newRole MemberRole) error {
	if err := validateRole(newRole); err != nil {
		return err
	}
	if m.Status == MembershipStatusRemoved {
		return fmt.Errorf("cannot change role of a removed membership %s", m.ID)
	}
	if m.Role == newRole {
		return fmt.Errorf("member %s already has role %s", m.UserID, newRole)
	}
	m.Role = newRole
	return nil
}

// Remove marks the membership as removed.
func (m *Membership) Remove() error {
	if m.Status == MembershipStatusRemoved {
		return fmt.Errorf("membership %s is already removed", m.ID)
	}
	m.Status = MembershipStatusRemoved
	return nil
}

// IsActive returns true if the membership is active.
func (m *Membership) IsActive() bool {
	return m.Status == MembershipStatusActive
}

// validateRole checks that the role is one of the allowed values.
func validateRole(role MemberRole) error {
	switch role {
	case RoleOwner, RoleAdmin, RoleMember, RoleViewer:
		return nil
	default:
		return fmt.Errorf("invalid member role %q: must be owner, admin, member, or viewer", role)
	}
}
