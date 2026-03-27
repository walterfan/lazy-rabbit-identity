// Package domain defines domain events for the organization bounded context.
package domain

import "time"

// OrgCreated is published when a new organization is created.
type OrgCreated struct {
	OrgID     string
	Name      string
	Slug      string
	CreatorID string
	Timestamp time.Time
}

// MemberAdded is published when a member is added to an organization.
type MemberAdded struct {
	OrgID     string
	UserID    string
	Role      MemberRole
	Timestamp time.Time
}

// MemberRemoved is published when a member is removed from an organization.
type MemberRemoved struct {
	OrgID     string
	UserID    string
	Timestamp time.Time
}

// MemberRoleChanged is published when a member's role is changed.
type MemberRoleChanged struct {
	OrgID     string
	UserID    string
	OldRole   MemberRole
	NewRole   MemberRole
	Timestamp time.Time
}
