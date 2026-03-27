// Package domain defines the Organization aggregate root and related domain logic.
package domain

import (
	"fmt"
	"regexp"
	"time"
)

// OrgStatus represents the lifecycle status of an organization.
type OrgStatus string

const (
	// OrgStatusActive indicates the organization is active.
	OrgStatusActive OrgStatus = "active"
	// OrgStatusSuspended indicates the organization is suspended.
	OrgStatusSuspended OrgStatus = "suspended"
	// OrgStatusArchived indicates the organization is archived.
	OrgStatusArchived OrgStatus = "archived"
)

// slugPattern validates a URL-friendly slug: lowercase letters, digits, and hyphens.
var slugPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// Organization is the aggregate root for the organization bounded context.
type Organization struct {
	ID          string
	Name        string
	Slug        string    // URL-friendly name
	Description string
	ParentID    string    // supports hierarchical organizations
	Status      OrgStatus // active, suspended, archived
	Plan        string    // free, pro, enterprise
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// NewOrganization creates a new Organization with validation.
func NewOrganization(id, name, slug, description, parentID, plan string) (*Organization, error) {
	if id == "" {
		return nil, fmt.Errorf("organization ID is required")
	}
	if err := validateName(name); err != nil {
		return nil, err
	}
	if err := validateSlug(slug); err != nil {
		return nil, err
	}
	if plan == "" {
		plan = "free"
	}

	now := time.Now().UTC()
	return &Organization{
		ID:          id,
		Name:        name,
		Slug:        slug,
		Description: description,
		ParentID:    parentID,
		Status:      OrgStatusActive,
		Plan:        plan,
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

// Suspend transitions the organization to suspended status.
func (o *Organization) Suspend() error {
	if o.Status == OrgStatusSuspended {
		return fmt.Errorf("organization %s is already suspended", o.ID)
	}
	if o.Status == OrgStatusArchived {
		return fmt.Errorf("cannot suspend an archived organization %s", o.ID)
	}
	o.Status = OrgStatusSuspended
	o.UpdatedAt = time.Now().UTC()
	return nil
}

// Archive transitions the organization to archived status.
func (o *Organization) Archive() error {
	if o.Status == OrgStatusArchived {
		return fmt.Errorf("organization %s is already archived", o.ID)
	}
	o.Status = OrgStatusArchived
	o.UpdatedAt = time.Now().UTC()
	return nil
}

// UpdatePlan changes the organization's plan.
func (o *Organization) UpdatePlan(plan string) error {
	if plan == "" {
		return fmt.Errorf("plan cannot be empty")
	}
	validPlans := map[string]bool{"free": true, "pro": true, "enterprise": true}
	if !validPlans[plan] {
		return fmt.Errorf("invalid plan %q: must be free, pro, or enterprise", plan)
	}
	o.Plan = plan
	o.UpdatedAt = time.Now().UTC()
	return nil
}

// validateName checks that the organization name is between 3 and 100 characters.
func validateName(name string) error {
	if name == "" {
		return fmt.Errorf("organization name is required")
	}
	if len(name) < 3 {
		return fmt.Errorf("organization name must be at least 3 characters")
	}
	if len(name) > 100 {
		return fmt.Errorf("organization name must be at most 100 characters")
	}
	return nil
}

// validateSlug checks that the slug is a valid URL-friendly identifier.
func validateSlug(slug string) error {
	if slug == "" {
		return fmt.Errorf("organization slug is required")
	}
	if len(slug) < 3 {
		return fmt.Errorf("organization slug must be at least 3 characters")
	}
	if len(slug) > 100 {
		return fmt.Errorf("organization slug must be at most 100 characters")
	}
	if !slugPattern.MatchString(slug) {
		return fmt.Errorf("organization slug must contain only lowercase letters, digits, and hyphens")
	}
	return nil
}
