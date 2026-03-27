// Package domain defines the Audit bounded context domain model.
// AuditEvent is the aggregate root that captures all security-relevant actions
// across the identity platform for compliance and forensic analysis.
package domain

import (
	"fmt"
	"time"
)

// AuditEvent represents a single auditable action in the system.
// It captures who did what, to which resource, when, and from where.
type AuditEvent struct {
	ID           string            // Unique event identifier (UUID)
	Action       string            // Action name, e.g. "user.created", "user.login", "org.member_added", "authz.check"
	ActorID      string            // ID of the entity performing the action
	ActorType    string            // Type of actor: "user", "machine_account", "system"
	ResourceID   string            // ID of the resource being acted upon
	ResourceType string            // Type of resource: "user", "organization", "oauth_client"
	OrgID        string            // Organization scope (empty for system-level events)
	Result       string            // Outcome: "success", "failure", "denied"
	Details      map[string]string // Additional key-value metadata
	SourceIP     string            // Client IP address
	UserAgent    string            // Client User-Agent header
	Timestamp    time.Time         // When the event occurred
}

// Validate checks that the AuditEvent has all required fields.
func (e *AuditEvent) Validate() error {
	if e.ID == "" {
		return fmt.Errorf("audit event ID is required")
	}
	if e.Action == "" {
		return fmt.Errorf("audit event action is required")
	}
	if e.Result == "" {
		e.Result = "success"
	}
	validResults := map[string]bool{"success": true, "failure": true, "denied": true}
	if !validResults[e.Result] {
		return fmt.Errorf("invalid audit result %q: must be success, failure, or denied", e.Result)
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if e.Details == nil {
		e.Details = make(map[string]string)
	}
	return nil
}

// AuditFilter defines query parameters for searching audit events.
type AuditFilter struct {
	ResourceType string
	ResourceID   string
	ActorID      string
	OrgID        string
	Action       string
	Result       string
	Limit        int
}

// Normalize ensures the filter has valid default values.
func (f *AuditFilter) Normalize() {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 500 {
		f.Limit = 500
	}
}

// AuditEventRepository defines the persistence interface for audit events.
type AuditEventRepository interface {
	// Create persists a new audit event.
	Create(event *AuditEvent) error
	// FindByResource retrieves audit events for a specific resource.
	FindByResource(resourceType, resourceID string, limit int) ([]*AuditEvent, error)
	// FindByActor retrieves audit events performed by a specific actor.
	FindByActor(actorID string, limit int) ([]*AuditEvent, error)
	// FindByOrg retrieves audit events within a specific organization.
	FindByOrg(orgID string, limit int) ([]*AuditEvent, error)
	// FindByFilter retrieves audit events matching the given filter criteria.
	FindByFilter(filter AuditFilter) ([]*AuditEvent, error)
}
