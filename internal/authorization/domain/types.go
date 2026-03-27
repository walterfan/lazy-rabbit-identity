// Package domain defines the Authorization bounded context domain model,
// including relationship-based access control types and the AuthzService interface.
package domain

import (
	"context"
	"fmt"
	"strings"
)

// CheckRequest represents a permission check request in the form:
// "Does <User> have <Relation> on <Object>?"
type CheckRequest struct {
	User     string // e.g., "user:alice"
	Relation string // e.g., "viewer", "editor", "owner"
	Object   string // e.g., "document:doc-123"
}

// Validate ensures the CheckRequest has all required fields.
func (r *CheckRequest) Validate() error {
	if r.User == "" {
		return fmt.Errorf("user is required")
	}
	if r.Relation == "" {
		return fmt.Errorf("relation is required")
	}
	if r.Object == "" {
		return fmt.Errorf("object is required")
	}
	if !strings.Contains(r.User, ":") {
		return fmt.Errorf("user must be in format 'type:id' (e.g., 'user:alice')")
	}
	if !strings.Contains(r.Object, ":") {
		return fmt.Errorf("object must be in format 'type:id' (e.g., 'document:doc-123')")
	}
	return nil
}

// CheckResponse represents the result of a permission check.
type CheckResponse struct {
	Allowed bool
}

// Tuple represents a relationship tuple: <User> has <Relation> on <Object>.
type Tuple struct {
	User     string // e.g., "user:alice"
	Relation string // e.g., "editor"
	Object   string // e.g., "document:doc-123"
}

// Validate ensures the Tuple has all required fields.
func (t *Tuple) Validate() error {
	if t.User == "" {
		return fmt.Errorf("tuple user is required")
	}
	if t.Relation == "" {
		return fmt.Errorf("tuple relation is required")
	}
	if t.Object == "" {
		return fmt.Errorf("tuple object is required")
	}
	if !strings.Contains(t.User, ":") {
		return fmt.Errorf("tuple user must be in format 'type:id'")
	}
	if !strings.Contains(t.Object, ":") {
		return fmt.Errorf("tuple object must be in format 'type:id'")
	}
	return nil
}

// ObjectType extracts the type portion from an object string (e.g., "document" from "document:doc-123").
func ObjectType(object string) string {
	parts := strings.SplitN(object, ":", 2)
	if len(parts) < 2 {
		return ""
	}
	return parts[0]
}

// ObjectID extracts the ID portion from an object string (e.g., "doc-123" from "document:doc-123").
func ObjectID(object string) string {
	parts := strings.SplitN(object, ":", 2)
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// AuthzService defines the interface for relationship-based authorization.
// Implementations may use OpenFGA, SpiceDB, or other authorization engines.
type AuthzService interface {
	// Check determines whether the given user has the specified relation on the object.
	Check(ctx context.Context, req CheckRequest) (*CheckResponse, error)

	// WriteTuples atomically writes and/or deletes relationship tuples.
	WriteTuples(ctx context.Context, writes []Tuple, deletes []Tuple) error

	// ListObjects returns all objects of the given type that the user has the specified relation on.
	ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error)

	// ListRelations returns all relations the user has on the given object.
	ListRelations(ctx context.Context, user, object string) ([]string, error)
}
