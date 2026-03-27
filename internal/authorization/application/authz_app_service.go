// Package application provides the Authorization application service,
// wrapping the AuthzService with caching and audit logging for
// relationship-based access control operations.
package application

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/walterfan/lazy-rabbit-identity/internal/authorization/domain"
)

// ─── Request / Response DTOs ───

// CheckPermissionRequest is the input DTO for checking a permission.
type CheckPermissionRequest struct {
	User     string `json:"user"`
	Relation string `json:"relation"`
	Object   string `json:"object"`
}

// CheckPermissionResponse is the output DTO for a permission check.
type CheckPermissionResponse struct {
	Allowed bool `json:"allowed"`
}

// TupleRequest is the input DTO for writing or deleting a tuple.
type TupleRequest struct {
	User     string `json:"user"`
	Relation string `json:"relation"`
	Object   string `json:"object"`
}

// ListObjectsRequest is the input DTO for listing objects.
type ListObjectsRequest struct {
	User       string `json:"user"`
	Relation   string `json:"relation"`
	ObjectType string `json:"object_type"`
}

// ListObjectsResponse is the output DTO for listing objects.
type ListObjectsResponse struct {
	Objects []string `json:"objects"`
}

// ─── Cache ───

type cacheEntry struct {
	allowed   bool
	expiresAt time.Time
}

// DefaultCacheTTL is the default time-to-live for cached permission checks.
const DefaultCacheTTL = 30 * time.Second

// ─── Application Service ───

// AuthzAppService orchestrates authorization operations with caching and audit logging.
type AuthzAppService struct {
	authzSvc domain.AuthzService
	cacheTTL time.Duration

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

// NewAuthzAppService creates a new AuthzAppService with the given AuthzService backend.
func NewAuthzAppService(authzSvc domain.AuthzService) *AuthzAppService {
	return &AuthzAppService{
		authzSvc: authzSvc,
		cacheTTL: DefaultCacheTTL,
		cache:    make(map[string]cacheEntry),
	}
}

// CheckPermission checks whether the user has the given relation on the object.
// Results are cached for the configured TTL.
func (s *AuthzAppService) CheckPermission(ctx context.Context, user, relation, object string) (*CheckPermissionResponse, error) {
	// Check cache first
	cacheKey := fmt.Sprintf("%s#%s#%s", user, relation, object)

	s.mu.RLock()
	entry, found := s.cache[cacheKey]
	s.mu.RUnlock()

	if found && time.Now().Before(entry.expiresAt) {
		log.Printf("[AuthzAppService] Cache hit: %s → allowed=%v", cacheKey, entry.allowed)
		return &CheckPermissionResponse{Allowed: entry.allowed}, nil
	}

	// Cache miss — call backend
	req := domain.CheckRequest{
		User:     user,
		Relation: relation,
		Object:   object,
	}

	resp, err := s.authzSvc.Check(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("check permission: %w", err)
	}

	// Update cache
	s.mu.Lock()
	s.cache[cacheKey] = cacheEntry{
		allowed:   resp.Allowed,
		expiresAt: time.Now().Add(s.cacheTTL),
	}
	s.mu.Unlock()

	log.Printf("[AuthzAppService] Check: user=%s relation=%s object=%s → allowed=%v",
		user, relation, object, resp.Allowed)

	return &CheckPermissionResponse{Allowed: resp.Allowed}, nil
}

// GrantPermission creates a relationship tuple granting the user the given relation on the object.
func (s *AuthzAppService) GrantPermission(ctx context.Context, user, relation, object string) error {
	tuple := domain.Tuple{
		User:     user,
		Relation: relation,
		Object:   object,
	}

	if err := s.authzSvc.WriteTuples(ctx, []domain.Tuple{tuple}, nil); err != nil {
		return fmt.Errorf("grant permission: %w", err)
	}

	// Invalidate cache for this permission
	s.invalidateCache(user, relation, object)

	log.Printf("[AuthzAppService] Granted: user=%s relation=%s object=%s", user, relation, object)
	return nil
}

// RevokePermission deletes a relationship tuple revoking the user's relation on the object.
func (s *AuthzAppService) RevokePermission(ctx context.Context, user, relation, object string) error {
	tuple := domain.Tuple{
		User:     user,
		Relation: relation,
		Object:   object,
	}

	if err := s.authzSvc.WriteTuples(ctx, nil, []domain.Tuple{tuple}); err != nil {
		return fmt.Errorf("revoke permission: %w", err)
	}

	// Invalidate cache for this permission
	s.invalidateCache(user, relation, object)

	log.Printf("[AuthzAppService] Revoked: user=%s relation=%s object=%s", user, relation, object)
	return nil
}

// ListUserPermissions lists all objects of the given type that the user has any relation on.
func (s *AuthzAppService) ListUserPermissions(ctx context.Context, user, objectType string) (*ListObjectsResponse, error) {
	// List objects for common relations
	relations := []string{"viewer", "editor", "owner", "admin", "member"}
	objectSet := make(map[string]bool)

	for _, rel := range relations {
		objects, err := s.authzSvc.ListObjects(ctx, user, rel, objectType)
		if err != nil {
			// Skip relations that don't apply
			continue
		}
		for _, obj := range objects {
			objectSet[obj] = true
		}
	}

	objects := make([]string, 0, len(objectSet))
	for obj := range objectSet {
		objects = append(objects, obj)
	}

	log.Printf("[AuthzAppService] ListUserPermissions: user=%s type=%s → %d objects",
		user, objectType, len(objects))

	return &ListObjectsResponse{Objects: objects}, nil
}

// invalidateCache removes the cached entry for the given permission.
func (s *AuthzAppService) invalidateCache(user, relation, object string) {
	cacheKey := fmt.Sprintf("%s#%s#%s", user, relation, object)
	s.mu.Lock()
	delete(s.cache, cacheKey)
	s.mu.Unlock()
}
