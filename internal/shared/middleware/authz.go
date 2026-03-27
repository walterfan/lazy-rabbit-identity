// authz.go provides authorization middleware that checks permissions via an external authorization service (e.g., OpenFGA).
package middleware

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// AuthzChecker is the interface for checking authorization decisions.
// Implementations may call OpenFGA, OPA, or any policy engine.
type AuthzChecker interface {
	// Check returns true if the subject has the given relation on the object.
	Check(ctx context.Context, subject, relation, object string) (bool, error)
}

// AuthzConfig holds configuration for the authorization middleware.
type AuthzConfig struct {
	// Checker is the authorization checker implementation.
	Checker AuthzChecker
	// ResourceResolver extracts the resource identifier from the request.
	ResourceResolver func(r *http.Request) (objectType, objectID string)
	// RelationResolver extracts the required relation/permission from the request.
	RelationResolver func(r *http.Request) string
	// SkipPaths are paths that do not require authorization.
	SkipPaths []string
}

// Authz creates an authorization middleware.
// It extracts the user ID from context (set by JWTAuth), resolves the resource and relation,
// and calls the AuthzChecker to verify the permission.
func Authz(config AuthzConfig) func(http.Handler) http.Handler {
	skipSet := make(map[string]bool, len(config.SkipPaths))
	for _, p := range config.SkipPaths {
		skipSet[p] = true
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip authorization for configured paths
			if skipSet[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}

			// Get user ID from context (set by auth middleware)
			userID, ok := GetUserID(r.Context())
			if !ok || userID == "" {
				writeAuthzError(w, http.StatusForbidden, "FORBIDDEN", "no authenticated user")
				return
			}

			// Resolve resource and relation
			objectType, objectID := config.ResourceResolver(r)
			relation := config.RelationResolver(r)

			if objectType == "" || relation == "" {
				// If we can't resolve the resource, skip authz (let the handler decide)
				next.ServeHTTP(w, r)
				return
			}

			object := fmt.Sprintf("%s:%s", objectType, objectID)
			subject := fmt.Sprintf("user:%s", userID)

			// Check permission
			allowed, err := config.Checker.Check(r.Context(), subject, relation, object)
			if err != nil {
				writeAuthzError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "authorization check failed")
				return
			}

			if !allowed {
				writeAuthzError(w, http.StatusForbidden, "FORBIDDEN", "permission denied")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireRole creates a middleware that checks if the authenticated user has one of the required roles.
func RequireRole(roles ...string) func(http.Handler) http.Handler {
	roleSet := make(map[string]bool, len(roles))
	for _, r := range roles {
		roleSet[r] = true
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := GetClaims(r.Context())
			if !ok {
				writeAuthzError(w, http.StatusForbidden, "FORBIDDEN", "no claims in context")
				return
			}

			for _, role := range claims.Roles {
				if roleSet[role] {
					next.ServeHTTP(w, r)
					return
				}
			}

			writeAuthzError(w, http.StatusForbidden, "FORBIDDEN", "insufficient role")
		})
	}
}

// DefaultRelationResolver maps HTTP methods to OpenFGA relations.
func DefaultRelationResolver(r *http.Request) string {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		return "viewer"
	case http.MethodPost:
		return "editor"
	case http.MethodPut, http.MethodPatch:
		return "editor"
	case http.MethodDelete:
		return "owner"
	default:
		return "viewer"
	}
}

// writeAuthzError writes a JSON error response for authorization failures.
func writeAuthzError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"data": nil,
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}
