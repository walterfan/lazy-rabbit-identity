// Package domain defines token-related value objects and the TokenService interface
// for the Authentication bounded context.
package domain

import (
	"time"
)

// TokenClaims represents the claims embedded in an access or refresh token.
type TokenClaims struct {
	Subject   string
	Issuer    string
	Audience  []string
	Scopes    []string
	OrgID     string
	ExpiresAt time.Time
	IssuedAt  time.Time
	TokenID   string
}

// IsExpired returns true if the token claims have expired.
func (tc *TokenClaims) IsExpired() bool {
	return time.Now().UTC().After(tc.ExpiresAt)
}

// TokenPair holds the access token, refresh token, and associated metadata
// returned after a successful token exchange.
type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope,omitempty"`
}

// TokenService defines the interface for issuing, validating, refreshing,
// and revoking tokens. Implementations live in the infrastructure layer.
type TokenService interface {
	// IssueTokenPair creates a new access/refresh token pair from the given claims.
	IssueTokenPair(claims TokenClaims) (*TokenPair, error)

	// ValidateAccessToken parses and validates an access token string,
	// returning the embedded claims if valid.
	ValidateAccessToken(tokenStr string) (*TokenClaims, error)

	// RefreshTokenPair exchanges a valid refresh token for a new token pair.
	RefreshTokenPair(refreshToken string) (*TokenPair, error)

	// RevokeToken revokes a token by its token ID.
	RevokeToken(tokenID string) error
}
