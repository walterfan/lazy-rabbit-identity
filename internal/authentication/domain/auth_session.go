// Package domain defines the AuthSession entity used in the Authorization Code Flow
// with PKCE support for the Authentication bounded context.
package domain

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"
)

// AuthSession represents an in-progress OAuth 2.0 authorization session.
// It tracks the state from the initial authorization request through
// code issuance and token exchange.
type AuthSession struct {
	ID            string
	ClientID      string
	UserID        string
	RedirectURI   string
	Scopes        []string
	State         string
	CodeChallenge string // PKCE code challenge
	CodeMethod    string // PKCE code challenge method (S256)
	AuthCode      string // authorization code issued after user consent
	Status        string // pending, authorized, consumed, expired
	ExpiresAt     time.Time
	CreatedAt     time.Time
}

// Session status constants.
const (
	SessionStatusPending    = "pending"
	SessionStatusAuthorized = "authorized"
	SessionStatusConsumed   = "consumed"
	SessionStatusExpired    = "expired"
)

// DefaultSessionTTL is the default time-to-live for an authorization session.
const DefaultSessionTTL = 10 * time.Minute

// AuthCodeTTL is the time-to-live for an authorization code after issuance.
const AuthCodeTTL = 5 * time.Minute

// NewAuthSession creates a new authorization session with validation.
func NewAuthSession(id, clientID, userID, redirectURI string, scopes []string, state, codeChallenge, codeMethod string) (*AuthSession, error) {
	if id == "" {
		return nil, fmt.Errorf("session ID is required")
	}
	if clientID == "" {
		return nil, fmt.Errorf("client ID is required")
	}
	if redirectURI == "" {
		return nil, fmt.Errorf("redirect URI is required")
	}
	if state == "" {
		return nil, fmt.Errorf("state parameter is required")
	}
	// Validate PKCE parameters
	if codeChallenge != "" && codeMethod != "S256" {
		return nil, fmt.Errorf("unsupported code challenge method %q: only S256 is supported", codeMethod)
	}

	now := time.Now().UTC()
	return &AuthSession{
		ID:            id,
		ClientID:      clientID,
		UserID:        userID,
		RedirectURI:   redirectURI,
		Scopes:        scopes,
		State:         state,
		CodeChallenge: codeChallenge,
		CodeMethod:    codeMethod,
		Status:        SessionStatusPending,
		ExpiresAt:     now.Add(DefaultSessionTTL),
		CreatedAt:     now,
	}, nil
}

// Authorize transitions the session to authorized status and sets the authorization code.
func (s *AuthSession) Authorize(authCode string) error {
	if s.Status != SessionStatusPending {
		return fmt.Errorf("session %s is not in pending status (current: %s)", s.ID, s.Status)
	}
	if s.IsExpired() {
		s.Status = SessionStatusExpired
		return fmt.Errorf("session %s has expired", s.ID)
	}
	if authCode == "" {
		return fmt.Errorf("authorization code is required")
	}
	s.AuthCode = authCode
	s.Status = SessionStatusAuthorized
	// Reset expiry to auth code TTL
	s.ExpiresAt = time.Now().UTC().Add(AuthCodeTTL)
	return nil
}

// Consume marks the session as consumed (authorization code has been exchanged for tokens).
func (s *AuthSession) Consume() error {
	if s.Status != SessionStatusAuthorized {
		return fmt.Errorf("session %s is not in authorized status (current: %s)", s.ID, s.Status)
	}
	if s.IsExpired() {
		s.Status = SessionStatusExpired
		return fmt.Errorf("authorization code for session %s has expired", s.ID)
	}
	s.Status = SessionStatusConsumed
	return nil
}

// IsExpired returns true if the session has passed its expiration time.
func (s *AuthSession) IsExpired() bool {
	return time.Now().UTC().After(s.ExpiresAt)
}

// ValidatePKCE verifies the PKCE code verifier against the stored code challenge.
// Returns nil if PKCE is not required (no code challenge stored) or if verification succeeds.
func (s *AuthSession) ValidatePKCE(codeVerifier string) error {
	if s.CodeChallenge == "" {
		// PKCE not required for this session
		return nil
	}
	if codeVerifier == "" {
		return fmt.Errorf("code_verifier is required for PKCE")
	}
	if s.CodeMethod != "S256" {
		return fmt.Errorf("unsupported code challenge method %q", s.CodeMethod)
	}

	// S256: BASE64URL(SHA256(code_verifier)) == code_challenge
	h := sha256.Sum256([]byte(codeVerifier))
	computed := base64.RawURLEncoding.EncodeToString(h[:])

	if computed != s.CodeChallenge {
		return fmt.Errorf("PKCE verification failed: code_verifier does not match code_challenge")
	}
	return nil
}
