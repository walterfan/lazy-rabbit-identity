// Package domain defines the ClientSecret entity for OAuth client secret management.
package domain

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// ClientSecret represents a secret associated with an OAuth application.
type ClientSecret struct {
	ID         string
	AppID      string
	SecretHash string
	ExpiresAt  *time.Time
	Status     string // active, revoked
	CreatedAt  time.Time
}

// ClientSecretStatus constants.
const (
	ClientSecretStatusActive  = "active"
	ClientSecretStatusRevoked = "revoked"
)

// NewClientSecret generates a new client secret. It returns the plaintext secret
// (to be shown once) and the ClientSecret entity with the hashed secret stored.
func NewClientSecret(id, appID string, expiresAt *time.Time) (plainSecret string, secret *ClientSecret, err error) {
	if id == "" {
		return "", nil, fmt.Errorf("client secret ID is required")
	}
	if appID == "" {
		return "", nil, fmt.Errorf("app ID is required")
	}

	// Generate 32 bytes of random data
	rawSecret := make([]byte, 32)
	if _, err := rand.Read(rawSecret); err != nil {
		return "", nil, fmt.Errorf("generate random secret: %w", err)
	}

	plainSecret = hex.EncodeToString(rawSecret)
	hash := sha256.Sum256([]byte(plainSecret))
	secretHash := hex.EncodeToString(hash[:])

	secret = &ClientSecret{
		ID:         id,
		AppID:      appID,
		SecretHash: secretHash,
		ExpiresAt:  expiresAt,
		Status:     ClientSecretStatusActive,
		CreatedAt:  time.Now().UTC(),
	}

	return plainSecret, secret, nil
}

// Rotate revokes the current secret. The caller should create a new secret afterwards.
func (s *ClientSecret) Rotate() error {
	if s.Status == ClientSecretStatusRevoked {
		return fmt.Errorf("client secret %s is already revoked", s.ID)
	}
	s.Status = ClientSecretStatusRevoked
	return nil
}

// Verify checks whether the given plaintext secret matches the stored hash.
func (s *ClientSecret) Verify(plainSecret string) bool {
	hash := sha256.Sum256([]byte(plainSecret))
	computed := hex.EncodeToString(hash[:])
	return computed == s.SecretHash
}

// IsExpired returns true if the client secret has expired.
func (s *ClientSecret) IsExpired() bool {
	if s.ExpiresAt == nil {
		return false
	}
	return time.Now().UTC().After(*s.ExpiresAt)
}
