// Package domain defines the ApiKey entity for API key management.
package domain

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// ApiKey represents an API key entity. The raw key is only available at creation time.
type ApiKey struct {
	ID         string
	Name       string
	KeyHash    string // SHA-256 hash of the full key
	KeyPrefix  string // first 8 characters for identification
	Scopes     []string
	OwnerID    string // user or machine account ID
	OwnerType  string // "user" or "machine_account"
	ExpiresAt  *time.Time
	LastUsedAt *time.Time
	Status     string // active, revoked
	CreatedAt  time.Time
}

// ApiKeyStatus constants.
const (
	ApiKeyStatusActive  = "active"
	ApiKeyStatusRevoked = "revoked"
)

// NewApiKey generates a new API key. It returns the plaintext key (to be shown once)
// and the ApiKey entity with the hashed key stored.
func NewApiKey(id, name, ownerID, ownerType string, scopes []string, expiresAt *time.Time) (plainKey string, key *ApiKey, err error) {
	if id == "" {
		return "", nil, fmt.Errorf("api key ID is required")
	}
	if name == "" {
		return "", nil, fmt.Errorf("api key name is required")
	}
	if ownerID == "" {
		return "", nil, fmt.Errorf("owner ID is required")
	}
	if ownerType != "user" && ownerType != "machine_account" {
		return "", nil, fmt.Errorf("owner type must be 'user' or 'machine_account'")
	}

	// Generate 32 bytes of random data (256 bits)
	rawKey := make([]byte, 32)
	if _, err := rand.Read(rawKey); err != nil {
		return "", nil, fmt.Errorf("generate random key: %w", err)
	}

	plainKey = hex.EncodeToString(rawKey) // 64 hex characters
	prefix := plainKey[:8]

	hash := sha256.Sum256([]byte(plainKey))
	keyHash := hex.EncodeToString(hash[:])

	key = &ApiKey{
		ID:        id,
		Name:      name,
		KeyHash:   keyHash,
		KeyPrefix: prefix,
		Scopes:    scopes,
		OwnerID:   ownerID,
		OwnerType: ownerType,
		ExpiresAt: expiresAt,
		Status:    ApiKeyStatusActive,
		CreatedAt: time.Now().UTC(),
	}

	return plainKey, key, nil
}

// Revoke marks the API key as revoked.
func (k *ApiKey) Revoke() error {
	if k.Status == ApiKeyStatusRevoked {
		return fmt.Errorf("api key %s is already revoked", k.ID)
	}
	k.Status = ApiKeyStatusRevoked
	return nil
}

// IsExpired returns true if the API key has expired.
func (k *ApiKey) IsExpired() bool {
	if k.ExpiresAt == nil {
		return false
	}
	return time.Now().UTC().After(*k.ExpiresAt)
}

// MarkUsed updates the last used timestamp.
func (k *ApiKey) MarkUsed() {
	now := time.Now().UTC()
	k.LastUsedAt = &now
}

// VerifyKey checks whether the given plaintext key matches the stored hash.
func VerifyKey(plainKey, storedHash string) bool {
	hash := sha256.Sum256([]byte(plainKey))
	computed := hex.EncodeToString(hash[:])
	return computed == storedHash
}
