// Package domain defines the credential bounded context domain model.
package domain

import (
	"fmt"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// HashedPassword is a value object representing a securely hashed password.
type HashedPassword struct {
	Hash      string
	Algorithm string // bcrypt, argon2id
	UpdatedAt time.Time
}

// NewHashedPassword creates a new HashedPassword by hashing the given plaintext using bcrypt.
func NewHashedPassword(plaintext string) (*HashedPassword, error) {
	if plaintext == "" {
		return nil, fmt.Errorf("password cannot be empty")
	}
	if len(plaintext) < 8 {
		return nil, fmt.Errorf("password must be at least 8 characters")
	}
	if len(plaintext) > 72 {
		return nil, fmt.Errorf("password must be at most 72 characters (bcrypt limit)")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(plaintext), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	return &HashedPassword{
		Hash:      string(hash),
		Algorithm: "bcrypt",
		UpdatedAt: time.Now().UTC(),
	}, nil
}

// Verify checks whether the given plaintext matches the stored hash.
func (p *HashedPassword) Verify(plaintext string) error {
	if plaintext == "" {
		return fmt.Errorf("password cannot be empty")
	}
	err := bcrypt.CompareHashAndPassword([]byte(p.Hash), []byte(plaintext))
	if err != nil {
		return fmt.Errorf("password mismatch")
	}
	return nil
}
