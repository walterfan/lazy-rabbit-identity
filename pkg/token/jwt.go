// Package token provides JWT generation and validation utilities for access tokens.
//
// It wraps [github.com/golang-jwt/jwt/v5] with opinionated defaults suitable for
// OAuth 2.0 access tokens: RS256 signing, standard registered claims, and custom
// fields for scopes and organization context.
//
// This package is designed to be imported by external projects that need to
// validate tokens issued by Lazy Rabbit Identity.
//
// Example usage:
//
//	privateKey, err := token.LoadPrivateKey("configs/keys/private.pem")
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	claims := token.Claims{
//	    RegisteredClaims: jwt.RegisteredClaims{
//	        Subject:   "user-123",
//	        Issuer:    "https://id.lazy-rabbit-studio.top",
//	        ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
//	        IssuedAt:  jwt.NewNumericDate(time.Now()),
//	    },
//	    Scopes: []string{"identity:users:read", "identity:users:write"},
//	    OrgID:  "org-456",
//	}
//
//	tokenStr, err := token.GenerateAccessToken(privateKey, claims)
package token

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

// Claims extends the standard JWT registered claims with application-specific fields.
type Claims struct {
	jwt.RegisteredClaims

	// Scopes contains the OAuth 2.0 scopes granted to this token.
	Scopes []string `json:"scopes,omitempty"`

	// OrgID is the organization context for this token.
	OrgID string `json:"org_id,omitempty"`
}

// GenerateAccessToken creates a signed JWT access token using RS256.
// The privateKey is used to sign the token, and the claims are embedded in the payload.
func GenerateAccessToken(privateKey *rsa.PrivateKey, claims Claims) (string, error) {
	if privateKey == nil {
		return "", fmt.Errorf("token: private key is nil")
	}

	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tokenStr, err := t.SignedString(privateKey)
	if err != nil {
		return "", fmt.Errorf("token: sign token: %w", err)
	}
	return tokenStr, nil
}

// ValidateAccessToken parses and validates a JWT access token using RS256.
// It verifies the signature against the provided public key and returns the decoded claims.
// Returns an error if the token is malformed, expired, or has an invalid signature.
func ValidateAccessToken(publicKey *rsa.PublicKey, tokenStr string) (*Claims, error) {
	if publicKey == nil {
		return nil, fmt.Errorf("token: public key is nil")
	}

	claims := &Claims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		// Ensure the signing method is RS256
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("token: unexpected signing method: %v", t.Header["alg"])
		}
		return publicKey, nil
	})
	if err != nil {
		return nil, fmt.Errorf("token: parse token: %w", err)
	}
	if !t.Valid {
		return nil, fmt.Errorf("token: invalid token")
	}

	return claims, nil
}

// LoadPrivateKey reads an RSA private key from a PEM-encoded file.
func LoadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("token: read private key file %s: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("token: failed to decode PEM block from %s", path)
	}

	// Try PKCS#1 first, then PKCS#8
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		parsed, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err2 != nil {
			return nil, fmt.Errorf("token: parse private key from %s: PKCS#1 error: %v, PKCS#8 error: %v", path, err, err2)
		}
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("token: key in %s is not an RSA private key", path)
		}
		return rsaKey, nil
	}

	return key, nil
}

// LoadPublicKey reads an RSA public key from a PEM-encoded file.
func LoadPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("token: read public key file %s: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("token: failed to decode PEM block from %s", path)
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("token: parse public key from %s: %w", path, err)
	}

	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("token: key in %s is not an RSA public key", path)
	}

	return rsaPub, nil
}
