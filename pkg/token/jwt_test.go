package token

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestGenerateAndValidateAccessToken(t *testing.T) {
	// Generate a test RSA key pair
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	publicKey := &privateKey.PublicKey

	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "user-123",
			Issuer:    "https://id.lazy-rabbit-studio.top",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ID:        "token-abc",
		},
		Scopes: []string{"identity:users:read", "identity:orgs:write"},
		OrgID:  "org-456",
	}

	// Generate token
	tokenStr, err := GenerateAccessToken(privateKey, claims)
	if err != nil {
		t.Fatalf("GenerateAccessToken: %v", err)
	}
	if tokenStr == "" {
		t.Fatal("GenerateAccessToken returned empty token")
	}

	// Validate token
	parsed, err := ValidateAccessToken(publicKey, tokenStr)
	if err != nil {
		t.Fatalf("ValidateAccessToken: %v", err)
	}

	if parsed.Subject != "user-123" {
		t.Errorf("Subject = %q, want %q", parsed.Subject, "user-123")
	}
	if parsed.Issuer != "https://id.lazy-rabbit-studio.top" {
		t.Errorf("Issuer = %q, want %q", parsed.Issuer, "https://id.lazy-rabbit-studio.top")
	}
	if parsed.OrgID != "org-456" {
		t.Errorf("OrgID = %q, want %q", parsed.OrgID, "org-456")
	}
	if len(parsed.Scopes) != 2 {
		t.Errorf("Scopes length = %d, want 2", len(parsed.Scopes))
	}
}

func TestValidateAccessToken_Expired(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	publicKey := &privateKey.PublicKey

	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "user-expired",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Hour)), // expired
			IssuedAt:  jwt.NewNumericDate(time.Now().Add(-2 * time.Hour)),
		},
	}

	tokenStr, err := GenerateAccessToken(privateKey, claims)
	if err != nil {
		t.Fatalf("GenerateAccessToken: %v", err)
	}

	_, err = ValidateAccessToken(publicKey, tokenStr)
	if err == nil {
		t.Fatal("ValidateAccessToken should fail for expired token")
	}
}

func TestValidateAccessToken_WrongKey(t *testing.T) {
	privateKey1, _ := rsa.GenerateKey(rand.Reader, 2048)
	privateKey2, _ := rsa.GenerateKey(rand.Reader, 2048)

	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "user-wrong-key",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}

	tokenStr, err := GenerateAccessToken(privateKey1, claims)
	if err != nil {
		t.Fatalf("GenerateAccessToken: %v", err)
	}

	// Validate with wrong public key
	_, err = ValidateAccessToken(&privateKey2.PublicKey, tokenStr)
	if err == nil {
		t.Fatal("ValidateAccessToken should fail with wrong public key")
	}
}

func TestGenerateAccessToken_NilKey(t *testing.T) {
	claims := Claims{}
	_, err := GenerateAccessToken(nil, claims)
	if err == nil {
		t.Fatal("GenerateAccessToken should fail with nil key")
	}
}

func TestValidateAccessToken_NilKey(t *testing.T) {
	_, err := ValidateAccessToken(nil, "some.token.string")
	if err == nil {
		t.Fatal("ValidateAccessToken should fail with nil key")
	}
}
