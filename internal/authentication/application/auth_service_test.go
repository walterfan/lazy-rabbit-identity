package application

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/walterfan/lazy-rabbit-identity/internal/authentication/domain"
	jwtinfra "github.com/walterfan/lazy-rabbit-identity/internal/authentication/infrastructure/jwt"
)

func TestTokenExchangeAddsAPIAudience(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	client := &domain.OAuthClient{
		ID:           "cli-test",
		Name:         "test client",
		ClientSecret: mustHashSecret(t, "secret"),
		ClientType:   domain.ClientConfidential,
		Scopes:       []string{"identity:admin"},
		GrantTypes:   []domain.GrantType{domain.GrantClientCredentials},
		OrgID:        "org-123",
		Status:       "active",
	}

	service := NewAuthService(
		&stubOAuthClientRepo{byID: map[string]*domain.OAuthClient{client.ID: client}},
		&stubAuthSessionRepo{},
		jwtinfra.NewTokenService(privateKey, "kid-1", "https://issuer.test"),
		"https://issuer.test",
		"lazy-rabbit-identity",
	)

	tokenPair, err := service.TokenExchange(context.Background(), TokenExchangeRequest{
		GrantType:    string(domain.GrantClientCredentials),
		ClientID:     client.ID,
		ClientSecret: "secret",
	})
	if err != nil {
		t.Fatalf("TokenExchange: %v", err)
	}

	claims, err := service.tokenSvc.ValidateAccessToken(tokenPair.AccessToken)
	if err != nil {
		t.Fatalf("ValidateAccessToken: %v", err)
	}

	if !contains(claims.Audience, client.ID) {
		t.Fatalf("expected client audience %q in %v", client.ID, claims.Audience)
	}
	if !contains(claims.Audience, "lazy-rabbit-identity") {
		t.Fatalf("expected API audience in %v", claims.Audience)
	}
}

func TestIntrospectReturnsClientIDAudience(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	client := &domain.OAuthClient{
		ID:           "cli-test",
		Name:         "test client",
		ClientSecret: mustHashSecret(t, "secret"),
		ClientType:   domain.ClientConfidential,
		Scopes:       []string{"identity:admin"},
		GrantTypes:   []domain.GrantType{domain.GrantClientCredentials},
		OrgID:        "org-123",
		Status:       "active",
	}

	service := NewAuthService(
		&stubOAuthClientRepo{byID: map[string]*domain.OAuthClient{client.ID: client}},
		&stubAuthSessionRepo{},
		jwtinfra.NewTokenService(privateKey, "kid-1", "https://issuer.test"),
		"https://issuer.test",
		"lazy-rabbit-identity",
	)

	tokenPair, err := service.TokenExchange(context.Background(), TokenExchangeRequest{
		GrantType:    string(domain.GrantClientCredentials),
		ClientID:     client.ID,
		ClientSecret: "secret",
	})
	if err != nil {
		t.Fatalf("TokenExchange: %v", err)
	}

	resp, err := service.Introspect(context.Background(), ClientAuthenticationRequest{
		ClientID:     client.ID,
		ClientSecret: "secret",
	}, tokenPair.AccessToken)
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}

	if resp.ClientID != client.ID {
		t.Fatalf("ClientID = %q, want %q", resp.ClientID, client.ID)
	}
}

type stubOAuthClientRepo struct {
	byID map[string]*domain.OAuthClient
}

func (r *stubOAuthClientRepo) Create(client *domain.OAuthClient) error {
	if r.byID == nil {
		r.byID = map[string]*domain.OAuthClient{}
	}
	r.byID[client.ID] = client
	return nil
}
func (r *stubOAuthClientRepo) FindByID(id string) (*domain.OAuthClient, error) {
	return r.byID[id], nil
}
func (r *stubOAuthClientRepo) FindByOrgID(orgID string) ([]*domain.OAuthClient, error) {
	var out []*domain.OAuthClient
	for _, c := range r.byID {
		if c.OrgID == orgID {
			out = append(out, c)
		}
	}
	return out, nil
}
func (r *stubOAuthClientRepo) Update(client *domain.OAuthClient) error {
	r.byID[client.ID] = client
	return nil
}
func (r *stubOAuthClientRepo) Delete(id string) error { delete(r.byID, id); return nil }

type stubAuthSessionRepo struct{}

func (r *stubAuthSessionRepo) Create(session *domain.AuthSession) error        { return nil }
func (r *stubAuthSessionRepo) FindByID(id string) (*domain.AuthSession, error) { return nil, nil }
func (r *stubAuthSessionRepo) FindByAuthCode(code string) (*domain.AuthSession, error) {
	return nil, nil
}
func (r *stubAuthSessionRepo) Update(session *domain.AuthSession) error { return nil }
func (r *stubAuthSessionRepo) DeleteExpired() error                     { return nil }

func mustHashSecret(t *testing.T, secret string) string {
	t.Helper()
	hashed, err := hashSecret(secret)
	if err != nil {
		t.Fatalf("hashSecret: %v", err)
	}
	return hashed
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

var _ = time.Now
