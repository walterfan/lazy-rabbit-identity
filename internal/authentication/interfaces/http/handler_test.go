package http

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	app "github.com/walterfan/lazy-rabbit-identity/internal/authentication/application"
	authdomain "github.com/walterfan/lazy-rabbit-identity/internal/authentication/domain"
	jwtinfra "github.com/walterfan/lazy-rabbit-identity/internal/authentication/infrastructure/jwt"
	"golang.org/x/crypto/bcrypt"
)

func TestRevokeTokenAcceptsClientCredentialsInRequestBody(t *testing.T) {
	handler, service, client := newAuthTestHandler(t)

	tokenPair, err := service.TokenExchange(context.Background(), app.TokenExchangeRequest{
		GrantType:    string(authdomain.GrantClientCredentials),
		ClientID:     client.ID,
		ClientSecret: "secret",
	})
	if err != nil {
		t.Fatalf("TokenExchange: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/oauth/token/revoke", jsonBody(t, map[string]string{
		"token":         tokenPair.AccessToken,
		"client_id":     client.ID,
		"client_secret": "secret",
	}))
	rec := httptest.NewRecorder()

	handler.RevokeToken(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestIntrospectAcceptsBasicClientAuthentication(t *testing.T) {
	handler, service, client := newAuthTestHandler(t)

	tokenPair, err := service.TokenExchange(context.Background(), app.TokenExchangeRequest{
		GrantType:    string(authdomain.GrantClientCredentials),
		ClientID:     client.ID,
		ClientSecret: "secret",
	})
	if err != nil {
		t.Fatalf("TokenExchange: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/oauth/token/introspect", jsonBody(t, map[string]string{
		"token": tokenPair.AccessToken,
	}))
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(client.ID+":secret")))
	rec := httptest.NewRecorder()

	handler.Introspect(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Active   bool   `json:"active"`
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Active {
		t.Fatal("expected active token")
	}
	if resp.ClientID != client.ID {
		t.Fatalf("client_id = %q, want %q", resp.ClientID, client.ID)
	}
}

func TestRevokeTokenRejectsMissingClientAuthentication(t *testing.T) {
	handler, service, client := newAuthTestHandler(t)

	tokenPair, err := service.TokenExchange(context.Background(), app.TokenExchangeRequest{
		GrantType:    string(authdomain.GrantClientCredentials),
		ClientID:     client.ID,
		ClientSecret: "secret",
	})
	if err != nil {
		t.Fatalf("TokenExchange: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/oauth/token/revoke", jsonBody(t, map[string]string{
		"token": tokenPair.AccessToken,
	}))
	rec := httptest.NewRecorder()

	handler.RevokeToken(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "client_id and client_secret are required") {
		t.Fatalf("expected client authentication error, body = %s", rec.Body.String())
	}
}

func newAuthTestHandler(t *testing.T) (*Handler, *app.AuthService, *authdomain.OAuthClient) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	client := &authdomain.OAuthClient{
		ID:           "cli-test",
		Name:         "test client",
		ClientSecret: mustHashSecret(t, "secret"),
		ClientType:   authdomain.ClientConfidential,
		Scopes:       []string{"identity:admin"},
		GrantTypes:   []authdomain.GrantType{authdomain.GrantClientCredentials},
		OrgID:        "org-123",
		Status:       "active",
	}

	tokenSvc := jwtinfra.NewTokenService(privateKey, "kid-1", "https://issuer.test")
	service := app.NewAuthService(
		&stubOAuthClientRepo{byID: map[string]*authdomain.OAuthClient{client.ID: client}},
		&stubAuthSessionRepo{},
		tokenSvc,
		"https://issuer.test",
		"lazy-rabbit-identity",
	)

	return NewHandler(service, tokenSvc, "https://issuer.test"), service, client
}

func jsonBody(t *testing.T, payload any) *bytes.Reader {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return bytes.NewReader(body)
}

type stubOAuthClientRepo struct {
	byID map[string]*authdomain.OAuthClient
}

func (r *stubOAuthClientRepo) Create(client *authdomain.OAuthClient) error {
	if r.byID == nil {
		r.byID = map[string]*authdomain.OAuthClient{}
	}
	r.byID[client.ID] = client
	return nil
}
func (r *stubOAuthClientRepo) FindByID(id string) (*authdomain.OAuthClient, error) {
	return r.byID[id], nil
}
func (r *stubOAuthClientRepo) FindByOrgID(orgID string) ([]*authdomain.OAuthClient, error) {
	var out []*authdomain.OAuthClient
	for _, client := range r.byID {
		if client.OrgID == orgID {
			out = append(out, client)
		}
	}
	return out, nil
}
func (r *stubOAuthClientRepo) Update(client *authdomain.OAuthClient) error {
	r.byID[client.ID] = client
	return nil
}
func (r *stubOAuthClientRepo) Delete(id string) error {
	delete(r.byID, id)
	return nil
}

type stubAuthSessionRepo struct{}

func (r *stubAuthSessionRepo) Create(session *authdomain.AuthSession) error        { return nil }
func (r *stubAuthSessionRepo) FindByID(id string) (*authdomain.AuthSession, error) { return nil, nil }
func (r *stubAuthSessionRepo) FindByAuthCode(code string) (*authdomain.AuthSession, error) {
	return nil, nil
}
func (r *stubAuthSessionRepo) Update(session *authdomain.AuthSession) error { return nil }
func (r *stubAuthSessionRepo) DeleteExpired() error                         { return nil }

func mustHashSecret(t *testing.T, secret string) string {
	t.Helper()
	hashed, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("hashSecret: %v", err)
	}
	return string(hashed)
}
