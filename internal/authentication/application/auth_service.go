// Package application provides the Authentication application service,
// orchestrating OAuth 2.0 flows including authorization code, client credentials,
// token refresh, revocation, and introspection.
package application

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/walterfan/lazy-rabbit-identity/internal/authentication/domain"
	"golang.org/x/crypto/bcrypt"
)

// ─── Request / Response DTOs ───

// RegisterClientRequest is the input DTO for registering a new OAuth client.
type RegisterClientRequest struct {
	Name         string   `json:"name"`
	ClientType   string   `json:"client_type"`
	RedirectURIs []string `json:"redirect_uris"`
	Scopes       []string `json:"scopes"`
	GrantTypes   []string `json:"grant_types"`
	OrgID        string   `json:"org_id"`
}

// RegisterClientResponse is the output DTO after registering an OAuth client.
type RegisterClientResponse struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"`
	Name         string   `json:"name"`
	ClientType   string   `json:"client_type"`
	RedirectURIs []string `json:"redirect_uris"`
	Scopes       []string `json:"scopes"`
	GrantTypes   []string `json:"grant_types"`
	CreatedAt    string   `json:"created_at"`
}

// AuthorizeRequest is the input DTO for the authorization endpoint.
type AuthorizeRequest struct {
	ClientID      string `json:"client_id"`
	RedirectURI   string `json:"redirect_uri"`
	ResponseType  string `json:"response_type"` // "code"
	Scope         string `json:"scope"`
	State         string `json:"state"`
	CodeChallenge string `json:"code_challenge"`
	CodeMethod    string `json:"code_challenge_method"`
	UserID        string `json:"user_id"` // set by authentication middleware
}

// AuthorizeResponse is the output DTO from the authorization endpoint.
type AuthorizeResponse struct {
	Code        string `json:"code"`
	State       string `json:"state"`
	RedirectURI string `json:"redirect_uri"`
}

// TokenExchangeRequest is the input DTO for the token endpoint.
type TokenExchangeRequest struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	CodeVerifier string `json:"code_verifier"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// ClientAuthenticationRequest contains OAuth client credentials for protected endpoints.
type ClientAuthenticationRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// IntrospectResponse is the output DTO for the token introspection endpoint.
type IntrospectResponse struct {
	Active    bool     `json:"active"`
	Subject   string   `json:"sub,omitempty"`
	ClientID  string   `json:"client_id,omitempty"`
	Scopes    []string `json:"scope,omitempty"`
	OrgID     string   `json:"org_id,omitempty"`
	ExpiresAt int64    `json:"exp,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
	TokenID   string   `json:"jti,omitempty"`
}

// ─── Application Service ───

// AuthService orchestrates OAuth 2.0 authentication flows.
type AuthService struct {
	clientRepo  domain.OAuthClientRepository
	sessionRepo domain.AuthSessionRepository
	tokenSvc    domain.TokenService
	issuer      string
	apiAudience string
}

// NewAuthService creates a new AuthService with the given dependencies.
func NewAuthService(
	clientRepo domain.OAuthClientRepository,
	sessionRepo domain.AuthSessionRepository,
	tokenSvc domain.TokenService,
	issuer string,
	apiAudience string,
) *AuthService {
	return &AuthService{
		clientRepo:  clientRepo,
		sessionRepo: sessionRepo,
		tokenSvc:    tokenSvc,
		issuer:      issuer,
		apiAudience: apiAudience,
	}
}

// RegisterClient registers a new OAuth 2.0 client.
func (s *AuthService) RegisterClient(ctx context.Context, req RegisterClientRequest) (*RegisterClientResponse, error) {
	clientID := "cli-" + uuid.New().String()[:8]

	grantTypes := make([]domain.GrantType, len(req.GrantTypes))
	for i, gt := range req.GrantTypes {
		grantTypes[i] = domain.GrantType(gt)
	}

	client, err := domain.NewOAuthClient(
		clientID,
		req.Name,
		domain.ClientType(req.ClientType),
		req.RedirectURIs,
		req.Scopes,
		grantTypes,
		req.OrgID,
	)
	if err != nil {
		return nil, fmt.Errorf("validate client: %w", err)
	}

	// Generate client secret for confidential clients
	var rawSecret string
	if client.ClientType == domain.ClientConfidential {
		rawSecret, err = generateSecret(32)
		if err != nil {
			return nil, fmt.Errorf("generate client secret: %w", err)
		}
		client.ClientSecret, err = hashSecret(rawSecret)
		if err != nil {
			return nil, fmt.Errorf("hash client secret: %w", err)
		}
	}

	if err := s.clientRepo.Create(client); err != nil {
		return nil, fmt.Errorf("persist client: %w", err)
	}

	log.Printf("[AuthService] Registered OAuth client: id=%s name=%s type=%s org=%s",
		client.ID, client.Name, client.ClientType, client.OrgID)

	return &RegisterClientResponse{
		ClientID:     client.ID,
		ClientSecret: rawSecret,
		Name:         client.Name,
		ClientType:   string(client.ClientType),
		RedirectURIs: client.RedirectURIs,
		Scopes:       client.Scopes,
		GrantTypes:   req.GrantTypes,
		CreatedAt:    client.CreatedAt.Format(time.RFC3339),
	}, nil
}

// Authorize handles the authorization request and returns an authorization code.
func (s *AuthService) Authorize(ctx context.Context, req AuthorizeRequest) (*AuthorizeResponse, error) {
	if req.ResponseType != "code" {
		return nil, fmt.Errorf("unsupported response_type %q: only 'code' is supported", req.ResponseType)
	}

	// Validate client
	client, err := s.clientRepo.FindByID(req.ClientID)
	if err != nil {
		return nil, fmt.Errorf("find client: %w", err)
	}
	if client == nil {
		return nil, fmt.Errorf("client %q not found", req.ClientID)
	}
	if !client.IsActive() {
		return nil, fmt.Errorf("client %q is not active", req.ClientID)
	}
	if !client.HasGrantType(domain.GrantAuthorizationCode) {
		return nil, fmt.Errorf("client %q does not support authorization_code grant", req.ClientID)
	}
	if !client.ValidateRedirectURI(req.RedirectURI) {
		return nil, fmt.Errorf("redirect URI %q is not registered for client %q", req.RedirectURI, req.ClientID)
	}

	// Validate requested scopes
	requestedScopes := parseScopes(req.Scope)
	for _, scope := range requestedScopes {
		if !client.HasScope(scope) {
			return nil, fmt.Errorf("scope %q is not allowed for client %q", scope, req.ClientID)
		}
	}

	// Create auth session
	sessionID := uuid.New().String()
	session, err := domain.NewAuthSession(
		sessionID,
		req.ClientID,
		req.UserID,
		req.RedirectURI,
		requestedScopes,
		req.State,
		req.CodeChallenge,
		req.CodeMethod,
	)
	if err != nil {
		return nil, fmt.Errorf("create auth session: %w", err)
	}

	// Generate and set authorization code
	authCode, err := generateSecret(16)
	if err != nil {
		return nil, fmt.Errorf("generate auth code: %w", err)
	}
	if err := session.Authorize(authCode); err != nil {
		return nil, fmt.Errorf("authorize session: %w", err)
	}

	if err := s.sessionRepo.Create(session); err != nil {
		return nil, fmt.Errorf("persist auth session: %w", err)
	}

	log.Printf("[AuthService] Authorization code issued: session=%s client=%s user=%s",
		session.ID, session.ClientID, session.UserID)

	return &AuthorizeResponse{
		Code:        authCode,
		State:       req.State,
		RedirectURI: req.RedirectURI,
	}, nil
}

// TokenExchange handles the token endpoint for all supported grant types.
func (s *AuthService) TokenExchange(ctx context.Context, req TokenExchangeRequest) (*domain.TokenPair, error) {
	switch domain.GrantType(req.GrantType) {
	case domain.GrantAuthorizationCode:
		return s.exchangeAuthorizationCode(ctx, req)
	case domain.GrantClientCredentials:
		return s.clientCredentialsGrant(ctx, req)
	case domain.GrantRefreshToken:
		return s.refreshToken(ctx, req)
	default:
		return nil, fmt.Errorf("unsupported grant_type %q", req.GrantType)
	}
}

// exchangeAuthorizationCode exchanges an authorization code for a token pair.
func (s *AuthService) exchangeAuthorizationCode(ctx context.Context, req TokenExchangeRequest) (*domain.TokenPair, error) {
	if req.Code == "" {
		return nil, fmt.Errorf("authorization code is required")
	}

	// Find session by auth code
	session, err := s.sessionRepo.FindByAuthCode(req.Code)
	if err != nil {
		return nil, fmt.Errorf("find auth session: %w", err)
	}
	if session == nil {
		return nil, fmt.Errorf("invalid authorization code")
	}

	// Validate client
	if session.ClientID != req.ClientID {
		return nil, fmt.Errorf("client_id mismatch")
	}
	if session.RedirectURI != req.RedirectURI {
		return nil, fmt.Errorf("redirect_uri mismatch")
	}

	// PKCE verification
	if err := session.ValidatePKCE(req.CodeVerifier); err != nil {
		return nil, fmt.Errorf("PKCE verification: %w", err)
	}

	// Consume the session (one-time use)
	if err := session.Consume(); err != nil {
		return nil, fmt.Errorf("consume session: %w", err)
	}
	if err := s.sessionRepo.Update(session); err != nil {
		return nil, fmt.Errorf("update session: %w", err)
	}

	// Look up client for org info
	client, err := s.clientRepo.FindByID(session.ClientID)
	if err != nil {
		return nil, fmt.Errorf("find client: %w", err)
	}

	// Issue tokens
	claims := domain.TokenClaims{
		Subject:  session.UserID,
		Issuer:   s.issuer,
		Audience: s.tokenAudiences(session.ClientID),
		Scopes:   session.Scopes,
		OrgID:    client.OrgID,
		TokenID:  uuid.New().String(),
	}

	tokenPair, err := s.tokenSvc.IssueTokenPair(claims)
	if err != nil {
		return nil, fmt.Errorf("issue tokens: %w", err)
	}

	log.Printf("[AuthService] Token issued via authorization_code: user=%s client=%s",
		session.UserID, session.ClientID)

	return tokenPair, nil
}

// clientCredentialsGrant handles the Client Credentials grant type.
func (s *AuthService) clientCredentialsGrant(ctx context.Context, req TokenExchangeRequest) (*domain.TokenPair, error) {
	if req.ClientID == "" || req.ClientSecret == "" {
		return nil, fmt.Errorf("client_id and client_secret are required for client_credentials grant")
	}

	client, err := s.clientRepo.FindByID(req.ClientID)
	if err != nil {
		return nil, fmt.Errorf("find client: %w", err)
	}
	if client == nil {
		return nil, fmt.Errorf("client %q not found", req.ClientID)
	}
	if !client.IsActive() {
		return nil, fmt.Errorf("client %q is not active", req.ClientID)
	}
	if !client.HasGrantType(domain.GrantClientCredentials) {
		return nil, fmt.Errorf("client %q does not support client_credentials grant", req.ClientID)
	}
	if client.ClientType != domain.ClientConfidential {
		return nil, fmt.Errorf("client_credentials grant requires a confidential client")
	}

	if err := verifySecret(client.ClientSecret, req.ClientSecret); err != nil {
		return nil, fmt.Errorf("invalid client credentials")
	}

	// Validate requested scopes
	requestedScopes := parseScopes(req.Scope)
	for _, scope := range requestedScopes {
		if !client.HasScope(scope) {
			return nil, fmt.Errorf("scope %q is not allowed for client %q", scope, req.ClientID)
		}
	}
	if len(requestedScopes) == 0 {
		requestedScopes = client.Scopes
	}

	claims := domain.TokenClaims{
		Subject:  req.ClientID,
		Issuer:   s.issuer,
		Audience: s.tokenAudiences(req.ClientID),
		Scopes:   requestedScopes,
		OrgID:    client.OrgID,
		TokenID:  uuid.New().String(),
	}

	tokenPair, err := s.tokenSvc.IssueTokenPair(claims)
	if err != nil {
		return nil, fmt.Errorf("issue tokens: %w", err)
	}

	log.Printf("[AuthService] Token issued via client_credentials: client=%s org=%s",
		req.ClientID, client.OrgID)

	return tokenPair, nil
}

// refreshToken handles the Refresh Token grant type.
func (s *AuthService) refreshToken(ctx context.Context, req TokenExchangeRequest) (*domain.TokenPair, error) {
	if req.RefreshToken == "" {
		return nil, fmt.Errorf("refresh_token is required")
	}

	tokenPair, err := s.tokenSvc.RefreshTokenPair(req.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("refresh token: %w", err)
	}

	log.Printf("[AuthService] Token refreshed for client=%s", req.ClientID)
	return tokenPair, nil
}

// RevokeToken revokes a token.
func (s *AuthService) RevokeToken(ctx context.Context, authReq ClientAuthenticationRequest, token string) error {
	if _, err := s.authenticateConfidentialClient(ctx, authReq); err != nil {
		return fmt.Errorf("authenticate client: %w", err)
	}

	// Validate the token to extract the token ID
	claims, err := s.tokenSvc.ValidateAccessToken(token)
	if err != nil {
		// Even if validation fails, revocation should succeed (RFC 7009)
		log.Printf("[AuthService] Token validation failed during revocation: %v", err)
		return nil
	}

	if err := s.tokenSvc.RevokeToken(claims.TokenID); err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}

	log.Printf("[AuthService] Token revoked: jti=%s sub=%s", claims.TokenID, claims.Subject)
	return nil
}

// Introspect returns metadata about a token (RFC 7662).
func (s *AuthService) Introspect(ctx context.Context, authReq ClientAuthenticationRequest, token string) (*IntrospectResponse, error) {
	if _, err := s.authenticateConfidentialClient(ctx, authReq); err != nil {
		return nil, fmt.Errorf("authenticate client: %w", err)
	}

	claims, err := s.tokenSvc.ValidateAccessToken(token)
	if err != nil {
		// Invalid or expired token → active=false
		return &IntrospectResponse{Active: false}, nil
	}

	return &IntrospectResponse{
		Active:    true,
		Subject:   claims.Subject,
		ClientID:  s.primaryClientAudience(claims.Audience),
		Scopes:    claims.Scopes,
		OrgID:     claims.OrgID,
		ExpiresAt: claims.ExpiresAt.Unix(),
		IssuedAt:  claims.IssuedAt.Unix(),
		TokenID:   claims.TokenID,
	}, nil
}

// ─── Helpers ───

// generateSecret generates a cryptographically random hex string of the given byte length.
func generateSecret(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// parseScopes splits a space-delimited scope string into a slice.
func parseScopes(scope string) []string {
	if scope == "" {
		return nil
	}
	return strings.Fields(scope)
}

func hashSecret(secret string) (string, error) {
	hashed, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hashed), nil
}

func verifySecret(hashedSecret, rawSecret string) error {
	return bcrypt.CompareHashAndPassword([]byte(hashedSecret), []byte(rawSecret))
}

func (s *AuthService) authenticateConfidentialClient(ctx context.Context, req ClientAuthenticationRequest) (*domain.OAuthClient, error) {
	_ = ctx
	if req.ClientID == "" || req.ClientSecret == "" {
		return nil, fmt.Errorf("client_id and client_secret are required")
	}

	client, err := s.clientRepo.FindByID(req.ClientID)
	if err != nil {
		return nil, fmt.Errorf("find client: %w", err)
	}
	if client == nil {
		return nil, fmt.Errorf("client %q not found", req.ClientID)
	}
	if !client.IsActive() {
		return nil, fmt.Errorf("client %q is not active", req.ClientID)
	}
	if client.ClientType != domain.ClientConfidential {
		return nil, fmt.Errorf("client authentication requires a confidential client")
	}
	if err := verifySecret(client.ClientSecret, req.ClientSecret); err != nil {
		return nil, fmt.Errorf("invalid client credentials")
	}

	return client, nil
}

func (s *AuthService) tokenAudiences(clientID string) []string {
	audiences := []string{clientID}
	if s.apiAudience != "" && s.apiAudience != clientID {
		audiences = append(audiences, s.apiAudience)
	}
	return audiences
}

func (s *AuthService) primaryClientAudience(audiences []string) string {
	for _, aud := range audiences {
		if aud != "" && aud != s.apiAudience {
			return aud
		}
	}
	if len(audiences) > 0 {
		return audiences[0]
	}
	return ""
}
