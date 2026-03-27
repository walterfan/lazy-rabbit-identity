// Package jwt implements the domain.TokenService interface using RS256-signed JWTs.
// It supports access token issuance, validation, refresh, revocation, and JWKS endpoint data.
package jwt

import (
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/walterfan/lazy-rabbit-identity/internal/authentication/domain"
)

// Default token lifetimes.
const (
	AccessTokenTTL  = 15 * time.Minute
	RefreshTokenTTL = 7 * 24 * time.Hour
)

// TokenService implements domain.TokenService using RS256 JWTs.
type TokenService struct {
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	keyID      string
	issuer     string

	// revokedTokens stores revoked token IDs (in production, use Redis or DB).
	mu            sync.RWMutex
	revokedTokens map[string]time.Time

	// refreshStore maps refresh token JTI → original claims (in production, use DB).
	refreshMu    sync.RWMutex
	refreshStore map[string]*domain.TokenClaims
}

// NewTokenService creates a new JWT TokenService with the given RSA key pair.
func NewTokenService(privateKey *rsa.PrivateKey, keyID, issuer string) *TokenService {
	return &TokenService{
		privateKey:    privateKey,
		publicKey:     &privateKey.PublicKey,
		keyID:         keyID,
		issuer:        issuer,
		revokedTokens: make(map[string]time.Time),
		refreshStore:  make(map[string]*domain.TokenClaims),
	}
}

// customClaims extends jwt.RegisteredClaims with application-specific fields.
type customClaims struct {
	jwtlib.RegisteredClaims
	Scopes string `json:"scope,omitempty"`
	OrgID  string `json:"org_id,omitempty"`
}

// IssueTokenPair creates a new access/refresh token pair from the given claims.
func (s *TokenService) IssueTokenPair(claims domain.TokenClaims) (*domain.TokenPair, error) {
	now := time.Now().UTC()

	// Build access token
	accessJTI := claims.TokenID
	if accessJTI == "" {
		accessJTI = uuid.New().String()
	}

	accessClaims := customClaims{
		RegisteredClaims: jwtlib.RegisteredClaims{
			Subject:   claims.Subject,
			Issuer:    s.issuer,
			Audience:  jwtlib.ClaimStrings(claims.Audience),
			ExpiresAt: jwtlib.NewNumericDate(now.Add(AccessTokenTTL)),
			IssuedAt:  jwtlib.NewNumericDate(now),
			NotBefore: jwtlib.NewNumericDate(now),
			ID:        accessJTI,
		},
		Scopes: strings.Join(claims.Scopes, " "),
		OrgID:  claims.OrgID,
	}

	accessToken := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, accessClaims)
	accessToken.Header["kid"] = s.keyID

	accessStr, err := accessToken.SignedString(s.privateKey)
	if err != nil {
		return nil, fmt.Errorf("sign access token: %w", err)
	}

	// Build refresh token
	refreshJTI := uuid.New().String()
	refreshClaims := jwtlib.RegisteredClaims{
		Subject:   claims.Subject,
		Issuer:    s.issuer,
		Audience:  jwtlib.ClaimStrings(claims.Audience),
		ExpiresAt: jwtlib.NewNumericDate(now.Add(RefreshTokenTTL)),
		IssuedAt:  jwtlib.NewNumericDate(now),
		ID:        refreshJTI,
	}

	refreshToken := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, refreshClaims)
	refreshToken.Header["kid"] = s.keyID

	refreshStr, err := refreshToken.SignedString(s.privateKey)
	if err != nil {
		return nil, fmt.Errorf("sign refresh token: %w", err)
	}

	// Store refresh token mapping
	s.refreshMu.Lock()
	s.refreshStore[refreshJTI] = &domain.TokenClaims{
		Subject:  claims.Subject,
		Issuer:   s.issuer,
		Audience: claims.Audience,
		Scopes:   claims.Scopes,
		OrgID:    claims.OrgID,
		TokenID:  refreshJTI,
	}
	s.refreshMu.Unlock()

	scopeStr := strings.Join(claims.Scopes, " ")

	return &domain.TokenPair{
		AccessToken:  accessStr,
		RefreshToken: refreshStr,
		TokenType:    "Bearer",
		ExpiresIn:    int(AccessTokenTTL.Seconds()),
		Scope:        scopeStr,
	}, nil
}

// ValidateAccessToken parses and validates an access token string.
func (s *TokenService) ValidateAccessToken(tokenStr string) (*domain.TokenClaims, error) {
	token, err := jwtlib.ParseWithClaims(tokenStr, &customClaims{}, func(token *jwtlib.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwtlib.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return s.publicKey, nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}

	claims, ok := token.Claims.(*customClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Check revocation
	s.mu.RLock()
	_, revoked := s.revokedTokens[claims.ID]
	s.mu.RUnlock()
	if revoked {
		return nil, fmt.Errorf("token has been revoked")
	}

	var scopes []string
	if claims.Scopes != "" {
		scopes = strings.Split(claims.Scopes, " ")
	}

	var audience []string
	if claims.Audience != nil {
		audience = []string(claims.Audience)
	}

	expiresAt := time.Time{}
	if claims.ExpiresAt != nil {
		expiresAt = claims.ExpiresAt.Time
	}
	issuedAt := time.Time{}
	if claims.IssuedAt != nil {
		issuedAt = claims.IssuedAt.Time
	}

	return &domain.TokenClaims{
		Subject:   claims.Subject,
		Issuer:    claims.Issuer,
		Audience:  audience,
		Scopes:    scopes,
		OrgID:     claims.OrgID,
		ExpiresAt: expiresAt,
		IssuedAt:  issuedAt,
		TokenID:   claims.ID,
	}, nil
}

// RefreshTokenPair exchanges a valid refresh token for a new token pair.
func (s *TokenService) RefreshTokenPair(refreshToken string) (*domain.TokenPair, error) {
	// Parse the refresh token
	token, err := jwtlib.Parse(refreshToken, func(token *jwtlib.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwtlib.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return s.publicKey, nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse refresh token: %w", err)
	}

	claims, ok := token.Claims.(jwtlib.MapClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid refresh token")
	}

	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, fmt.Errorf("refresh token missing jti")
	}

	// Check revocation
	s.mu.RLock()
	_, revoked := s.revokedTokens[jti]
	s.mu.RUnlock()
	if revoked {
		return nil, fmt.Errorf("refresh token has been revoked")
	}

	// Look up original claims
	s.refreshMu.RLock()
	originalClaims, exists := s.refreshStore[jti]
	s.refreshMu.RUnlock()
	if !exists {
		return nil, fmt.Errorf("refresh token not recognized")
	}

	// Revoke old refresh token
	s.mu.Lock()
	s.revokedTokens[jti] = time.Now().UTC()
	s.mu.Unlock()

	// Remove from refresh store
	s.refreshMu.Lock()
	delete(s.refreshStore, jti)
	s.refreshMu.Unlock()

	// Issue new token pair
	newClaims := domain.TokenClaims{
		Subject:  originalClaims.Subject,
		Issuer:   originalClaims.Issuer,
		Audience: originalClaims.Audience,
		Scopes:   originalClaims.Scopes,
		OrgID:    originalClaims.OrgID,
		TokenID:  uuid.New().String(),
	}

	return s.IssueTokenPair(newClaims)
}

// RevokeToken revokes a token by its token ID.
func (s *TokenService) RevokeToken(tokenID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokedTokens[tokenID] = time.Now().UTC()
	return nil
}

// PublicKey returns the RSA public key for JWKS endpoint.
func (s *TokenService) PublicKey() *rsa.PublicKey {
	return s.publicKey
}

// KeyID returns the key ID used in JWT headers.
func (s *TokenService) KeyID() string {
	return s.keyID
}

// JWKSResponse represents the JSON Web Key Set response.
type JWKSResponse struct {
	Keys []JWK `json:"keys"`
}

// JWK represents a single JSON Web Key.
type JWK struct {
	KTY string `json:"kty"`
	Use string `json:"use"`
	KID string `json:"kid"`
	ALG string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKS returns the JSON Web Key Set as bytes for the JWKS endpoint.
func (s *TokenService) JWKS() ([]byte, error) {
	// Encode the public key components
	n := s.publicKey.N
	e := s.publicKey.E

	// Base64url encode N and E
	nBytes := n.Bytes()
	eBytes := bigEndianUint64(uint64(e))

	jwks := JWKSResponse{
		Keys: []JWK{
			{
				KTY: "RSA",
				Use: "sig",
				KID: s.keyID,
				ALG: "RS256",
				N:   base64URLEncode(nBytes),
				E:   base64URLEncode(eBytes),
			},
		},
	}

	return json.Marshal(jwks)
}

// base64URLEncode encodes bytes to base64url without padding.
func base64URLEncode(data []byte) string {
	// Remove leading zeros
	for len(data) > 1 && data[0] == 0 {
		data = data[1:]
	}
	encoded := make([]byte, base64URLEncodedLen(len(data)))
	base64URLEncodeBytes(encoded, data)
	return string(encoded)
}

// bigEndianUint64 converts a uint64 to big-endian bytes, trimming leading zeros.
func bigEndianUint64(v uint64) []byte {
	b := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		b[i] = byte(v & 0xff)
		v >>= 8
	}
	// Trim leading zeros
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

// base64URLEncodedLen returns the base64url encoded length.
func base64URLEncodedLen(n int) int {
	return (n*8 + 5) / 6
}

// base64URLEncodeBytes performs base64url encoding.
func base64URLEncodeBytes(dst, src []byte) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	di, si := 0, 0
	n := (len(src) / 3) * 3
	for si < n {
		val := uint(src[si+0])<<16 | uint(src[si+1])<<8 | uint(src[si+2])
		dst[di+0] = alphabet[val>>18&0x3F]
		dst[di+1] = alphabet[val>>12&0x3F]
		dst[di+2] = alphabet[val>>6&0x3F]
		dst[di+3] = alphabet[val&0x3F]
		si += 3
		di += 4
	}
	remain := len(src) - si
	if remain == 0 {
		return
	}
	val := uint(src[si+0]) << 16
	if remain == 2 {
		val |= uint(src[si+1]) << 8
	}
	dst[di+0] = alphabet[val>>18&0x3F]
	dst[di+1] = alphabet[val>>12&0x3F]
	if remain == 2 {
		dst[di+2] = alphabet[val>>6&0x3F]
	}
}
