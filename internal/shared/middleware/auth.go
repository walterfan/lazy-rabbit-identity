// Package middleware provides HTTP middleware for authentication, authorization, logging, and more.
package middleware

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

// contextKey is an unexported type for context keys in this package.
type contextKey string

const (
	// ClaimsContextKey is the context key for JWT claims.
	ClaimsContextKey contextKey = "jwt_claims"
	// UserIDContextKey is the context key for the authenticated user ID.
	UserIDContextKey contextKey = "user_id"
	// RequestIDContextKey is the context key for the request ID.
	RequestIDContextKey contextKey = "request_id"
)

// JWTClaims represents the decoded JWT claims.
type JWTClaims struct {
	Subject   string   `json:"sub"`
	Email     string   `json:"email"`
	Name      string   `json:"name"`
	Issuer    string   `json:"iss"`
	Audience  []string `json:"aud"`
	ExpiresAt int64    `json:"exp"`
	IssuedAt  int64    `json:"iat"`
	Roles     []string `json:"roles"`
	OrgID     string   `json:"org_id"`
}

// JWTConfig holds configuration for JWT validation.
type JWTConfig struct {
	// PublicKey is the RSA public key used to verify JWT signatures.
	PublicKey *rsa.PublicKey
	// JWKSURL is the URL to fetch JSON Web Key Sets (alternative to PublicKey).
	JWKSURL string
	// HTTPClient is used to fetch JWKS when JWKSURL is configured.
	HTTPClient *http.Client
	// JWKSCache caches keys fetched from the JWKS endpoint.
	JWKSCache *JWKSCache
	// Issuer is the expected token issuer.
	Issuer string
	// Audience is the expected token audience.
	Audience string
	// SkipPaths are paths that do not require authentication.
	SkipPaths []string
}

// JWTAuth creates a JWT authentication middleware.
// It extracts the JWT from the Authorization header, validates the signature,
// and injects the claims into the request context.
func JWTAuth(config JWTConfig) func(http.Handler) http.Handler {
	skipSet := make(map[string]bool, len(config.SkipPaths))
	for _, p := range config.SkipPaths {
		skipSet[p] = true
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip authentication for configured paths
			if skipSet[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}

			// Extract token from Authorization header
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				writeAuthError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing Authorization header")
				return
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				writeAuthError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid Authorization header format")
				return
			}
			tokenString := parts[1]

			// Decode and validate JWT.
			claims, err := decodeAndValidateJWT(tokenString, config)
			if err != nil {
				writeAuthError(w, http.StatusUnauthorized, "UNAUTHORIZED", err.Error())
				return
			}

			// Inject claims into context
			ctx := context.WithValue(r.Context(), ClaimsContextKey, claims)
			ctx = context.WithValue(ctx, UserIDContextKey, claims.Subject)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// GetClaims extracts JWT claims from the request context.
func GetClaims(ctx context.Context) (*JWTClaims, bool) {
	claims, ok := ctx.Value(ClaimsContextKey).(*JWTClaims)
	return claims, ok
}

// GetUserID extracts the authenticated user ID from the request context.
func GetUserID(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(UserIDContextKey).(string)
	return id, ok
}

type tokenClaims struct {
	jwtlib.RegisteredClaims
	Email string   `json:"email"`
	Name  string   `json:"name"`
	Roles []string `json:"roles"`
	OrgID string   `json:"org_id"`
}

// decodeAndValidateJWT decodes a JWT token and validates its signature and claims.
func decodeAndValidateJWT(tokenString string, config JWTConfig) (*JWTClaims, error) {
	parserOptions := []jwtlib.ParserOption{
		jwtlib.WithValidMethods([]string{jwtlib.SigningMethodRS256.Alg()}),
	}
	if config.Issuer != "" {
		parserOptions = append(parserOptions, jwtlib.WithIssuer(config.Issuer))
	}
	if config.Audience != "" {
		parserOptions = append(parserOptions, jwtlib.WithAudience(config.Audience))
	}

	claims := &tokenClaims{}
	token, err := jwtlib.ParseWithClaims(tokenString, claims, func(token *jwtlib.Token) (interface{}, error) {
		return resolveVerificationKey(token, config)
	}, parserOptions...)
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}
	if !token.Valid {
		return nil, fmt.Errorf("invalid token")
	}

	var expiresAt int64
	if claims.ExpiresAt != nil {
		expiresAt = claims.ExpiresAt.Unix()
	}
	var issuedAt int64
	if claims.IssuedAt != nil {
		issuedAt = claims.IssuedAt.Unix()
	}

	return &JWTClaims{
		Subject:   claims.Subject,
		Email:     claims.Email,
		Name:      claims.Name,
		Issuer:    claims.Issuer,
		Audience:  []string(claims.Audience),
		ExpiresAt: expiresAt,
		IssuedAt:  issuedAt,
		Roles:     claims.Roles,
		OrgID:     claims.OrgID,
	}, nil
}

func resolveVerificationKey(token *jwtlib.Token, config JWTConfig) (*rsa.PublicKey, error) {
	if config.PublicKey != nil {
		return config.PublicKey, nil
	}
	if config.JWKSURL == "" {
		return nil, fmt.Errorf("no JWT verification key configured")
	}

	kid, _ := token.Header["kid"].(string)
	if kid == "" {
		return nil, fmt.Errorf("token header missing kid")
	}

	cache := config.JWKSCache
	if cache == nil {
		cache = NewJWKSCache(5 * time.Minute)
	}
	if !cache.IsExpired() {
		if key, ok := cache.GetKey(kid); ok {
			return key, nil
		}
	}

	keys, err := fetchJWKS(config)
	if err != nil {
		return nil, err
	}
	cache.SetKeys(keys)

	key, ok := cache.GetKey(kid)
	if !ok {
		return nil, fmt.Errorf("kid %q not found in JWKS", kid)
	}
	return key, nil
}

func fetchJWKS(config JWTConfig) (map[string]*rsa.PublicKey, error) {
	client := config.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	resp, err := client.Get(config.JWKSURL)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch JWKS: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read JWKS response: %w", err)
	}

	var jwks JWKS
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("decode JWKS: %w", err)
	}

	keys := make(map[string]*rsa.PublicKey, len(jwks.Keys))
	for _, jwk := range jwks.Keys {
		if jwk.Kid == "" {
			continue
		}
		key, err := jwk.ToRSAPublicKey()
		if err != nil {
			return nil, fmt.Errorf("convert JWK %q: %w", jwk.Kid, err)
		}
		keys[jwk.Kid] = key
	}
	return keys, nil
}

// writeAuthError writes a JSON error response for authentication failures.
func writeAuthError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"data": nil,
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

// ─── JWKS Support ───

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWK represents a single JSON Web Key.
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// ToRSAPublicKey converts a JWK to an RSA public key.
func (k *JWK) ToRSAPublicKey() (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("decode modulus: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("decode exponent: %w", err)
	}

	n := new(big.Int).SetBytes(nBytes)
	e := int(new(big.Int).SetBytes(eBytes).Int64())

	return &rsa.PublicKey{N: n, E: e}, nil
}

// ParseRSAPublicKeyFromPEM parses an RSA public key from PEM-encoded data.
func ParseRSAPublicKeyFromPEM(pemData []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}

	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA public key")
	}
	return rsaPub, nil
}

// JWKSCache caches JWKS keys with a TTL.
type JWKSCache struct {
	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
	ttl       time.Duration
}

// NewJWKSCache creates a new JWKS cache with the given TTL.
func NewJWKSCache(ttl time.Duration) *JWKSCache {
	return &JWKSCache{
		keys: make(map[string]*rsa.PublicKey),
		ttl:  ttl,
	}
}

// IsExpired returns true if the cache has expired.
func (c *JWKSCache) IsExpired() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return time.Since(c.fetchedAt) > c.ttl
}

// GetKey returns the RSA public key for the given key ID.
func (c *JWKSCache) GetKey(kid string) (*rsa.PublicKey, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	key, ok := c.keys[kid]
	return key, ok
}

// SetKeys updates the cached keys.
func (c *JWKSCache) SetKeys(keys map[string]*rsa.PublicKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys = keys
	c.fetchedAt = time.Now()
}
