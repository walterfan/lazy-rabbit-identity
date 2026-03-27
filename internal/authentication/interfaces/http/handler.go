// Package http provides HTTP handlers for the Authentication bounded context,
// implementing OAuth 2.0 endpoints including authorization, token exchange,
// revocation, introspection, OIDC discovery, and JWKS.
package http

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/gorilla/mux"
	"github.com/walterfan/lazy-rabbit-identity/internal/authentication/application"
	jwtinfra "github.com/walterfan/lazy-rabbit-identity/internal/authentication/infrastructure/jwt"
	"github.com/walterfan/lazy-rabbit-identity/internal/shared/middleware"
)

// Handler provides HTTP endpoints for OAuth 2.0 authentication flows.
type Handler struct {
	service  *application.AuthService
	tokenSvc *jwtinfra.TokenService
	issuer   string
}

// NewHandler creates a new authentication HTTP handler.
func NewHandler(service *application.AuthService, tokenSvc *jwtinfra.TokenService, issuer string) *Handler {
	return &Handler{
		service:  service,
		tokenSvc: tokenSvc,
		issuer:   issuer,
	}
}

// RegisterRoutes registers all authentication routes on the given router.
func (h *Handler) RegisterRoutes(r *mux.Router) {
	api := r.PathPrefix("/v1").Subrouter()

	// OAuth 2.0 endpoints
	api.HandleFunc("/oauth/clients", h.RegisterClient).Methods("POST")
	api.HandleFunc("/oauth/authorize", h.Authorize).Methods("POST")
	api.HandleFunc("/oauth/token", h.Token).Methods("POST")
	api.HandleFunc("/oauth/token/revoke", h.RevokeToken).Methods("POST")
	api.HandleFunc("/oauth/token/introspect", h.Introspect).Methods("POST")

	// OIDC Discovery and JWKS
	r.HandleFunc("/.well-known/openid-configuration", h.OpenIDConfiguration).Methods("GET")
	r.HandleFunc("/.well-known/jwks.json", h.JWKS).Methods("GET")

	// Backward-compatible aliases for earlier README/examples.
	api.HandleFunc("/.well-known/openid-configuration", h.OpenIDConfiguration).Methods("GET")
	api.HandleFunc("/.well-known/jwks.json", h.JWKS).Methods("GET")
}

// RegisterClient handles POST /v1/oauth/clients — register a new OAuth client.
func (h *Handler) RegisterClient(w http.ResponseWriter, r *http.Request) {
	var req application.RegisterClientRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	resp, err := h.service.RegisterClient(r.Context(), req)
	if err != nil {
		log.Printf("[AuthHTTP] RegisterClient error: %v", err)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

// Authorize handles POST /v1/oauth/authorize — authorization endpoint.
func (h *Handler) Authorize(w http.ResponseWriter, r *http.Request) {
	var req application.AuthorizeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if req.UserID == "" {
		if userID, ok := middleware.GetUserID(r.Context()); ok {
			req.UserID = userID
		}
	}

	resp, err := h.service.Authorize(r.Context(), req)
	if err != nil {
		log.Printf("[AuthHTTP] Authorize error: %v", err)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// Token handles POST /v1/oauth/token — token endpoint supporting multiple grant types.
func (h *Handler) Token(w http.ResponseWriter, r *http.Request) {
	var req application.TokenExchangeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	tokenPair, err := h.service.TokenExchange(r.Context(), req)
	if err != nil {
		log.Printf("[AuthHTTP] Token error: %v", err)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, tokenPair)
}

// RevokeToken handles POST /v1/oauth/token/revoke — token revocation endpoint.
func (h *Handler) RevokeToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token        string `json:"token"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	clientAuth := extractClientAuth(r, req.ClientID, req.ClientSecret)

	if err := h.service.RevokeToken(r.Context(), clientAuth, req.Token); err != nil {
		log.Printf("[AuthHTTP] RevokeToken error: %v", err)
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// Introspect handles POST /v1/oauth/token/introspect — token introspection endpoint (RFC 7662).
func (h *Handler) Introspect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token        string `json:"token"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	clientAuth := extractClientAuth(r, req.ClientID, req.ClientSecret)

	resp, err := h.service.Introspect(r.Context(), clientAuth, req.Token)
	if err != nil {
		log.Printf("[AuthHTTP] Introspect error: %v", err)
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// OpenIDConfiguration handles GET /v1/.well-known/openid-configuration — OIDC Discovery.
func (h *Handler) OpenIDConfiguration(w http.ResponseWriter, r *http.Request) {
	config := map[string]interface{}{
		"issuer":                   h.issuer,
		"authorization_endpoint":   h.issuer + "/v1/oauth/authorize",
		"token_endpoint":           h.issuer + "/v1/oauth/token",
		"revocation_endpoint":      h.issuer + "/v1/oauth/token/revoke",
		"introspection_endpoint":   h.issuer + "/v1/oauth/token/introspect",
		"jwks_uri":                 h.issuer + "/v1/.well-known/jwks.json",
		"response_types_supported": []string{"code"},
		"grant_types_supported": []string{
			"authorization_code",
			"client_credentials",
			"refresh_token",
		},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"token_endpoint_auth_methods_supported": []string{
			"client_secret_post",
			"client_secret_basic",
		},
		"code_challenge_methods_supported": []string{"S256"},
	}

	writeJSON(w, http.StatusOK, config)
}

// JWKS handles GET /v1/.well-known/jwks.json — JSON Web Key Set endpoint.
func (h *Handler) JWKS(w http.ResponseWriter, r *http.Request) {
	jwksBytes, err := h.tokenSvc.JWKS()
	if err != nil {
		log.Printf("[AuthHTTP] JWKS error: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to generate JWKS")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	w.Write(jwksBytes)
}

// ─── Helpers ───

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func extractClientAuth(r *http.Request, clientID, clientSecret string) application.ClientAuthenticationRequest {
	if clientID != "" || clientSecret != "" {
		return application.ClientAuthenticationRequest{
			ClientID:     clientID,
			ClientSecret: clientSecret,
		}
	}

	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Basic ") {
		return application.ClientAuthenticationRequest{}
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authHeader, "Basic "))
	if err != nil {
		return application.ClientAuthenticationRequest{}
	}

	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return application.ClientAuthenticationRequest{}
	}

	return application.ClientAuthenticationRequest{
		ClientID:     parts[0],
		ClientSecret: parts[1],
	}
}
