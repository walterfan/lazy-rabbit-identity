package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// messageStore holds received messages (in-memory for demo)
type messageStore struct {
	mu       sync.Mutex
	messages []Message
}

type Message struct {
	From      string `json:"from"`
	Content   string `json:"content"`
	Timestamp string `json:"timestamp"`
	SenderID  string `json:"sender_spiffe_id"`
	AuthType  string `json:"auth_type"` // "mtls" or "jwt-svid"
}

var store = &messageStore{}

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("=== Service B (mTLS Server + JWT-SVID Verifier) starting ===")

	listenAddr := getEnv("LISTEN_ADDR", ":8443")
	trustDomain := getEnv("TRUST_DOMAIN", "lazy-rabbit-studio.top")

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	// ─── Connect to SPIRE Agent via Workload API ───
	log.Println("Connecting to SPIRE Agent Workload API...")
	x509Source, err := workloadapi.NewX509Source(ctx)
	if err != nil {
		log.Fatalf("Failed to create X509Source: %v", err)
	}
	defer x509Source.Close()

	// Print SVID info
	svid, err := x509Source.GetX509SVID()
	if err != nil {
		log.Fatalf("Failed to get X509-SVID: %v", err)
	}
	log.Printf("✅ Got X509-SVID:")
	log.Printf("   SPIFFE ID : %s", svid.ID)
	log.Printf("   NotAfter  : %s", svid.Certificates[0].NotAfter)

	// ─── Create JWT Bundle Source for JWT-SVID validation ───
	jwtSource, err := workloadapi.NewJWTSource(ctx)
	if err != nil {
		log.Fatalf("Failed to create JWTSource (for JWT validation): %v", err)
	}
	defer jwtSource.Close()
	log.Println("✅ JWT Source created (for JWT-SVID validation)")

	// ─── Build mTLS server ───
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		log.Fatalf("Invalid trust domain: %v", err)
	}

	tlsCfg := tlsconfig.MTLSServerConfig(x509Source, x509Source,
		tlsconfig.AuthorizeMemberOf(td),
	)

	// Create handler with JWT source injected
	handler := &apiHandler{
		jwtSource:   jwtSource,
		trustDomain: td,
	}

	mux := http.NewServeMux()
	// mTLS-only endpoints (client cert provides identity)
	mux.HandleFunc("/api/data", handler.handleData)
	mux.HandleFunc("/api/whoami", handler.handleWhoAmI)
	// JWT-SVID authenticated endpoints
	mux.HandleFunc("/api/secure-data", handler.handleSecureData)
	mux.HandleFunc("/api/send-message", handler.handleSendMessage)
	mux.HandleFunc("/api/messages", handler.handleListMessages)
	// JWT-SVID verification endpoint (for testing)
	mux.HandleFunc("/api/verify-jwt", handler.handleVerifyJWT)
	// Health check
	mux.HandleFunc("/health", handler.handleHealth)

	server := &http.Server{
		Addr:         listenAddr,
		Handler:      mux,
		TLSConfig:    tlsCfg,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
	}

	// ─── Start mTLS server ───
	go func() {
		log.Printf("Service B listening on %s (mTLS + JWT-SVID verification)", listenAddr)
		if err := server.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	// ─── Monitor SVID rotation ───
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				svid, err := x509Source.GetX509SVID()
				if err != nil {
					log.Printf("⚠️  Failed to refresh SVID: %v", err)
					continue
				}
				log.Printf("🔄 SVID status: id=%s expires=%s (in %s)",
					svid.ID,
					svid.Certificates[0].NotAfter,
					time.Until(svid.Certificates[0].NotAfter).Round(time.Second))
			}
		}
	}()

	<-ctx.Done()
	log.Println("Service B shutting down")
	server.Close()
}

// ─── API Handler ───

type apiHandler struct {
	jwtSource   *workloadapi.JWTSource
	trustDomain spiffeid.TrustDomain
}

// ─── mTLS-only endpoints ───

// handleData returns sample data — identity from mTLS client certificate
func (h *apiHandler) handleData(w http.ResponseWriter, r *http.Request) {
	peerSpiffeId := extractPeerSpiffeId(r)
	log.Printf("← [mTLS] Request from %s: %s %s", peerSpiffeId, r.Method, r.URL.Path)

	resp := map[string]interface{}{
		"service":        "service-b",
		"message":        "Hello from Service B! You are authenticated via mTLS (X509-SVID).",
		"your_spiffe_id": peerSpiffeId,
		"auth_type":      "mtls",
		"timestamp":      time.Now().UTC().Format(time.RFC3339),
		"data": map[string]interface{}{
			"items": []string{"item-1", "item-2", "item-3"},
			"count": 3,
		},
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleWhoAmI returns the caller's SPIFFE ID from mTLS
func (h *apiHandler) handleWhoAmI(w http.ResponseWriter, r *http.Request) {
	peerSpiffeId := extractPeerSpiffeId(r)
	log.Printf("← [mTLS] WhoAmI from %s", peerSpiffeId)

	resp := map[string]interface{}{
		"your_spiffe_id": peerSpiffeId,
		"trust_domain":   h.trustDomain.Name(),
		"authenticated":  peerSpiffeId != "(no peer certificate)",
		"auth_type":      "mtls",
		"timestamp":      time.Now().UTC().Format(time.RFC3339),
	}

	writeJSON(w, http.StatusOK, resp)
}

// ─── JWT-SVID authenticated endpoints ───

// handleSecureData validates JWT-SVID from Authorization header and returns data
func (h *apiHandler) handleSecureData(w http.ResponseWriter, r *http.Request) {
	log.Printf("← [JWT] Secure data request: %s %s", r.Method, r.URL.Path)

	// Extract and validate JWT-SVID
	claims, err := h.validateJWTFromRequest(r)
	if err != nil {
		log.Printf("✗ [JWT] Validation failed: %v", err)
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
			"error":   "jwt_validation_failed",
			"message": fmt.Sprintf("JWT-SVID validation failed: %v", err),
		})
		return
	}

	log.Printf("✅ [JWT] Validated! Caller: %s, Audience: %v", claims.ID, claims.Audience)

	resp := map[string]interface{}{
		"service":          "service-b",
		"message":          "Hello! You are authenticated via JWT-SVID.",
		"caller_spiffe_id": claims.ID.String(),
		"audience":         claims.Audience,
		"jwt_expiry":       claims.Expiry.Format(time.RFC3339),
		"auth_type":        "jwt-svid",
		"timestamp":        time.Now().UTC().Format(time.RFC3339),
		"secure_data": map[string]interface{}{
			"secret":  "This data is only accessible with a valid JWT-SVID",
			"items":   []string{"secret-item-1", "secret-item-2"},
			"granted": true,
		},
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleSendMessage receives a message with JWT-SVID authentication
func (h *apiHandler) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	log.Printf("← [JWT] Send message request: %s %s", r.Method, r.URL.Path)

	// Validate JWT-SVID
	claims, err := h.validateJWTFromRequest(r)
	if err != nil {
		log.Printf("✗ [JWT] Validation failed: %v", err)
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
			"error":   "jwt_validation_failed",
			"message": fmt.Sprintf("JWT-SVID validation failed: %v", err),
		})
		return
	}

	// Parse message body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
		return
	}

	var incoming struct {
		From      string `json:"from"`
		Content   string `json:"content"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(body, &incoming); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	// Store the message with verified sender identity
	msg := Message{
		From:      incoming.From,
		Content:   incoming.Content,
		Timestamp: incoming.Timestamp,
		SenderID:  claims.ID.String(),
		AuthType:  "jwt-svid",
	}

	store.mu.Lock()
	store.messages = append(store.messages, msg)
	msgCount := len(store.messages)
	store.mu.Unlock()

	log.Printf("✅ [JWT] Message received from %s (verified: %s): %s",
		incoming.From, claims.ID, truncate(incoming.Content, 80))

	resp := map[string]interface{}{
		"status":             "received",
		"message_id":         msgCount,
		"verified_sender_id": claims.ID.String(),
		"auth_type":          "jwt-svid",
		"timestamp":          time.Now().UTC().Format(time.RFC3339),
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleListMessages returns all received messages
func (h *apiHandler) handleListMessages(w http.ResponseWriter, r *http.Request) {
	// This endpoint also requires JWT-SVID
	claims, err := h.validateJWTFromRequest(r)
	if err != nil {
		log.Printf("✗ [JWT] Validation failed for /api/messages: %v", err)
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
			"error":   "jwt_validation_failed",
			"message": fmt.Sprintf("JWT-SVID validation failed: %v", err),
		})
		return
	}

	log.Printf("← [JWT] List messages from %s", claims.ID)

	store.mu.Lock()
	msgs := make([]Message, len(store.messages))
	copy(msgs, store.messages)
	store.mu.Unlock()

	resp := map[string]interface{}{
		"requester_id": claims.ID.String(),
		"messages":     msgs,
		"count":        len(msgs),
		"timestamp":    time.Now().UTC().Format(time.RFC3339),
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleVerifyJWT is a test endpoint that validates a JWT-SVID and returns detailed info
func (h *apiHandler) handleVerifyJWT(w http.ResponseWriter, r *http.Request) {
	log.Printf("← [JWT] Verify JWT request: %s %s", r.Method, r.URL.Path)

	// Accept JWT from Authorization header or from POST body
	var token string
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(body, &req); err == nil && req.Token != "" {
			token = req.Token
		}
	}
	if token == "" {
		token = extractBearerToken(r)
	}

	if token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error":   "missing_token",
			"message": "Provide JWT-SVID via Authorization: Bearer <token> header or POST body {\"token\": \"...\"}",
		})
		return
	}

	// Validate the JWT-SVID using SPIRE's trust bundle
	// The audience should be this service's SPIFFE ID
	expectedAudience := fmt.Sprintf("spiffe://%s/service/service-b", h.trustDomain.Name())

	claims, err := jwtsvid.ParseAndValidate(token, h.jwtSource, []string{expectedAudience})
	if err != nil {
		log.Printf("✗ [JWT] Verification FAILED: %v", err)
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
			"valid":    false,
			"error":    "validation_failed",
			"message":  fmt.Sprintf("JWT-SVID validation failed: %v", err),
			"audience": expectedAudience,
		})
		return
	}

	log.Printf("✅ [JWT] Verification SUCCESS: subject=%s audience=%v expiry=%s",
		claims.ID, claims.Audience, claims.Expiry)

	resp := map[string]interface{}{
		"valid":             true,
		"subject_spiffe_id": claims.ID.String(),
		"audience":          claims.Audience,
		"expiry":            claims.Expiry.Format(time.RFC3339),
		"expires_in":        time.Until(claims.Expiry).Round(time.Second).String(),
		"claims":            claims.Claims,
		"trust_domain":      h.trustDomain.Name(),
		"timestamp":         time.Now().UTC().Format(time.RFC3339),
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleHealth returns health status
func (h *apiHandler) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "healthy",
		"service": "service-b",
	})
}

// ─── JWT Validation Helpers ───

// validateJWTFromRequest extracts and validates JWT-SVID from the Authorization header
func (h *apiHandler) validateJWTFromRequest(r *http.Request) (*jwtsvid.SVID, error) {
	token := extractBearerToken(r)
	if token == "" {
		return nil, fmt.Errorf("missing Authorization: Bearer <token> header")
	}

	// The expected audience is this service's SPIFFE ID
	expectedAudience := fmt.Sprintf("spiffe://%s/service/service-b", h.trustDomain.Name())

	// ParseAndValidate verifies:
	// 1. Signature against SPIRE trust bundle (JWKS)
	// 2. Token expiry
	// 3. Audience matches
	// 4. SPIFFE ID format
	claims, err := jwtsvid.ParseAndValidate(token, h.jwtSource, []string{expectedAudience})
	if err != nil {
		return nil, fmt.Errorf("JWT-SVID validation error: %w", err)
	}

	return claims, nil
}

// extractBearerToken extracts the token from "Authorization: Bearer <token>"
func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return ""
	}
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

// ─── Utility Functions ───

func extractPeerSpiffeId(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return extractSpiffeIdFromCert(r.TLS.PeerCertificates[0])
	}
	return "(no peer certificate)"
}

func extractSpiffeIdFromCert(cert *x509.Certificate) string {
	for _, uri := range cert.URIs {
		if uri.Scheme == "spiffe" {
			return uri.String()
		}
	}
	return "(no SPIFFE ID in certificate)"
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
