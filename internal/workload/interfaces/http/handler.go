package http

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/gorilla/mux"
	apperrors "github.com/walterfan/lazy-rabbit-identity/internal/shared/errors"
	"github.com/walterfan/lazy-rabbit-identity/internal/shared/middleware"
	"github.com/walterfan/lazy-rabbit-identity/internal/workload/application"
)

// Handler provides HTTP endpoints for workload identity management
type Handler struct {
	service *application.WorkloadService
}

// NewHandler creates a new HTTP handler
func NewHandler(service *application.WorkloadService) *Handler {
	return &Handler{service: service}
}

// RegisterRoutes registers all workload identity routes
func (h *Handler) RegisterRoutes(r *mux.Router) {
	api := r.PathPrefix("/v1").Subrouter()

	// Workload entries
	api.HandleFunc("/workload-entries", h.CreateEntry).Methods("POST")
	api.HandleFunc("/workload-entries", h.ListEntries).Methods("GET")
	api.HandleFunc("/workload-entries/{id}", h.GetEntry).Methods("GET")
	api.HandleFunc("/workload-entries/{id}", h.RevokeEntry).Methods("DELETE")

	// Trust domains
	api.HandleFunc("/trust-domains", h.CreateTrustDomain).Methods("POST")
	api.HandleFunc("/trust-domains", h.ListTrustDomains).Methods("GET")

	// Health
	r.HandleFunc("/health", h.Health).Methods("GET")
}

// Health returns service health status
func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "healthy",
		"service": "lazy-rabbit-identity-workload",
	})
}

// CreateEntry handles POST /v1/workload-entries
func (h *Handler) CreateEntry(w http.ResponseWriter, r *http.Request) {
	var req application.CreateWorkloadEntryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if orgID, ok := requestOrgScope(r); ok {
		req.PrincipalOrgID = orgID
	}

	resp, err := h.service.CreateEntry(r.Context(), req)
	if err != nil {
		log.Printf("[HTTP] CreateEntry error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

// ListEntries handles GET /v1/workload-entries
func (h *Handler) ListEntries(w http.ResponseWriter, r *http.Request) {
	orgId := r.URL.Query().Get("org_id")
	principalOrgID := ""
	if scopedOrgID, ok := requestOrgScope(r); ok {
		principalOrgID = scopedOrgID
	}

	entries, err := h.service.ListEntries(r.Context(), orgId, principalOrgID)
	if err != nil {
		log.Printf("[HTTP] ListEntries error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"entries": entries,
		"total":   len(entries),
	})
}

// GetEntry handles GET /v1/workload-entries/{id}
func (h *Handler) GetEntry(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]

	entry, err := h.service.GetEntry(r.Context(), id)
	if err != nil {
		log.Printf("[HTTP] GetEntry error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, entry)
}

// RevokeEntry handles DELETE /v1/workload-entries/{id}
func (h *Handler) RevokeEntry(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]

	if err := h.service.RevokeEntry(r.Context(), id); err != nil {
		log.Printf("[HTTP] RevokeEntry error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "revoked",
		"message": "workload entry revoked successfully",
	})
}

// CreateTrustDomain handles POST /v1/trust-domains
func (h *Handler) CreateTrustDomain(w http.ResponseWriter, r *http.Request) {
	var req application.CreateTrustDomainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	resp, err := h.service.CreateTrustDomain(r.Context(), req)
	if err != nil {
		log.Printf("[HTTP] CreateTrustDomain error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

// ListTrustDomains handles GET /v1/trust-domains
func (h *Handler) ListTrustDomains(w http.ResponseWriter, r *http.Request) {
	domains, err := h.service.ListTrustDomains(r.Context())
	if err != nil {
		log.Printf("[HTTP] ListTrustDomains error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"trust_domains": domains,
		"total":         len(domains),
	})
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

func requestOrgScope(r *http.Request) (string, bool) {
	claims, ok := middleware.GetClaims(r.Context())
	if !ok || claims.OrgID == "" {
		return "", false
	}
	return claims.OrgID, true
}

func writeAppError(w http.ResponseWriter, err error) {
	writeError(w, apperrors.HTTPStatus(err), apperrors.PublicMessage(err))
}
