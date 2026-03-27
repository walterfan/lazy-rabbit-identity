// Package http provides HTTP handlers for the Audit bounded context.
// Exposes a REST API for querying audit events with flexible filtering.
package http

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"
	"github.com/walterfan/lazy-rabbit-identity/internal/audit/application"
	apperrors "github.com/walterfan/lazy-rabbit-identity/internal/shared/errors"
	"github.com/walterfan/lazy-rabbit-identity/internal/shared/middleware"
)

// AuditHandler provides HTTP endpoints for audit event operations.
type AuditHandler struct {
	service *application.AuditService
}

// NewAuditHandler creates a new AuditHandler.
func NewAuditHandler(service *application.AuditService) *AuditHandler {
	return &AuditHandler{service: service}
}

// RegisterRoutes registers all audit-related routes on the given router.
func (h *AuditHandler) RegisterRoutes(r *mux.Router) {
	api := r.PathPrefix("/v1/audit").Subrouter()

	api.HandleFunc("/events", h.QueryEvents).Methods("GET")
	api.HandleFunc("/events", h.CreateEvent).Methods("POST")
}

// QueryEvents handles GET /v1/audit/events
// Supports query parameters: resource_type, resource_id, actor_id, org_id, action, result, limit
func (h *AuditHandler) QueryEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	limit := 50
	if l := q.Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	req := application.AuditQueryRequest{
		ResourceType: q.Get("resource_type"),
		ResourceID:   q.Get("resource_id"),
		ActorID:      q.Get("actor_id"),
		OrgID:        q.Get("org_id"),
		Action:       q.Get("action"),
		Result:       q.Get("result"),
		Limit:        limit,
	}
	if claims, ok := middleware.GetClaims(r.Context()); ok && claims.OrgID != "" {
		req.PrincipalOrgID = claims.OrgID
	}

	events, err := h.service.QueryEvents(r.Context(), req)
	if err != nil {
		log.Printf("[AuditHandler] QueryEvents error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"events": events,
		"total":  len(events),
	})
}

// CreateEvent handles POST /v1/audit/events
// Allows external systems to submit audit events via the API.
func (h *AuditHandler) CreateEvent(w http.ResponseWriter, r *http.Request) {
	var req application.LogEventRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	// Extract source IP and user agent from the request if not provided
	if req.SourceIP == "" {
		req.SourceIP = r.RemoteAddr
	}
	if req.UserAgent == "" {
		req.UserAgent = r.UserAgent()
	}
	if claims, ok := middleware.GetClaims(r.Context()); ok {
		req.PrincipalActorID = claims.Subject
		if req.ActorType == "" {
			req.ActorType = "user"
		}
		if claims.OrgID != "" {
			req.PrincipalOrgID = claims.OrgID
		}
	}

	resp, err := h.service.LogEvent(r.Context(), req)
	if err != nil {
		log.Printf("[AuditHandler] CreateEvent error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

// ─── Helpers ───

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]interface{}{
		"data": nil,
		"error": map[string]string{
			"code":    http.StatusText(status),
			"message": message,
		},
	})
}

func writeAppError(w http.ResponseWriter, err error) {
	writeError(w, apperrors.HTTPStatus(err), apperrors.PublicMessage(err))
}
