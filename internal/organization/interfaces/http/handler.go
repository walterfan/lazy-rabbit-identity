// Package http provides HTTP handlers for the organization bounded context.
package http

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"github.com/gorilla/mux"
	"github.com/walterfan/lazy-rabbit-identity/internal/organization/application"
	"github.com/walterfan/lazy-rabbit-identity/internal/organization/domain"
	apperrors "github.com/walterfan/lazy-rabbit-identity/internal/shared/errors"
	"github.com/walterfan/lazy-rabbit-identity/internal/shared/middleware"
)

// Handler provides HTTP endpoints for organization management.
type Handler struct {
	service *application.OrgService
}

// NewHandler creates a new HTTP handler for organizations.
func NewHandler(service *application.OrgService) *Handler {
	return &Handler{service: service}
}

// RegisterRoutes registers all organization routes on the given router.
func (h *Handler) RegisterRoutes(r *mux.Router) {
	api := r.PathPrefix("/v1").Subrouter()

	// Organizations
	api.HandleFunc("/organizations", h.CreateOrganization).Methods("POST")
	api.HandleFunc("/organizations", h.ListOrganizations).Methods("GET")
	api.HandleFunc("/organizations/{id}", h.GetOrganization).Methods("GET")
	api.HandleFunc("/organizations/{id}", h.UpdateOrganization).Methods("PATCH")

	// Members
	api.HandleFunc("/organizations/{orgId}/members", h.ListMembers).Methods("GET")
	api.HandleFunc("/organizations/{orgId}/members/{userId}", h.AddMember).Methods("PUT")
	api.HandleFunc("/organizations/{orgId}/members/{userId}", h.RemoveMember).Methods("DELETE")
	api.HandleFunc("/organizations/{orgId}/members/{userId}/role", h.ChangeMemberRole).Methods("PATCH")
}

// CreateOrganization handles POST /v1/organizations
func (h *Handler) CreateOrganization(w http.ResponseWriter, r *http.Request) {
	var req application.CreateOrganizationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if userID, ok := middleware.GetUserID(r.Context()); ok {
		req.PrincipalActorID = userID
	}
	if req.CreatorID == "" {
		if userID, ok := middleware.GetUserID(r.Context()); ok {
			req.CreatorID = userID
		}
	}

	resp, err := h.service.CreateOrganization(r.Context(), req)
	if err != nil {
		log.Printf("[HTTP] CreateOrganization error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

// GetOrganization handles GET /v1/organizations/{id}
func (h *Handler) GetOrganization(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	principalOrgID := ""
	if claims, ok := middleware.GetClaims(r.Context()); ok {
		principalOrgID = claims.OrgID
	}

	resp, err := h.service.GetOrganization(r.Context(), id, principalOrgID)
	if err != nil {
		log.Printf("[HTTP] GetOrganization error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// UpdateOrganization handles PATCH /v1/organizations/{id}
func (h *Handler) UpdateOrganization(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]

	var req application.UpdateOrganizationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if claims, ok := middleware.GetClaims(r.Context()); ok {
		req.PrincipalOrgID = claims.OrgID
	}

	resp, err := h.service.UpdateOrganization(r.Context(), id, req)
	if err != nil {
		log.Printf("[HTTP] UpdateOrganization error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// ListOrganizations handles GET /v1/organizations
func (h *Handler) ListOrganizations(w http.ResponseWriter, r *http.Request) {
	cursor := r.URL.Query().Get("cursor")
	limitStr := r.URL.Query().Get("limit")
	limit := 20
	if limitStr != "" {
		if v, err := strconv.Atoi(limitStr); err == nil {
			limit = v
		}
	}

	principalOrgID := ""
	if claims, ok := middleware.GetClaims(r.Context()); ok {
		principalOrgID = claims.OrgID
	}

	orgs, nextCursor, err := h.service.ListOrganizations(r.Context(), cursor, limit, principalOrgID)
	if err != nil {
		log.Printf("[HTTP] ListOrganizations error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"organizations": orgs,
		"next_cursor":   nextCursor,
		"has_more":      nextCursor != "",
	})
}

// AddMember handles PUT /v1/organizations/{orgId}/members/{userId}
func (h *Handler) AddMember(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	orgID := vars["orgId"]
	userID := vars["userId"]

	var req application.AddMemberRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if claims, ok := middleware.GetClaims(r.Context()); ok {
		req.PrincipalOrgID = claims.OrgID
	}

	role := domain.MemberRole(req.Role)
	resp, err := h.service.AddMember(r.Context(), orgID, userID, role, req.PrincipalOrgID)
	if err != nil {
		log.Printf("[HTTP] AddMember error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// RemoveMember handles DELETE /v1/organizations/{orgId}/members/{userId}
func (h *Handler) RemoveMember(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	orgID := vars["orgId"]
	userID := vars["userId"]
	principalOrgID := ""
	if claims, ok := middleware.GetClaims(r.Context()); ok {
		principalOrgID = claims.OrgID
	}

	if err := h.service.RemoveMember(r.Context(), orgID, userID, principalOrgID); err != nil {
		log.Printf("[HTTP] RemoveMember error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "removed",
		"message": "member removed successfully",
	})
}

// ListMembers handles GET /v1/organizations/{orgId}/members
func (h *Handler) ListMembers(w http.ResponseWriter, r *http.Request) {
	orgID := mux.Vars(r)["orgId"]
	principalOrgID := ""
	if claims, ok := middleware.GetClaims(r.Context()); ok {
		principalOrgID = claims.OrgID
	}

	members, err := h.service.ListMembers(r.Context(), orgID, principalOrgID)
	if err != nil {
		log.Printf("[HTTP] ListMembers error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"members": members,
		"total":   len(members),
	})
}

// ChangeMemberRole handles PATCH /v1/organizations/{orgId}/members/{userId}/role
func (h *Handler) ChangeMemberRole(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	orgID := vars["orgId"]
	userID := vars["userId"]

	var req application.ChangeMemberRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if claims, ok := middleware.GetClaims(r.Context()); ok {
		req.PrincipalOrgID = claims.OrgID
	}

	newRole := domain.MemberRole(req.Role)
	resp, err := h.service.ChangeMemberRole(r.Context(), orgID, userID, newRole, req.PrincipalOrgID)
	if err != nil {
		log.Printf("[HTTP] ChangeMemberRole error: %v", err)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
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

func writeAppError(w http.ResponseWriter, err error) {
	writeError(w, apperrors.HTTPStatus(err), apperrors.PublicMessage(err))
}
