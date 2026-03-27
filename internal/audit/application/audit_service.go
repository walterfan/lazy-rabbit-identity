// Package application provides use-case services for the Audit bounded context.
// AuditService orchestrates audit event logging and querying operations.
package application

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/walterfan/lazy-rabbit-identity/internal/audit/domain"
	apperrors "github.com/walterfan/lazy-rabbit-identity/internal/shared/errors"
)

// ─── DTOs ───

// LogEventRequest is the input DTO for logging an audit event.
type LogEventRequest struct {
	Action           string            `json:"action"`
	ActorID          string            `json:"actor_id"`
	ActorType        string            `json:"actor_type"`
	ResourceID       string            `json:"resource_id"`
	ResourceType     string            `json:"resource_type"`
	OrgID            string            `json:"org_id"`
	Result           string            `json:"result"`
	Details          map[string]string `json:"details"`
	SourceIP         string            `json:"source_ip"`
	UserAgent        string            `json:"user_agent"`
	PrincipalOrgID   string            `json:"-"`
	PrincipalActorID string            `json:"-"`
}

// AuditEventResponse is the output DTO for an audit event.
type AuditEventResponse struct {
	ID           string            `json:"id"`
	Action       string            `json:"action"`
	ActorID      string            `json:"actor_id"`
	ActorType    string            `json:"actor_type"`
	ResourceID   string            `json:"resource_id"`
	ResourceType string            `json:"resource_type"`
	OrgID        string            `json:"org_id"`
	Result       string            `json:"result"`
	Details      map[string]string `json:"details"`
	SourceIP     string            `json:"source_ip"`
	UserAgent    string            `json:"user_agent"`
	Timestamp    time.Time         `json:"timestamp"`
}

// AuditQueryRequest is the input DTO for querying audit events.
type AuditQueryRequest struct {
	ResourceType   string `json:"resource_type"`
	ResourceID     string `json:"resource_id"`
	ActorID        string `json:"actor_id"`
	OrgID          string `json:"org_id"`
	Action         string `json:"action"`
	Result         string `json:"result"`
	Limit          int    `json:"limit"`
	PrincipalOrgID string `json:"-"`
}

// ─── Application Service ───

// AuditService orchestrates audit event logging and querying.
type AuditService struct {
	repo domain.AuditEventRepository
}

// NewAuditService creates a new AuditService.
func NewAuditService(repo domain.AuditEventRepository) *AuditService {
	return &AuditService{repo: repo}
}

// LogEvent records a new audit event.
func (s *AuditService) LogEvent(ctx context.Context, req LogEventRequest) (*AuditEventResponse, error) {
	var err error
	req, err = normalizeLogEventRequest(req)
	if err != nil {
		return nil, err
	}

	event := &domain.AuditEvent{
		ID:           uuid.New().String(),
		Action:       req.Action,
		ActorID:      req.ActorID,
		ActorType:    req.ActorType,
		ResourceID:   req.ResourceID,
		ResourceType: req.ResourceType,
		OrgID:        req.OrgID,
		Result:       req.Result,
		Details:      req.Details,
		SourceIP:     req.SourceIP,
		UserAgent:    req.UserAgent,
		Timestamp:    time.Now().UTC(),
	}

	if err := event.Validate(); err != nil {
		return nil, apperrors.ErrValidation.Wrap(err)
	}

	if err := s.repo.Create(event); err != nil {
		return nil, fmt.Errorf("persist audit event: %w", err)
	}

	log.Printf("[AuditService] Event logged: action=%s actor=%s resource=%s/%s result=%s",
		event.Action, event.ActorID, event.ResourceType, event.ResourceID, event.Result)

	return toAuditEventResponse(event), nil
}

// LogEventAsync records an audit event without blocking the caller.
// Errors are logged but not returned.
func (s *AuditService) LogEventAsync(req LogEventRequest) {
	go func() {
		ctx := context.Background()
		if _, err := s.LogEvent(ctx, req); err != nil {
			log.Printf("[AuditService] async log error: %v", err)
		}
	}()
}

// QueryEvents retrieves audit events matching the given filter criteria.
func (s *AuditService) QueryEvents(ctx context.Context, req AuditQueryRequest) ([]*AuditEventResponse, error) {
	orgID, err := scopeAuditOrgID(req.OrgID, req.PrincipalOrgID)
	if err != nil {
		return nil, err
	}

	filter := domain.AuditFilter{
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		ActorID:      req.ActorID,
		OrgID:        orgID,
		Action:       req.Action,
		Result:       req.Result,
		Limit:        req.Limit,
	}
	filter.Normalize()

	events, err := s.repo.FindByFilter(filter)
	if err != nil {
		return nil, fmt.Errorf("query audit events: %w", err)
	}

	responses := make([]*AuditEventResponse, len(events))
	for i, e := range events {
		responses[i] = toAuditEventResponse(e)
	}
	return responses, nil
}

// FindByResource retrieves audit events for a specific resource.
func (s *AuditService) FindByResource(ctx context.Context, resourceType, resourceID string, limit int) ([]*AuditEventResponse, error) {
	if limit <= 0 {
		limit = 50
	}
	events, err := s.repo.FindByResource(resourceType, resourceID, limit)
	if err != nil {
		return nil, fmt.Errorf("find by resource: %w", err)
	}
	return toAuditEventResponses(events), nil
}

func normalizeLogEventRequest(req LogEventRequest) (LogEventRequest, error) {
	if req.PrincipalActorID != "" && req.ActorID == "" {
		req.ActorID = req.PrincipalActorID
	} else if req.PrincipalActorID != "" && req.ActorID != req.PrincipalActorID {
		return LogEventRequest{}, apperrors.ErrForbidden.WithMessage("actor_id must match the authenticated subject")
	}
	if req.PrincipalOrgID != "" {
		if req.OrgID == "" {
			req.OrgID = req.PrincipalOrgID
		} else if req.OrgID != req.PrincipalOrgID {
			return LogEventRequest{}, apperrors.ErrForbidden.WithMessage("org_id must match the authenticated organization")
		}
	}
	return req, nil
}

func scopeAuditOrgID(requestedOrgID, principalOrgID string) (string, error) {
	if principalOrgID == "" {
		return requestedOrgID, nil
	}
	if requestedOrgID != "" && requestedOrgID != principalOrgID {
		return "", apperrors.ErrForbidden.WithMessage("org_id must match the authenticated organization")
	}
	return principalOrgID, nil
}

// FindByActor retrieves audit events performed by a specific actor.
func (s *AuditService) FindByActor(ctx context.Context, actorID string, limit int) ([]*AuditEventResponse, error) {
	if limit <= 0 {
		limit = 50
	}
	events, err := s.repo.FindByActor(actorID, limit)
	if err != nil {
		return nil, fmt.Errorf("find by actor: %w", err)
	}
	return toAuditEventResponses(events), nil
}

// FindByOrg retrieves audit events within a specific organization.
func (s *AuditService) FindByOrg(ctx context.Context, orgID string, limit int) ([]*AuditEventResponse, error) {
	if limit <= 0 {
		limit = 50
	}
	events, err := s.repo.FindByOrg(orgID, limit)
	if err != nil {
		return nil, fmt.Errorf("find by org: %w", err)
	}
	return toAuditEventResponses(events), nil
}

// ─── Mappers ───

func toAuditEventResponse(e *domain.AuditEvent) *AuditEventResponse {
	details := e.Details
	if details == nil {
		details = make(map[string]string)
	}
	return &AuditEventResponse{
		ID:           e.ID,
		Action:       e.Action,
		ActorID:      e.ActorID,
		ActorType:    e.ActorType,
		ResourceID:   e.ResourceID,
		ResourceType: e.ResourceType,
		OrgID:        e.OrgID,
		Result:       e.Result,
		Details:      details,
		SourceIP:     e.SourceIP,
		UserAgent:    e.UserAgent,
		Timestamp:    e.Timestamp,
	}
}

func toAuditEventResponses(events []*domain.AuditEvent) []*AuditEventResponse {
	responses := make([]*AuditEventResponse, len(events))
	for i, e := range events {
		responses[i] = toAuditEventResponse(e)
	}
	return responses
}
