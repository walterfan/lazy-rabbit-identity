package http

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	app "github.com/walterfan/lazy-rabbit-identity/internal/audit/application"
	auditdomain "github.com/walterfan/lazy-rabbit-identity/internal/audit/domain"
	"github.com/walterfan/lazy-rabbit-identity/internal/shared/middleware"
)

func TestQueryEventsScopesToClaimOrg(t *testing.T) {
	repo := &stubAuditEventRepo{
		events: []*auditdomain.AuditEvent{
			{ID: "evt-a", Action: "workload.created", OrgID: "org-a", Result: "success", Timestamp: time.Now().UTC()},
			{ID: "evt-b", Action: "workload.created", OrgID: "org-b", Result: "success", Timestamp: time.Now().UTC()},
		},
	}
	handler := NewAuditHandler(app.NewAuditService(repo))

	req := httptest.NewRequest(http.MethodGet, "/v1/audit/events", nil)
	req = withAuditClaims(req, "user-a", "org-a")
	rec := httptest.NewRecorder()

	handler.QueryEvents(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if repo.lastFilter.OrgID != "org-a" {
		t.Fatalf("filter org_id = %q, want %q", repo.lastFilter.OrgID, "org-a")
	}

	var resp struct {
		Events []struct {
			OrgID string `json:"org_id"`
		} `json:"events"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Events) != 1 || resp.Events[0].OrgID != "org-a" {
		t.Fatalf("unexpected events payload: %+v", resp.Events)
	}
}

func TestCreateEventUsesAuthenticatedClaimContext(t *testing.T) {
	repo := &stubAuditEventRepo{}
	handler := NewAuditHandler(app.NewAuditService(repo))

	req := httptest.NewRequest(http.MethodPost, "/v1/audit/events", auditJSONBody(t, map[string]any{
		"action":        "workload.created",
		"resource_id":   "entry-1",
		"resource_type": "workload_entry",
		"result":        "success",
	}))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("User-Agent", "handler-test")
	req = withAuditClaims(req, "user-a", "org-a")
	rec := httptest.NewRecorder()

	handler.CreateEvent(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if len(repo.created) != 1 {
		t.Fatalf("expected 1 created event, got %d", len(repo.created))
	}
	event := repo.created[0]
	if event.ActorID != "user-a" {
		t.Fatalf("actor_id = %q, want %q", event.ActorID, "user-a")
	}
	if event.OrgID != "org-a" {
		t.Fatalf("org_id = %q, want %q", event.OrgID, "org-a")
	}
	if event.ActorType != "user" {
		t.Fatalf("actor_type = %q, want %q", event.ActorType, "user")
	}
}

func TestCreateEventRejectsMismatchedAuthenticatedOrg(t *testing.T) {
	handler := NewAuditHandler(app.NewAuditService(&stubAuditEventRepo{}))

	req := httptest.NewRequest(http.MethodPost, "/v1/audit/events", auditJSONBody(t, map[string]any{
		"action":        "workload.created",
		"resource_id":   "entry-1",
		"resource_type": "workload_entry",
		"actor_id":      "user-a",
		"org_id":        "org-b",
		"result":        "success",
	}))
	req = withAuditClaims(req, "user-a", "org-a")
	rec := httptest.NewRecorder()

	handler.CreateEvent(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "org_id must match the authenticated organization") {
		t.Fatalf("expected org scope error, body = %s", rec.Body.String())
	}
}

func withAuditClaims(req *http.Request, subject, orgID string) *http.Request {
	claims := &middleware.JWTClaims{Subject: subject, OrgID: orgID}
	ctx := context.WithValue(req.Context(), middleware.ClaimsContextKey, claims)
	ctx = context.WithValue(ctx, middleware.UserIDContextKey, subject)
	return req.WithContext(ctx)
}

func auditJSONBody(t *testing.T, payload any) *bytes.Reader {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return bytes.NewReader(body)
}

type stubAuditEventRepo struct {
	events      []*auditdomain.AuditEvent
	created     []*auditdomain.AuditEvent
	lastFilter  auditdomain.AuditFilter
	lastOrgID   string
	lastActorID string
}

func (r *stubAuditEventRepo) Create(event *auditdomain.AuditEvent) error {
	r.created = append(r.created, event)
	r.events = append(r.events, event)
	return nil
}
func (r *stubAuditEventRepo) FindByResource(resourceType, resourceID string, limit int) ([]*auditdomain.AuditEvent, error) {
	return nil, nil
}
func (r *stubAuditEventRepo) FindByActor(actorID string, limit int) ([]*auditdomain.AuditEvent, error) {
	r.lastActorID = actorID
	return nil, nil
}
func (r *stubAuditEventRepo) FindByOrg(orgID string, limit int) ([]*auditdomain.AuditEvent, error) {
	r.lastOrgID = orgID
	return nil, nil
}
func (r *stubAuditEventRepo) FindByFilter(filter auditdomain.AuditFilter) ([]*auditdomain.AuditEvent, error) {
	r.lastFilter = filter
	var out []*auditdomain.AuditEvent
	for _, event := range r.events {
		if filter.OrgID == "" || event.OrgID == filter.OrgID {
			out = append(out, event)
		}
	}
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}
