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

	"github.com/walterfan/lazy-rabbit-identity/internal/shared/middleware"
	app "github.com/walterfan/lazy-rabbit-identity/internal/workload/application"
	workloaddomain "github.com/walterfan/lazy-rabbit-identity/internal/workload/domain"
)

func TestListEntriesScopesResultsToClaimOrg(t *testing.T) {
	entryRepo := &stubWorkloadEntryRepo{
		entries: []*workloaddomain.WorkloadEntry{
			mustWorkloadEntry(t, "entry-a", "org-a"),
			mustWorkloadEntry(t, "entry-b", "org-b"),
		},
	}
	handler := NewHandler(app.NewWorkloadService(entryRepo, &stubTrustDomainRepo{}, nil, nil))

	req := httptest.NewRequest(http.MethodGet, "/v1/workload-entries", nil)
	req = withWorkloadClaims(req, "user-a", "org-a")
	rec := httptest.NewRecorder()

	handler.ListEntries(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Entries []struct {
			ID    string `json:"id"`
			OrgID string `json:"org_id"`
		} `json:"entries"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(resp.Entries))
	}
	if resp.Entries[0].OrgID != "org-a" {
		t.Fatalf("org_id = %q, want %q", resp.Entries[0].OrgID, "org-a")
	}
}

func TestCreateEntryRejectsMismatchedClaimOrg(t *testing.T) {
	handler := NewHandler(app.NewWorkloadService(
		&stubWorkloadEntryRepo{},
		&stubTrustDomainRepo{
			byName: map[workloaddomain.TrustDomain]*workloaddomain.TrustDomainEntry{
				"lazy-rabbit-studio.top": {ID: "td-1", Name: "lazy-rabbit-studio.top"},
			},
		},
		nil,
		nil,
	))

	req := httptest.NewRequest(http.MethodPost, "/v1/workload-entries", workloadJSONBody(t, map[string]any{
		"spiffe_id":    "spiffe://lazy-rabbit-studio.top/service-a",
		"parent_id":    "spiffe://lazy-rabbit-studio.top/agent",
		"selectors":    []map[string]string{{"type": "docker", "value": "label:app:service-a"}},
		"trust_domain": "lazy-rabbit-studio.top",
		"org_id":       "org-b",
	}))
	req = withWorkloadClaims(req, "user-a", "org-a")
	rec := httptest.NewRecorder()

	handler.CreateEntry(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "org_id must match the authenticated organization") {
		t.Fatalf("expected org scope error, body = %s", rec.Body.String())
	}
}

func withWorkloadClaims(req *http.Request, subject, orgID string) *http.Request {
	claims := &middleware.JWTClaims{Subject: subject, OrgID: orgID}
	ctx := context.WithValue(req.Context(), middleware.ClaimsContextKey, claims)
	ctx = context.WithValue(ctx, middleware.UserIDContextKey, subject)
	return req.WithContext(ctx)
}

func workloadJSONBody(t *testing.T, payload any) *bytes.Reader {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return bytes.NewReader(body)
}

func mustWorkloadEntry(t *testing.T, id, orgID string) *workloaddomain.WorkloadEntry {
	t.Helper()
	entry, err := workloaddomain.NewWorkloadEntry(
		id,
		workloaddomain.SpiffeId("spiffe://lazy-rabbit-studio.top/"+id),
		workloaddomain.SpiffeId("spiffe://lazy-rabbit-studio.top/agent"),
		[]workloaddomain.Selector{{Type: "docker", Value: "label:app:" + id}},
		workloaddomain.TrustDomain("lazy-rabbit-studio.top"),
		time.Hour,
		nil,
		orgID,
	)
	if err != nil {
		t.Fatalf("NewWorkloadEntry: %v", err)
	}
	return entry
}

type stubWorkloadEntryRepo struct {
	entries []*workloaddomain.WorkloadEntry
}

func (r *stubWorkloadEntryRepo) Create(entry *workloaddomain.WorkloadEntry) error {
	r.entries = append(r.entries, entry)
	return nil
}
func (r *stubWorkloadEntryRepo) FindByID(id string) (*workloaddomain.WorkloadEntry, error) {
	for _, entry := range r.entries {
		if entry.ID == id {
			return entry, nil
		}
	}
	return nil, nil
}
func (r *stubWorkloadEntryRepo) FindBySpiffeId(spiffeID workloaddomain.SpiffeId) (*workloaddomain.WorkloadEntry, error) {
	for _, entry := range r.entries {
		if entry.SpiffeId == spiffeID {
			return entry, nil
		}
	}
	return nil, nil
}
func (r *stubWorkloadEntryRepo) FindByOrgId(orgID string) ([]*workloaddomain.WorkloadEntry, error) {
	var out []*workloaddomain.WorkloadEntry
	for _, entry := range r.entries {
		if entry.OrgId == orgID {
			out = append(out, entry)
		}
	}
	return out, nil
}
func (r *stubWorkloadEntryRepo) FindAll() ([]*workloaddomain.WorkloadEntry, error) {
	return r.entries, nil
}
func (r *stubWorkloadEntryRepo) Update(entry *workloaddomain.WorkloadEntry) error { return nil }
func (r *stubWorkloadEntryRepo) Delete(id string) error                           { return nil }

type stubTrustDomainRepo struct {
	byName map[workloaddomain.TrustDomain]*workloaddomain.TrustDomainEntry
}

func (r *stubTrustDomainRepo) Create(entry *workloaddomain.TrustDomainEntry) error { return nil }
func (r *stubTrustDomainRepo) FindByID(id string) (*workloaddomain.TrustDomainEntry, error) {
	return nil, nil
}
func (r *stubTrustDomainRepo) FindByName(name workloaddomain.TrustDomain) (*workloaddomain.TrustDomainEntry, error) {
	if r.byName == nil {
		return nil, nil
	}
	return r.byName[name], nil
}
func (r *stubTrustDomainRepo) FindAll() ([]*workloaddomain.TrustDomainEntry, error) { return nil, nil }
func (r *stubTrustDomainRepo) Delete(id string) error                               { return nil }
