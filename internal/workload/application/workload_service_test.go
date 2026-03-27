package application

import (
	"context"
	"testing"
	"time"

	"github.com/walterfan/lazy-rabbit-identity/internal/workload/domain"
)

func TestListEntriesRejectsCrossTenantScope(t *testing.T) {
	service := NewWorkloadService(&stubWorkloadEntryRepo{}, &stubTrustDomainRepo{}, nil, nil)

	_, err := service.ListEntries(context.Background(), "org-a", "org-b")
	if err == nil {
		t.Fatal("expected cross-tenant scope error")
	}
}

func TestCreateEntryUsesPrincipalOrgScope(t *testing.T) {
	entryRepo := &stubWorkloadEntryRepo{}
	service := NewWorkloadService(entryRepo, &stubTrustDomainRepo{
		byName: map[domain.TrustDomain]*domain.TrustDomainEntry{
			"lazy-rabbit-studio.top": {ID: "td-1", Name: "lazy-rabbit-studio.top"},
		},
	}, nil, nil)

	resp, err := service.CreateEntry(context.Background(), CreateWorkloadEntryRequest{
		SpiffeId:       "spiffe://lazy-rabbit-studio.top/service-a",
		ParentId:       "spiffe://lazy-rabbit-studio.top/agent",
		Selectors:      []SelectorDTO{{Type: "docker", Value: "label:app:service-a"}},
		TrustDomain:    "lazy-rabbit-studio.top",
		PrincipalOrgID: "org-scoped",
	})
	if err != nil {
		t.Fatalf("CreateEntry: %v", err)
	}

	if resp.OrgId != "org-scoped" {
		t.Fatalf("OrgId = %q, want %q", resp.OrgId, "org-scoped")
	}
}

type stubWorkloadEntryRepo struct {
	entries []*domain.WorkloadEntry
}

func (r *stubWorkloadEntryRepo) Create(entry *domain.WorkloadEntry) error {
	r.entries = append(r.entries, entry)
	return nil
}
func (r *stubWorkloadEntryRepo) FindByID(id string) (*domain.WorkloadEntry, error) {
	for _, e := range r.entries {
		if e.ID == id {
			return e, nil
		}
	}
	return nil, nil
}
func (r *stubWorkloadEntryRepo) FindBySpiffeId(spiffeId domain.SpiffeId) (*domain.WorkloadEntry, error) {
	return nil, nil
}
func (r *stubWorkloadEntryRepo) FindByOrgId(orgId string) ([]*domain.WorkloadEntry, error) {
	var out []*domain.WorkloadEntry
	for _, e := range r.entries {
		if e.OrgId == orgId {
			out = append(out, e)
		}
	}
	return out, nil
}
func (r *stubWorkloadEntryRepo) FindAll() ([]*domain.WorkloadEntry, error) { return r.entries, nil }
func (r *stubWorkloadEntryRepo) Update(entry *domain.WorkloadEntry) error  { return nil }
func (r *stubWorkloadEntryRepo) Delete(id string) error                    { return nil }

type stubTrustDomainRepo struct {
	byName map[domain.TrustDomain]*domain.TrustDomainEntry
}

func (r *stubTrustDomainRepo) Create(entry *domain.TrustDomainEntry) error { return nil }
func (r *stubTrustDomainRepo) FindByID(id string) (*domain.TrustDomainEntry, error) {
	return nil, nil
}
func (r *stubTrustDomainRepo) FindByName(name domain.TrustDomain) (*domain.TrustDomainEntry, error) {
	return r.byName[name], nil
}
func (r *stubTrustDomainRepo) FindAll() ([]*domain.TrustDomainEntry, error) { return nil, nil }
func (r *stubTrustDomainRepo) Delete(id string) error                       { return nil }

var _ = time.Second
