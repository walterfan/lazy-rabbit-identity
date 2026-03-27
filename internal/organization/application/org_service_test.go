package application

import (
	"context"
	"testing"

	"github.com/walterfan/lazy-rabbit-identity/internal/organization/domain"
)

func TestListOrganizationsScopesToPrincipalOrg(t *testing.T) {
	repo := &stubOrgRepo{
		byID: map[string]*domain.Organization{
			"org-1": {ID: "org-1", Name: "Org 1", Slug: "org-1", Plan: "free", Status: domain.OrgStatusActive},
			"org-2": {ID: "org-2", Name: "Org 2", Slug: "org-2", Plan: "free", Status: domain.OrgStatusActive},
		},
	}
	service := NewOrgService(repo, &stubMembershipRepo{})

	orgs, next, err := service.ListOrganizations(context.Background(), "", 20, "org-2")
	if err != nil {
		t.Fatalf("ListOrganizations: %v", err)
	}
	if next != "" {
		t.Fatalf("next cursor = %q, want empty", next)
	}
	if len(orgs) != 1 || orgs[0].ID != "org-2" {
		t.Fatalf("unexpected scoped orgs: %+v", orgs)
	}
}

func TestAddMemberRejectsCrossTenantScope(t *testing.T) {
	service := NewOrgService(&stubOrgRepo{
		byID: map[string]*domain.Organization{
			"org-1": {ID: "org-1", Name: "Org 1", Slug: "org-1", Plan: "free", Status: domain.OrgStatusActive},
		},
	}, &stubMembershipRepo{})

	_, err := service.AddMember(context.Background(), "org-1", "user-1", domain.RoleMember, "org-2")
	if err == nil {
		t.Fatal("expected cross-tenant scope error")
	}
}

type stubOrgRepo struct {
	byID map[string]*domain.Organization
}

func (r *stubOrgRepo) Create(org *domain.Organization) error {
	if r.byID == nil {
		r.byID = map[string]*domain.Organization{}
	}
	r.byID[org.ID] = org
	return nil
}
func (r *stubOrgRepo) FindByID(id string) (*domain.Organization, error) { return r.byID[id], nil }
func (r *stubOrgRepo) FindBySlug(slug string) (*domain.Organization, error) {
	for _, org := range r.byID {
		if org.Slug == slug {
			return org, nil
		}
	}
	return nil, nil
}
func (r *stubOrgRepo) Update(org *domain.Organization) error { r.byID[org.ID] = org; return nil }
func (r *stubOrgRepo) Delete(id string) error                { delete(r.byID, id); return nil }
func (r *stubOrgRepo) List(cursor string, limit int) ([]*domain.Organization, string, error) {
	var out []*domain.Organization
	for _, org := range r.byID {
		out = append(out, org)
	}
	return out, "", nil
}

type stubMembershipRepo struct{}

func (r *stubMembershipRepo) Create(m *domain.Membership) error              { return nil }
func (r *stubMembershipRepo) FindByID(id string) (*domain.Membership, error) { return nil, nil }
func (r *stubMembershipRepo) FindByOrgAndUser(orgID, userID string) (*domain.Membership, error) {
	return nil, nil
}
func (r *stubMembershipRepo) FindByOrg(orgID string) ([]*domain.Membership, error)   { return nil, nil }
func (r *stubMembershipRepo) FindByUser(userID string) ([]*domain.Membership, error) { return nil, nil }
func (r *stubMembershipRepo) Update(m *domain.Membership) error                      { return nil }
func (r *stubMembershipRepo) Delete(id string) error                                 { return nil }
func (r *stubMembershipRepo) CountOwnersByOrg(orgID string) (int, error)             { return 1, nil }
