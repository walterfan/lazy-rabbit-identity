package http

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	app "github.com/walterfan/lazy-rabbit-identity/internal/organization/application"
	"github.com/walterfan/lazy-rabbit-identity/internal/organization/domain"
	"github.com/walterfan/lazy-rabbit-identity/internal/shared/middleware"
)

func TestListOrganizationsScopesToClaimOrg(t *testing.T) {
	handler := NewHandler(app.NewOrgService(
		&stubOrgRepo{
			byID: map[string]*domain.Organization{
				"org-a": {ID: "org-a", Name: "Org A", Slug: "org-a", Plan: "free", Status: domain.OrgStatusActive},
				"org-b": {ID: "org-b", Name: "Org B", Slug: "org-b", Plan: "free", Status: domain.OrgStatusActive},
			},
		},
		&stubMembershipRepo{},
	))

	req := httptest.NewRequest(http.MethodGet, "/v1/organizations", nil)
	req = withOrgClaims(req, "user-a", "org-b")
	rec := httptest.NewRecorder()

	handler.ListOrganizations(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Organizations []struct {
			ID string `json:"id"`
		} `json:"organizations"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Organizations) != 1 || resp.Organizations[0].ID != "org-b" {
		t.Fatalf("unexpected organizations payload: %+v", resp.Organizations)
	}
}

func TestGetOrganizationRejectsCrossTenantClaimScope(t *testing.T) {
	handler := NewHandler(app.NewOrgService(
		&stubOrgRepo{
			byID: map[string]*domain.Organization{
				"org-a": {ID: "org-a", Name: "Org A", Slug: "org-a", Plan: "free", Status: domain.OrgStatusActive},
				"org-b": {ID: "org-b", Name: "Org B", Slug: "org-b", Plan: "free", Status: domain.OrgStatusActive},
			},
		},
		&stubMembershipRepo{},
	))

	req := httptest.NewRequest(http.MethodGet, "/v1/organizations/org-a", nil)
	req = withOrgClaims(req, "user-b", "org-b")
	req = muxVars(req, map[string]string{"id": "org-a"})
	rec := httptest.NewRecorder()

	handler.GetOrganization(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestAddMemberRejectsCrossTenantClaimScope(t *testing.T) {
	handler := NewHandler(app.NewOrgService(
		&stubOrgRepo{
			byID: map[string]*domain.Organization{
				"org-a": {ID: "org-a", Name: "Org A", Slug: "org-a", Plan: "free", Status: domain.OrgStatusActive},
			},
		},
		&stubMembershipRepo{},
	))

	req := httptest.NewRequest(http.MethodPut, "/v1/organizations/org-a/members/user-2", orgJSONBody(t, map[string]string{
		"role": "member",
	}))
	req = withOrgClaims(req, "user-b", "org-b")
	req = muxVars(req, map[string]string{"orgId": "org-a", "userId": "user-2"})
	rec := httptest.NewRecorder()

	handler.AddMember(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestRemoveMemberReturnsConflictForLastOwner(t *testing.T) {
	membership := &domain.Membership{
		ID:     "mem-1",
		OrgID:  "org-a",
		UserID: "user-a",
		Role:   domain.RoleOwner,
		Status: domain.MembershipStatusActive,
	}
	handler := NewHandler(app.NewOrgService(
		&stubOrgRepo{
			byID: map[string]*domain.Organization{
				"org-a": {ID: "org-a", Name: "Org A", Slug: "org-a", Plan: "free", Status: domain.OrgStatusActive},
			},
		},
		&stubMembershipRepo{
			byOrgAndUser: map[string]*domain.Membership{"org-a:user-a": membership},
			ownerCounts:  map[string]int{"org-a": 1},
		},
	))

	req := httptest.NewRequest(http.MethodDelete, "/v1/organizations/org-a/members/user-a", nil)
	req = withOrgClaims(req, "user-a", "org-a")
	req = muxVars(req, map[string]string{"orgId": "org-a", "userId": "user-a"})
	rec := httptest.NewRecorder()

	handler.RemoveMember(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestCreateOrganizationUsesAuthenticatedUserAsCreator(t *testing.T) {
	orgRepo := &stubOrgRepo{}
	membershipRepo := &stubMembershipRepo{}
	handler := NewHandler(app.NewOrgService(orgRepo, membershipRepo))

	req := httptest.NewRequest(http.MethodPost, "/v1/organizations", orgJSONBody(t, map[string]string{
		"name": "Org A",
		"slug": "org-a",
	}))
	req = withOrgClaims(req, "user-a", "")
	rec := httptest.NewRecorder()

	handler.CreateOrganization(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if len(membershipRepo.created) != 1 {
		t.Fatalf("expected owner membership to be created, got %d", len(membershipRepo.created))
	}
	if membershipRepo.created[0].UserID != "user-a" {
		t.Fatalf("creator user_id = %q, want %q", membershipRepo.created[0].UserID, "user-a")
	}
}

func withOrgClaims(req *http.Request, subject, orgID string) *http.Request {
	claims := &middleware.JWTClaims{Subject: subject, OrgID: orgID}
	ctx := context.WithValue(req.Context(), middleware.ClaimsContextKey, claims)
	ctx = context.WithValue(ctx, middleware.UserIDContextKey, subject)
	return req.WithContext(ctx)
}

func muxVars(req *http.Request, vars map[string]string) *http.Request {
	return mux.SetURLVars(req, vars)
}

func orgJSONBody(t *testing.T, payload any) *bytes.Reader {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return bytes.NewReader(body)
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
func (r *stubOrgRepo) Update(org *domain.Organization) error {
	r.byID[org.ID] = org
	return nil
}
func (r *stubOrgRepo) Delete(id string) error { delete(r.byID, id); return nil }
func (r *stubOrgRepo) List(cursor string, limit int) ([]*domain.Organization, string, error) {
	var out []*domain.Organization
	for _, org := range r.byID {
		out = append(out, org)
	}
	return out, "", nil
}

type stubMembershipRepo struct {
	created      []*domain.Membership
	byOrgAndUser map[string]*domain.Membership
	ownerCounts  map[string]int
}

func (r *stubMembershipRepo) Create(m *domain.Membership) error {
	r.created = append(r.created, m)
	if r.byOrgAndUser == nil {
		r.byOrgAndUser = map[string]*domain.Membership{}
	}
	r.byOrgAndUser[m.OrgID+":"+m.UserID] = m
	return nil
}
func (r *stubMembershipRepo) FindByID(id string) (*domain.Membership, error) { return nil, nil }
func (r *stubMembershipRepo) FindByOrgAndUser(orgID, userID string) (*domain.Membership, error) {
	if r.byOrgAndUser == nil {
		return nil, nil
	}
	return r.byOrgAndUser[orgID+":"+userID], nil
}
func (r *stubMembershipRepo) FindByOrg(orgID string) ([]*domain.Membership, error) {
	var out []*domain.Membership
	for key, membership := range r.byOrgAndUser {
		_ = key
		if membership.OrgID == orgID {
			out = append(out, membership)
		}
	}
	return out, nil
}
func (r *stubMembershipRepo) FindByUser(userID string) ([]*domain.Membership, error) { return nil, nil }
func (r *stubMembershipRepo) Update(m *domain.Membership) error {
	if r.byOrgAndUser == nil {
		r.byOrgAndUser = map[string]*domain.Membership{}
	}
	r.byOrgAndUser[m.OrgID+":"+m.UserID] = m
	return nil
}
func (r *stubMembershipRepo) Delete(id string) error { return nil }
func (r *stubMembershipRepo) CountOwnersByOrg(orgID string) (int, error) {
	if r.ownerCounts == nil {
		return 1, nil
	}
	return r.ownerCounts[orgID], nil
}
