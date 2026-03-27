// Package application provides use-case services for the organization bounded context.
package application

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/walterfan/lazy-rabbit-identity/internal/organization/domain"
	apperrors "github.com/walterfan/lazy-rabbit-identity/internal/shared/errors"
)

// ─── DTOs ───

// CreateOrganizationRequest is the input DTO for creating an organization.
type CreateOrganizationRequest struct {
	Name             string `json:"name"`
	Slug             string `json:"slug"`
	Description      string `json:"description"`
	ParentID         string `json:"parent_id,omitempty"`
	Plan             string `json:"plan,omitempty"`
	CreatorID        string `json:"creator_id"`
	PrincipalActorID string `json:"-"`
}

// UpdateOrganizationRequest is the input DTO for updating an organization.
type UpdateOrganizationRequest struct {
	Name           *string `json:"name,omitempty"`
	Description    *string `json:"description,omitempty"`
	Plan           *string `json:"plan,omitempty"`
	Status         *string `json:"status,omitempty"`
	PrincipalOrgID string  `json:"-"`
}

// AddMemberRequest is the input DTO for adding a member to an organization.
type AddMemberRequest struct {
	Role           string `json:"role"`
	PrincipalOrgID string `json:"-"`
}

// ChangeMemberRoleRequest is the input DTO for changing a member's role.
type ChangeMemberRoleRequest struct {
	Role           string `json:"role"`
	PrincipalOrgID string `json:"-"`
}

// OrganizationResponse is the output DTO for an organization.
type OrganizationResponse struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	Description string    `json:"description"`
	ParentID    string    `json:"parent_id,omitempty"`
	Status      string    `json:"status"`
	Plan        string    `json:"plan"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// MembershipResponse is the output DTO for a membership.
type MembershipResponse struct {
	ID       string    `json:"id"`
	OrgID    string    `json:"org_id"`
	UserID   string    `json:"user_id"`
	Role     string    `json:"role"`
	Status   string    `json:"status"`
	JoinedAt time.Time `json:"joined_at"`
}

// ─── Application Service ───

// OrgService orchestrates organization management operations.
type OrgService struct {
	orgRepo        domain.OrganizationRepository
	membershipRepo domain.MembershipRepository
}

// NewOrgService creates a new OrgService.
func NewOrgService(orgRepo domain.OrganizationRepository, membershipRepo domain.MembershipRepository) *OrgService {
	return &OrgService{
		orgRepo:        orgRepo,
		membershipRepo: membershipRepo,
	}
}

// CreateOrganization creates a new organization and sets the creator as owner.
func (s *OrgService) CreateOrganization(ctx context.Context, req CreateOrganizationRequest) (*OrganizationResponse, error) {
	if req.CreatorID == "" && req.PrincipalActorID != "" {
		req.CreatorID = req.PrincipalActorID
	}
	if req.CreatorID == "" {
		return nil, apperrors.ErrValidation.WithMessage("creator_id is required")
	}

	orgID := uuid.New().String()
	org, err := domain.NewOrganization(orgID, req.Name, req.Slug, req.Description, req.ParentID, req.Plan)
	if err != nil {
		return nil, fmt.Errorf("create organization: %w", err)
	}

	if err := s.orgRepo.Create(org); err != nil {
		return nil, fmt.Errorf("persist organization: %w", err)
	}

	// Automatically add creator as owner
	memberID := uuid.New().String()
	membership, err := domain.NewMembership(memberID, orgID, req.CreatorID, domain.RoleOwner)
	if err != nil {
		return nil, fmt.Errorf("create owner membership: %w", err)
	}
	if err := s.membershipRepo.Create(membership); err != nil {
		return nil, fmt.Errorf("persist owner membership: %w", err)
	}

	// Publish domain event (in-process for MVP)
	event := domain.OrgCreated{
		OrgID:     org.ID,
		Name:      org.Name,
		Slug:      org.Slug,
		CreatorID: req.CreatorID,
		Timestamp: time.Now().UTC(),
	}
	log.Printf("[OrgService] Event: OrgCreated id=%s name=%s creator=%s at=%s",
		event.OrgID, event.Name, event.CreatorID, event.Timestamp)

	return toOrgResponse(org), nil
}

// GetOrganization retrieves an organization by ID.
func (s *OrgService) GetOrganization(ctx context.Context, id string, principalOrgID string) (*OrganizationResponse, error) {
	if err := ensureOrgAccess(id, principalOrgID); err != nil {
		return nil, err
	}

	org, err := s.orgRepo.FindByID(id)
	if err != nil {
		return nil, fmt.Errorf("find organization: %w", err)
	}
	if org == nil {
		return nil, apperrors.ErrNotFound.WithMessage("organization not found")
	}
	return toOrgResponse(org), nil
}

// UpdateOrganization updates an existing organization.
func (s *OrgService) UpdateOrganization(ctx context.Context, id string, req UpdateOrganizationRequest) (*OrganizationResponse, error) {
	if err := ensureOrgAccess(id, req.PrincipalOrgID); err != nil {
		return nil, err
	}

	org, err := s.orgRepo.FindByID(id)
	if err != nil {
		return nil, fmt.Errorf("find organization: %w", err)
	}
	if org == nil {
		return nil, apperrors.ErrNotFound.WithMessage("organization not found")
	}

	if req.Name != nil {
		org.Name = *req.Name
	}
	if req.Description != nil {
		org.Description = *req.Description
	}
	if req.Plan != nil {
		if err := org.UpdatePlan(*req.Plan); err != nil {
			return nil, err
		}
	}
	if req.Status != nil {
		switch *req.Status {
		case string(domain.OrgStatusSuspended):
			if err := org.Suspend(); err != nil {
				return nil, err
			}
		case string(domain.OrgStatusArchived):
			if err := org.Archive(); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("invalid status transition to %q", *req.Status)
		}
	}

	org.UpdatedAt = time.Now().UTC()
	if err := s.orgRepo.Update(org); err != nil {
		return nil, fmt.Errorf("update organization: %w", err)
	}

	return toOrgResponse(org), nil
}

// ListOrganizations returns a paginated list of organizations.
func (s *OrgService) ListOrganizations(ctx context.Context, cursor string, limit int, principalOrgID string) ([]*OrganizationResponse, string, error) {
	if principalOrgID != "" {
		org, err := s.orgRepo.FindByID(principalOrgID)
		if err != nil {
			return nil, "", fmt.Errorf("find organization: %w", err)
		}
		if org == nil {
			return []*OrganizationResponse{}, "", nil
		}
		return []*OrganizationResponse{toOrgResponse(org)}, "", nil
	}

	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	orgs, nextCursor, err := s.orgRepo.List(cursor, limit)
	if err != nil {
		return nil, "", fmt.Errorf("list organizations: %w", err)
	}

	responses := make([]*OrganizationResponse, len(orgs))
	for i, org := range orgs {
		responses[i] = toOrgResponse(org)
	}
	return responses, nextCursor, nil
}

// AddMember adds a user to an organization with the specified role.
func (s *OrgService) AddMember(ctx context.Context, orgID, userID string, role domain.MemberRole, principalOrgID string) (*MembershipResponse, error) {
	if err := ensureOrgAccess(orgID, principalOrgID); err != nil {
		return nil, err
	}

	// Verify organization exists
	org, err := s.orgRepo.FindByID(orgID)
	if err != nil {
		return nil, fmt.Errorf("find organization: %w", err)
	}
	if org == nil {
		return nil, apperrors.ErrNotFound.WithMessage("organization not found")
	}

	// Check if membership already exists
	existing, err := s.membershipRepo.FindByOrgAndUser(orgID, userID)
	if err != nil {
		return nil, fmt.Errorf("check existing membership: %w", err)
	}
	if existing != nil && existing.IsActive() {
		return nil, apperrors.ErrConflict.WithMessage("user is already a member of the organization")
	}

	memberID := uuid.New().String()
	membership, err := domain.NewMembership(memberID, orgID, userID, role)
	if err != nil {
		return nil, fmt.Errorf("create membership: %w", err)
	}

	if err := s.membershipRepo.Create(membership); err != nil {
		return nil, fmt.Errorf("persist membership: %w", err)
	}

	// Publish domain event
	event := domain.MemberAdded{
		OrgID:     orgID,
		UserID:    userID,
		Role:      role,
		Timestamp: time.Now().UTC(),
	}
	log.Printf("[OrgService] Event: MemberAdded org=%s user=%s role=%s at=%s",
		event.OrgID, event.UserID, event.Role, event.Timestamp)

	return toMembershipResponse(membership), nil
}

// RemoveMember removes a user from an organization. Cannot remove the last owner.
func (s *OrgService) RemoveMember(ctx context.Context, orgID, userID, principalOrgID string) error {
	if err := ensureOrgAccess(orgID, principalOrgID); err != nil {
		return err
	}

	membership, err := s.membershipRepo.FindByOrgAndUser(orgID, userID)
	if err != nil {
		return fmt.Errorf("find membership: %w", err)
	}
	if membership == nil {
		return apperrors.ErrNotFound.WithMessage("membership not found")
	}

	// Prevent removing the last owner
	if membership.Role == domain.RoleOwner {
		count, err := s.membershipRepo.CountOwnersByOrg(orgID)
		if err != nil {
			return fmt.Errorf("count owners: %w", err)
		}
		if count <= 1 {
			return apperrors.ErrConflict.WithMessage("cannot remove the last owner of the organization")
		}
	}

	if err := membership.Remove(); err != nil {
		return err
	}

	if err := s.membershipRepo.Update(membership); err != nil {
		return fmt.Errorf("update membership: %w", err)
	}

	// Publish domain event
	event := domain.MemberRemoved{
		OrgID:     orgID,
		UserID:    userID,
		Timestamp: time.Now().UTC(),
	}
	log.Printf("[OrgService] Event: MemberRemoved org=%s user=%s at=%s",
		event.OrgID, event.UserID, event.Timestamp)

	return nil
}

// ChangeMemberRole changes a member's role within an organization.
func (s *OrgService) ChangeMemberRole(ctx context.Context, orgID, userID string, newRole domain.MemberRole, principalOrgID string) (*MembershipResponse, error) {
	if err := ensureOrgAccess(orgID, principalOrgID); err != nil {
		return nil, err
	}

	membership, err := s.membershipRepo.FindByOrgAndUser(orgID, userID)
	if err != nil {
		return nil, fmt.Errorf("find membership: %w", err)
	}
	if membership == nil {
		return nil, apperrors.ErrNotFound.WithMessage("membership not found")
	}

	oldRole := membership.Role

	// If demoting from owner, ensure at least one owner remains
	if oldRole == domain.RoleOwner && newRole != domain.RoleOwner {
		count, err := s.membershipRepo.CountOwnersByOrg(orgID)
		if err != nil {
			return nil, fmt.Errorf("count owners: %w", err)
		}
		if count <= 1 {
			return nil, apperrors.ErrConflict.WithMessage("cannot demote the last owner of the organization")
		}
	}

	if err := membership.ChangeRole(newRole); err != nil {
		return nil, err
	}

	if err := s.membershipRepo.Update(membership); err != nil {
		return nil, fmt.Errorf("update membership: %w", err)
	}

	// Publish domain event
	event := domain.MemberRoleChanged{
		OrgID:     orgID,
		UserID:    userID,
		OldRole:   oldRole,
		NewRole:   newRole,
		Timestamp: time.Now().UTC(),
	}
	log.Printf("[OrgService] Event: MemberRoleChanged org=%s user=%s %s->%s at=%s",
		event.OrgID, event.UserID, event.OldRole, event.NewRole, event.Timestamp)

	return toMembershipResponse(membership), nil
}

// ListMembers returns all members of an organization.
func (s *OrgService) ListMembers(ctx context.Context, orgID, principalOrgID string) ([]*MembershipResponse, error) {
	if err := ensureOrgAccess(orgID, principalOrgID); err != nil {
		return nil, err
	}

	memberships, err := s.membershipRepo.FindByOrg(orgID)
	if err != nil {
		return nil, fmt.Errorf("list members: %w", err)
	}

	responses := make([]*MembershipResponse, len(memberships))
	for i, m := range memberships {
		responses[i] = toMembershipResponse(m)
	}
	return responses, nil
}

// GetUserOrganizations returns all organizations a user belongs to.
func (s *OrgService) GetUserOrganizations(ctx context.Context, userID string) ([]*MembershipResponse, error) {
	memberships, err := s.membershipRepo.FindByUser(userID)
	if err != nil {
		return nil, fmt.Errorf("find user organizations: %w", err)
	}

	responses := make([]*MembershipResponse, len(memberships))
	for i, m := range memberships {
		responses[i] = toMembershipResponse(m)
	}
	return responses, nil
}

// ─── Mappers ───

func toOrgResponse(org *domain.Organization) *OrganizationResponse {
	return &OrganizationResponse{
		ID:          org.ID,
		Name:        org.Name,
		Slug:        org.Slug,
		Description: org.Description,
		ParentID:    org.ParentID,
		Status:      string(org.Status),
		Plan:        org.Plan,
		CreatedAt:   org.CreatedAt,
		UpdatedAt:   org.UpdatedAt,
	}
}

func toMembershipResponse(m *domain.Membership) *MembershipResponse {
	return &MembershipResponse{
		ID:       m.ID,
		OrgID:    m.OrgID,
		UserID:   m.UserID,
		Role:     string(m.Role),
		Status:   string(m.Status),
		JoinedAt: m.JoinedAt,
	}
}

func ensureOrgAccess(targetOrgID, principalOrgID string) error {
	if principalOrgID != "" && targetOrgID != principalOrgID {
		return apperrors.ErrForbidden.WithMessage("organization access denied")
	}
	return nil
}
