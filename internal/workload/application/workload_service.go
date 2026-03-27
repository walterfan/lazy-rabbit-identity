package application

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	authzDomain "github.com/walterfan/lazy-rabbit-identity/internal/authorization/domain"
	apperrors "github.com/walterfan/lazy-rabbit-identity/internal/shared/errors"
	"github.com/walterfan/lazy-rabbit-identity/internal/workload/domain"
	"github.com/walterfan/lazy-rabbit-identity/internal/workload/infrastructure/spire"
)

// ─── DTOs ───

// CreateWorkloadEntryRequest is the input DTO for creating a workload entry
type CreateWorkloadEntryRequest struct {
	SpiffeId       string        `json:"spiffe_id"`
	ParentId       string        `json:"parent_id"`
	Selectors      []SelectorDTO `json:"selectors"`
	TrustDomain    string        `json:"trust_domain"`
	TTLSeconds     int           `json:"ttl_seconds"`
	DnsNames       []string      `json:"dns_names"`
	OrgId          string        `json:"org_id"`
	PrincipalOrgID string        `json:"-"`
}

// SelectorDTO is the DTO for a workload selector
type SelectorDTO struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// WorkloadEntryResponse is the output DTO for a workload entry
type WorkloadEntryResponse struct {
	ID           string        `json:"id"`
	SpiffeId     string        `json:"spiffe_id"`
	ParentId     string        `json:"parent_id"`
	Selectors    []SelectorDTO `json:"selectors"`
	TrustDomain  string        `json:"trust_domain"`
	TTLSeconds   int           `json:"ttl_seconds"`
	DnsNames     []string      `json:"dns_names"`
	OrgId        string        `json:"org_id"`
	Status       string        `json:"status"`
	SpireEntryId string        `json:"spire_entry_id,omitempty"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
}

// CreateTrustDomainRequest is the input DTO for creating a trust domain
type CreateTrustDomainRequest struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	BundleEndpoint string `json:"bundle_endpoint"`
}

// TrustDomainResponse is the output DTO for a trust domain
type TrustDomainResponse struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	BundleEndpoint string    `json:"bundle_endpoint"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
}

// ─── Application Service ───

// WorkloadService orchestrates workload identity operations
type WorkloadService struct {
	entryRepo   domain.WorkloadEntryRepository
	domainRepo  domain.TrustDomainRepository
	spireClient *spire.Client
	authzWriter workloadAuthzWriter
}

type workloadAuthzWriter interface {
	WriteTuples(ctx context.Context, writes []authzDomain.Tuple, deletes []authzDomain.Tuple) error
}

// NewWorkloadService creates a new WorkloadService
func NewWorkloadService(
	entryRepo domain.WorkloadEntryRepository,
	domainRepo domain.TrustDomainRepository,
	spireClient *spire.Client,
	authzWriter workloadAuthzWriter,
) *WorkloadService {
	return &WorkloadService{
		entryRepo:   entryRepo,
		domainRepo:  domainRepo,
		spireClient: spireClient,
		authzWriter: authzWriter,
	}
}

// CreateEntry registers a new workload entry in both local DB and SPIRE Server
func (s *WorkloadService) CreateEntry(ctx context.Context, req CreateWorkloadEntryRequest) (*WorkloadEntryResponse, error) {
	var err error
	req, err = normalizeCreateEntryRequest(req)
	if err != nil {
		return nil, err
	}
	if req.OrgId == "" {
		return nil, apperrors.ErrValidation.WithMessage("org_id is required")
	}

	// 1. Validate trust domain exists
	td, err := s.domainRepo.FindByName(domain.TrustDomain(req.TrustDomain))
	if err != nil {
		return nil, fmt.Errorf("find trust domain: %w", err)
	}
	if td == nil {
		return nil, apperrors.ErrNotFound.WithMessage("trust domain not found")
	}

	// 2. Convert selectors
	selectors := make([]domain.Selector, len(req.Selectors))
	for i, s := range req.Selectors {
		selectors[i] = domain.Selector{Type: s.Type, Value: s.Value}
	}

	// 3. Create domain entity
	entryId := uuid.New().String()
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if req.TTLSeconds == 0 {
		ttl = time.Hour
	}

	entry, err := domain.NewWorkloadEntry(
		entryId,
		domain.SpiffeId(req.SpiffeId),
		domain.SpiffeId(req.ParentId),
		selectors,
		domain.TrustDomain(req.TrustDomain),
		ttl,
		req.DnsNames,
		req.OrgId,
	)
	if err != nil {
		return nil, fmt.Errorf("create workload entry: %w", err)
	}

	// 4. Register in SPIRE Server (if client is available)
	if s.spireClient != nil {
		spireEntryId, err := s.spireClient.CreateEntry(ctx, entry)
		if err != nil {
			log.Printf("[WorkloadService] WARNING: Failed to register in SPIRE: %v (continuing with local DB only)", err)
		} else {
			entry.SpireEntryId = spireEntryId
		}
	}

	// 5. Persist to local DB
	if err := s.entryRepo.Create(entry); err != nil {
		return nil, fmt.Errorf("persist workload entry: %w", err)
	}

	if err := s.syncEntryAuthorization(ctx, entry, false); err != nil {
		return nil, fmt.Errorf("sync workload authorization: %w", err)
	}

	// 6. Publish domain event (in-process for MVP)
	event := domain.WorkloadEntryCreated{
		EntryID:   entry.ID,
		SpiffeId:  entry.SpiffeId,
		OrgId:     entry.OrgId,
		Timestamp: time.Now().UTC(),
	}
	log.Printf("[WorkloadService] Event: WorkloadEntryCreated id=%s spiffe_id=%s org=%s at=%s",
		event.EntryID, event.SpiffeId, event.OrgId, event.Timestamp)

	return toEntryResponse(entry), nil
}

// GetEntry retrieves a workload entry by ID
func (s *WorkloadService) GetEntry(ctx context.Context, id string) (*WorkloadEntryResponse, error) {
	entry, err := s.entryRepo.FindByID(id)
	if err != nil {
		return nil, fmt.Errorf("find workload entry: %w", err)
	}
	if entry == nil {
		return nil, apperrors.ErrNotFound.WithMessage("workload entry not found")
	}
	return toEntryResponse(entry), nil
}

// ListEntries lists all workload entries, optionally filtered by org
func (s *WorkloadService) ListEntries(ctx context.Context, requestedOrgID, principalOrgID string) ([]*WorkloadEntryResponse, error) {
	orgId, err := scopeOrgID(requestedOrgID, principalOrgID)
	if err != nil {
		return nil, err
	}

	var entries []*domain.WorkloadEntry

	if orgId != "" {
		entries, err = s.entryRepo.FindByOrgId(orgId)
	} else {
		entries, err = s.entryRepo.FindAll()
	}
	if err != nil {
		return nil, fmt.Errorf("list workload entries: %w", err)
	}

	responses := make([]*WorkloadEntryResponse, len(entries))
	for i, e := range entries {
		responses[i] = toEntryResponse(e)
	}
	return responses, nil
}

// RevokeEntry revokes a workload entry and removes it from SPIRE Server
func (s *WorkloadService) RevokeEntry(ctx context.Context, id string) error {
	entry, err := s.entryRepo.FindByID(id)
	if err != nil {
		return fmt.Errorf("find workload entry: %w", err)
	}
	if entry == nil {
		return apperrors.ErrNotFound.WithMessage("workload entry not found")
	}

	// 1. Revoke in domain
	if err := entry.Revoke(); err != nil {
		return err
	}

	// 2. Delete from SPIRE Server
	if s.spireClient != nil && entry.SpireEntryId != "" {
		if err := s.spireClient.DeleteEntry(ctx, entry.SpireEntryId); err != nil {
			log.Printf("[WorkloadService] WARNING: Failed to delete from SPIRE: %v", err)
		}
	}

	// 3. Update in local DB
	if err := s.entryRepo.Update(entry); err != nil {
		return fmt.Errorf("update workload entry: %w", err)
	}

	if err := s.syncEntryAuthorization(ctx, entry, true); err != nil {
		return fmt.Errorf("remove workload authorization: %w", err)
	}

	// 4. Publish domain event
	event := domain.WorkloadEntryRevoked{
		EntryID:   entry.ID,
		SpiffeId:  entry.SpiffeId,
		Reason:    "manual revocation",
		Timestamp: time.Now().UTC(),
	}
	log.Printf("[WorkloadService] Event: WorkloadEntryRevoked id=%s spiffe_id=%s reason=%s at=%s",
		event.EntryID, event.SpiffeId, event.Reason, event.Timestamp)

	return nil
}

// ─── Trust Domain Operations ───

// CreateTrustDomain registers a new trust domain
func (s *WorkloadService) CreateTrustDomain(ctx context.Context, req CreateTrustDomainRequest) (*TrustDomainResponse, error) {
	id := "td-" + uuid.New().String()[:8]
	entry, err := domain.NewTrustDomainEntry(id, domain.TrustDomain(req.Name), req.Description, req.BundleEndpoint)
	if err != nil {
		return nil, fmt.Errorf("create trust domain: %w", err)
	}

	if err := s.domainRepo.Create(entry); err != nil {
		return nil, fmt.Errorf("persist trust domain: %w", err)
	}

	log.Printf("[WorkloadService] Created trust domain: id=%s name=%s", entry.ID, entry.Name)
	return toTrustDomainResponse(entry), nil
}

// ListTrustDomains lists all registered trust domains
func (s *WorkloadService) ListTrustDomains(ctx context.Context) ([]*TrustDomainResponse, error) {
	entries, err := s.domainRepo.FindAll()
	if err != nil {
		return nil, fmt.Errorf("list trust domains: %w", err)
	}

	responses := make([]*TrustDomainResponse, len(entries))
	for i, e := range entries {
		responses[i] = toTrustDomainResponse(e)
	}
	return responses, nil
}

// ─── Mappers ───

func toEntryResponse(e *domain.WorkloadEntry) *WorkloadEntryResponse {
	selectors := make([]SelectorDTO, len(e.Selectors))
	for i, s := range e.Selectors {
		selectors[i] = SelectorDTO{Type: s.Type, Value: s.Value}
	}
	return &WorkloadEntryResponse{
		ID:           e.ID,
		SpiffeId:     string(e.SpiffeId),
		ParentId:     string(e.ParentId),
		Selectors:    selectors,
		TrustDomain:  string(e.TrustDomain),
		TTLSeconds:   int(e.TTL.Seconds()),
		DnsNames:     e.DnsNames,
		OrgId:        e.OrgId,
		Status:       string(e.Status),
		SpireEntryId: e.SpireEntryId,
		CreatedAt:    e.CreatedAt,
		UpdatedAt:    e.UpdatedAt,
	}
}

func toTrustDomainResponse(e *domain.TrustDomainEntry) *TrustDomainResponse {
	return &TrustDomainResponse{
		ID:             e.ID,
		Name:           string(e.Name),
		Description:    e.Description,
		BundleEndpoint: e.BundleEndpoint,
		Status:         e.Status,
		CreatedAt:      e.CreatedAt,
	}
}

func (s *WorkloadService) syncEntryAuthorization(ctx context.Context, entry *domain.WorkloadEntry, delete bool) error {
	if s.authzWriter == nil || entry.OrgId == "" {
		return nil
	}

	tuple := authzDomain.Tuple{
		User:     "organization:" + entry.OrgId,
		Relation: "organization",
		Object:   "workload_entry:" + entry.ID,
	}

	if delete {
		return s.authzWriter.WriteTuples(ctx, nil, []authzDomain.Tuple{tuple})
	}
	return s.authzWriter.WriteTuples(ctx, []authzDomain.Tuple{tuple}, nil)
}

func normalizeCreateEntryRequest(req CreateWorkloadEntryRequest) (CreateWorkloadEntryRequest, error) {
	if req.PrincipalOrgID == "" {
		return req, nil
	}
	if req.OrgId == "" {
		req.OrgId = req.PrincipalOrgID
		return req, nil
	}
	if req.OrgId != req.PrincipalOrgID {
		return CreateWorkloadEntryRequest{}, apperrors.ErrForbidden.WithMessage("org_id must match the authenticated organization")
	}
	return req, nil
}

func scopeOrgID(requestedOrgID, principalOrgID string) (string, error) {
	if principalOrgID == "" {
		return requestedOrgID, nil
	}
	if requestedOrgID != "" && requestedOrgID != principalOrgID {
		return "", apperrors.ErrForbidden.WithMessage("org_id must match the authenticated organization")
	}
	return principalOrgID, nil
}
