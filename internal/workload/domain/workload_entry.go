package domain

import (
	"fmt"
	"strings"
	"time"
)

// SpiffeId represents a SPIFFE identity (e.g. spiffe://lazy-rabbit-studio.top/service/foo)
type SpiffeId string

// TrustDomain represents a SPIFFE trust domain (e.g. lazy-rabbit-studio.top)
type TrustDomain string

// EntryStatus represents the lifecycle status of a workload entry
type EntryStatus string

const (
	EntryStatusActive  EntryStatus = "active"
	EntryStatusRevoked EntryStatus = "revoked"
)

// Selector represents a workload attestation selector
type Selector struct {
	Type  string `json:"type"`  // "unix", "k8s", "docker"
	Value string `json:"value"` // e.g. "uid:1000", "sa:default"
}

// WorkloadEntry is the aggregate root for workload identity registration
type WorkloadEntry struct {
	ID           string
	SpiffeId     SpiffeId
	ParentId     SpiffeId
	Selectors    []Selector
	TrustDomain  TrustDomain
	TTL          time.Duration
	DnsNames     []string
	OrgId        string
	Status       EntryStatus
	SpireEntryId string // The entry ID returned by SPIRE server
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// NewWorkloadEntry creates a new WorkloadEntry with validation
func NewWorkloadEntry(id string, spiffeId SpiffeId, parentId SpiffeId, selectors []Selector, trustDomain TrustDomain, ttl time.Duration, dnsNames []string, orgId string) (*WorkloadEntry, error) {
	if id == "" {
		return nil, fmt.Errorf("entry ID is required")
	}
	if err := ValidateSpiffeId(spiffeId, trustDomain); err != nil {
		return nil, fmt.Errorf("invalid SPIFFE ID: %w", err)
	}
	if len(selectors) == 0 {
		return nil, fmt.Errorf("at least one selector is required")
	}
	if trustDomain == "" {
		return nil, fmt.Errorf("trust domain is required")
	}
	if ttl <= 0 {
		ttl = time.Hour // default 1 hour
	}

	now := time.Now().UTC()
	return &WorkloadEntry{
		ID:          id,
		SpiffeId:    spiffeId,
		ParentId:    parentId,
		Selectors:   selectors,
		TrustDomain: trustDomain,
		TTL:         ttl,
		DnsNames:    dnsNames,
		OrgId:       orgId,
		Status:      EntryStatusActive,
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

// Revoke marks the workload entry as revoked
func (e *WorkloadEntry) Revoke() error {
	if e.Status == EntryStatusRevoked {
		return fmt.Errorf("entry %s is already revoked", e.ID)
	}
	e.Status = EntryStatusRevoked
	e.UpdatedAt = time.Now().UTC()
	return nil
}

// IsActive returns true if the entry is active
func (e *WorkloadEntry) IsActive() bool {
	return e.Status == EntryStatusActive
}

// ValidateSpiffeId validates a SPIFFE ID against the trust domain
func ValidateSpiffeId(id SpiffeId, td TrustDomain) error {
	s := string(id)
	if !strings.HasPrefix(s, "spiffe://") {
		return fmt.Errorf("SPIFFE ID must start with spiffe://")
	}
	expectedPrefix := fmt.Sprintf("spiffe://%s/", string(td))
	if !strings.HasPrefix(s, expectedPrefix) {
		return fmt.Errorf("SPIFFE ID must belong to trust domain %s", td)
	}
	path := strings.TrimPrefix(s, expectedPrefix)
	if path == "" {
		return fmt.Errorf("SPIFFE ID must have a path component")
	}
	return nil
}

// ─── Domain Events ───

// WorkloadEntryCreated is published when a new workload entry is registered
type WorkloadEntryCreated struct {
	EntryID   string
	SpiffeId  SpiffeId
	OrgId     string
	Timestamp time.Time
}

// WorkloadEntryRevoked is published when a workload entry is revoked
type WorkloadEntryRevoked struct {
	EntryID   string
	SpiffeId  SpiffeId
	Reason    string
	Timestamp time.Time
}

// ─── Repository Interface ───

// WorkloadEntryRepository defines the persistence interface for workload entries
type WorkloadEntryRepository interface {
	Create(entry *WorkloadEntry) error
	FindByID(id string) (*WorkloadEntry, error)
	FindBySpiffeId(spiffeId SpiffeId) (*WorkloadEntry, error)
	FindByOrgId(orgId string) ([]*WorkloadEntry, error)
	FindAll() ([]*WorkloadEntry, error)
	Update(entry *WorkloadEntry) error
	Delete(id string) error
}
