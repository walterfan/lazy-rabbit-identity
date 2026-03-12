package domain

import (
	"fmt"
	"time"
)

// TrustDomainEntry represents a registered trust domain
type TrustDomainEntry struct {
	ID             string
	Name           TrustDomain
	Description    string
	BundleEndpoint string
	Status         string
	CreatedAt      time.Time
}

// NewTrustDomainEntry creates a new trust domain entry with validation
func NewTrustDomainEntry(id string, name TrustDomain, description string, bundleEndpoint string) (*TrustDomainEntry, error) {
	if id == "" {
		return nil, fmt.Errorf("trust domain ID is required")
	}
	if name == "" {
		return nil, fmt.Errorf("trust domain name is required")
	}
	return &TrustDomainEntry{
		ID:             id,
		Name:           name,
		Description:    description,
		BundleEndpoint: bundleEndpoint,
		Status:         "active",
		CreatedAt:      time.Now().UTC(),
	}, nil
}

// FederationRelationship represents a trust relationship between two domains
type FederationRelationship struct {
	ID             string
	LocalDomain    TrustDomain
	RemoteDomain   TrustDomain
	BundleEndpoint string
	Status         string
	CreatedAt      time.Time
}

// TrustDomainRepository defines the persistence interface for trust domains
type TrustDomainRepository interface {
	Create(entry *TrustDomainEntry) error
	FindByID(id string) (*TrustDomainEntry, error)
	FindByName(name TrustDomain) (*TrustDomainEntry, error)
	FindAll() ([]*TrustDomainEntry, error)
	Delete(id string) error
}
