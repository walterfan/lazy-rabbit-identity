// machine_account.go defines the MachineAccount entity for non-human (service) identities.
package domain

import (
	"fmt"
	"time"
)

// MachineAccountStatus represents the lifecycle status of a machine account.
type MachineAccountStatus string

const (
	MachineAccountStatusActive      MachineAccountStatus = "active"
	MachineAccountStatusDeactivated MachineAccountStatus = "deactivated"
)

// MachineAccount represents a non-human identity used by services and automation.
type MachineAccount struct {
	ID          string
	Name        string
	Description string
	OrgID       string
	ClientID    string
	Status      MachineAccountStatus
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// NewMachineAccount creates a new MachineAccount with validation.
func NewMachineAccount(id, name, description, orgID, clientID string) (*MachineAccount, error) {
	if id == "" {
		return nil, fmt.Errorf("machine account ID is required")
	}
	if name == "" {
		return nil, fmt.Errorf("machine account name is required")
	}
	if len(name) > 128 {
		return nil, fmt.Errorf("machine account name must be at most 128 characters")
	}
	if orgID == "" {
		return nil, fmt.Errorf("organization ID is required")
	}
	if clientID == "" {
		return nil, fmt.Errorf("client ID is required")
	}

	now := time.Now().UTC()
	return &MachineAccount{
		ID:          id,
		Name:        name,
		Description: description,
		OrgID:       orgID,
		ClientID:    clientID,
		Status:      MachineAccountStatusActive,
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

// Activate transitions the machine account to active status.
func (m *MachineAccount) Activate() error {
	if m.Status == MachineAccountStatusActive {
		return fmt.Errorf("machine account is already active")
	}

	m.Status = MachineAccountStatusActive
	m.UpdatedAt = time.Now().UTC()
	return nil
}

// Deactivate transitions the machine account to deactivated status.
func (m *MachineAccount) Deactivate() error {
	if m.Status == MachineAccountStatusDeactivated {
		return fmt.Errorf("machine account is already deactivated")
	}

	m.Status = MachineAccountStatusDeactivated
	m.UpdatedAt = time.Now().UTC()
	return nil
}

// IsActive returns true if the machine account is active.
func (m *MachineAccount) IsActive() bool {
	return m.Status == MachineAccountStatusActive
}

// UpdateDescription updates the machine account's description.
func (m *MachineAccount) UpdateDescription(description string) {
	m.Description = description
	m.UpdatedAt = time.Now().UTC()
}
