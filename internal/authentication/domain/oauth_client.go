// Package domain defines the Authentication bounded context domain model,
// including the OAuthClient aggregate root and related value objects.
package domain

import (
	"fmt"
	"net/url"
	"time"
)

// ClientType represents the OAuth 2.0 client type.
type ClientType string

const (
	// ClientConfidential indicates a confidential client that can securely store credentials.
	ClientConfidential ClientType = "confidential"
	// ClientPublic indicates a public client that cannot securely store credentials.
	ClientPublic ClientType = "public"
)

// GrantType represents an OAuth 2.0 grant type.
type GrantType string

const (
	// GrantAuthorizationCode is the Authorization Code grant type.
	GrantAuthorizationCode GrantType = "authorization_code"
	// GrantClientCredentials is the Client Credentials grant type.
	GrantClientCredentials GrantType = "client_credentials"
	// GrantRefreshToken is the Refresh Token grant type.
	GrantRefreshToken GrantType = "refresh_token"
	// GrantDeviceCode is the Device Code grant type.
	GrantDeviceCode GrantType = "device_code"
)

// OAuthClient is the aggregate root for OAuth 2.0 client registration.
type OAuthClient struct {
	ID           string
	Name         string
	ClientSecret string     // hashed; empty for public clients
	ClientType   ClientType
	RedirectURIs []string
	Scopes       []string
	GrantTypes   []GrantType
	OrgID        string
	Status       string // active, suspended
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// validGrantTypes is the set of recognized grant types.
var validGrantTypes = map[GrantType]bool{
	GrantAuthorizationCode: true,
	GrantClientCredentials: true,
	GrantRefreshToken:      true,
	GrantDeviceCode:        true,
}

// NewOAuthClient creates a new OAuthClient with validation.
func NewOAuthClient(id, name string, clientType ClientType, redirectURIs, scopes []string, grantTypes []GrantType, orgID string) (*OAuthClient, error) {
	if id == "" {
		return nil, fmt.Errorf("client ID is required")
	}
	if name == "" {
		return nil, fmt.Errorf("client name is required")
	}
	if len(name) < 3 || len(name) > 128 {
		return nil, fmt.Errorf("client name must be between 3 and 128 characters")
	}
	if clientType != ClientConfidential && clientType != ClientPublic {
		return nil, fmt.Errorf("invalid client type %q: must be confidential or public", clientType)
	}
	if orgID == "" {
		return nil, fmt.Errorf("organization ID is required")
	}
	if len(grantTypes) == 0 {
		return nil, fmt.Errorf("at least one grant type is required")
	}
	for _, gt := range grantTypes {
		if !validGrantTypes[gt] {
			return nil, fmt.Errorf("invalid grant type %q", gt)
		}
	}
	// Public clients must not use client_credentials
	if clientType == ClientPublic {
		for _, gt := range grantTypes {
			if gt == GrantClientCredentials {
				return nil, fmt.Errorf("public clients cannot use client_credentials grant type")
			}
		}
	}
	// Validate redirect URIs
	if err := validateRedirectURIs(redirectURIs); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	return &OAuthClient{
		ID:           id,
		Name:         name,
		ClientType:   clientType,
		RedirectURIs: redirectURIs,
		Scopes:       scopes,
		GrantTypes:   grantTypes,
		OrgID:        orgID,
		Status:       "active",
		CreatedAt:    now,
		UpdatedAt:    now,
	}, nil
}

// Suspend transitions the client to suspended status.
func (c *OAuthClient) Suspend() error {
	if c.Status == "suspended" {
		return fmt.Errorf("client %s is already suspended", c.ID)
	}
	c.Status = "suspended"
	c.UpdatedAt = time.Now().UTC()
	return nil
}

// Activate transitions the client to active status.
func (c *OAuthClient) Activate() error {
	if c.Status == "active" {
		return fmt.Errorf("client %s is already active", c.ID)
	}
	c.Status = "active"
	c.UpdatedAt = time.Now().UTC()
	return nil
}

// IsActive returns true if the client is in active status.
func (c *OAuthClient) IsActive() bool {
	return c.Status == "active"
}

// HasGrantType checks whether the client supports the given grant type.
func (c *OAuthClient) HasGrantType(gt GrantType) bool {
	for _, g := range c.GrantTypes {
		if g == gt {
			return true
		}
	}
	return false
}

// HasScope checks whether the client is allowed the given scope.
func (c *OAuthClient) HasScope(scope string) bool {
	for _, s := range c.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// ValidateRedirectURI checks whether the given URI is among the registered redirect URIs.
func (c *OAuthClient) ValidateRedirectURI(uri string) bool {
	for _, u := range c.RedirectURIs {
		if u == uri {
			return true
		}
	}
	return false
}

// validateRedirectURIs validates a list of redirect URIs.
func validateRedirectURIs(uris []string) error {
	for _, uri := range uris {
		parsed, err := url.Parse(uri)
		if err != nil {
			return fmt.Errorf("invalid redirect URI %q: %w", uri, err)
		}
		if parsed.Scheme == "" || parsed.Host == "" {
			// Allow localhost for development
			if parsed.Scheme != "http" || (parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1") {
				return fmt.Errorf("redirect URI %q must have a valid scheme and host", uri)
			}
		}
		if parsed.Fragment != "" {
			return fmt.Errorf("redirect URI %q must not contain a fragment", uri)
		}
	}
	return nil
}
