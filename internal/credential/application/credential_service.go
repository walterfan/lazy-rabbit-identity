// Package application provides use-case services for the credential bounded context.
package application

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/walterfan/lazy-rabbit-identity/internal/credential/domain"
)

// ─── DTOs ───

// CreateApiKeyRequest is the input DTO for creating an API key.
type CreateApiKeyRequest struct {
	Name      string   `json:"name"`
	OwnerID   string   `json:"owner_id"`
	OwnerType string   `json:"owner_type"` // "user" or "machine_account"
	Scopes    []string `json:"scopes"`
	ExpiresIn *int     `json:"expires_in_seconds,omitempty"` // optional TTL in seconds
}

// CreateApiKeyResponse is the output DTO for a newly created API key.
// The PlainKey is only returned once at creation time.
type CreateApiKeyResponse struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	PlainKey  string    `json:"key"` // only returned once
	KeyPrefix string    `json:"key_prefix"`
	Scopes    []string  `json:"scopes"`
	OwnerID   string    `json:"owner_id"`
	OwnerType string    `json:"owner_type"`
	ExpiresAt *string   `json:"expires_at,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ApiKeyResponse is the output DTO for an API key (without the plaintext key).
type ApiKeyResponse struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	KeyPrefix  string    `json:"key_prefix"`
	Scopes     []string  `json:"scopes"`
	OwnerID    string    `json:"owner_id"`
	OwnerType  string    `json:"owner_type"`
	ExpiresAt  *string   `json:"expires_at,omitempty"`
	LastUsedAt *string   `json:"last_used_at,omitempty"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
}

// CreateClientSecretResponse is the output DTO for a newly created client secret.
type CreateClientSecretResponse struct {
	ID          string    `json:"id"`
	AppID       string    `json:"app_id"`
	PlainSecret string    `json:"secret"` // only returned once
	ExpiresAt   *string   `json:"expires_at,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// ─── Application Service ───

// CredentialService orchestrates credential management operations.
type CredentialService struct {
	passwordRepo     domain.PasswordRepository
	apiKeyRepo       domain.ApiKeyRepository
	clientSecretRepo domain.ClientSecretRepository
}

// NewCredentialService creates a new CredentialService.
func NewCredentialService(
	passwordRepo domain.PasswordRepository,
	apiKeyRepo domain.ApiKeyRepository,
	clientSecretRepo domain.ClientSecretRepository,
) *CredentialService {
	return &CredentialService{
		passwordRepo:     passwordRepo,
		apiKeyRepo:       apiKeyRepo,
		clientSecretRepo: clientSecretRepo,
	}
}

// SetPassword hashes and stores a password for the given user.
func (s *CredentialService) SetPassword(ctx context.Context, userID, plaintext string) error {
	if userID == "" {
		return fmt.Errorf("user ID is required")
	}

	hashed, err := domain.NewHashedPassword(plaintext)
	if err != nil {
		return fmt.Errorf("set password: %w", err)
	}

	if err := s.passwordRepo.Upsert(userID, hashed); err != nil {
		return fmt.Errorf("persist password: %w", err)
	}

	log.Printf("[CredentialService] Password set for user=%s", userID)
	return nil
}

// VerifyPassword verifies a plaintext password against the stored hash.
func (s *CredentialService) VerifyPassword(ctx context.Context, userID, plaintext string) error {
	if userID == "" {
		return fmt.Errorf("user ID is required")
	}

	hashed, err := s.passwordRepo.FindByUserID(userID)
	if err != nil {
		return fmt.Errorf("find password: %w", err)
	}
	if hashed == nil {
		return fmt.Errorf("no password set for user %s", userID)
	}

	return hashed.Verify(plaintext)
}

// CreateApiKey creates a new API key and returns the plaintext key (shown only once).
func (s *CredentialService) CreateApiKey(ctx context.Context, req CreateApiKeyRequest) (*CreateApiKeyResponse, error) {
	keyID := uuid.New().String()

	var expiresAt *time.Time
	if req.ExpiresIn != nil && *req.ExpiresIn > 0 {
		t := time.Now().UTC().Add(time.Duration(*req.ExpiresIn) * time.Second)
		expiresAt = &t
	}

	plainKey, key, err := domain.NewApiKey(keyID, req.Name, req.OwnerID, req.OwnerType, req.Scopes, expiresAt)
	if err != nil {
		return nil, fmt.Errorf("create api key: %w", err)
	}

	if err := s.apiKeyRepo.Create(key); err != nil {
		return nil, fmt.Errorf("persist api key: %w", err)
	}

	log.Printf("[CredentialService] API key created id=%s prefix=%s owner=%s", key.ID, key.KeyPrefix, key.OwnerID)

	resp := &CreateApiKeyResponse{
		ID:        key.ID,
		Name:      key.Name,
		PlainKey:  plainKey,
		KeyPrefix: key.KeyPrefix,
		Scopes:    key.Scopes,
		OwnerID:   key.OwnerID,
		OwnerType: key.OwnerType,
		CreatedAt: key.CreatedAt,
	}
	if key.ExpiresAt != nil {
		formatted := key.ExpiresAt.Format(time.RFC3339)
		resp.ExpiresAt = &formatted
	}
	return resp, nil
}

// RevokeApiKey revokes an API key by ID.
func (s *CredentialService) RevokeApiKey(ctx context.Context, keyID string) error {
	key, err := s.apiKeyRepo.FindByID(keyID)
	if err != nil {
		return fmt.Errorf("find api key: %w", err)
	}
	if key == nil {
		return fmt.Errorf("api key %s not found", keyID)
	}

	if err := key.Revoke(); err != nil {
		return err
	}

	if err := s.apiKeyRepo.Update(key); err != nil {
		return fmt.Errorf("update api key: %w", err)
	}

	log.Printf("[CredentialService] API key revoked id=%s", keyID)
	return nil
}

// ListApiKeys returns all API keys for a given owner (without plaintext keys).
func (s *CredentialService) ListApiKeys(ctx context.Context, ownerID string) ([]*ApiKeyResponse, error) {
	keys, err := s.apiKeyRepo.FindByOwner(ownerID)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}

	responses := make([]*ApiKeyResponse, len(keys))
	for i, k := range keys {
		responses[i] = toApiKeyResponse(k)
	}
	return responses, nil
}

// ValidateApiKey validates an API key by its prefix and plaintext key.
func (s *CredentialService) ValidateApiKey(ctx context.Context, keyPrefix, plainKey string) (*ApiKeyResponse, error) {
	keys, err := s.apiKeyRepo.FindByPrefix(keyPrefix)
	if err != nil {
		return nil, fmt.Errorf("find api keys by prefix: %w", err)
	}

	for _, key := range keys {
		if key.Status != domain.ApiKeyStatusActive {
			continue
		}
		if key.IsExpired() {
			continue
		}
		if domain.VerifyKey(plainKey, key.KeyHash) {
			key.MarkUsed()
			if err := s.apiKeyRepo.Update(key); err != nil {
				log.Printf("[CredentialService] WARNING: failed to update last_used_at for key %s: %v", key.ID, err)
			}
			return toApiKeyResponse(key), nil
		}
	}

	return nil, fmt.Errorf("invalid api key")
}

// CreateClientSecret creates a new client secret for an application.
func (s *CredentialService) CreateClientSecret(ctx context.Context, appID string) (*CreateClientSecretResponse, error) {
	if appID == "" {
		return nil, fmt.Errorf("app ID is required")
	}

	secretID := uuid.New().String()
	plainSecret, secret, err := domain.NewClientSecret(secretID, appID, nil)
	if err != nil {
		return nil, fmt.Errorf("create client secret: %w", err)
	}

	if err := s.clientSecretRepo.Create(secret); err != nil {
		return nil, fmt.Errorf("persist client secret: %w", err)
	}

	log.Printf("[CredentialService] Client secret created id=%s app=%s", secret.ID, secret.AppID)

	return &CreateClientSecretResponse{
		ID:          secret.ID,
		AppID:       secret.AppID,
		PlainSecret: plainSecret,
		CreatedAt:   secret.CreatedAt,
	}, nil
}

// RotateClientSecret revokes the current active secret and creates a new one.
func (s *CredentialService) RotateClientSecret(ctx context.Context, appID string) (*CreateClientSecretResponse, error) {
	if appID == "" {
		return nil, fmt.Errorf("app ID is required")
	}

	// Revoke the current active secret
	current, err := s.clientSecretRepo.FindActiveByAppID(appID)
	if err != nil {
		return nil, fmt.Errorf("find active secret: %w", err)
	}
	if current != nil {
		if err := current.Rotate(); err != nil {
			return nil, fmt.Errorf("rotate secret: %w", err)
		}
		if err := s.clientSecretRepo.Update(current); err != nil {
			return nil, fmt.Errorf("update revoked secret: %w", err)
		}
	}

	// Create a new secret
	return s.CreateClientSecret(ctx, appID)
}

// ─── Mappers ───

func toApiKeyResponse(k *domain.ApiKey) *ApiKeyResponse {
	resp := &ApiKeyResponse{
		ID:        k.ID,
		Name:      k.Name,
		KeyPrefix: k.KeyPrefix,
		Scopes:    k.Scopes,
		OwnerID:   k.OwnerID,
		OwnerType: k.OwnerType,
		Status:    k.Status,
		CreatedAt: k.CreatedAt,
	}
	if k.ExpiresAt != nil {
		formatted := k.ExpiresAt.Format(time.RFC3339)
		resp.ExpiresAt = &formatted
	}
	if k.LastUsedAt != nil {
		formatted := k.LastUsedAt.Format(time.RFC3339)
		resp.LastUsedAt = &formatted
	}
	return resp
}
