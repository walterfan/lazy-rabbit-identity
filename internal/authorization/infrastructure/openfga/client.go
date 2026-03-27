// Package openfga provides an OpenFGA client implementation of the AuthzService interface.
// It communicates with the OpenFGA REST API for relationship-based access control.
package openfga

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/walterfan/lazy-rabbit-identity/internal/authorization/domain"
)

// Default configuration values.
const (
	DefaultTimeout    = 10 * time.Second
	DefaultMaxRetries = 3
	RetryBackoff      = 500 * time.Millisecond
)

// Config holds the OpenFGA client configuration.
type Config struct {
	APIURL          string
	StoreID         string
	AuthorizationModelID string
	Timeout         time.Duration
	MaxRetries      int
}

// Client implements domain.AuthzService using the OpenFGA REST API.
type Client struct {
	httpClient *http.Client
	config     Config
}

// NewClient creates a new OpenFGA client with the given configuration.
func NewClient(config Config) *Client {
	if config.Timeout == 0 {
		config.Timeout = DefaultTimeout
	}
	if config.MaxRetries == 0 {
		config.MaxRetries = DefaultMaxRetries
	}

	return &Client{
		httpClient: &http.Client{
			Timeout: config.Timeout,
		},
		config: config,
	}
}

// ─── OpenFGA API request/response types ───

type checkRequestBody struct {
	TupleKey tupleKey `json:"tuple_key"`
	AuthorizationModelID string `json:"authorization_model_id,omitempty"`
}

type checkResponseBody struct {
	Allowed bool `json:"allowed"`
}

type tupleKey struct {
	User     string `json:"user"`
	Relation string `json:"relation"`
	Object   string `json:"object"`
}

type writeRequestBody struct {
	Writes  *tupleKeys `json:"writes,omitempty"`
	Deletes *tupleKeys `json:"deletes,omitempty"`
	AuthorizationModelID string `json:"authorization_model_id,omitempty"`
}

type tupleKeys struct {
	TupleKeys []tupleKey `json:"tuple_keys"`
}

type listObjectsRequestBody struct {
	User       string `json:"user"`
	Relation   string `json:"relation"`
	Type       string `json:"type"`
	AuthorizationModelID string `json:"authorization_model_id,omitempty"`
}

type listObjectsResponseBody struct {
	Objects []string `json:"objects"`
}

// ─── AuthzService implementation ───

// Check determines whether the given user has the specified relation on the object.
func (c *Client) Check(ctx context.Context, req domain.CheckRequest) (*domain.CheckResponse, error) {
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("validate check request: %w", err)
	}

	body := checkRequestBody{
		TupleKey: tupleKey{
			User:     req.User,
			Relation: req.Relation,
			Object:   req.Object,
		},
		AuthorizationModelID: c.config.AuthorizationModelID,
	}

	url := fmt.Sprintf("%s/stores/%s/check", c.config.APIURL, c.config.StoreID)

	var resp checkResponseBody
	if err := c.doWithRetry(ctx, http.MethodPost, url, body, &resp); err != nil {
		return nil, fmt.Errorf("openfga check: %w", err)
	}

	return &domain.CheckResponse{Allowed: resp.Allowed}, nil
}

// WriteTuples atomically writes and/or deletes relationship tuples.
func (c *Client) WriteTuples(ctx context.Context, writes []domain.Tuple, deletes []domain.Tuple) error {
	// Validate all tuples
	for i := range writes {
		if err := writes[i].Validate(); err != nil {
			return fmt.Errorf("validate write tuple %d: %w", i, err)
		}
	}
	for i := range deletes {
		if err := deletes[i].Validate(); err != nil {
			return fmt.Errorf("validate delete tuple %d: %w", i, err)
		}
	}

	body := writeRequestBody{
		AuthorizationModelID: c.config.AuthorizationModelID,
	}

	if len(writes) > 0 {
		keys := make([]tupleKey, len(writes))
		for i, t := range writes {
			keys[i] = tupleKey{User: t.User, Relation: t.Relation, Object: t.Object}
		}
		body.Writes = &tupleKeys{TupleKeys: keys}
	}

	if len(deletes) > 0 {
		keys := make([]tupleKey, len(deletes))
		for i, t := range deletes {
			keys[i] = tupleKey{User: t.User, Relation: t.Relation, Object: t.Object}
		}
		body.Deletes = &tupleKeys{TupleKeys: keys}
	}

	url := fmt.Sprintf("%s/stores/%s/write", c.config.APIURL, c.config.StoreID)

	if err := c.doWithRetry(ctx, http.MethodPost, url, body, nil); err != nil {
		return fmt.Errorf("openfga write tuples: %w", err)
	}

	return nil
}

// ListObjects returns all objects of the given type that the user has the specified relation on.
func (c *Client) ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error) {
	body := listObjectsRequestBody{
		User:                 user,
		Relation:             relation,
		Type:                 objectType,
		AuthorizationModelID: c.config.AuthorizationModelID,
	}

	url := fmt.Sprintf("%s/stores/%s/list-objects", c.config.APIURL, c.config.StoreID)

	var resp listObjectsResponseBody
	if err := c.doWithRetry(ctx, http.MethodPost, url, body, &resp); err != nil {
		return nil, fmt.Errorf("openfga list objects: %w", err)
	}

	return resp.Objects, nil
}

// ListRelations returns all relations the user has on the given object.
// Note: OpenFGA does not have a native list-relations endpoint, so we check
// a predefined set of common relations.
func (c *Client) ListRelations(ctx context.Context, user, object string) ([]string, error) {
	// Common relations to check
	commonRelations := []string{"owner", "admin", "editor", "viewer", "member",
		"can_view", "can_edit", "can_delete", "can_manage"}

	var relations []string
	for _, rel := range commonRelations {
		resp, err := c.Check(ctx, domain.CheckRequest{
			User:     user,
			Relation: rel,
			Object:   object,
		})
		if err != nil {
			// Skip relations that don't exist in the model
			continue
		}
		if resp.Allowed {
			relations = append(relations, rel)
		}
	}

	return relations, nil
}

// ─── HTTP helpers ───

// doWithRetry performs an HTTP request with retry logic.
func (c *Client) doWithRetry(ctx context.Context, method, url string, reqBody interface{}, respBody interface{}) error {
	var lastErr error

	for attempt := 0; attempt <= c.config.MaxRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(RetryBackoff * time.Duration(attempt)):
			}
		}

		err := c.doRequest(ctx, method, url, reqBody, respBody)
		if err == nil {
			return nil
		}
		lastErr = err
	}

	return fmt.Errorf("after %d retries: %w", c.config.MaxRetries, lastErr)
}

// doRequest performs a single HTTP request.
func (c *Client) doRequest(ctx context.Context, method, url string, reqBody interface{}, respBody interface{}) error {
	var bodyReader io.Reader
	if reqBody != nil {
		jsonBytes, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(jsonBytes)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute request: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("openfga API error (status %d): %s", resp.StatusCode, string(respBytes))
	}

	if respBody != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, respBody); err != nil {
			return fmt.Errorf("unmarshal response: %w", err)
		}
	}

	return nil
}
