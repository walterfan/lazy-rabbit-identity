package spire

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strings"

	"github.com/walterfan/lazy-rabbit-identity/internal/workload/domain"
)

// Client wraps the SPIRE Server Registration API using the spire-server CLI.
// For the MVP, we shell out to the spire-server binary via the UDS socket.
// In production, this would use the SPIRE Server gRPC API directly.
type Client struct {
	socketPath  string
	trustDomain string
	binaryPath  string
}

// NewClient creates a new SPIRE Server API client
func NewClient(socketPath string, trustDomain string) *Client {
	return &Client{
		socketPath:  socketPath,
		trustDomain: trustDomain,
		binaryPath:  "/opt/spire/bin/spire-server",
	}
}

// SetBinaryPath overrides the default spire-server binary path (useful for testing)
func (c *Client) SetBinaryPath(path string) {
	c.binaryPath = path
}

// HealthCheck verifies the SPIRE server is reachable
func (c *Client) HealthCheck(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, c.binaryPath, "healthcheck",
		"-socketPath", c.socketPath,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("SPIRE server health check failed: %s: %w", string(output), err)
	}
	log.Printf("[SPIRE Client] Health check passed")
	return nil
}

// CreateEntry registers a new workload entry in SPIRE Server
func (c *Client) CreateEntry(ctx context.Context, entry *domain.WorkloadEntry) (string, error) {
	args := []string{
		"entry", "create",
		"-socketPath", c.socketPath,
		"-spiffeID", string(entry.SpiffeId),
		"-parentID", string(entry.ParentId),
		"-ttl", fmt.Sprintf("%d", int(entry.TTL.Seconds())),
	}

	// Add selectors
	for _, s := range entry.Selectors {
		args = append(args, "-selector", fmt.Sprintf("%s:%s", s.Type, s.Value))
	}

	// Add DNS names
	for _, dns := range entry.DnsNames {
		args = append(args, "-dns", dns)
	}

	cmd := exec.CommandContext(ctx, c.binaryPath, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("create SPIRE entry: %s: %w", string(output), err)
	}

	// Parse entry ID from output (format: "Entry ID         : <id>")
	entryId := parseEntryId(string(output))
	log.Printf("[SPIRE Client] Created entry: id=%s spiffe_id=%s", entryId, entry.SpiffeId)
	return entryId, nil
}

// DeleteEntry removes a workload entry from SPIRE Server
func (c *Client) DeleteEntry(ctx context.Context, entryId string) error {
	cmd := exec.CommandContext(ctx, c.binaryPath, "entry", "delete",
		"-socketPath", c.socketPath,
		"-entryID", entryId,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("delete SPIRE entry %s: %s: %w", entryId, string(output), err)
	}
	log.Printf("[SPIRE Client] Deleted entry: id=%s", entryId)
	return nil
}

// ListEntries lists all registration entries from SPIRE Server
func (c *Client) ListEntries(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, c.binaryPath, "entry", "show",
		"-socketPath", c.socketPath,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("list SPIRE entries: %s: %w", string(output), err)
	}
	return string(output), nil
}

// GetAgentToken generates a join token for SPIRE Agent attestation
func (c *Client) GetAgentToken(ctx context.Context, ttlSeconds int) (string, error) {
	cmd := exec.CommandContext(ctx, c.binaryPath, "token", "generate",
		"-socketPath", c.socketPath,
		"-ttl", fmt.Sprintf("%d", ttlSeconds),
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("generate join token: %s: %w", string(output), err)
	}

	// Parse token from output (format: "Token: <token>")
	token := parseToken(string(output))
	log.Printf("[SPIRE Client] Generated join token (expires in %ds)", ttlSeconds)
	return token, nil
}

// GetBundle retrieves the trust bundle from SPIRE Server
func (c *Client) GetBundle(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, c.binaryPath, "bundle", "show",
		"-socketPath", c.socketPath,
		"-format", "pem",
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("get bundle: %s: %w", string(output), err)
	}
	return string(output), nil
}

// parseEntryId extracts the entry ID from spire-server CLI output
func parseEntryId(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Entry ID") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return ""
}

// parseToken extracts the token from spire-server CLI output
func parseToken(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Token:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Token:"))
		}
	}
	return strings.TrimSpace(output)
}
