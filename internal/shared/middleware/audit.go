// audit.go provides audit logging middleware that records write operations (POST, PUT, PATCH, DELETE).
package middleware

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"time"
)

// AuditEntry represents a single audit log record.
type AuditEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	RequestID  string    `json:"request_id"`
	UserID     string    `json:"user_id"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	StatusCode int       `json:"status_code"`
	RequestBody string   `json:"request_body,omitempty"`
	RemoteAddr string    `json:"remote_addr"`
}

// AuditStore is the interface for persisting audit log entries.
type AuditStore interface {
	// Save persists an audit entry. Implementations may write to a database, file, or message queue.
	Save(entry AuditEntry) error
}

// LogAuditStore is a simple AuditStore that writes to the standard logger.
type LogAuditStore struct{}

// Save logs the audit entry as JSON to the standard logger.
func (s *LogAuditStore) Save(entry AuditEntry) error {
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	log.Printf("[AUDIT] %s", string(data))
	return nil
}

// AuditConfig holds configuration for the audit middleware.
type AuditConfig struct {
	// Store is the audit store implementation.
	Store AuditStore
	// MaxBodySize is the maximum request body size to capture (in bytes). Default: 4096.
	MaxBodySize int
	// SkipPaths are paths that should not be audited.
	SkipPaths []string
}

// Audit creates an audit logging middleware.
// It captures write operations (POST, PUT, PATCH, DELETE) and records them via the AuditStore.
func Audit(config AuditConfig) func(http.Handler) http.Handler {
	if config.MaxBodySize <= 0 {
		config.MaxBodySize = 4096
	}

	skipSet := make(map[string]bool, len(config.SkipPaths))
	for _, p := range config.SkipPaths {
		skipSet[p] = true
	}

	// writeMethods are the HTTP methods that trigger audit logging.
	writeMethods := map[string]bool{
		http.MethodPost:   true,
		http.MethodPut:    true,
		http.MethodPatch:  true,
		http.MethodDelete: true,
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Only audit write operations
			if !writeMethods[r.Method] {
				next.ServeHTTP(w, r)
				return
			}

			// Skip configured paths
			if skipSet[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}

			// Capture request body (limited size)
			var bodyStr string
			if r.Body != nil {
				bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, int64(config.MaxBodySize)))
				if err == nil {
					bodyStr = string(bodyBytes)
					// Restore the body for downstream handlers
					r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				}
			}

			// Wrap response writer to capture status code
			recorder := &statusRecorder{
				ResponseWriter: w,
				statusCode:     http.StatusOK,
			}

			// Serve the request
			next.ServeHTTP(recorder, r)

			// Build audit entry
			requestID := GetRequestID(r.Context())
			userID, _ := GetUserID(r.Context())

			entry := AuditEntry{
				Timestamp:   time.Now().UTC(),
				RequestID:   requestID,
				UserID:      userID,
				Method:      r.Method,
				Path:        r.URL.Path,
				StatusCode:  recorder.statusCode,
				RequestBody: bodyStr,
				RemoteAddr:  r.RemoteAddr,
			}

			// Save audit entry asynchronously to avoid blocking the response
			go func() {
				if err := config.Store.Save(entry); err != nil {
					log.Printf("[AUDIT] failed to save audit entry: %v", err)
				}
			}()
		})
	}
}
