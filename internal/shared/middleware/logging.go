// logging.go provides structured JSON logging middleware for HTTP requests.
package middleware

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// LogEntry represents a structured log entry for an HTTP request.
type LogEntry struct {
	Timestamp  string `json:"timestamp"`
	RequestID  string `json:"request_id"`
	UserID     string `json:"user_id,omitempty"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Query      string `json:"query,omitempty"`
	Status     int    `json:"status"`
	Duration   string `json:"duration"`
	DurationMs int64  `json:"duration_ms"`
	RemoteAddr string `json:"remote_addr"`
	UserAgent  string `json:"user_agent,omitempty"`
}

// statusRecorder wraps http.ResponseWriter to capture the status code.
type statusRecorder struct {
	http.ResponseWriter
	statusCode int
}

// WriteHeader captures the status code before writing it.
func (r *statusRecorder) WriteHeader(code int) {
	r.statusCode = code
	r.ResponseWriter.WriteHeader(code)
}

// Logging creates a structured logging middleware.
// It assigns a unique request ID, logs the request method, path, status, and duration in JSON format.
func Logging() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			// Generate or extract request ID
			requestID := r.Header.Get("X-Request-ID")
			if requestID == "" {
				requestID = uuid.New().String()
			}

			// Set request ID in response header
			w.Header().Set("X-Request-ID", requestID)

			// Inject request ID into context
			ctx := context.WithValue(r.Context(), RequestIDContextKey, requestID)
			r = r.WithContext(ctx)

			// Wrap response writer to capture status code
			recorder := &statusRecorder{
				ResponseWriter: w,
				statusCode:     http.StatusOK,
			}

			// Serve the request
			next.ServeHTTP(recorder, r)

			// Extract user ID from context (if authenticated)
			userID, _ := GetUserID(r.Context())

			duration := time.Since(start)

			// Build structured log entry
			entry := LogEntry{
				Timestamp:  start.UTC().Format(time.RFC3339Nano),
				RequestID:  requestID,
				UserID:     userID,
				Method:     r.Method,
				Path:       r.URL.Path,
				Query:      r.URL.RawQuery,
				Status:     recorder.statusCode,
				Duration:   duration.String(),
				DurationMs: duration.Milliseconds(),
				RemoteAddr: r.RemoteAddr,
				UserAgent:  r.UserAgent(),
			}

			// Output as JSON
			logJSON, err := json.Marshal(entry)
			if err != nil {
				log.Printf("[HTTP] %s %s %d %s", r.Method, r.URL.Path, recorder.statusCode, duration)
				return
			}
			log.Println(string(logJSON))
		})
	}
}

// GetRequestID extracts the request ID from the context.
func GetRequestID(ctx context.Context) string {
	id, _ := ctx.Value(RequestIDContextKey).(string)
	return id
}
