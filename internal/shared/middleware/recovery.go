// recovery.go provides panic recovery middleware that catches panics and returns a 500 error.
package middleware

import (
	"encoding/json"
	"log"
	"net/http"
	"runtime/debug"
)

// Recovery creates a middleware that recovers from panics.
// When a panic occurs, it logs the stack trace and returns a 500 Internal Server Error
// with a JSON error body, preventing the server from crashing.
func Recovery() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if err := recover(); err != nil {
					// Log the panic with stack trace
					requestID := GetRequestID(r.Context())
					log.Printf("[PANIC] request_id=%s method=%s path=%s error=%v\n%s",
						requestID, r.Method, r.URL.Path, err, debug.Stack())

					// Return 500 error
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusInternalServerError)
					json.NewEncoder(w).Encode(map[string]interface{}{
						"data": nil,
						"error": map[string]string{
							"code":    "INTERNAL_ERROR",
							"message": "internal server error",
						},
					})
				}
			}()

			next.ServeHTTP(w, r)
		})
	}
}
