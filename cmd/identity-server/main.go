package main

import (
	"database/sql"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	_ "github.com/lib/pq"

	"github.com/walterfan/lazy-rabbit-identity/internal/workload/application"
	"github.com/walterfan/lazy-rabbit-identity/internal/workload/infrastructure/postgres"
	"github.com/walterfan/lazy-rabbit-identity/internal/workload/infrastructure/spire"
	workloadhttp "github.com/walterfan/lazy-rabbit-identity/internal/workload/interfaces/http"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("Starting Lazy Rabbit Identity Server (Workload Identity MVP)...")

	// ─── Configuration ───
	dbURL := getEnv("DATABASE_URL", "postgres://spire:spire-secret@localhost:5432/spire?sslmode=disable")
	listenAddr := getEnv("LISTEN_ADDR", ":8080")
	spireSocket := getEnv("SPIRE_SERVER_SOCKET", "/tmp/spire-server/private/api.sock")
	trustDomain := getEnv("TRUST_DOMAIN", "lazy-rabbit-studio.top")

	// ─── Database ───
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		log.Fatalf("Failed to open database: %v", err)
	}
	defer db.Close()

	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	// Wait for database to be ready
	for i := 0; i < 30; i++ {
		if err := db.Ping(); err == nil {
			log.Println("Database connected")
			break
		}
		log.Printf("Waiting for database... (%d/30)", i+1)
		time.Sleep(2 * time.Second)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("Database not ready after 60s: %v", err)
	}

	// ─── Run migrations ───
	if err := runMigrations(db); err != nil {
		log.Fatalf("Failed to run migrations: %v", err)
	}

	// ─── Repositories ───
	entryRepo := postgres.NewWorkloadEntryRepo(db)
	domainRepo := postgres.NewTrustDomainRepo(db)

	// ─── SPIRE Client ───
	spireClient := spire.NewClient(spireSocket, trustDomain)

	// ─── Application Service ───
	workloadService := application.NewWorkloadService(entryRepo, domainRepo, spireClient)

	// ─── HTTP Server ───
	router := mux.NewRouter()
	router.Use(loggingMiddleware)

	handler := workloadhttp.NewHandler(workloadService)
	handler.RegisterRoutes(router)

	server := &http.Server{
		Addr:         listenAddr,
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// ─── Graceful shutdown ───
	go func() {
		log.Printf("Identity Server listening on %s", listenAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down server...")
	server.Close()
	log.Println("Server stopped")
}

func runMigrations(db *sql.DB) error {
	migrations := []string{
		`CREATE TABLE IF NOT EXISTS trust_domains (
			id VARCHAR(64) PRIMARY KEY,
			name VARCHAR(255) NOT NULL UNIQUE,
			description TEXT DEFAULT '',
			bundle_endpoint TEXT DEFAULT '',
			status VARCHAR(20) NOT NULL DEFAULT 'active',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
		`CREATE TABLE IF NOT EXISTS workload_entries (
			id VARCHAR(64) PRIMARY KEY,
			spiffe_id TEXT NOT NULL,
			parent_id TEXT NOT NULL,
			selectors JSONB NOT NULL DEFAULT '[]',
			trust_domain VARCHAR(255) NOT NULL,
			ttl_seconds INTEGER NOT NULL DEFAULT 3600,
			dns_names JSONB NOT NULL DEFAULT '[]',
			org_id VARCHAR(64) NOT NULL DEFAULT '',
			status VARCHAR(20) NOT NULL DEFAULT 'active',
			spire_entry_id VARCHAR(255) DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
		`CREATE INDEX IF NOT EXISTS idx_workload_entries_spiffe_id ON workload_entries(spiffe_id)`,
		`CREATE INDEX IF NOT EXISTS idx_workload_entries_org_id ON workload_entries(org_id)`,
		`CREATE INDEX IF NOT EXISTS idx_workload_entries_trust_domain ON workload_entries(trust_domain)`,
	}

	for _, m := range migrations {
		if _, err := db.Exec(m); err != nil {
			return err
		}
	}
	log.Println("Database migrations completed")
	return nil
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("[HTTP] %s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
