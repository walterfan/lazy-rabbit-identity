// Package main is the entry point for the Lazy Rabbit Identity Server.
// It bootstraps all bounded contexts (Workload, Organization, Audit, Authentication),
// connects to PostgreSQL, runs database migrations, registers HTTP routes,
// applies the middleware chain, and starts the server with graceful shutdown.
package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"io/ioutil"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	_ "github.com/lib/pq"

	// Audit BC
	auditApp "github.com/walterfan/lazy-rabbit-identity/internal/audit/application"
	auditPostgres "github.com/walterfan/lazy-rabbit-identity/internal/audit/infrastructure/postgres"
	auditHTTP "github.com/walterfan/lazy-rabbit-identity/internal/audit/interfaces/http"

	// Authentication BC
	authApp "github.com/walterfan/lazy-rabbit-identity/internal/authentication/application"
	authDomain "github.com/walterfan/lazy-rabbit-identity/internal/authentication/domain"
	authJWT "github.com/walterfan/lazy-rabbit-identity/internal/authentication/infrastructure/jwt"
	authPostgres "github.com/walterfan/lazy-rabbit-identity/internal/authentication/infrastructure/postgres"
	authHTTP "github.com/walterfan/lazy-rabbit-identity/internal/authentication/interfaces/http"

	// Authorization BC
	authzDomain "github.com/walterfan/lazy-rabbit-identity/internal/authorization/domain"
	authzOpenFGA "github.com/walterfan/lazy-rabbit-identity/internal/authorization/infrastructure/openfga"

	// Organization BC
	orgApp "github.com/walterfan/lazy-rabbit-identity/internal/organization/application"
	orgDomain "github.com/walterfan/lazy-rabbit-identity/internal/organization/domain"
	orgPostgres "github.com/walterfan/lazy-rabbit-identity/internal/organization/infrastructure/postgres"
	orgHTTP "github.com/walterfan/lazy-rabbit-identity/internal/organization/interfaces/http"

	// Shared middleware
	"github.com/walterfan/lazy-rabbit-identity/internal/shared/middleware"

	tokenpkg "github.com/walterfan/lazy-rabbit-identity/pkg/token"

	// Workload BC
	workloadApp "github.com/walterfan/lazy-rabbit-identity/internal/workload/application"
	workloadPostgres "github.com/walterfan/lazy-rabbit-identity/internal/workload/infrastructure/postgres"
	workloadSpire "github.com/walterfan/lazy-rabbit-identity/internal/workload/infrastructure/spire"
	workloadHTTP "github.com/walterfan/lazy-rabbit-identity/internal/workload/interfaces/http"
	"golang.org/x/crypto/bcrypt"
)

// ─── Configuration ───

// Config holds all configuration for the identity server.
type Config struct {
	Server       ServerConfig
	Database     DatabaseConfig
	JWT          JWTConfig
	OpenFGA      OpenFGAConfig
	SPIRE        SPIREConfig
	Log          LogConfig
	DevBootstrap DevBootstrapConfig
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Port         string
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	IdleTimeout  time.Duration
}

// DatabaseConfig holds PostgreSQL connection settings.
type DatabaseConfig struct {
	URL             string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

// JWTConfig holds JWT token settings.
type JWTConfig struct {
	Issuer          string
	Audience        string
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	PrivateKeyPath  string
}

// OpenFGAConfig holds OpenFGA authorization service settings.
type OpenFGAConfig struct {
	APIURL               string
	StoreID              string
	AuthorizationModelID string
}

// SPIREConfig holds SPIRE workload identity settings.
type SPIREConfig struct {
	AgentSocket  string
	ServerSocket string
	TrustDomain  string
}

// LogConfig holds logging settings.
type LogConfig struct {
	Level  string
	Format string
}

// DevBootstrapConfig controls optional local-development bootstrap behavior.
type DevBootstrapConfig struct {
	Enabled      bool
	OrgID        string
	OrgName      string
	OrgSlug      string
	UserID       string
	ClientID     string
	ClientName   string
	ClientSecret string
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("╔══════════════════════════════════════════════════════╗")
	log.Println("║   Lazy Rabbit Identity Server                       ║")
	log.Println("║   All Bounded Contexts: Workload · Org · Auth · Audit ║")
	log.Println("╚══════════════════════════════════════════════════════╝")

	// ─── Load Configuration ───
	cfg := loadConfig()
	log.Printf("[Config] Server port=%s, DB=%s", cfg.Server.Port, maskDSN(cfg.Database.URL))

	// ─── Connect to PostgreSQL ───
	db, err := sql.Open("postgres", cfg.Database.URL)
	if err != nil {
		log.Fatalf("Failed to open database: %v", err)
	}
	defer db.Close()

	db.SetMaxOpenConns(cfg.Database.MaxOpenConns)
	db.SetMaxIdleConns(cfg.Database.MaxIdleConns)
	db.SetConnMaxLifetime(cfg.Database.ConnMaxLifetime)

	// Wait for database to be ready
	if err := waitForDB(db, 30); err != nil {
		log.Fatalf("Database not ready: %v", err)
	}
	log.Println("[Database] Connected successfully")

	// ─── Run Database Migrations ───
	migrationsDir := getEnv("MIGRATIONS_DIR", "migrations")
	if err := runMigrations(db, migrationsDir); err != nil {
		log.Fatalf("Failed to run migrations: %v", err)
	}
	log.Println("[Migrations] Completed successfully")

	// ─── Initialize Repositories ───
	// Organization BC
	orgRepo := orgPostgres.NewOrgRepo(db)
	membershipRepo := orgPostgres.NewMembershipRepo(db)

	// Authentication BC
	clientRepo := authPostgres.NewOAuthClientRepo(db)
	sessionRepo := authPostgres.NewAuthSessionRepo(db)

	// Workload BC
	workloadEntryRepo := workloadPostgres.NewWorkloadEntryRepo(db)
	trustDomainRepo := workloadPostgres.NewTrustDomainRepo(db)

	// Audit BC
	auditEventRepo := auditPostgres.NewAuditEventRepo(db)

	// ─── Initialize Infrastructure Clients ───
	spireClient := workloadSpire.NewClient(cfg.SPIRE.ServerSocket, cfg.SPIRE.TrustDomain)

	privateKey, err := tokenpkg.LoadPrivateKey(cfg.JWT.PrivateKeyPath)
	if err != nil {
		log.Fatalf("Failed to load JWT private key: %v", err)
	}
	tokenService := authJWT.NewTokenService(privateKey, "main", cfg.JWT.Issuer)

	var authzClient *authzOpenFGA.Client
	if cfg.OpenFGA.StoreID != "" {
		authzClient = authzOpenFGA.NewClient(authzOpenFGA.Config{
			APIURL:               cfg.OpenFGA.APIURL,
			StoreID:              cfg.OpenFGA.StoreID,
			AuthorizationModelID: cfg.OpenFGA.AuthorizationModelID,
		})
	}

	if cfg.DevBootstrap.Enabled {
		if err := bootstrapDevEnvironment(context.Background(), &cfg, orgRepo, membershipRepo, clientRepo, tokenService); err != nil {
			log.Fatalf("Failed to bootstrap development environment: %v", err)
		}
		if cfg.OpenFGA.StoreID != "" {
			authzClient = authzOpenFGA.NewClient(authzOpenFGA.Config{
				APIURL:               cfg.OpenFGA.APIURL,
				StoreID:              cfg.OpenFGA.StoreID,
				AuthorizationModelID: cfg.OpenFGA.AuthorizationModelID,
			})
		}
	}

	// ─── Initialize Application Services ───
	orgService := orgApp.NewOrgService(orgRepo, membershipRepo)
	authService := authApp.NewAuthService(clientRepo, sessionRepo, tokenService, cfg.JWT.Issuer, cfg.JWT.Audience)
	workloadService := workloadApp.NewWorkloadService(workloadEntryRepo, trustDomainRepo, spireClient, authzClient)
	auditService := auditApp.NewAuditService(auditEventRepo)

	// ─── Initialize HTTP Handlers ───
	orgHandler := orgHTTP.NewHandler(orgService)
	authHandler := authHTTP.NewHandler(authService, tokenService, cfg.JWT.Issuer)
	workloadHandler := workloadHTTP.NewHandler(workloadService)
	auditHandler := auditHTTP.NewAuditHandler(auditService)

	// ─── Build Router ───
	router := mux.NewRouter()

	// Apply middleware chain: Recovery → Logging → CORS → (Auth → Audit per-route)
	router.Use(recoveryMiddleware)
	router.Use(middleware.Logging())
	router.Use(middleware.CORS(middleware.DefaultCORSConfig()))
	router.Use(middleware.JWTAuth(middleware.JWTConfig{
		PublicKey: tokenService.PublicKey(),
		Issuer:    cfg.JWT.Issuer,
		Audience:  cfg.JWT.Audience,
		SkipPaths: []string{
			"/health",
			"/ready",
			"/.well-known/openid-configuration",
			"/.well-known/jwks.json",
			"/v1/.well-known/openid-configuration",
			"/v1/.well-known/jwks.json",
			"/v1/oauth/token",
		},
	}))

	if cfg.OpenFGA.StoreID != "" {
		router.Use(middleware.Authz(middleware.AuthzConfig{
			Checker:          openFGAChecker{client: authzClient},
			ResourceResolver: resolveAuthzResource,
			RelationResolver: middleware.DefaultRelationResolver,
			SkipPaths: []string{
				"/health",
				"/ready",
				"/.well-known/openid-configuration",
				"/.well-known/jwks.json",
				"/v1/.well-known/openid-configuration",
				"/v1/.well-known/jwks.json",
				"/v1/oauth/token",
			},
		}))
		log.Printf("[Authz] OpenFGA authorization middleware enabled: api=%s store=%s model=%s", cfg.OpenFGA.APIURL, cfg.OpenFGA.StoreID, cfg.OpenFGA.AuthorizationModelID)
	} else {
		log.Printf("[Authz] OpenFGA authorization middleware disabled: OPENFGA_STORE_ID is not set")
	}

	// Register health endpoint (no auth required)
	router.HandleFunc("/health", healthHandler(db)).Methods("GET")
	router.HandleFunc("/ready", readyHandler(db)).Methods("GET")

	// Register all BC routes
	orgHandler.RegisterRoutes(router)
	authHandler.RegisterRoutes(router)
	workloadHandler.RegisterRoutes(router)
	auditHandler.RegisterRoutes(router)

	// Log all registered routes
	logRegisteredRoutes(router)

	// ─── Start HTTP Server ───
	listenAddr := fmt.Sprintf(":%s", cfg.Server.Port)
	server := &http.Server{
		Addr:         listenAddr,
		Handler:      router,
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	// Start server in background
	go func() {
		log.Printf("[Server] Listening on %s", listenAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	// ─── Graceful Shutdown ───
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	sig := <-quit
	log.Printf("[Server] Received signal %s, shutting down...", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Printf("[Server] Forced shutdown: %v", err)
	}

	log.Println("[Server] Stopped gracefully")
}

// ─── Configuration Loading ───

// loadConfig builds the Config from environment variables with sensible defaults.
// Environment variables take precedence over defaults.
func loadConfig() Config {
	return Config{
		Server: ServerConfig{
			Port:         getEnv("SERVER_PORT", getEnv("LISTEN_ADDR", "8080")),
			ReadTimeout:  parseDuration(getEnv("SERVER_READ_TIMEOUT", "15s")),
			WriteTimeout: parseDuration(getEnv("SERVER_WRITE_TIMEOUT", "15s")),
			IdleTimeout:  parseDuration(getEnv("SERVER_IDLE_TIMEOUT", "60s")),
		},
		Database: DatabaseConfig{
			URL:             getEnv("DATABASE_URL", "postgres://identity:identity-secret@localhost:5432/identity?sslmode=disable"),
			MaxOpenConns:    parseIntEnv("DATABASE_MAX_OPEN_CONNS", 20),
			MaxIdleConns:    parseIntEnv("DATABASE_MAX_IDLE_CONNS", 5),
			ConnMaxLifetime: parseDuration(getEnv("DATABASE_CONN_MAX_LIFETIME", "5m")),
		},
		JWT: JWTConfig{
			Issuer:          getEnv("JWT_ISSUER", "https://identity.lazy-rabbit-studio.top"),
			Audience:        getEnv("JWT_AUDIENCE", "lazy-rabbit-identity"),
			AccessTokenTTL:  parseDuration(getEnv("JWT_ACCESS_TOKEN_TTL", "15m")),
			RefreshTokenTTL: parseDuration(getEnv("JWT_REFRESH_TOKEN_TTL", "168h")),
			PrivateKeyPath:  getEnv("JWT_PRIVATE_KEY_PATH", "configs/keys/private.pem"),
		},
		OpenFGA: OpenFGAConfig{
			APIURL:               getEnv("OPENFGA_API_URL", "http://localhost:8081"),
			StoreID:              getEnv("OPENFGA_STORE_ID", ""),
			AuthorizationModelID: getEnv("OPENFGA_AUTHORIZATION_MODEL_ID", ""),
		},
		SPIRE: SPIREConfig{
			AgentSocket:  getEnv("SPIRE_AGENT_SOCKET", "/tmp/spire-agent/public/api.sock"),
			ServerSocket: getEnv("SPIRE_SERVER_SOCKET", "/tmp/spire-server/private/api.sock"),
			TrustDomain:  getEnv("TRUST_DOMAIN", "lazy-rabbit-studio.top"),
		},
		Log: LogConfig{
			Level:  getEnv("LOG_LEVEL", "info"),
			Format: getEnv("LOG_FORMAT", "json"),
		},
		DevBootstrap: DevBootstrapConfig{
			Enabled:      parseBoolEnv("DEV_BOOTSTRAP", false),
			OrgID:        getEnv("DEV_BOOTSTRAP_ORG_ID", "org-dev"),
			OrgName:      getEnv("DEV_BOOTSTRAP_ORG_NAME", "Lazy Rabbit Dev"),
			OrgSlug:      getEnv("DEV_BOOTSTRAP_ORG_SLUG", "lazy-rabbit-dev"),
			UserID:       getEnv("DEV_BOOTSTRAP_USER_ID", "user-dev-admin"),
			ClientID:     getEnv("DEV_BOOTSTRAP_CLIENT_ID", "cli-dev-bootstrap"),
			ClientName:   getEnv("DEV_BOOTSTRAP_CLIENT_NAME", "Lazy Rabbit Dev Client"),
			ClientSecret: getEnv("DEV_BOOTSTRAP_CLIENT_SECRET", "dev-bootstrap-secret"),
		},
	}
}

// ─── Database Migrations ───

// runMigrations reads SQL files from the migrations directory and executes them in order.
// It uses a schema_migrations table to track which migrations have been applied.
func runMigrations(db *sql.DB, dir string) error {
	// Create migrations tracking table
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version VARCHAR(255) PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`)
	if err != nil {
		return fmt.Errorf("create schema_migrations table: %w", err)
	}

	// Find all .up.sql files
	pattern := filepath.Join(dir, "*.up.sql")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return fmt.Errorf("glob migration files: %w", err)
	}
	if len(files) == 0 {
		log.Printf("[Migrations] No migration files found in %s", dir)
		return nil
	}

	sort.Strings(files)

	for _, file := range files {
		version := filepath.Base(file)

		// Check if already applied
		var count int
		err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version = $1", version).Scan(&count)
		if err != nil {
			return fmt.Errorf("check migration %s: %w", version, err)
		}
		if count > 0 {
			log.Printf("[Migrations] Skipping %s (already applied)", version)
			continue
		}

		// Read and execute migration
		content, err := ioutil.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", file, err)
		}

		log.Printf("[Migrations] Applying %s...", version)
		if _, err := db.Exec(string(content)); err != nil {
			return fmt.Errorf("execute migration %s: %w", version, err)
		}

		// Record migration
		if _, err := db.Exec("INSERT INTO schema_migrations (version) VALUES ($1)", version); err != nil {
			return fmt.Errorf("record migration %s: %w", version, err)
		}
		log.Printf("[Migrations] Applied %s", version)
	}

	return nil
}

// ─── Health Endpoints ───

// healthHandler returns a basic health check endpoint.
func healthHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"status":"healthy","service":"lazy-rabbit-identity","timestamp":"%s"}`,
			time.Now().UTC().Format(time.RFC3339))
	}
}

// readyHandler returns a readiness check that verifies database connectivity.
func readyHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := db.PingContext(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprintf(w, `{"status":"not_ready","error":"%s"}`, err.Error())
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"status":"ready","service":"lazy-rabbit-identity","timestamp":"%s"}`,
			time.Now().UTC().Format(time.RFC3339))
	}
}

// ─── Middleware ───

// recoveryMiddleware catches panics and returns a 500 error instead of crashing.
func recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				log.Printf("[Recovery] Panic recovered: %v", err)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, `{"error":{"code":"INTERNAL_ERROR","message":"internal server error"}}`)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// ─── Utility Functions ───

// waitForDB waits for the database to become available, retrying up to maxRetries times.
func waitForDB(db *sql.DB, maxRetries int) error {
	for i := 0; i < maxRetries; i++ {
		if err := db.Ping(); err == nil {
			return nil
		}
		log.Printf("[Database] Waiting for connection... (%d/%d)", i+1, maxRetries)
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("database not ready after %d retries", maxRetries)
}

// logRegisteredRoutes walks the router and logs all registered routes.
func logRegisteredRoutes(router *mux.Router) {
	log.Println("[Routes] Registered endpoints:")
	router.Walk(func(route *mux.Route, router *mux.Router, ancestors []*mux.Route) error {
		path, _ := route.GetPathTemplate()
		methods, _ := route.GetMethods()
		if path != "" {
			log.Printf("[Routes]   %s %s", strings.Join(methods, ","), path)
		}
		return nil
	})
}

type openFGAChecker struct {
	client *authzOpenFGA.Client
}

func (c openFGAChecker) Check(ctx context.Context, subject, relation, object string) (bool, error) {
	resp, err := c.client.Check(ctx, authzDomain.CheckRequest{
		User:     subject,
		Relation: relation,
		Object:   object,
	})
	if err != nil {
		return false, err
	}
	return resp.Allowed, nil
}

func resolveAuthzResource(r *http.Request) (objectType, objectID string) {
	vars := mux.Vars(r)

	switch {
	case vars["orgId"] != "":
		return "organization", vars["orgId"]
	case vars["id"] != "" && strings.HasPrefix(r.URL.Path, "/v1/organizations/"):
		return "organization", vars["id"]
	case vars["id"] != "" && strings.HasPrefix(r.URL.Path, "/v1/workload-entries/"):
		return "workload_entry", vars["id"]
	default:
		return "", ""
	}
}

// getEnv returns the environment variable value or the fallback default.
func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		// Strip leading ":" from LISTEN_ADDR format (e.g., ":8080" -> "8080")
		if key == "LISTEN_ADDR" && strings.HasPrefix(v, ":") {
			return v[1:]
		}
		return v
	}
	return fallback
}

// parseDuration parses a duration string, returning 0 on error.
func parseDuration(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		log.Printf("[Config] Warning: invalid duration %q, using 0", s)
		return 0
	}
	return d
}

// parseIntEnv parses an integer from an environment variable.
func parseIntEnv(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
		return fallback
	}
	return n
}

func parseBoolEnv(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func bootstrapDevEnvironment(
	ctx context.Context,
	cfg *Config,
	orgRepo *orgPostgres.OrgRepo,
	membershipRepo *orgPostgres.MembershipRepo,
	clientRepo *authPostgres.OAuthClientRepo,
	tokenService *authJWT.TokenService,
) error {
	log.Printf("[Bootstrap] Starting development bootstrap")

	if err := ensureDevOrganization(orgRepo, membershipRepo, cfg.DevBootstrap); err != nil {
		return fmt.Errorf("ensure dev organization: %w", err)
	}
	if err := ensureDevOAuthClient(clientRepo, cfg.DevBootstrap); err != nil {
		return fmt.Errorf("ensure dev oauth client: %w", err)
	}
	if cfg.OpenFGA.APIURL != "" {
		if err := ensureDevOpenFGA(ctx, cfg); err != nil {
			return fmt.Errorf("ensure dev openfga: %w", err)
		}
	}

	tokenPair, err := tokenService.IssueTokenPair(authDomain.TokenClaims{
		Subject:  cfg.DevBootstrap.UserID,
		Issuer:   cfg.JWT.Issuer,
		Audience: []string{cfg.JWT.Audience},
		Scopes:   []string{"identity:admin"},
		OrgID:    cfg.DevBootstrap.OrgID,
		TokenID:  "bootstrap-token-" + cfg.DevBootstrap.UserID,
	})
	if err != nil {
		return fmt.Errorf("issue dev admin token: %w", err)
	}

	log.Printf("[Bootstrap] Dev organization ready: id=%s slug=%s", cfg.DevBootstrap.OrgID, cfg.DevBootstrap.OrgSlug)
	log.Printf("[Bootstrap] Dev client ready: id=%s secret=%s", cfg.DevBootstrap.ClientID, cfg.DevBootstrap.ClientSecret)
	log.Printf("[Bootstrap] Dev admin bearer token for management APIs:\n%s", tokenPair.AccessToken)
	if cfg.OpenFGA.StoreID != "" {
		log.Printf("[Bootstrap] OpenFGA ready: store=%s model=%s", cfg.OpenFGA.StoreID, cfg.OpenFGA.AuthorizationModelID)
	}
	return nil
}

func ensureDevOrganization(orgRepo *orgPostgres.OrgRepo, membershipRepo *orgPostgres.MembershipRepo, cfg DevBootstrapConfig) error {
	org, err := orgRepo.FindByID(cfg.OrgID)
	if err != nil {
		return err
	}
	if org == nil {
		org, err = orgDomain.NewOrganization(cfg.OrgID, cfg.OrgName, cfg.OrgSlug, "Development bootstrap organization", "", "free")
		if err != nil {
			return err
		}
		if err := orgRepo.Create(org); err != nil {
			return err
		}
	}

	member, err := membershipRepo.FindByOrgAndUser(cfg.OrgID, cfg.UserID)
	if err != nil {
		return err
	}
	if member == nil {
		member, err = orgDomain.NewMembership("m-"+cfg.UserID, cfg.OrgID, cfg.UserID, orgDomain.RoleOwner)
		if err != nil {
			return err
		}
		if err := membershipRepo.Create(member); err != nil {
			return err
		}
	}
	return nil
}

func ensureDevOAuthClient(clientRepo *authPostgres.OAuthClientRepo, cfg DevBootstrapConfig) error {
	client, err := clientRepo.FindByID(cfg.ClientID)
	if err != nil {
		return err
	}
	if client != nil {
		return nil
	}

	client, err = authDomain.NewOAuthClient(
		cfg.ClientID,
		cfg.ClientName,
		authDomain.ClientConfidential,
		[]string{"http://localhost:3000/callback"},
		[]string{"identity:admin"},
		[]authDomain.GrantType{
			authDomain.GrantAuthorizationCode,
			authDomain.GrantClientCredentials,
			authDomain.GrantRefreshToken,
		},
		cfg.OrgID,
	)
	if err != nil {
		return err
	}

	hashedSecret, err := bcrypt.GenerateFromPassword([]byte(cfg.ClientSecret), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash dev client secret: %w", err)
	}
	client.ClientSecret = string(hashedSecret)

	return clientRepo.Create(client)
}

func ensureDevOpenFGA(ctx context.Context, cfg *Config) error {
	if cfg.OpenFGA.StoreID == "" {
		storeID, err := createOpenFGAStore(ctx, cfg.OpenFGA.APIURL, "lazy-rabbit-dev")
		if err != nil {
			return err
		}
		cfg.OpenFGA.StoreID = storeID
	}

	modelID, err := writeOpenFGAAuthorizationModel(ctx, cfg.OpenFGA.APIURL, cfg.OpenFGA.StoreID)
	if err != nil {
		return err
	}
	cfg.OpenFGA.AuthorizationModelID = modelID

	return writeOpenFGATuples(ctx, cfg.OpenFGA.APIURL, cfg.OpenFGA.StoreID, cfg.OpenFGA.AuthorizationModelID, []map[string]string{
		{
			"user":     "user:" + cfg.DevBootstrap.UserID,
			"relation": "owner",
			"object":   "organization:" + cfg.DevBootstrap.OrgID,
		},
	})
}

func createOpenFGAStore(ctx context.Context, apiURL, name string) (string, error) {
	var resp struct {
		ID string `json:"id"`
	}
	if err := doJSONRequest(ctx, http.MethodPost, strings.TrimRight(apiURL, "/")+"/stores", map[string]string{"name": name}, &resp); err != nil {
		return "", fmt.Errorf("create store: %w", err)
	}
	if resp.ID == "" {
		return "", fmt.Errorf("create store: empty store id")
	}
	return resp.ID, nil
}

func writeOpenFGAAuthorizationModel(ctx context.Context, apiURL, storeID string) (string, error) {
	body := map[string]interface{}{
		"schema_version": "1.1",
		"type_definitions": []map[string]interface{}{
			{
				"type": "user",
			},
			{
				"type": "organization",
				"relations": map[string]interface{}{
					"owner": map[string]interface{}{"this": map[string]interface{}{}},
					"admin": map[string]interface{}{
						"union": map[string]interface{}{
							"child": []map[string]interface{}{
								{"this": map[string]interface{}{}},
								{"computedUserset": map[string]interface{}{"relation": "owner"}},
							},
						},
					},
					"member": map[string]interface{}{
						"union": map[string]interface{}{
							"child": []map[string]interface{}{
								{"this": map[string]interface{}{}},
								{"computedUserset": map[string]interface{}{"relation": "admin"}},
							},
						},
					},
				},
				"metadata": map[string]interface{}{
					"relations": map[string]interface{}{
						"owner": map[string]interface{}{
							"directly_related_user_types": []map[string]string{{"type": "user"}},
						},
						"admin": map[string]interface{}{
							"directly_related_user_types": []map[string]string{{"type": "user"}},
						},
						"member": map[string]interface{}{
							"directly_related_user_types": []map[string]string{{"type": "user"}},
						},
					},
				},
			},
			{
				"type": "workload_entry",
				"relations": map[string]interface{}{
					"organization": map[string]interface{}{"this": map[string]interface{}{}},
					"viewer": map[string]interface{}{
						"union": map[string]interface{}{
							"child": []map[string]interface{}{
								{"this": map[string]interface{}{}},
								{"tupleToUserset": map[string]interface{}{
									"tupleset":        map[string]interface{}{"relation": "organization"},
									"computedUserset": map[string]interface{}{"relation": "member"},
								}},
							},
						},
					},
					"editor": map[string]interface{}{
						"union": map[string]interface{}{
							"child": []map[string]interface{}{
								{"this": map[string]interface{}{}},
								{"tupleToUserset": map[string]interface{}{
									"tupleset":        map[string]interface{}{"relation": "organization"},
									"computedUserset": map[string]interface{}{"relation": "admin"},
								}},
							},
						},
					},
					"owner": map[string]interface{}{
						"union": map[string]interface{}{
							"child": []map[string]interface{}{
								{"this": map[string]interface{}{}},
								{"tupleToUserset": map[string]interface{}{
									"tupleset":        map[string]interface{}{"relation": "organization"},
									"computedUserset": map[string]interface{}{"relation": "owner"},
								}},
							},
						},
					},
				},
				"metadata": map[string]interface{}{
					"relations": map[string]interface{}{
						"organization": map[string]interface{}{
							"directly_related_user_types": []map[string]string{{"type": "organization"}},
						},
						"viewer": map[string]interface{}{
							"directly_related_user_types": []map[string]string{{"type": "user"}},
						},
						"editor": map[string]interface{}{
							"directly_related_user_types": []map[string]string{{"type": "user"}},
						},
						"owner": map[string]interface{}{
							"directly_related_user_types": []map[string]string{{"type": "user"}},
						},
					},
				},
			},
		},
	}

	var resp struct {
		AuthorizationModelID string `json:"authorization_model_id"`
	}
	url := fmt.Sprintf("%s/stores/%s/authorization-models", strings.TrimRight(apiURL, "/"), storeID)
	if err := doJSONRequest(ctx, http.MethodPost, url, body, &resp); err != nil {
		return "", fmt.Errorf("write authorization model: %w", err)
	}
	if resp.AuthorizationModelID == "" {
		return "", fmt.Errorf("write authorization model: empty model id")
	}
	return resp.AuthorizationModelID, nil
}

func writeOpenFGATuples(ctx context.Context, apiURL, storeID, modelID string, tuples []map[string]string) error {
	body := map[string]interface{}{
		"writes": map[string]interface{}{
			"tuple_keys": tuples,
		},
		"authorization_model_id": modelID,
	}
	url := fmt.Sprintf("%s/stores/%s/write", strings.TrimRight(apiURL, "/"), storeID)
	return doJSONRequest(ctx, http.MethodPost, url, body, nil)
}

func doJSONRequest(ctx context.Context, method, url string, body interface{}, out interface{}) error {
	var reqBody io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		reqBody = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, reqBody)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("execute request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// maskDSN masks the password in a PostgreSQL DSN for safe logging.
func maskDSN(dsn string) string {
	// Simple masking: replace password between : and @ in userinfo
	if idx := strings.Index(dsn, "://"); idx >= 0 {
		rest := dsn[idx+3:]
		if atIdx := strings.Index(rest, "@"); atIdx >= 0 {
			userInfo := rest[:atIdx]
			if colonIdx := strings.Index(userInfo, ":"); colonIdx >= 0 {
				return dsn[:idx+3] + userInfo[:colonIdx] + ":****@" + rest[atIdx+1:]
			}
		}
	}
	return dsn
}
