# 🐰 Lazy Rabbit Identity

An open-source **Identity and Access Management (IAM)** platform built with **Domain-Driven Design** in Go. It is evolving toward a common identity layer for your apps and services, covering multi-tenant organization management, OAuth 2.0 / OpenID Connect, relationship-based authorization via OpenFGA, workload identity via SPIFFE/SPIRE, and audit logging.

---

## ✨ Features

- **Multi-tenant Organizations** — hierarchical orgs with membership & role management
- **OAuth 2.0 & OpenID Connect** — Authorization Code (+ PKCE), Client Credentials, Device Code
- **Fine-grained Authorization** — Google Zanzibar-style via [OpenFGA](https://openfga.dev/)
- **Credential Management** — Password, API Key, Client Secret lifecycle
- **Workload Identity** — SPIFFE/SPIRE for service-to-service mTLS trust
- **Audit Logging** — structured event logging for all write operations
- **DDD Architecture** — clean bounded contexts with hexagonal layering

---

## 🏗️ Architecture

```mermaid
flowchart TB
    subgraph Clients
        UI[Vue.js Admin Console]
        CLI[CLI / SDK]
        SVC[Microservices]
    end

    subgraph Gateway["API Gateway / Ingress"]
        GW[":8080 — Identity Server"]
    end

    subgraph BoundedContexts["Bounded Contexts (internal/)"]
        direction TB
        IDN[Identity BC<br/>User CRUD · MFA]
        ORG[Organization BC<br/>Org · Membership · Roles]
        AUTHN[Authentication BC<br/>OAuth 2.0 · OIDC · PKCE]
        AUTHZ[Authorization BC<br/>OpenFGA Check · Expand]
        CRED[Credential BC<br/>Password · API Key · Secret]
        WID[Workload Identity BC<br/>SPIFFE · Trust Domains]
        AUDIT[Audit BC<br/>Event Logging]
    end

    subgraph SharedKernel["Shared Kernel (internal/shared/)"]
        MW[Middleware<br/>Auth · Authz · CORS · Logging · Recovery · Audit]
        EB[Event Bus]
        ERR[Error Codes]
        KRN[Kernel Types<br/>UserID · OrgID · Pagination]
    end

    subgraph Infrastructure["Data & External Services"]
        PG[(PostgreSQL)]
        FGA[(OpenFGA)]
        SPIRE[(SPIRE Server)]
    end

    UI & CLI & SVC --> GW
    GW --> MW
    MW --> IDN & ORG & AUTHN & AUTHZ & CRED & WID & AUDIT
    IDN & ORG & AUTHN --> PG
    AUTHZ --> FGA
    WID --> SPIRE
    WID --> PG
    AUDIT --> PG
    CRED --> PG
    IDN & ORG & AUTHN & CRED & WID -.->|domain events| EB
```

---

## 🚀 Quick Start

```bash
# 1. Clone
git clone https://github.com/walterfan/lazy-rabbit-identity.git
cd lazy-rabbit-identity

# 2. Start the full local stack (PostgreSQL, OpenFGA, SPIRE, Identity Server)
docker compose -f deployments/docker-compose.yml up -d

# 3. Inspect the bootstrap output (dev org, dev client, admin bearer token)
docker logs lri-identity-server | tail -50

# 4. If you run the server outside Docker, generate an RSA key pair for JWT signing
mkdir -p configs/keys
openssl genrsa -out configs/keys/private.pem 2048
openssl rsa -in configs/keys/private.pem -pubout -out configs/keys/public.pem

# 5. Start the server locally
go run ./cmd/identity-server

# 6. Run tests
go test ./...
```

### Prerequisites

| Tool | Version | Purpose |
|------|---------|---------|
| Go | 1.22+ | Backend services |
| Docker & Docker Compose | Latest | Infrastructure stack |
| OpenSSL | Any | RSA key generation |
| curl | Any | API testing |

---

## 📡 API Examples

### 1. Health Check

```bash
curl -s http://localhost:8080/health | jq
```

### 2. Create a Trust Domain

```bash
curl -s -X POST http://localhost:8080/v1/trust-domains \
  -H "Content-Type: application/json" \
  -d '{
    "name": "lazy-rabbit-studio.top",
    "description": "Primary trust domain",
    "bundle_endpoint": "https://spire.lazy-rabbit-studio.top/bundle"
  }' | jq
```

### 3. Register a Workload Entry

```bash
curl -s -X POST http://localhost:8080/v1/workload-entries \
  -H "Content-Type: application/json" \
  -d '{
    "spiffe_id": "spiffe://lazy-rabbit-studio.top/service-a",
    "parent_id": "spiffe://lazy-rabbit-studio.top/spire/agent/x509pop/cn/agent",
    "selectors": [{"type": "docker", "value": "label:app:service-a"}],
    "trust_domain": "lazy-rabbit-studio.top",
    "ttl_seconds": 3600,
    "dns_names": ["service-a", "service-a.default.svc"],
    "org_id": "org-001"
  }' | jq
```

### 4. List Workload Entries

```bash
curl -s http://localhost:8080/v1/workload-entries?org_id=org-001 | jq
```

### 5. List Trust Domains

```bash
curl -s http://localhost:8080/v1/trust-domains | jq
```

### 6. Revoke a Workload Entry

```bash
curl -s -X DELETE http://localhost:8080/v1/workload-entries/{entry-id} | jq
```

> **Note:** The server now wires Organization, OAuth/OIDC, Workload Identity, and Audit routes. Identity user APIs and dedicated Authz HTTP endpoints are still planned.

### Local Dev Bootstrap

When `DEV_BOOTSTRAP=true`, server startup automatically creates:

- a development organization: `org-dev`
- an owner membership for `user-dev-admin`
- a confidential OAuth client: `cli-dev-bootstrap`
- a minimal OpenFGA store/model/tuple set for organization and workload-entry authorization
- a signed bearer token for `user-dev-admin` with audience `lazy-rabbit-identity`

The default bootstrap client secret is `dev-bootstrap-secret`. The server prints the bearer token, OpenFGA store ID, and authorization model ID in its startup logs.

OAuth-issued access tokens now include both the OAuth client ID and the platform API audience (`JWT_AUDIENCE`), so first-party tokens can be used against protected management APIs without a separate token format.

---

## 📖 API Overview

### Workload Identity (Implemented)

```
POST   /v1/workload-entries           # Register workload entry
GET    /v1/workload-entries            # List entries (filter by org_id)
GET    /v1/workload-entries/{id}       # Get entry by ID
DELETE /v1/workload-entries/{id}       # Revoke entry

POST   /v1/trust-domains              # Create trust domain
GET    /v1/trust-domains              # List trust domains

GET    /health                         # Health check
```

### Identity & Users (Domain Model Ready)

```
POST   /v1/users                       # Create user
GET    /v1/users/{userId}              # Get user by ID
PATCH  /v1/users/{userId}              # Update user
DELETE /v1/users/{userId}              # Deactivate user
POST   /v1/users/{userId}/mfa/enable   # Enable MFA
```

### Organizations (Implemented)

```
POST   /v1/organizations                          # Create organization
GET    /v1/organizations/{orgId}                   # Get organization
PATCH  /v1/organizations/{orgId}                   # Update organization
GET    /v1/organizations/{orgId}/members           # List members
PUT    /v1/organizations/{orgId}/members/{userId}  # Add/update member
DELETE /v1/organizations/{orgId}/members/{userId}  # Remove member
```

### OAuth & Tokens (Implemented)

```
POST   /v1/oauth/authorize             # Authorization endpoint (PKCE)
POST   /v1/oauth/token                 # Token endpoint
POST   /v1/oauth/token/revoke          # Revoke token
POST   /v1/oauth/token/introspect      # Token introspection
POST   /v1/oauth/clients               # Register OAuth client
GET    /.well-known/openid-configuration  # OIDC Discovery
GET    /.well-known/jwks.json             # JSON Web Key Set
```

### Authorization (Integration Ready)

```
OpenFGA client + authorization middleware are implemented for composition into protected APIs.
Dedicated /v1/authz/* HTTP endpoints are not exposed yet.
```

---

## 🧱 Project Structure (DDD)

```
lazy-rabbit-identity/
├── cmd/
│   └── identity-server/              # Application entrypoint
│       └── main.go                   # Server bootstrap, migrations, routing
├── internal/
│   ├── identity/                     # ── Identity Bounded Context ──
│   │   └── domain/                   #   User + machine account domain model
│   ├── organization/                 # ── Organization Bounded Context ──
│   │   ├── domain/                   #   Organization, Membership, Events
│   │   ├── application/              #   OrgService (CRUD, member mgmt)
│   │   └── infrastructure/postgres/  #   OrgRepo, MembershipRepo
│   ├── authentication/               # ── Authentication Bounded Context ──
│   │   ├── domain/                   #   OAuthClient, AuthSession (PKCE), Token
│   │   ├── infrastructure/postgres/  #   OAuth client + session repos
│   │   ├── infrastructure/jwt/       #   Token service + JWKS
│   │   └── interfaces/http/          #   OAuth/OIDC HTTP handlers
│   ├── authorization/                # ── Authorization Bounded Context ──
│   │   ├── domain/                   #   CheckRequest, Tuple, AuthzService
│   │   ├── application/              #   Cached authz application service
│   │   └── infrastructure/openfga/   #   OpenFGA client
│   ├── workload/                     # ── Workload Identity Bounded Context ──
│   │   ├── domain/                   #   WorkloadEntry, TrustDomain
│   │   ├── application/              #   WorkloadService
│   │   ├── infrastructure/postgres/  #   WorkloadEntryRepo, TrustDomainRepo
│   │   ├── infrastructure/spire/     #   SPIRE Server client
│   │   └── interfaces/http/          #   REST handlers
│   └── shared/                       # ── Shared Kernel ──
│       ├── kernel/                   #   UserID, OrgID, PageRequest
│       ├── errors/                   #   AppError, predefined error codes
│       ├── eventbus/                 #   In-process pub/sub event bus
│       └── middleware/               #   Auth, Authz, CORS, Logging, Recovery, Audit
├── pkg/                              # Public utility packages (importable)
│   ├── token/                        #   JWT generation & validation
│   ├── pagination/                   #   Cursor-based pagination encoding
│   ├── httputil/                     #   Unified JSON response helpers
├── deployments/
│   ├── docker-compose.yml            # Full local stack
│   ├── docker-compose.workload-identity.yml
│   ├── init-db.sql
│   ├── init-multi-db.sql
│   └── spire/                        # SPIRE server & agent configs
├── examples/
│   └── workload-identity/            # mTLS demo (service-a ↔ service-b)
├── docs/
│   ├── ddd-design.md                 # Full DDD strategic & tactical design
│   ├── authorization-design.md       # OpenFGA authorization model
│   ├── workload-identity-design.md   # SPIFFE/SPIRE design
│   └── spiffe-authn-openfga-authz-design.md
├── configs/
│   └── local.yaml                    # Local config example
├── go.mod
├── go.sum
├── Makefile
└── README.md
```

### DDD Layer Convention

Each bounded context follows a **hexagonal architecture** with strict dependency rules:

```
internal/{bc-name}/
├── domain/           # Aggregates, entities, value objects, events, repository interfaces
│                     # ⚠️ ZERO external dependencies — pure business logic
├── application/      # Use-case services, DTOs, event handlers
│                     # Depends on: domain (interfaces only)
├── infrastructure/   # Repository implementations, external service adapters
│                     # Depends on: domain (implements interfaces)
└── interfaces/       # HTTP handlers, gRPC servers (inbound adapters)
                      # Depends on: application (orchestration)
```

**Dependency rule:** `interfaces → application → domain ← infrastructure`

The `domain` layer is the **innermost ring** — it defines repository interfaces that the `infrastructure` layer implements. The `application` layer orchestrates use cases by calling domain logic through these interfaces. The `interfaces` layer (HTTP handlers) translates external requests into application-layer DTOs.

---

## 🔐 Authorization Model

Lazy Rabbit Identity uses [OpenFGA](https://openfga.dev/) for relationship-based access control (Google Zanzibar model):

```dsl
model
  schema 1.1

type user

type organization
  relations
    define owner: [user]
    define admin: [user] or owner
    define member: [user] or admin

type service_app
  relations
    define owner: [organization]
    define admin: [user]
    define can_manage: admin or admin from owner

type resource
  relations
    define organization: [organization]
    define viewer: [user] or member from organization
    define editor: [user] or admin from organization
    define owner: [user] or owner from organization
```

The `AuthzChecker` middleware interface (`internal/shared/middleware/authz.go`) integrates with OpenFGA to enforce permissions on every request.

---

## 📚 Security Handbook Mapping

This project serves as a **reference implementation** for the [Security Handbook](https://github.com/walterfan/security-handbook). Each bounded context maps to specific chapters:

| Chapter | Topic | Corresponding Module | Key Files |
|---------|-------|---------------------|-----------|
| Ch06 | TLS / mTLS | Workload Identity BC | `internal/workload/infrastructure/spire/` |
| Ch07 | OAuth 2.0 | Authentication BC | `internal/authentication/domain/oauth_client.go` |
| Ch08 | OpenID Connect | Authentication BC | `.well-known/openid-configuration` |
| Ch09 | JWT | Authentication BC | `internal/authentication/domain/token.go`, `pkg/token/` |
| Ch10 | MFA | Identity BC | `internal/identity/domain/` (User.EnableMFA) |
| Ch12 | API Authentication | Credential BC | `internal/shared/middleware/auth.go` |
| Ch13 | Access Control | Authorization BC | `internal/shared/middleware/authz.go` |
| Ch14 | OpenFGA | Authorization BC | Authorization middleware + OpenFGA model |
| Ch19–21 | SPIFFE / SPIRE | Workload Identity BC | `internal/workload/` |
| Ch25 | Security Framework | Shared Middleware | `internal/shared/middleware/` |
| Ch26 | API Security | All HTTP Handlers | `internal/*/interfaces/http/` |
| Ch27 | Key Management | Credential BC | `pkg/token/jwt.go`, `scripts/generate-keys.sh` |
| Appendix | Audit Log Patterns | Audit BC | `internal/shared/middleware/audit.go` |

---

## 🗺️ Roadmap

### ✅ Completed

- [x] **Shared Kernel** — types, errors, eventbus, middleware (auth, authz, CORS, logging, recovery, audit)
- [x] **Identity BC** — User domain model, MFA support
- [x] **Organization BC** — Org CRUD, Membership management, domain events, Postgres repos, HTTP handlers
- [x] **Authentication BC** — OAuth 2.0 client model, AuthSession with PKCE, JWT token service, HTTP handlers
- [x] **Authorization BC** — OpenFGA integration via application service and middleware building blocks
- [x] **Credential BC** — Password, API Key, Client Secret domain models
- [x] **Workload Identity BC** — Full stack: domain → application → infrastructure → HTTP handlers
- [x] **Audit BC** — Structured audit logging middleware with pluggable store
- [x] **Database migrations** — Auto-applied on server start
- [x] **Docker Compose** — Full stack (PostgreSQL, OpenFGA, SPIRE, Identity Server, Keycloak)
- [x] **mTLS Demo** — Service-A ↔ Service-B with SPIFFE/SPIRE
- [x] **Public packages** — `pkg/token`, `pkg/pagination`, `pkg/httputil`

### 🔲 Planned

- [ ] Identity user CRUD + self-service account flows
- [ ] Dedicated authorization management HTTP endpoints
- [ ] Replace placeholder JWT verification with production-grade validation
- [ ] Hash and rotate client secrets / credentials
- [ ] Vue.js admin console & self-service portal
- [ ] SCIM 2.0 provisioning endpoints
- [ ] Helm chart for Kubernetes deployment
- [ ] SDK libraries (Go, Python, JavaScript)
- [ ] gRPC API alongside REST
- [ ] Rate limiting & throttling
- [ ] Email verification & password reset flows

---

## 🛠️ Development

### Makefile Targets

```bash
make help              # Show available make targets
make build             # Build Go binaries
make test              # Run all tests
make lint              # Run golangci-lint

# Workload Identity Stack
make wid-up            # Start workload identity demo stack
make wid-down          # Stop workload identity demo stack
make wid-clean         # Stop and remove demo volumes
make wid-setup         # Bootstrap SPIRE + workloads
make wid-demo          # Run the mTLS demo
make wid-health        # Check health of demo components
```

### Running Tests

```bash
# Unit tests
go test ./... -v -count=1

# Vet check
go vet ./...

# Specific package
go test ./pkg/token/ -v
go test ./pkg/validate/ -v
```

### Configuration

Configuration is via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `postgres://spire:spire-secret@localhost:5432/spire?sslmode=disable` | PostgreSQL connection string |
| `LISTEN_ADDR` | `:8080` | HTTP listen address |
| `SPIRE_SERVER_SOCKET` | `/tmp/spire-server/private/api.sock` | SPIRE Server API socket |
| `TRUST_DOMAIN` | `lazy-rabbit-studio.top` | Default SPIFFE trust domain |
| `JWT_PRIVATE_KEY_PATH` | `configs/keys/private.pem` | RSA private key for JWT signing |
| `JWT_PUBLIC_KEY_PATH` | `configs/keys/public.pem` | RSA public key for JWT verification |

---

## 📐 Core Concepts

| Concept | Description |
|---------|-------------|
| **User** | A human identity with credentials, profile, and organization memberships |
| **Organization** | A tenant boundary that owns users, policies, and resources |
| **OAuthClient** | An OAuth 2.0 client (confidential or public) with grant types and scopes |
| **AuthSession** | An in-progress OAuth authorization session with PKCE support |
| **Membership** | A user's role (owner/admin/member/viewer) within an organization |
| **WorkloadEntry** | A SPIFFE workload registration with selectors and TTL |
| **TrustDomain** | A SPIFFE trust domain boundary for workload identity |
| **Authorization Tuple** | An OpenFGA relationship (user, relation, object) for fine-grained access |

---

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## 📄 License

This project is licensed under the [Apache License 2.0](LICENSE).
