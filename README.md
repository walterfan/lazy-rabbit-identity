# Lazy Rabbit Identity

An open-source identity and access management platform. It provides multi-tenant user authentication, organization management, OAuth 2.0 / OpenID Connect flows, fine-grained authorization, and workload identity — all built on battle-tested open-source components.

## Why

Enterprise identity is hard, Lazy Rabbit Identity aims to offer a comparable, self-hostable solution that covers:

- **Multi-tenant organizations** with hierarchical relationships
- **OAuth 2.0 & OpenID Connect** for user and service authentication
- **Fine-grained authorization** (Google Zanzibar-style) via OpenFGA
- **SSO integration** with SAML 2.0 and external IdPs
- **SCIM 2.0 provisioning** for automated user lifecycle management
- **Workload identity** via SPIFFE/SPIRE for service-to-service trust
- **Machine accounts & service apps** for non-human actors

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        API Gateway / Ingress                        │
└──────────┬──────────────────┬──────────────────┬────────────────────┘
           │                  │                  │
     ┌─────▼──────┐   ┌──────▼───────┐   ┌──────▼───────┐
     │  Identity   │   │ Organization │   │   OAuth /    │
     │  Service    │   │   Service    │   │  OIDC Service│
     └─────┬──────┘   └──────┬───────┘   └──────┬───────┘
           │                  │                  │
     ┌─────▼──────┐   ┌──────▼───────┐   ┌──────▼───────┐
     │  SCIM 2.0  │   │Authorization │   │  Token       │
     │  Service   │   │  Service     │   │  Service     │
     └─────┬──────┘   └──────┬───────┘   └──────┬───────┘
           │                  │                  │
     ┌─────▼──────────────────▼──────────────────▼───────┐
     │                   Data Layer                       │
     │  ┌──────────┐  ┌──────────┐  ┌──────────────────┐ │
     │  │ Postgres │  │ OpenFGA  │  │    Keycloak      │ │
     │  │ (users,  │  │ (authz   │  │  (IdP, SSO,      │ │
     │  │  orgs)   │  │  tuples) │  │   token mgmt)    │ │
     │  └──────────┘  └──────────┘  └──────────────────┘ │
     └───────────────────────┬───────────────────────────┘
                             │
     ┌───────────────────────▼───────────────────────────┐
     │              SPIRE (Workload Identity)             │
     │         mTLS · SVIDs · Attestation Policies        │
     └───────────────────────────────────────────────────┘

     ┌───────────────────────────────────────────────────┐
     │            Vue.js Admin / Self-Service UI          │
     │       User Portal · Org Admin · Developer Console  │
     └───────────────────────────────────────────────────┘
```

## Core Concepts

| Concept | Description |
|---------|-------------|
| **User** | A human identity with credentials, profile, and organization memberships |
| **Organization** | A tenant boundary that owns users, policies, and resources |
| **Machine Account** | A non-human identity for automated workloads and bots |
| **Service App** | An OAuth client representing an application (confidential or public) |
| **Scope** | A permission string (e.g. `identity:users:read`) controlling API access |
| **Role** | A named collection of scopes assignable to users within an organization |
| **Authorization Tuple** | An OpenFGA relationship (user, relation, object) for fine-grained access |
| **SVID** | A SPIFFE Verifiable Identity Document for workload-to-workload trust |

## Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| Backend Services | **Go** | API services, business logic, SCIM provider |
| Frontend | **Vue.js** | Admin console, user portal, developer dashboard |
| Primary Database | **PostgreSQL** | Users, organizations, audit logs, SCIM resources |
| Identity Provider | **Keycloak** | OAuth 2.0 / OIDC provider, SSO broker, user federation |
| Authorization | **OpenFGA** | Fine-grained relationship-based access control |
| Workload Identity | **SPIRE** | SPIFFE-based mTLS and service identity attestation |

## Supported Protocols & Standards

- **OAuth 2.0** — Authorization Code, Client Credentials, Device Authorization, Token Exchange (RFC 8693)
- **OpenID Connect 1.0** — ID Tokens, UserInfo, Discovery, Dynamic Registration
- **SAML 2.0** — SSO via external enterprise IdPs (brokered through Keycloak)
- **SCIM 2.0** — `/Users` and `/Groups` endpoints for identity provisioning (RFC 7643 / 7644)
- **SPIFFE** — Workload identity via x509-SVIDs and JWT-SVIDs
- **PKCE** — Proof Key for Code Exchange for public clients

## API Overview

### Identity & Users

```
POST   /v1/users                    # Create user
GET    /v1/users/{userId}           # Get user by ID
PATCH  /v1/users/{userId}           # Update user
DELETE /v1/users/{userId}           # Deactivate user
GET    /v1/users?email=...          # Search users
POST   /v1/users/{userId}/verify    # Trigger email verification
```

### Organizations

```
POST   /v1/organizations                          # Create organization
GET    /v1/organizations/{orgId}                   # Get organization
PATCH  /v1/organizations/{orgId}                   # Update organization
GET    /v1/organizations/{orgId}/members           # List members
PUT    /v1/organizations/{orgId}/members/{userId}  # Add/update member
DELETE /v1/organizations/{orgId}/members/{userId}  # Remove member
GET    /v1/organizations/{orgId}/roles             # List roles
```

### OAuth & Tokens

```
POST   /v1/oauth/authorize          # Authorization endpoint
POST   /v1/oauth/token              # Token endpoint
POST   /v1/oauth/token/revoke       # Revoke token
GET    /v1/oauth/userinfo           # OIDC UserInfo
GET    /v1/.well-known/openid-configuration   # OIDC Discovery
GET    /v1/.well-known/jwks.json              # JSON Web Key Set
```

### Service Apps & Machine Accounts

```
POST   /v1/apps                     # Register service app
GET    /v1/apps/{appId}             # Get app details
PATCH  /v1/apps/{appId}             # Update app
POST   /v1/apps/{appId}/secrets     # Rotate client secret
POST   /v1/machine-accounts         # Create machine account
GET    /v1/machine-accounts/{id}    # Get machine account
```

### SCIM 2.0 Provisioning

```
GET    /scim/v2/Users               # List/filter users
POST   /scim/v2/Users               # Provision user
GET    /scim/v2/Users/{id}          # Get user
PUT    /scim/v2/Users/{id}          # Replace user
PATCH  /scim/v2/Users/{id}          # Partial update
DELETE /scim/v2/Users/{id}          # Deprovision user
GET    /scim/v2/Groups              # List/filter groups
POST   /scim/v2/Groups              # Create group
```

### Authorization

```
POST   /v1/authz/check              # Check permission (user, relation, object)
POST   /v1/authz/expand             # Expand relationship tree
POST   /v1/authz/tuples             # Write authorization tuples
DELETE /v1/authz/tuples             # Delete authorization tuples
GET    /v1/authz/models             # List authorization models
```

## Design Approach: Domain-Driven Design

This project follows **DDD (Domain-Driven Design)** with clearly defined Bounded Contexts. See [`docs/ddd-design.md`](docs/ddd-design.md) for the full strategic & tactical design, including:

- Subdomain classification (Core / Supporting / Generic)
- Bounded Context map with integration patterns (ACL, Shared Kernel, Published Language)
- Aggregate definitions with invariants
- Domain events catalog
- Database schema
- Implementation roadmap

### Bounded Contexts

| Bounded Context | Type | Description |
|----------------|------|-------------|
| **Identity** | Core | User & machine account lifecycle, profile management |
| **Organization** | Core | Multi-tenant orgs, membership, roles |
| **Authentication** | Core | OAuth 2.0/OIDC flows, token issuance, sessions |
| **Authorization** | Supporting | OpenFGA-based fine-grained permission checks |
| **Credential** | Supporting | Password, client secret, API key lifecycle |
| **Workload Identity** | Supporting | SPIFFE/SPIRE service-to-service trust |
| **Provisioning** | Generic | SCIM 2.0 protocol adapter |
| **Audit** | Generic | Cross-cutting audit event logging |

## Project Structure (DDD)

```
lazy-rabbit-identity/
├── cmd/                              # Application entrypoints
│   ├── identity-server/              #   Main identity service
│   ├── scim-server/                  #   SCIM provisioning service
│   └── migrate/                      #   Database migration tool
├── internal/
│   ├── identity/                     # ── Identity Bounded Context ──
│   │   ├── domain/                   #   Aggregates, entities, value objects, events
│   │   ├── application/              #   Use case orchestration, DTOs
│   │   ├── infrastructure/           #   Postgres repos, Keycloak sync
│   │   └── interfaces/               #   HTTP/gRPC handlers
│   ├── organization/                 # ── Organization Bounded Context ──
│   │   ├── domain/
│   │   ├── application/
│   │   ├── infrastructure/
│   │   └── interfaces/
│   ├── authentication/               # ── Authentication Bounded Context ──
│   │   ├── domain/
│   │   ├── application/
│   │   ├── infrastructure/           #   Keycloak OIDC, JWT signing
│   │   └── interfaces/
│   ├── authorization/                # ── Authorization Bounded Context ──
│   │   ├── domain/
│   │   ├── application/
│   │   ├── infrastructure/           #   OpenFGA client
│   │   └── interfaces/
│   ├── credential/                   # ── Credential Bounded Context ──
│   │   ├── domain/
│   │   ├── application/
│   │   ├── infrastructure/
│   │   └── interfaces/
│   ├── workload/                     # ── Workload Identity Bounded Context ──
│   │   ├── domain/
│   │   ├── application/
│   │   ├── infrastructure/           #   SPIRE client
│   │   └── interfaces/
│   ├── provisioning/                 # ── Provisioning Bounded Context (SCIM) ──
│   │   ├── domain/
│   │   ├── application/
│   │   ├── infrastructure/           #   ACL: SCIM ↔ Identity
│   │   └── interfaces/
│   ├── audit/                        # ── Audit Bounded Context ──
│   │   ├── domain/
│   │   ├── application/
│   │   └── infrastructure/
│   └── shared/                       # ── Shared Kernel ──
│       ├── kernel/                   #   Cross-BC identifiers (UserId, OrgId)
│       ├── middleware/               #   Auth, authz, logging, CORS
│       ├── eventbus/                 #   In-process event bus
│       └── errors/                   #   Unified error codes
├── pkg/                              # Public utility packages
│   ├── token/                        #   JWT utilities
│   └── pagination/                   #   Cursor-based pagination
├── api/
│   └── openapi/                      # OpenAPI 3.0 specs (per BC)
├── web/                              # Vue.js frontend
├── migrations/                       # SQL migrations (golang-migrate)
├── deployments/
│   ├── docker-compose.yml
│   ├── helm/
│   └── spire/
├── configs/
├── docs/
│   ├── ddd-design.md                # DDD strategic & tactical design
│   └── adr/                         # Architecture Decision Records
├── examples/                        # Runnable flow examples
├── openspec/
└── README.md
```

### Layer Convention (per Bounded Context)

```
internal/{bc-name}/
├── domain/           # Aggregates, entities, value objects, events, repository interfaces
│                     # ⚠️ ZERO external dependencies — pure business logic
├── application/      # Use case services, DTOs, event handlers
├── infrastructure/   # Repository implementations, external service adapters
└── interfaces/       # HTTP handlers, gRPC servers (inbound adapters)

Dependency rule: interfaces → application → domain ← infrastructure
```

## Getting Started

### Prerequisites

- Go 1.22+
- Node.js 20+ and pnpm
- Docker & Docker Compose
- PostgreSQL 16+ (or use Docker)

### Local Development

```bash
# Clone the repository
git clone https://github.com/user/lazy-rabbit-identity.git
cd lazy-rabbit-identity

# Start infrastructure (Postgres, Keycloak, OpenFGA, SPIRE)
docker compose -f deployments/docker-compose.yml up -d

# Run database migrations
go run cmd/migrate/main.go up

# Start the identity server
go run cmd/identity-server/main.go --config configs/local.yaml

# Start the frontend dev server
cd web && pnpm install && pnpm dev
```

### Configuration

Configuration is loaded from YAML files and environment variables:

```yaml
server:
  port: 8080
  tls:
    enabled: false

database:
  host: localhost
  port: 5432
  name: lazy_rabbit_identity
  user: identity
  password: ${DB_PASSWORD}

keycloak:
  url: http://localhost:8180
  realm: lazy-rabbit
  admin_user: admin
  admin_password: ${KC_ADMIN_PASSWORD}

openfga:
  api_url: http://localhost:8081
  store_id: ${OPENFGA_STORE_ID}

spire:
  agent_socket: /tmp/spire-agent/public/api.sock

log:
  level: info
  format: json
```

### Running Tests

```bash
# Unit tests
go test ./...

# Integration tests (requires infrastructure)
go test -tags=integration ./...

# Frontend tests
cd web && pnpm test
```

## Authorization Model

Lazy Rabbit Identity uses [OpenFGA](https://openfga.dev/) for relationship-based access control. The authorization model defines types and relations:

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


## Roadmap

- [ ] Core identity service (user CRUD, authentication)
- [ ] Keycloak integration (OAuth 2.0 / OIDC)
- [ ] Organization multi-tenancy
- [ ] OpenFGA authorization model and check API
- [ ] SCIM 2.0 provisioning endpoints
- [ ] Vue.js admin console
- [ ] Machine accounts and service app registration
- [ ] SPIRE workload identity integration
- [ ] Audit logging and event streaming
- [ ] Rate limiting and API key management
- [ ] Helm chart for Kubernetes deployment
- [ ] SDK libraries (Go, Python, JavaScript)

## Contributing

Contributions are welcome! Please read the contributing guide (coming soon) before submitting pull requests.

## License

This project is licensed under the [Apache License 2.0](LICENSE).