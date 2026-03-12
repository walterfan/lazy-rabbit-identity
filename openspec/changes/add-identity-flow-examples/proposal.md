## Why

The Lazy Rabbit Identity service exists as a design (README) but has no working code yet. To make it real, we need to build it incrementally — starting with the most fundamental flow (user authentication) and layering on capabilities one at a time. Each step should include a runnable example that demonstrates the flow end-to-end, so the service is always demo-able and each capability is proven before moving to the next.

Building step by step also lets us validate the tech stack integrations (Keycloak, OpenFGA, SPIRE, Postgres) in isolation before combining them.

## What Changes

- Bootstrap the Go project structure (`go.mod`, `cmd/`, `internal/`, `pkg/`) and Docker Compose infrastructure
- Implement core user account authentication and authorization as the first working vertical slice
- Add machine account / service app authentication using OAuth 2.0 Client Credentials
- Integrate SSO via Keycloak SAML/OIDC brokering
- Build key and secret lifecycle management (creation, rotation, revocation)
- Provide runnable example scripts and a `examples/` directory demonstrating each flow with `curl` / `httpie` commands and a simple Vue.js demo page

## Capabilities

### New Capabilities

- `project-bootstrap`: Go module init, project skeleton, Docker Compose for Postgres + Keycloak + OpenFGA, database migrations, health check endpoint, configuration loading
- `user-authn-authz`: User registration, login (via Keycloak OAuth 2.0 Authorization Code + PKCE), JWT validation, role and scope enforcement, OpenFGA permission checks — the foundational identity flow
- `machine-authn-authz`: Machine account and service app registration, OAuth 2.0 Client Credentials grant, JWT-based service-to-service authentication, scope-based authorization for non-human actors
- `sso-integration`: SAML 2.0 and external OIDC IdP federation brokered through Keycloak, organization-level SSO policy configuration, SP-initiated and IdP-initiated login flows
- `secret-management`: Client secret generation and rotation for service apps, API key issuance and revocation, secret expiry policies, audit trail for credential lifecycle events
- `flow-examples`: Runnable example scripts (`curl`, `httpie`, Go client) and a Vue.js demo page that walk through each flow end-to-end — user login, token introspection, machine auth, SSO redirect, secret rotation

### Modified Capabilities

_(none — this is a greenfield build)_

## Impact

- **New code**: Entire Go backend, database migrations, Docker Compose stack, example scripts, minimal Vue.js demo
- **Infrastructure dependencies**: Requires Postgres 16+, Keycloak 24+, OpenFGA 1.5+, all running via Docker Compose for local dev
- **APIs introduced**: `/v1/users`, `/v1/oauth/*`, `/v1/apps`, `/v1/machine-accounts`, `/v1/authz/*`, `/v1/secrets/*`, OIDC discovery endpoints
- **Build order**: `project-bootstrap` → `user-authn-authz` → `machine-authn-authz` → `sso-integration` → `secret-management` → `flow-examples` (each step builds on the previous)
