# Authorization Design Document (AuthZ via OpenFGA)

> Lazy Rabbit Identity — Fine-Grained Authorization Subsystem
> Compared with AWS IAM, built on Google Zanzibar principles via OpenFGA

---

## 1. Overview

### 1.1 Why Fine-Grained Authorization

Traditional RBAC (Role-Based Access Control) assigns permissions to roles, and roles to users. This works for coarse-grained decisions ("is this user an admin?") but breaks down when you need:

- **Resource-level access**: "Can user X edit document Y?"
- **Hierarchical inheritance**: "Org admins can manage all resources in the org"
- **Cross-tenant sharing**: "User from Org A can view a resource owned by Org B"
- **Contextual permissions**: "A service app can only access resources within its organization"

AWS IAM solved this with policy documents. Google solved this with Zanzibar. Both are proprietary. **OpenFGA** is the open-source Zanzibar implementation that Lazy Rabbit Identity adopts.

### 1.2 OpenFGA vs AWS IAM — Conceptual Comparison

```
┌─────────────────────────────────────────────────────────────────────┐
│                    Authorization Model Comparison                    │
│                                                                     │
│  AWS IAM (Policy-Based)              OpenFGA (Relationship-Based)   │
│  ──────────────────────              ────────────────────────────    │
│                                                                     │
│  ┌─────────┐                         ┌──────────┐                   │
│  │ Policy  │ "Effect: Allow"         │  Tuple   │ (user, rel, obj) │
│  │ Document│ "Action: s3:GetObject"  │          │ (alice, viewer,  │
│  │ (JSON)  │ "Resource: arn:..."     │          │  doc:budget)     │
│  └─────────┘                         └──────────┘                   │
│       │                                    │                        │
│       ▼                                    ▼                        │
│  ┌─────────┐                         ┌──────────┐                   │
│  │ Policy  │ Evaluate conditions     │  Model   │ Traverse graph   │
│  │ Engine  │ Match actions+resources │  Check   │ Follow relations │
│  └─────────┘                         └──────────┘                   │
│       │                                    │                        │
│       ▼                                    ▼                        │
│  Allow / Deny                        Allowed / Not Allowed          │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

### 1.3 Detailed Comparison

| Dimension | AWS IAM | OpenFGA (Lazy Rabbit) |
|-----------|---------|----------------------|
| **Model** | JSON Policy Documents (Effect, Action, Resource, Condition) | Typed Relationship Tuples + Authorization Model DSL |
| **Core Primitive** | Policy Statement | Tuple: `(user, relation, object)` |
| **Evaluation** | Policy evaluation engine; explicit deny > allow | Graph traversal; follow relations + computed relations |
| **Inheritance** | Resource-based policies, IAM groups, permission boundaries | Relation composition (`admin from owner`), type-bound public access |
| **Multi-tenancy** | AWS Account / Organization boundary | Stores per tenant or shared store with org-scoped types |
| **Scalability** | AWS managed, opaque | Horizontally scalable, < 10ms p99 latency at millions of tuples |
| **Auditability** | CloudTrail | Custom audit events + tuple change log |
| **Policy Language** | IAM Policy JSON (verbose, ~50 lines per policy) | OpenFGA DSL (~5 lines per type definition) |
| **Condition Support** | Rich conditions (IP, time, tags, VPC) | Conditions (v1.1+) on tuples, less rich than IAM |
| **Identity Model** | ARNs (arn:aws:iam::123:user/alice) | Typed IDs (user:alice, organization:acme#member) |
| **Cross-Account** | Resource-based policies, STS AssumeRole | Federation relationships, type-bound relations |
| **Offline Evaluation** | No (requires IAM API) | Yes (model + tuples are portable data) |
| **Open Source** | No | Yes (Apache 2.0) |
| **Lock-in** | AWS only | Self-hosted, any cloud, any platform |

### 1.4 Why OpenFGA over AWS IAM for Lazy Rabbit

| Requirement | AWS IAM | OpenFGA |
|-------------|---------|---------|
| Self-hostable | No | Yes |
| Works outside AWS | No | Yes |
| Relationship-based queries ("who can access X?") | Difficult | Native (ListObjects, ListUsers) |
| Sub-millisecond checks | No (~50ms) | Yes (~1-5ms) |
| Open standard | No | Based on Zanzibar paper |
| Model as code (versionable) | Sort of (CloudFormation) | Yes (DSL files in git) |

---

## 2. Core Concepts

### 2.1 OpenFGA Fundamentals

```
┌──────────────────────────────────────────────────────────────┐
│                    OpenFGA Core Concepts                      │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐    │
│  │  Authorization Model                                 │    │
│  │                                                      │    │
│  │  Defines TYPES and their RELATIONS                   │    │
│  │                                                      │    │
│  │  type organization                                   │    │
│  │    relations                                         │    │
│  │      define owner: [user]                            │    │
│  │      define admin: [user] or owner                   │    │
│  │      define member: [user] or admin                  │    │
│  └──────────────────────────────────────────────────────┘    │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐    │
│  │  Relationship Tuples                                 │    │
│  │                                                      │    │
│  │  The DATA that instantiates the model                │    │
│  │                                                      │    │
│  │  (user:alice, owner, organization:acme)              │    │
│  │  (user:bob,   member, organization:acme)             │    │
│  │  (organization:acme, organization, resource:doc1)    │    │
│  └──────────────────────────────────────────────────────┘    │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐    │
│  │  Check Request                                       │    │
│  │                                                      │    │
│  │  "Can user:bob view resource:doc1?"                  │    │
│  │                                                      │    │
│  │  Graph traversal:                                    │    │
│  │  bob → member of acme → acme owns doc1 → viewer ✅   │    │
│  └──────────────────────────────────────────────────────┘    │
│                                                              │
└──────────────────────────────────────────────────────────────┘
```

### 2.2 Key Terminology Mapping

| OpenFGA Term | AWS IAM Equivalent | Lazy Rabbit Usage |
|--------------|--------------------|-------------------|
| **Store** | AWS Account | One store per deployment (or per org for strict isolation) |
| **Authorization Model** | IAM Policy Set | Versioned model defining all types and relations |
| **Type** | Resource Type (S3, EC2, IAM) | `user`, `organization`, `service_app`, `resource` |
| **Relation** | Action (s3:GetObject) | `owner`, `admin`, `member`, `viewer`, `editor` |
| **Tuple** | Policy Attachment | `(user:alice, admin, organization:acme)` |
| **Check** | Policy Evaluation (IsAuthorized) | "Can user X perform relation Y on object Z?" |
| **ListObjects** | — (no equivalent) | "Which documents can user X view?" |
| **ListUsers** | — (no equivalent) | "Who has admin access to org Y?" |
| **Expand** | IAM Policy Simulator | "Why does user X have access to Z?" |

### 2.3 AWS IAM Policy vs OpenFGA Model — Side by Side

**Scenario**: "Org admins can edit all resources in their org. Members can only view."

**AWS IAM approach** (per resource, per user):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::123:user/alice"},
      "Action": ["resource:Edit", "resource:View"],
      "Resource": "arn:lazy-rabbit:resource:acme/*",
      "Condition": {
        "StringEquals": {
          "resource:OrgId": "acme"
        }
      }
    },
    {
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::123:user/bob"},
      "Action": ["resource:View"],
      "Resource": "arn:lazy-rabbit:resource:acme/*",
      "Condition": {
        "StringEquals": {
          "resource:OrgId": "acme"
        }
      }
    }
  ]
}
```

**OpenFGA approach** (model once, write tuples):

```dsl
model
  schema 1.1

type user

type organization
  relations
    define owner: [user]
    define admin: [user] or owner
    define member: [user] or admin

type resource
  relations
    define organization: [organization]
    define viewer: [user] or member from organization
    define editor: [user] or admin from organization
    define owner: [user] or owner from organization
```

```
// Tuples (data):
(user:alice, admin, organization:acme)
(user:bob, member, organization:acme)
(organization:acme, organization, resource:doc1)

// Check: Can bob view doc1?
// bob → member of acme → acme is org of doc1 → viewer ✅

// Check: Can bob edit doc1?
// bob → member of acme → acme is org of doc1 → editor needs admin → ❌
```

The OpenFGA model is **5 lines** to define the authorization logic. Adding a new resource only requires **1 tuple** (`organization:acme, organization, resource:new-doc`). No policy document updates needed.

---

## 3. Architecture

### 3.1 Overall Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                    Lazy Rabbit Identity                       │
│                                                              │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐    │
│  │ Identity │  │   Org    │  │  AuthN   │  │ Workload │    │
│  │    BC    │  │   BC     │  │   BC     │  │ Id. BC   │    │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘    │
│       │              │              │              │          │
│       │  Domain Events / Direct Calls              │          │
│       ▼              ▼              ▼              ▼          │
│  ┌──────────────────────────────────────────────────────┐    │
│  │              Authorization BC                        │    │
│  │                                                      │    │
│  │  ┌─────────────────┐  ┌─────────────────────────┐   │    │
│  │  │ Permission      │  │ Tuple Writer            │   │    │
│  │  │ Checker         │  │ (Event → Tuple sync)    │   │    │
│  │  │ (Check API)     │  │                         │   │    │
│  │  └────────┬────────┘  └────────────┬────────────┘   │    │
│  │           │                        │                │    │
│  │  ┌────────▼────────────────────────▼────────────┐   │    │
│  │  │         OpenFGA Client Wrapper               │   │    │
│  │  │         (pkg/openfga)                        │   │    │
│  │  └────────────────────┬─────────────────────────┘   │    │
│  └───────────────────────┼─────────────────────────────┘    │
│                          │ gRPC / HTTP                       │
└──────────────────────────┼──────────────────────────────────┘
                           │
              ┌────────────▼─────────────┐
              │       OpenFGA Server     │
              │       gRPC :8081         │
              │       HTTP :8080         │
              │                          │
              │  ┌────────────────────┐  │
              │  │ Authorization      │  │
              │  │ Model Store        │  │
              │  └────────────────────┘  │
              │  ┌────────────────────┐  │
              │  │ Tuple Store        │  │
              │  │ (PostgreSQL)       │  │
              │  └────────────────────┘  │
              └──────────────────────────┘
```

### 3.2 Authorization Middleware Flow

```
 Client                API Gateway        AuthZ Middleware         AuthZ BC          OpenFGA
   │                       │                    │                    │                 │
   │── GET /v1/orgs/acme ─►│                    │                    │                 │
   │   Bearer: <JWT>       │                    │                    │                 │
   │                       │                    │                    │                 │
   │                       │── Extract JWT ────►│                    │                 │
   │                       │   user=alice       │                    │                 │
   │                       │   scope=orgs:read  │                    │                 │
   │                       │                    │                    │                 │
   │                       │                    │── Check(           │                 │
   │                       │                    │   user:alice,      │                 │
   │                       │                    │   viewer,          │                 │
   │                       │                    │   organization:    │                 │
   │                       │                    │   acme)           │                 │
   │                       │                    │──────────────────►│                 │
   │                       │                    │                    │── Check ───────►│
   │                       │                    │                    │                 │
   │                       │                    │                    │   Traverse:     │
   │                       │                    │                    │   alice→admin   │
   │                       │                    │                    │   of acme →     │
   │                       │                    │                    │   viewer ✅     │
   │                       │                    │                    │                 │
   │                       │                    │                    │◄── allowed ─────│
   │                       │                    │◄── allowed ────────│                 │
   │                       │                    │                    │                 │
   │                       │◄── proceed ────────│                    │                 │
   │                       │                    │                    │                 │
   │◄── 200 OK ────────────│                    │                    │                 │
   │   {org details}       │                    │                    │                 │
```

### 3.3 Tuple Synchronization Flow

When domain events occur, tuples are kept in sync:

```
 Identity BC           Event Bus          AuthZ BC             OpenFGA
      │                    │                  │                    │
      │── MemberAdded      │                  │                    │
      │   {org:acme,       │                  │                    │
      │    user:bob,       │                  │                    │
      │    role:member}    │                  │                    │
      │───────────────────►│                  │                    │
      │                    │───── event ─────►│                    │
      │                    │                  │                    │
      │                    │                  │── WriteTuples([    │
      │                    │                  │   {user:bob,       │
      │                    │                  │    member,         │
      │                    │                  │    org:acme}       │
      │                    │                  │  ]) ──────────────►│
      │                    │                  │                    │
      │                    │                  │◄── ok ─────────────│
      │                    │                  │                    │
      │── MemberRemoved    │                  │                    │
      │   {org:acme,       │                  │                    │
      │    user:bob}       │                  │                    │
      │───────────────────►│                  │                    │
      │                    │───── event ─────►│                    │
      │                    │                  │                    │
      │                    │                  │── DeleteTuples([   │
      │                    │                  │   {user:bob,       │
      │                    │                  │    member,         │
      │                    │                  │    org:acme}       │
      │                    │                  │  ]) ──────────────►│
      │                    │                  │                    │
      │                    │                  │◄── ok ─────────────│
      │                    │                  │                    │
```

---

## 4. Authorization Model (Detailed)

### 4.1 Complete OpenFGA Model

```dsl
model
  schema 1.1

# ─── Identity Types ─────────────────────────────────────────

type user

type machine_account

type service_app

# ─── Organization ────────────────────────────────────────────

type organization
  relations
    define owner: [user]
    define admin: [user, machine_account] or owner
    define member: [user, machine_account] or admin
    define billing_admin: [user]
    define can_manage_members: admin
    define can_view: member

# ─── Service App Permissions ─────────────────────────────────

type application
  relations
    define organization: [organization]
    define owner: [user]
    define developer: [user] or owner
    define can_manage: owner or admin from organization
    define can_view: developer or member from organization
    define can_rotate_secret: owner or admin from organization

# ─── Resource (generic, extensible) ──────────────────────────

type resource
  relations
    define organization: [organization]
    define owner: [user, machine_account, service_app]
    define editor: [user, machine_account] or owner or admin from organization
    define viewer: [user, machine_account] or editor or member from organization
    define can_delete: owner or admin from organization
    define can_share: owner or admin from organization

# ─── API Scope (coarse-grained, for OAuth scope checks) ─────

type api_scope
  relations
    define can_invoke: [user, machine_account, service_app,
                        organization#member, organization#admin]

# ─── Trust Domain (workload identity) ────────────────────────

type trust_domain
  relations
    define organization: [organization]
    define admin: [user] or admin from organization
    define can_register_entry: admin
    define can_view: [user] or member from organization
```

### 4.2 Model Design Principles

| Principle | How Applied |
|-----------|-------------|
| **Relation inheritance** | `admin` inherits all permissions of `member`; `owner` inherits from `admin` |
| **Organization-scoped** | Resources, apps, trust domains all reference their owning `organization` |
| **Cross-type composition** | `viewer: member from organization` — viewers inherit from org membership |
| **Non-human actors** | `machine_account` and `service_app` are first-class types alongside `user` |
| **Scope-based API access** | `api_scope` type bridges OAuth scopes with relationship-based checks |
| **Least privilege** | Destructive operations (`can_delete`, `can_rotate_secret`) require `owner` or `admin` |

### 4.3 Mapping AWS IAM Concepts to OpenFGA

| AWS IAM Concept | OpenFGA Equivalent | Example |
|-----------------|-------------------|---------|
| IAM User | `type user` | `user:alice` |
| IAM Role | Relation on a type | `organization:acme#admin` |
| IAM Group | Relation set (all members of org) | `organization:acme#member` |
| IAM Policy (Allow s3:GetObject) | Computed relation | `define viewer: member from organization` |
| Resource-based Policy | Tuple with `organization` relation | `(org:acme, organization, resource:doc1)` |
| STS AssumeRole | Relation assignment (temporary via TTL) | Write tuple, delete on expiry |
| Permission Boundary | Intersection of relations (conditions) | `define can_delete: owner or admin from organization` |
| Service Control Policy (SCP) | Org-level type restrictions | Model constraints on `organization` type |
| Cross-account access | Tuple from another org's user | `(user:external-bob, viewer, resource:shared-doc)` |
| Tag-based access | Conditions on tuples (OpenFGA v1.1+) | `condition: resource.tag == "public"` |

---

## 5. API Design

### 5.1 Authorization Endpoints

```
POST   /v1/authz/check              # Check a single permission
POST   /v1/authz/batch-check        # Check multiple permissions in one call
POST   /v1/authz/list-objects        # List objects a user can access
POST   /v1/authz/list-users          # List users with access to an object
POST   /v1/authz/expand             # Explain why access is granted/denied

POST   /v1/authz/tuples             # Write relationship tuples
DELETE /v1/authz/tuples             # Delete relationship tuples
GET    /v1/authz/tuples             # Read tuples (for debugging/audit)

GET    /v1/authz/models             # List authorization model versions
POST   /v1/authz/models             # Deploy new authorization model
GET    /v1/authz/models/{id}        # Get specific model version
```

### 5.2 Check Request / Response

```
POST /v1/authz/check
Content-Type: application/json

{
    "user": "user:alice",
    "relation": "editor",
    "object": "resource:budget-2026"
}

Response 200:
{
    "allowed": true,
    "resolution": {
        "path": "user:alice -> admin of organization:acme -> editor of resource:budget-2026",
        "latency_ms": 2
    }
}

Response 200 (denied):
{
    "allowed": false,
    "resolution": {
        "path": null,
        "latency_ms": 1
    }
}
```

### 5.3 Batch Check (performance-critical)

```
POST /v1/authz/batch-check
Content-Type: application/json

{
    "checks": [
        {"user": "user:alice", "relation": "viewer", "object": "resource:doc1"},
        {"user": "user:alice", "relation": "editor", "object": "resource:doc1"},
        {"user": "user:alice", "relation": "can_delete", "object": "resource:doc1"}
    ]
}

Response 200:
{
    "results": [
        {"allowed": true,  "tuple_key": {"user": "user:alice", "relation": "viewer",     "object": "resource:doc1"}},
        {"allowed": true,  "tuple_key": {"user": "user:alice", "relation": "editor",     "object": "resource:doc1"}},
        {"allowed": false, "tuple_key": {"user": "user:alice", "relation": "can_delete", "object": "resource:doc1"}}
    ]
}
```

### 5.4 List Objects (unique to OpenFGA, no AWS IAM equivalent)

```
POST /v1/authz/list-objects
Content-Type: application/json

{
    "user": "user:alice",
    "relation": "viewer",
    "type": "resource"
}

Response 200:
{
    "objects": [
        "resource:budget-2026",
        "resource:roadmap-q2",
        "resource:team-wiki"
    ]
}
```

---

## 6. Implementation

### 6.1 Project Structure

```
internal/authorization/
├── domain/
│   ├── authz_model.go           # AuthorizationModel aggregate
│   ├── permission.go            # Permission value object
│   ├── tuple.go                 # Tuple value object
│   ├── events.go                # TupleWritten, ModelDeployed events
│   ├── errors.go                # AuthzError types
│   └── services.go              # PermissionChecker, TupleWriter interfaces
├── application/
│   ├── authz_service.go         # Application service (orchestrator)
│   ├── dto.go                   # CheckRequest, CheckResponse DTOs
│   └── event_handlers.go        # Domain event → tuple sync
├── infrastructure/
│   └── openfga/
│       ├── client.go            # OpenFGA SDK client wrapper
│       ├── checker.go           # PermissionChecker implementation
│       ├── writer.go            # TupleWriter implementation
│       └── model_manager.go     # Model version management
└── interfaces/
    └── http/
        ├── authz_handler.go     # REST API handlers
        ├── middleware.go         # AuthZ middleware for all routes
        └── routes.go            # Route registration

pkg/openfga/
├── client.go                    # Shared OpenFGA client config
├── model.go                     # Model DSL loader
└── testing.go                   # Test helpers (in-memory OpenFGA)
```

### 6.2 Domain Layer

```go
// internal/authorization/domain/services.go

package domain

import "context"

type CheckRequest struct {
    User     string // "user:alice" or "machine_account:svc-123"
    Relation string // "viewer", "editor", "can_delete"
    Object   string // "resource:budget-2026"
}

type CheckResponse struct {
    Allowed    bool
    Resolution string // human-readable path
    LatencyMs  int64
}

type PermissionChecker interface {
    Check(ctx context.Context, req CheckRequest) (*CheckResponse, error)
    BatchCheck(ctx context.Context, reqs []CheckRequest) ([]CheckResponse, error)
    ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error)
    ListUsers(ctx context.Context, relation, object string) ([]string, error)
    Expand(ctx context.Context, relation, object string) (*ExpansionTree, error)
}

type TupleWriter interface {
    WriteTuples(ctx context.Context, writes []Tuple, deletes []Tuple) error
    ReadTuples(ctx context.Context, filter TupleFilter) ([]Tuple, error)
}

type ModelManager interface {
    DeployModel(ctx context.Context, modelDSL string) (modelID string, err error)
    GetActiveModel(ctx context.Context) (*AuthorizationModel, error)
    ListModels(ctx context.Context) ([]AuthorizationModel, error)
}
```

```go
// internal/authorization/domain/tuple.go

package domain

type Tuple struct {
    User     string `json:"user"`
    Relation string `json:"relation"`
    Object   string `json:"object"`
}

type TupleFilter struct {
    User     *string
    Relation *string
    Object   *string
    Type     *string
}

// Helper constructors for type safety
func OrgMemberTuple(userID, orgID string) Tuple {
    return Tuple{User: "user:" + userID, Relation: "member", Object: "organization:" + orgID}
}

func OrgAdminTuple(userID, orgID string) Tuple {
    return Tuple{User: "user:" + userID, Relation: "admin", Object: "organization:" + orgID}
}

func ResourceOrgTuple(orgID, resourceID string) Tuple {
    return Tuple{User: "organization:" + orgID, Relation: "organization", Object: "resource:" + resourceID}
}

func ResourceOwnerTuple(userID, resourceID string) Tuple {
    return Tuple{User: "user:" + userID, Relation: "owner", Object: "resource:" + resourceID}
}
```

### 6.3 Infrastructure Layer — OpenFGA Client

```go
// internal/authorization/infrastructure/openfga/checker.go

package openfga

import (
    "context"
    "time"

    openfga "github.com/openfga/go-sdk/client"
    "lazy-rabbit-identity/internal/authorization/domain"
)

type OpenFGAChecker struct {
    client  *openfga.OpenFgaClient
    storeID string
}

func NewOpenFGAChecker(client *openfga.OpenFgaClient, storeID string) *OpenFGAChecker {
    return &OpenFGAChecker{client: client, storeID: storeID}
}

func (c *OpenFGAChecker) Check(ctx context.Context, req domain.CheckRequest) (*domain.CheckResponse, error) {
    start := time.Now()

    body := openfga.ClientCheckRequest{
        User:     req.User,
        Relation: req.Relation,
        Object:   req.Object,
    }

    resp, err := c.client.Check(ctx).Body(body).Execute()
    if err != nil {
        return nil, fmt.Errorf("openfga check failed: %w", err)
    }

    return &domain.CheckResponse{
        Allowed:   resp.GetAllowed(),
        LatencyMs: time.Since(start).Milliseconds(),
    }, nil
}

func (c *OpenFGAChecker) BatchCheck(ctx context.Context, reqs []domain.CheckRequest) ([]domain.CheckResponse, error) {
    checks := make([]openfga.ClientCheckRequest, len(reqs))
    for i, req := range reqs {
        checks[i] = openfga.ClientCheckRequest{
            User:     req.User,
            Relation: req.Relation,
            Object:   req.Object,
        }
    }

    resp, err := c.client.BatchCheck(ctx).Body(checks).Execute()
    if err != nil {
        return nil, fmt.Errorf("openfga batch check failed: %w", err)
    }

    results := make([]domain.CheckResponse, len(resp.Results))
    for i, r := range resp.Results {
        results[i] = domain.CheckResponse{Allowed: r.Allowed}
    }
    return results, nil
}

func (c *OpenFGAChecker) ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error) {
    body := openfga.ClientListObjectsRequest{
        User:     user,
        Relation: relation,
        Type:     objectType,
    }

    resp, err := c.client.ListObjects(ctx).Body(body).Execute()
    if err != nil {
        return nil, fmt.Errorf("openfga list objects failed: %w", err)
    }

    return resp.GetObjects(), nil
}
```

### 6.4 Event Handler — Tuple Synchronization

```go
// internal/authorization/application/event_handlers.go

package application

import (
    "context"
    "log/slog"

    "lazy-rabbit-identity/internal/authorization/domain"
)

type AuthzEventHandler struct {
    writer domain.TupleWriter
    logger *slog.Logger
}

func NewAuthzEventHandler(writer domain.TupleWriter, logger *slog.Logger) *AuthzEventHandler {
    return &AuthzEventHandler{writer: writer, logger: logger}
}

func (h *AuthzEventHandler) HandleMemberAdded(ctx context.Context, event MemberAddedEvent) error {
    tuples := []domain.Tuple{
        domain.OrgMemberTuple(event.UserID, event.OrgID),
    }

    for _, role := range event.Roles {
        switch role {
        case "admin":
            tuples = append(tuples, domain.OrgAdminTuple(event.UserID, event.OrgID))
        case "owner":
            tuples = append(tuples, domain.Tuple{
                User: "user:" + event.UserID, Relation: "owner", Object: "organization:" + event.OrgID,
            })
        }
    }

    if err := h.writer.WriteTuples(ctx, tuples, nil); err != nil {
        h.logger.Error("failed to sync member tuples", "error", err, "org", event.OrgID, "user", event.UserID)
        return err
    }

    h.logger.Info("synced member tuples", "org", event.OrgID, "user", event.UserID, "count", len(tuples))
    return nil
}

func (h *AuthzEventHandler) HandleMemberRemoved(ctx context.Context, event MemberRemovedEvent) error {
    tuples, err := h.writer.ReadTuples(ctx, domain.TupleFilter{
        User:   strPtr("user:" + event.UserID),
        Object: strPtr("organization:" + event.OrgID),
    })
    if err != nil {
        return err
    }

    if err := h.writer.WriteTuples(ctx, nil, tuples); err != nil {
        h.logger.Error("failed to remove member tuples", "error", err, "org", event.OrgID, "user", event.UserID)
        return err
    }

    h.logger.Info("removed member tuples", "org", event.OrgID, "user", event.UserID, "count", len(tuples))
    return nil
}

func (h *AuthzEventHandler) HandleResourceCreated(ctx context.Context, event ResourceCreatedEvent) error {
    tuples := []domain.Tuple{
        domain.ResourceOrgTuple(event.OrgID, event.ResourceID),
        domain.ResourceOwnerTuple(event.CreatorID, event.ResourceID),
    }

    return h.writer.WriteTuples(ctx, tuples, nil)
}

func strPtr(s string) *string { return &s }
```

### 6.5 Authorization Middleware

```go
// internal/authorization/interfaces/http/middleware.go

package http

import (
    "net/http"
    "strings"

    "lazy-rabbit-identity/internal/authorization/domain"
)

type AuthzMiddleware struct {
    checker domain.PermissionChecker
}

func NewAuthzMiddleware(checker domain.PermissionChecker) *AuthzMiddleware {
    return &AuthzMiddleware{checker: checker}
}

// Require returns middleware that checks a specific relation on a specific object type.
// The object ID is extracted from the URL path parameter.
func (m *AuthzMiddleware) Require(relation string, objectType string, pathParam string) func(http.Handler) http.Handler {
    return func(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            userID := r.Context().Value("user_id").(string)
            objectID := extractPathParam(r, pathParam)

            resp, err := m.checker.Check(r.Context(), domain.CheckRequest{
                User:     "user:" + userID,
                Relation: relation,
                Object:   objectType + ":" + objectID,
            })
            if err != nil {
                http.Error(w, `{"error": "authorization check failed"}`, http.StatusInternalServerError)
                return
            }

            if !resp.Allowed {
                http.Error(w, `{"error": "forbidden"}`, http.StatusForbidden)
                return
            }

            next.ServeHTTP(w, r)
        })
    }
}

// Route-level usage example:
//
//   router.With(authz.Require("viewer", "organization", "orgId")).
//       Get("/v1/organizations/{orgId}", orgHandler.Get)
//
//   router.With(authz.Require("editor", "resource", "resourceId")).
//       Patch("/v1/resources/{resourceId}", resourceHandler.Update)
//
//   router.With(authz.Require("can_delete", "resource", "resourceId")).
//       Delete("/v1/resources/{resourceId}", resourceHandler.Delete)
```

---

## 7. Deployment

### 7.1 Docker Compose (Development)

```yaml
services:
  openfga-postgres:
    image: postgres:16-alpine
    environment:
      POSTGRES_USER: openfga
      POSTGRES_PASSWORD: openfga-secret
      POSTGRES_DB: openfga
    volumes:
      - openfga-data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U openfga"]
      interval: 3s
      timeout: 3s
      retries: 10

  openfga-migrate:
    image: openfga/openfga:v1.8.0
    command: migrate
    environment:
      OPENFGA_DATASTORE_ENGINE: postgres
      OPENFGA_DATASTORE_URI: "postgres://openfga:openfga-secret@openfga-postgres:5432/openfga?sslmode=disable"
    depends_on:
      openfga-postgres:
        condition: service_healthy

  openfga:
    image: openfga/openfga:v1.8.0
    command: run
    environment:
      OPENFGA_DATASTORE_ENGINE: postgres
      OPENFGA_DATASTORE_URI: "postgres://openfga:openfga-secret@openfga-postgres:5432/openfga?sslmode=disable"
      OPENFGA_PLAYGROUND_ENABLED: "true"
      OPENFGA_LOG_LEVEL: "info"
    ports:
      - "8080:8080"   # HTTP API
      - "8081:8081"   # gRPC API
      - "3000:3000"   # Playground UI
    depends_on:
      openfga-migrate:
        condition: service_completed_successfully
    healthcheck:
      test: ["CMD", "/usr/local/bin/grpc_health_probe", "-addr=:8081"]
      interval: 5s
      timeout: 5s
      retries: 10

volumes:
  openfga-data:
```

### 7.2 Kubernetes (Production)

```
┌──────────────────────────────────────────────────────────────┐
│                  namespace: authorization                     │
│                                                              │
│  ┌────────────────────────────────────────────────────────┐  │
│  │  OpenFGA (Deployment, replicas: 3)                     │  │
│  │                                                        │  │
│  │  ┌────────────────┐  ┌────────────────┐                │  │
│  │  │ HTTP API :8080 │  │ gRPC API :8081 │                │  │
│  │  └───────┬────────┘  └───────┬────────┘                │  │
│  │          │                   │                         │  │
│  │  ┌───────▼───────────────────▼──────────────────────┐  │  │
│  │  │ PostgreSQL (StatefulSet, replicas: 1)            │  │  │
│  │  │ PVC: 20Gi, tuples + model store                 │  │  │
│  │  └─────────────────────────────────────────────────┘  │  │
│  └────────────────────────────────────────────────────────┘  │
│                                                              │
│  ┌────────────────────────────────────────────────────────┐  │
│  │  Identity Server (connects to OpenFGA gRPC :8081)      │  │
│  │  → AuthZ Middleware in every request path               │  │
│  └────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────┘
```

**Production considerations:**

| Aspect | Configuration |
|--------|---------------|
| **Replicas** | 3 OpenFGA instances behind a Service (stateless, scales horizontally) |
| **Database** | Shared PostgreSQL or dedicated; connection pooling via PgBouncer |
| **Cache** | OpenFGA has built-in query cache; tune `OPENFGA_CHECK_QUERY_CACHE_ENABLED=true` |
| **TLS** | mTLS between Identity Server and OpenFGA via SPIRE SVIDs |
| **Monitoring** | OpenFGA exposes Prometheus metrics on `:2112/metrics` |
| **Model Migration** | CI/CD pipeline deploys model DSL via OpenFGA CLI (`fga model write`) |

### 7.3 Model Deployment Pipeline

```
┌──────────┐     ┌──────────┐     ┌──────────┐     ┌──────────┐
│   Git    │────►│   CI/CD  │────►│  FGA CLI │────►│ OpenFGA  │
│          │     │          │     │          │     │  Server  │
│ model/   │     │ validate │     │ fga model│     │          │
│  auth.   │     │ + test   │     │ write    │     │ Store    │
│  fga     │     │          │     │          │     │ updated  │
└──────────┘     └──────────┘     └──────────┘     └──────────┘
```

The authorization model lives in version control:

```
authz/
├── model.fga              # OpenFGA DSL model
├── model_test.fga.yaml    # Test assertions for the model
└── tuples/
    ├── seed.yaml          # Seed tuples for development
    └── test-fixtures.yaml # Test scenario tuples
```

---

## 8. Performance

### 8.1 Benchmarks (OpenFGA vs AWS IAM)

| Metric | AWS IAM (IsAuthorized) | OpenFGA (Check) |
|--------|------------------------|-----------------|
| p50 latency | ~30ms | ~1ms |
| p99 latency | ~100ms | ~5ms |
| Throughput | ~1000 RPS (per account) | ~50,000 RPS (3 replicas) |
| Cold start | N/A (managed) | ~100ms (query cache warm-up) |
| Tuple count scaling | N/A (policy-based) | Linear up to 100M tuples |

### 8.2 Optimization Strategies

| Strategy | Implementation |
|----------|---------------|
| **Batch checks** | Use `BatchCheck` API for pages listing multiple resources |
| **Query cache** | Enable `OPENFGA_CHECK_QUERY_CACHE_ENABLED=true`, TTL 10s |
| **Connection pooling** | Use gRPC connection pool (3-5 connections per client) |
| **Selective middleware** | Only apply authz middleware to routes that need it; skip health checks |
| **Precomputed relations** | For hot paths, cache check results in Redis (TTL 30s) |
| **ListObjects pagination** | Paginate `ListObjects` calls to avoid large result sets |

---

## 9. Security Considerations

### 9.1 Threat Model

| Threat | Mitigation |
|--------|------------|
| Tuple injection (unauthorized tuple writes) | All tuple writes go through AuthZ BC event handlers; no direct OpenFGA write access from outside |
| Model tampering | Model deployments require admin role; model changes are version-controlled and audited |
| Privilege escalation via transitive relations | Model is carefully designed; all relation paths are reviewed; automated tests validate |
| Denial of service (expensive graph traversals) | OpenFGA has built-in query depth limits; rate limiting on authz endpoints |
| Stale permissions (eventual consistency) | Tuple syncs are synchronous within the same transaction; async events have retry + dead letter |
| OpenFGA server compromise | Network isolation; mTLS via SPIRE; no public exposure |

### 9.2 Audit Trail

Every authorization decision and tuple change is logged:

```go
type AuthzAuditEvent struct {
    EventType   string    // "check", "tuple_write", "tuple_delete", "model_deploy"
    Actor       string    // user or service that triggered the action
    User        string    // subject of the check
    Relation    string    // relation checked or modified
    Object      string    // object checked or modified
    Result      string    // "allowed", "denied", "written", "deleted"
    LatencyMs   int64     // check latency
    Timestamp   time.Time
}
```

---

## 10. Testing Strategy

### 10.1 Model Tests (OpenFGA CLI)

```yaml
# authz/model_test.fga.yaml
name: Authorization Model Tests
model_file: model.fga

tuples:
  - user: user:alice
    relation: admin
    object: organization:acme
  - user: user:bob
    relation: member
    object: organization:acme
  - user: organization:acme
    relation: organization
    object: resource:budget-2026

tests:
  - name: Admin can edit resources in their org
    check:
      - user: user:alice
        relation: editor
        object: resource:budget-2026
        assertion: true

  - name: Member can view but not edit
    check:
      - user: user:bob
        relation: viewer
        object: resource:budget-2026
        assertion: true
      - user: user:bob
        relation: editor
        object: resource:budget-2026
        assertion: false

  - name: Non-member cannot access
    check:
      - user: user:charlie
        relation: viewer
        object: resource:budget-2026
        assertion: false

  - name: Admin can delete, member cannot
    check:
      - user: user:alice
        relation: can_delete
        object: resource:budget-2026
        assertion: true
      - user: user:bob
        relation: can_delete
        object: resource:budget-2026
        assertion: false
```

Run with:

```bash
fga model test --tests authz/model_test.fga.yaml
```

### 10.2 Integration Tests (Go)

```go
func TestAuthzMiddleware_OrgViewer(t *testing.T) {
    // Setup: in-memory OpenFGA with test model and tuples
    checker := setupTestChecker(t,
        domain.OrgAdminTuple("alice", "acme"),
        domain.OrgMemberTuple("bob", "acme"),
    )

    middleware := NewAuthzMiddleware(checker)
    handler := middleware.Require("viewer", "organization", "orgId")(
        http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            w.WriteHeader(http.StatusOK)
        }),
    )

    // alice (admin → member → viewer): allowed
    req := newRequest(t, "GET", "/v1/organizations/acme", "alice")
    rec := httptest.NewRecorder()
    handler.ServeHTTP(rec, req)
    assert.Equal(t, http.StatusOK, rec.Code)

    // bob (member → viewer): allowed
    req = newRequest(t, "GET", "/v1/organizations/acme", "bob")
    rec = httptest.NewRecorder()
    handler.ServeHTTP(rec, req)
    assert.Equal(t, http.StatusOK, rec.Code)

    // charlie (no relation): forbidden
    req = newRequest(t, "GET", "/v1/organizations/acme", "charlie")
    rec = httptest.NewRecorder()
    handler.ServeHTTP(rec, req)
    assert.Equal(t, http.StatusForbidden, rec.Code)
}
```

---

## 11. Roadmap

| Phase | Scope | Priority |
|-------|-------|----------|
| Phase 1 | OpenFGA deployment + model + basic Check API | High |
| Phase 1 | AuthZ middleware integration in identity server routes | High |
| Phase 1 | Tuple sync for org membership events | High |
| Phase 2 | ListObjects / ListUsers APIs | Medium |
| Phase 2 | Batch check for resource listing pages | Medium |
| Phase 2 | Model tests in CI/CD pipeline | Medium |
| Phase 3 | Audit trail for all authz decisions | Medium |
| Phase 3 | Admin UI for viewing/managing tuples | Low |
| Phase 3 | Conditions support (OpenFGA v1.1+ features) | Low |
| Phase 4 | Redis caching layer for hot-path checks | Low |
| Phase 4 | Multi-store isolation (per-org stores) | Low |

---

## 12. References

- [OpenFGA Documentation](https://openfga.dev/docs)
- [OpenFGA Go SDK](https://github.com/openfga/go-sdk)
- [Google Zanzibar Paper](https://research.google/pubs/pub48190/)
- [AWS IAM Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [OpenFGA Modeling Guide](https://openfga.dev/docs/modeling)
- [FGA CLI](https://github.com/openfga/cli) — Model testing and deployment
- [Lazy Rabbit Identity DDD Design](./ddd-design.md) — Authorization bounded context
- [Lazy Rabbit Identity Workload Design](./workload-identity-design.md) — SPIFFE ID as authz subject
