# Lazy Rabbit Identity — DDD 领域驱动设计

## 1. 战略设计（Strategic Design）

### 1.1 问题域（Problem Domain）

**核心问题**：为多租户 SaaS 平台提供统一的身份认证与访问控制能力，涵盖人类用户、机器账户、服务应用的全生命周期管理。

### 1.2 子域划分（Subdomains）

```
┌─────────────────────────────────────────────────────────────────-┐
│                        核心子域 (Core)                           │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────┐   │
│  │  身份管理    │  │  组织管理    │  │  认证与令牌           │   │
│  │  Identity    │  │  Organization│  │  Authentication       │   │
│  └──────────────┘  └──────────────┘  └───────────────────────┘   │
├──────────────────────────────────────────────────────────────-───┤
│                       支撑子域 (Supporting)                      │
│  ┌───────────────┐  ┌──────────────┐  ┌───────────────────────┐  │
│  │  授权         │  │  凭证管理    │  │  工作负载身份         │  │
│  │  Authorization│  │  Credential  │  │  Workload Identity    │  │
│  └───────────────┘  └──────────────┘  └───────────────────────┘  │
├─────────────────────────────────────────────────────---──────────┤
│                       通用子域 (Generic)                         │
│  ┌─────────────-─┐  ┌──────────────┐  ┌───────────────────────┐  │
│  │  SCIM 供应    │  │  审计日志    │  │  通知                 │  │
│  │  Provisioning │  │  Audit       │  │  Notification         │  │
│  └──────────────-┘  └──────────────┘  └───────────────────────┘  │
└──────────────────────────────────-───────────────────────────────┘
```

| 子域 | 类型 | 说明 | 复杂度 |
|------|------|------|--------|
| **身份管理 (Identity)** | 核心 | 用户、机器账户的创建/激活/停用/删除，Profile 管理 | 高 |
| **组织管理 (Organization)** | 核心 | 多租户组织的层级关系、成员管理、角色分配 | 高 |
| **认证与令牌 (Authentication)** | 核心 | OAuth 2.0/OIDC 流程、登录、令牌签发/刷新/撤销 | 高 |
| **授权 (Authorization)** | 支撑 | 基于关系的细粒度权限检查（Zanzibar 模型） | 中 |
| **凭证管理 (Credential)** | 支撑 | 密码、Client Secret、API Key 的生命周期 | 中 |
| **工作负载身份 (Workload Identity)** | 支撑 | SPIFFE/SPIRE 服务间信任 | 中 |
| **SCIM 供应 (Provisioning)** | 通用 | SCIM 2.0 协议适配，外部 IdP 用户同步 | 低 |
| **审计日志 (Audit)** | 通用 | 操作审计、合规日志 | 低 |
| **通知 (Notification)** | 通用 | 邮件验证、密码重置通知 | 低 |

### 1.3 限界上下文（Bounded Contexts）

```
┌──────────────────────────────────────────────────────────────────┐
│                                                                  │
│  ┌──────────────────┐         ┌──────────────────┐               │
│  │  Identity BC     │◄──ACL──│  Provisioning BC │               │
│  │                  │         │  (SCIM 2.0)      │               │
│  │  User            │         └──────────────────┘               │
│  │  MachineAccount  │                                            │
│  │  UserProfile     │                                            │
│  └────────┬─────────┘                                            │
│           │ Published Events                                     │
│           ▼                                                      │
│  ┌──────────────────┐  Shared  ┌──────────────────┐              │
│  │ Organization BC  │◄─Kernel─►│ Authorization BC │              │
│  │                  │          │                  │              │
│  │  Organization    │          │  AuthzModel      │              │
│  │  Membership      │          │  Tuple           │              │
│  │  OrgRole         │          │  PermissionCheck │              │
│  └────────┬─────────┘          └──────────────────┘              │
│           │                                                      │
│           ▼ Conformist                                           │
│  ┌──────────────────┐          ┌──────────────────┐              │
│  │ Authentication BC│──OHS/PL─►│  Credential BC   │              │
│  │                  │          │                  │              │
│  │  OAuthClient     │          │  Password        │              │
│  │  AuthSession     │          │  ClientSecret    │              │
│  │  Token           │          │  ApiKey           │              │
│  │  AuthCode        │          │  SecretRotation  │              │
│  └──────────────────┘          └──────────────────┘              │
│           │                                                      │
│           │ ACL                                                  │
│           ▼                                                      │
│  ┌──────────────────┐          ┌──────────────────┐              │
│  │ Workload         │          │  Audit BC        │              │
│  │ Identity BC      │          │                  │              │
│  │                  │          │  AuditEvent      │              │
│  │  WorkloadEntry   │          │  AuditTrail      │              │
│  │  SVID            │          └──────────────────┘              │
│  │  TrustDomain     │                                            │
│  └──────────────────┘                                            │
│                                                                  │
└──────────────────────────────────────────────────────────────────┘
```

**图中关系模式术语说明：**

| 缩写 | 全称 | 含义 |
|------|------|------|
| **ACL** | Anti-Corruption Layer（防腐层） | 下游建立适配层，将上游模型转换为自身模型，隔离外部变化 |
| **Shared Kernel** | 共享内核 | 两个上下文共享一小部分模型代码（如 OrgID、UserID），双方协商变更 |
| **Conformist** | 跟随者 | 下游完全遵从上游模型，不做转换，降低集成成本 |
| **OHS/PL** | Open Host Service / Published Language（开放主机服务 / 发布语言） | 上游提供标准化的公开 API（OHS）并定义规范的数据交换格式（PL），供多个下游消费 |

### 1.4 上下文映射（Context Map）

| 上游 (Upstream) | 下游 (Downstream) | 关系模式 | 说明 |
|----------------|-------------------|----------|------|
| Identity | Organization | Published Language | 用户创建后发布事件，组织上下文消费 |
| Identity | Provisioning | ACL (Anti-Corruption Layer) | SCIM 协议适配层，隔离外部 IdP 模型差异 |
| Organization | Authorization | Shared Kernel | 共享 OrgID、UserID 等核心标识 |
| Authentication | Credential | OHS/PL (Open Host Service) | 认证流程调用凭证服务验证密码/密钥 |
| Authentication | Workload Identity | ACL | 通过防腐层对接 SPIRE API |
| All BCs | Audit | Published Language | 所有上下文发布领域事件，审计上下文订阅记录 |

---

## 2. 战术设计（Tactical Design）

### 2.1 Identity 限界上下文

#### 聚合（Aggregates）

```
┌────────────────────────────────────────────-─┐
│            User Aggregate                    │
│                                              │
│  User (Aggregate Root)                       │
│  ├── UserId          : ValueObject           │
│  ├── Email           : ValueObject           │
│  ├── DisplayName     : string                │
│  ├── Status          : UserStatus (enum)     │
│  ├── UserProfile     : Entity                │
│  │   ├── FirstName                           │
│  │   ├── LastName                            │
│  │   ├── PhoneNumber : ValueObject           │
│  │   ├── Avatar      : URL                   │
│  │   └── Locale      : string                │
│  ├── CreatedAt       : time.Time             │
│  └── UpdatedAt       : time.Time             │
│                                              │
│  Invariants:                                 │
│  - Email must be unique across the system    │
│  - Status transitions: Pending → Active     │
│                         Active → Suspended  │
│                         Active → Deleted    │
│                         Suspended → Active  │
└────────────────────────────────────────────-─┘

┌─────────────────────────────────────────────┐
│       MachineAccount Aggregate              │
│                                             │
│  MachineAccount (Aggregate Root)            │
│  ├── MachineAccountId : ValueObject         │
│  ├── Name             : string              │
│  ├── Description      : string              │
│  ├── OrgId            : ValueObject         │
│  ├── Status           : AccountStatus       │
│  ├── CreatedBy        : UserId              │
│  ├── CreatedAt        : time.Time           │
│  └── UpdatedAt        : time.Time           │
│                                             │
│  Invariants:                                │
│  - Must belong to an organization           │
│  - Name unique within organization          │
└─────────────────────────────────────────────┘
```

#### 领域事件（Domain Events）

- `UserCreated { UserId, Email, Timestamp }`
- `UserActivated { UserId, Timestamp }`
- `UserSuspended { UserId, Reason, Timestamp }`
- `UserDeleted { UserId, Timestamp }`
- `UserProfileUpdated { UserId, ChangedFields, Timestamp }`
- `MachineAccountCreated { MachineAccountId, OrgId, Timestamp }`

#### 领域服务（Domain Services）

- `UserRegistrationService` — 协调用户注册流程（校验唯一性 → 创建用户 → 发送验证邮件 → 发布事件）
- `UserStatusService` — 管理用户状态转换，确保状态机不变量

---

### 2.2 Organization 限界上下文

#### 聚合

```
┌─────────────────────────────────────────────┐
│         Organization Aggregate              │
│                                             │
│  Organization (Aggregate Root)              │
│  ├── OrgId           : ValueObject          │
│  ├── Name            : string               │
│  ├── DisplayName     : string               │
│  ├── ParentOrgId     : OrgId (nullable)     │
│  ├── Status          : OrgStatus            │
│  ├── Settings        : OrgSettings (VO)     │
│  │   ├── SsoEnabled  : bool                 │
│  │   ├── SsoProvider : string               │
│  │   ├── MfaRequired : bool                 │
│  │   └── AllowedDomains : []string          │
│  ├── CreatedAt       : time.Time            │
│  └── UpdatedAt       : time.Time            │
│                                             │
│  Invariants:                                │
│  - Name unique globally                     │
│  - Hierarchy depth ≤ 5 levels               │
│  - Cannot be its own parent (no cycles)     │
└─────────────────────────────────────────────┘

┌─────────────────────────────────────────────┐
│          Membership Aggregate               │
│                                             │
│  Membership (Aggregate Root)                │
│  ├── MembershipId    : ValueObject          │
│  ├── OrgId           : ValueObject          │
│  ├── UserId          : ValueObject          │
│  ├── Roles           : []OrgRole            │
│  ├── JoinedAt        : time.Time            │
│  └── UpdatedAt       : time.Time            │
│                                             │
│  OrgRole (Value Object)                     │
│  ├── RoleId          : string               │
│  ├── Name            : string               │
│  └── Scopes          : []Scope              │
│                                             │
│  Scope (Value Object)                       │
│  └── Value           : string               │
│      e.g. "identity:users:read"             │
│                                             │
│  Invariants:                                │
│  - A user can have at most one membership   │
│    per organization                         │
│  - At least one owner must exist per org    │
│  - Cannot remove the last owner             │
└─────────────────────────────────────────────┘
```

#### 领域事件

- `OrganizationCreated { OrgId, Name, Timestamp }`
- `MemberAdded { OrgId, UserId, Roles, Timestamp }`
- `MemberRemoved { OrgId, UserId, Timestamp }`
- `MemberRoleChanged { OrgId, UserId, OldRoles, NewRoles, Timestamp }`
- `OrgSettingsUpdated { OrgId, ChangedFields, Timestamp }`

---

### 2.3 Authentication 限界上下文

#### 聚合

```
┌─────────────────────────────────────────────────────────┐
│              OAuthClient Aggregate                      │
│                                                         │
│  OAuthClient (Aggregate Root)                           │
│  ├── ClientId        : ValueObject                      │
│  ├── ClientName      : string                           │
│  ├── ClientType      : Confidential | Public            │
│  ├── OrgId           : ValueObject                      │
│  ├── RedirectUris    : []URI                            │
│  ├── AllowedScopes   : []Scope                          │
│  ├── AllowedGrants   : []GrantType                      │
│  │   (AuthorizationCode, ClientCredentials,             │
│  │    DeviceCode, TokenExchange, RefreshToken)          │
│  ├── TokenConfig     : TokenConfig (VO)                 │
│  │   ├── AccessTokenTTL  : Duration                     │
│  │   ├── RefreshTokenTTL : Duration                     │
│  │   └── IdTokenTTL      : Duration                     │
│  ├── Status          : ClientStatus                     │
│  ├── CreatedAt       : time.Time                        │
│  └── UpdatedAt       : time.Time                        │
│                                                         │
│  Invariants:                                            │
│  - Public clients cannot use ClientCredentials grant    │
│  - At least one redirect URI for AuthorizationCode      │
│  - PKCE required for public clients                     │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────┐
│         AuthSession Aggregate               │
│                                             │
│  AuthSession (Aggregate Root)               │
│  ├── SessionId       : ValueObject          │
│  ├── UserId          : ValueObject          │
│  ├── ClientId        : ValueObject          │
│  ├── GrantType       : GrantType            │
│  ├── AuthCode        : AuthCode (Entity)    │
│  │   ├── Code        : string (opaque)      │
│  │   ├── CodeChallenge : string             │
│  │   ├── CodeMethod  : S256|Plain           │
│  │   ├── RedirectUri : URI                  │
│  │   ├── Scopes      : []Scope              │
│  │   ├── ExpiresAt   : time.Time            │
│  │   └── Used        : bool                 │
│  ├── Tokens          : []Token (Entity)     │
│  │   ├── TokenId     : string               │
│  │   ├── TokenType   : Access|Refresh|Id    │
│  │   ├── Value       : string (JWT/opaque)  │
│  │   ├── Scopes      : []Scope              │
│  │   ├── IssuedAt    : time.Time            │
│  │   ├── ExpiresAt   : time.Time            │
│  │   └── Revoked     : bool                 │
│  ├── Status          : SessionStatus        │
│  ├── CreatedAt       : time.Time            │
│  └── ExpiresAt       : time.Time            │
│                                             │
│  Invariants:                                │
│  - Auth code is single-use                  │
│  - Auth code expires in ≤ 10 minutes        │
│  - Revoking refresh token revokes all       │
│    associated access tokens                 │
│  - Token scopes ⊆ client allowed scopes     │
└─────────────────────────────────────────────┘
```

#### 领域事件

- `AuthCodeIssued { SessionId, ClientId, UserId, Timestamp }`
- `TokenIssued { SessionId, TokenType, Scopes, Timestamp }`
- `TokenRevoked { SessionId, TokenId, Reason, Timestamp }`
- `LoginSucceeded { UserId, ClientId, IP, Timestamp }`
- `LoginFailed { Email, ClientId, IP, Reason, Timestamp }`

#### 领域服务

- `AuthorizationCodeFlowService` — 协调 Authorization Code + PKCE 流程
- `ClientCredentialsFlowService` — 协调 Client Credentials 流程
- `TokenExchangeService` — RFC 8693 Token Exchange
- `TokenRevocationService` — 令牌撤销（级联撤销关联令牌）

---

### 2.4 Authorization 限界上下文

#### 聚合

```
┌─────────────────────────────────────────────┐
│       AuthorizationModel Aggregate          │
│                                             │
│  AuthzModel (Aggregate Root)                │
│  ├── ModelId         : ValueObject          │
│  ├── StoreId         : ValueObject          │
│  ├── TypeDefinitions : []TypeDef            │
│  │   ├── TypeName    : string               │
│  │   └── Relations   : []RelationDef        │
│  │       ├── Name    : string               │
│  │       └── Rewrite : UsersetRewrite       │
│  ├── Version         : int                  │
│  ├── CreatedAt       : time.Time            │
│  └── IsActive        : bool                 │
│                                             │
│  Invariants:                                │
│  - Only one active model per store          │
│  - Model changes are append-only (versioned)│
└─────────────────────────────────────────────┘
```

> **注意**：Authorization BC 主要是 OpenFGA 的薄封装。核心逻辑委托给 OpenFGA，本上下文负责：
> - 将业务语义翻译为 OpenFGA tuple 操作
> - 提供统一的 `PermissionChecker` 接口供其他 BC 调用
> - 管理 authorization model 的版本演进

#### 领域服务

- `PermissionChecker` — 封装 OpenFGA Check API，提供 `Check(user, relation, object) → bool`
- `TupleWriter` — 封装 OpenFGA Write API，在成员变更时同步 tuple
- `RelationshipExpander` — 封装 OpenFGA Expand API，用于调试和审计

---

### 2.5 Credential 限界上下文

#### 聚合

```
┌─────────────────────────────────────────────┐
│        Credential Aggregate                 │
│                                             │
│  Credential (Aggregate Root)                │
│  ├── CredentialId    : ValueObject          │
│  ├── OwnerId         : ValueObject          │
│  │   (UserId or ClientId or MachineAcctId)  │
│  ├── OwnerType       : User|Client|Machine  │
│  ├── CredentialType  : Password|Secret|     │
│  │                     ApiKey               │
│  ├── HashedValue     : string (bcrypt/argon2)│
│  ├── Hint            : string (last 4 chars)│
│  ├── Status          : Active|Rotated|      │
│  │                     Revoked|Expired      │
│  ├── ExpiresAt       : time.Time (nullable) │
│  ├── RotationPolicy  : RotationPolicy (VO)  │
│  │   ├── MaxAge      : Duration             │
│  │   ├── GracePeriod : Duration             │
│  │   └── MaxActive   : int                  │
│  ├── CreatedAt       : time.Time            │
│  └── LastUsedAt      : time.Time            │
│                                             │
│  Invariants:                                │
│  - Password: min 8 chars, complexity rules  │
│  - At most MaxActive credentials per owner  │
│  - Rotation: old credential enters grace    │
│    period, not immediately revoked          │
│  - Plaintext never stored, only hash        │
└─────────────────────────────────────────────┘
```

#### 领域事件

- `CredentialCreated { CredentialId, OwnerId, Type, Timestamp }`
- `CredentialRotated { CredentialId, NewCredentialId, GraceUntil, Timestamp }`
- `CredentialRevoked { CredentialId, Reason, Timestamp }`
- `CredentialExpired { CredentialId, Timestamp }`
- `CredentialUsed { CredentialId, IP, Timestamp }`

---

### 2.6 Workload Identity 限界上下文

#### 聚合

```
┌─────────────────────────────────────────────┐
│      WorkloadEntry Aggregate                │
│                                             │
│  WorkloadEntry (Aggregate Root)             │
│  ├── EntryId         : ValueObject          │
│  ├── SpiffeId        : SpiffeId (VO)        │
│  │   e.g. spiffe://trust.domain/service/foo │
│  ├── ParentId        : SpiffeId             │
│  ├── Selectors       : []Selector (VO)      │
│  │   ├── Type        : k8s|docker|unix      │
│  │   └── Value       : string               │
│  ├── TrustDomain     : TrustDomain (VO)     │
│  ├── TTL             : Duration             │
│  ├── DnsNames        : []string             │
│  ├── OrgId           : ValueObject          │
│  ├── CreatedAt       : time.Time            │
│  └── Status          : Active|Revoked       │
│                                             │
│  Invariants:                                │
│  - SpiffeId must conform to SPIFFE spec     │
│  - At least one selector required           │
│  - Trust domain must be pre-registered      │
└─────────────────────────────────────────────┘
```

> **注意**：此 BC 主要是 SPIRE Server API 的编排层，核心 SVID 签发由 SPIRE 完成。

---

## 3. DDD 项目结构（Go）

```
lazy-rabbit-identity/
├── cmd/
│   ├── identity-server/          # 主服务入口
│   │   └── main.go
│   ├── scim-server/              # SCIM 服务入口（可独立部署）
│   │   └── main.go
│   └── migrate/                  # 数据库迁移工具
│       └── main.go
│
├── internal/
│   │
│   ├── identity/                 # ── Identity 限界上下文 ──
│   │   ├── domain/
│   │   │   ├── user.go           #   User 聚合根
│   │   │   ├── machine_account.go#   MachineAccount 聚合根
│   │   │   ├── user_profile.go   #   UserProfile 实体
│   │   │   ├── value_objects.go  #   UserId, Email, UserStatus 等
│   │   │   ├── events.go         #   UserCreated, UserActivated 等
│   │   │   ├── errors.go         #   领域错误
│   │   │   ├── repository.go     #   UserRepository 接口
│   │   │   └── services.go       #   UserRegistrationService 等
│   │   ├── application/
│   │   │   ├── user_service.go   #   应用服务（编排用例）
│   │   │   ├── machine_service.go
│   │   │   ├── dto.go            #   CreateUserRequest/Response 等
│   │   │   └── event_handlers.go #   处理来自其他 BC 的事件
│   │   ├── infrastructure/
│   │   │   ├── postgres/
│   │   │   │   ├── user_repo.go  #   UserRepository Postgres 实现
│   │   │   │   └── machine_repo.go
│   │   │   └── keycloak/
│   │   │       └── user_sync.go  #   同步用户到 Keycloak
│   │   └── interfaces/
│   │       ├── http/
│   │       │   ├── user_handler.go    # REST API handlers
│   │       │   ├── machine_handler.go
│   │       │   └── routes.go
│   │       └── grpc/              #   (可选) gRPC 接口
│   │           └── user_grpc.go
│   │
│   ├── organization/             # ── Organization 限界上下文 ──
│   │   ├── domain/
│   │   │   ├── organization.go   #   Organization 聚合根
│   │   │   ├── membership.go     #   Membership 聚合根
│   │   │   ├── org_role.go       #   OrgRole, Scope 值对象
│   │   │   ├── value_objects.go  #   OrgId, OrgStatus 等
│   │   │   ├── events.go
│   │   │   ├── errors.go
│   │   │   ├── repository.go
│   │   │   └── services.go
│   │   ├── application/
│   │   │   ├── org_service.go
│   │   │   ├── membership_service.go
│   │   │   ├── dto.go
│   │   │   └── event_handlers.go
│   │   ├── infrastructure/
│   │   │   └── postgres/
│   │   │       ├── org_repo.go
│   │   │       └── membership_repo.go
│   │   └── interfaces/
│   │       └── http/
│   │           ├── org_handler.go
│   │           └── routes.go
│   │
│   ├── authentication/           # ── Authentication 限界上下文 ──
│   │   ├── domain/
│   │   │   ├── oauth_client.go   #   OAuthClient 聚合根
│   │   │   ├── auth_session.go   #   AuthSession 聚合根
│   │   │   ├── token.go          #   Token 实体
│   │   │   ├── auth_code.go      #   AuthCode 实体
│   │   │   ├── value_objects.go  #   ClientId, GrantType, Scope 等
│   │   │   ├── events.go
│   │   │   ├── errors.go
│   │   │   ├── repository.go
│   │   │   └── services.go       #   AuthCodeFlowService 等
│   │   ├── application/
│   │   │   ├── auth_service.go
│   │   │   ├── token_service.go
│   │   │   ├── dto.go
│   │   │   └── event_handlers.go
│   │   ├── infrastructure/
│   │   │   ├── postgres/
│   │   │   │   ├── client_repo.go
│   │   │   │   └── session_repo.go
│   │   │   ├── keycloak/
│   │   │   │   └── oidc_adapter.go  # Keycloak OIDC 集成
│   │   │   └── jwt/
│   │   │       └── token_signer.go  # JWT 签发/验证
│   │   └── interfaces/
│   │       └── http/
│   │           ├── oauth_handler.go
│   │           ├── oidc_handler.go
│   │           └── routes.go
│   │
│   ├── authorization/            # ── Authorization 限界上下文 ──
│   │   ├── domain/
│   │   │   ├── authz_model.go
│   │   │   ├── value_objects.go
│   │   │   ├── events.go
│   │   │   ├── errors.go
│   │   │   └── services.go       #   PermissionChecker 接口
│   │   ├── application/
│   │   │   ├── authz_service.go
│   │   │   ├── dto.go
│   │   │   └── event_handlers.go  # 监听 MemberAdded → 写 tuple
│   │   ├── infrastructure/
│   │   │   └── openfga/
│   │   │       ├── checker.go     #   PermissionChecker 实现
│   │   │       ├── writer.go      #   TupleWriter 实现
│   │   │       └── client.go      #   OpenFGA client 封装
│   │   └── interfaces/
│   │       └── http/
│   │           ├── authz_handler.go
│   │           └── routes.go
│   │
│   ├── credential/               # ── Credential 限界上下文 ──
│   │   ├── domain/
│   │   │   ├── credential.go
│   │   │   ├── value_objects.go
│   │   │   ├── events.go
│   │   │   ├── errors.go
│   │   │   ├── repository.go
│   │   │   └── services.go
│   │   ├── application/
│   │   │   ├── credential_service.go
│   │   │   └── dto.go
│   │   ├── infrastructure/
│   │   │   └── postgres/
│   │   │       └── credential_repo.go
│   │   └── interfaces/
│   │       └── http/
│   │           ├── credential_handler.go
│   │           └── routes.go
│   │
│   ├── workload/                 # ── Workload Identity 限界上下文 ──
│   │   ├── domain/
│   │   │   ├── workload_entry.go
│   │   │   ├── value_objects.go  #   SpiffeId, TrustDomain, Selector
│   │   │   ├── events.go
│   │   │   ├── errors.go
│   │   │   ├── repository.go
│   │   │   └── services.go
│   │   ├── application/
│   │   │   ├── workload_service.go
│   │   │   └── dto.go
│   │   ├── infrastructure/
│   │   │   └── spire/
│   │   │       └── entry_client.go  # SPIRE Server API 封装
│   │   └── interfaces/
│   │       └── http/
│   │           ├── workload_handler.go
│   │           └── routes.go
│   │
│   ├── provisioning/             # ── Provisioning 限界上下文 (SCIM) ──
│   │   ├── domain/
│   │   │   ├── scim_user.go
│   │   │   ├── scim_group.go
│   │   │   └── services.go
│   │   ├── application/
│   │   │   ├── scim_service.go
│   │   │   └── dto.go
│   │   ├── infrastructure/
│   │   │   └── acl/
│   │   │       └── identity_acl.go  # 防腐层：SCIM → Identity BC
│   │   └── interfaces/
│   │       └── http/
│   │           ├── scim_handler.go
│   │           └── routes.go
│   │
│   ├── audit/                    # ── Audit 限界上下文 ──
│   │   ├── domain/
│   │   │   ├── audit_event.go
│   │   │   └── repository.go
│   │   ├── application/
│   │   │   ├── audit_service.go
│   │   │   └── event_subscriber.go  # 订阅所有领域事件
│   │   └── infrastructure/
│   │       └── postgres/
│   │           └── audit_repo.go
│   │
│   └── shared/                   # ── 共享内核 ──
│       ├── kernel/
│       │   ├── identifiers.go    #   UserId, OrgId 等跨 BC 共享标识
│       │   └── events.go         #   DomainEvent 基础接口
│       ├── middleware/
│       │   ├── auth.go           #   JWT 认证中间件
│       │   ├── authz.go          #   权限检查中间件
│       │   ├── logging.go
│       │   ├── cors.go
│       │   └── ratelimit.go
│       ├── eventbus/
│       │   ├── bus.go            #   进程内事件总线接口
│       │   └── memory.go         #   内存实现（可替换为 NATS/Kafka）
│       └── errors/
│           └── errors.go         #   统一错误码
│
├── pkg/                          # 可被外部引用的公共包
│   ├── token/
│   │   ├── jwt.go                #   JWT 工具
│   │   └── claims.go
│   └── pagination/
│       └── cursor.go             #   游标分页
│
├── api/
│   └── openapi/
│       ├── identity.yaml
│       ├── organization.yaml
│       ├── authentication.yaml
│       ├── authorization.yaml
│       └── scim.yaml
│
├── migrations/
│   ├── 001_create_users.up.sql
│   ├── 001_create_users.down.sql
│   ├── 002_create_organizations.up.sql
│   ├── ...
│
├── deployments/
│   ├── docker-compose.yml
│   ├── helm/
│   └── spire/
│
├── configs/
│   ├── local.yaml
│   └── production.yaml
│
├── web/                          # Vue.js 前端
│   └── ...
│
├── examples/                     # 可运行的示例
│   ├── user-login/
│   ├── machine-auth/
│   └── sso-flow/
│
├── docs/
│   ├── ddd-design.md             # 本文档
│   ├── adr/                      # Architecture Decision Records
│   └── guides/
│
├── openspec/
├── go.mod
├── go.sum
├── Makefile
└── README.md
```

### 关键设计原则

1. **每个 BC 内部四层架构**：
   - `domain/` — 聚合、实体、值对象、领域事件、仓储接口、领域服务（**零外部依赖**）
   - `application/` — 应用服务（编排用例）、DTO、事件处理器
   - `infrastructure/` — 仓储实现、外部服务适配器（Keycloak/OpenFGA/SPIRE）
   - `interfaces/` — HTTP/gRPC handler（入站适配器）

2. **依赖方向**：`interfaces → application → domain ← infrastructure`
   - domain 层不依赖任何外部包
   - infrastructure 实现 domain 定义的接口（依赖倒置）

3. **BC 间通信**：通过 `shared/eventbus` 发布/订阅领域事件，不直接调用

4. **共享内核最小化**：只共享 `UserId`、`OrgId` 等标识类型和 `DomainEvent` 接口

---

## 4. 核心流程（用例走查）

### 4.1 用户注册 & 登录

```
                    ┌──────────┐
                    │  Client  │
                    └────┬─────┘
                         │ 1. POST /v1/users {email, password}
                         ▼
                ┌────────────────┐
                │  Identity BC   │
                │  (UserHandler) │
                └───────┬────────┘
                        │ 2. UserAppService.Register()
                        ▼
              ┌──────────────────┐
              │ UserRegistration │
              │    Service       │
              └───────┬──────────┘
                      │ 3. Check email uniqueness
                      │ 4. Create User aggregate (status=Pending)
                      │ 5. Publish UserCreated event
                      ▼
         ┌────────────────────────┐
         │    Event Bus           │
         └──┬──────────┬──────────┘
            │          │
            ▼          ▼
   ┌──────────┐  ┌───────────┐
   │Credential│  │  Audit BC │
   │   BC     │  │           │
   │(hash pwd)│  │(log event)│
   └──────────┘  └───────────┘

--- 登录 ---

                    ┌──────────┐
                    │  Client  │
                    └────┬─────┘
                         │ 1. GET /v1/oauth/authorize?...&code_challenge=...
                         ▼
              ┌──────────────────────┐
              │  Authentication BC   │
              │  (OAuthHandler)      │
              └──────────┬───────────┘
                         │ 2. Redirect to Keycloak login page
                         ▼
              ┌──────────────────────┐
              │     Keycloak         │
              │  (user authenticates)│
              └──────────┬───────────┘
                         │ 3. Callback with auth code
                         ▼
              ┌──────────────────────┐
              │  Authentication BC   │
              │  AuthCodeFlowService │
              └──────────┬───────────┘
                         │ 4. Validate code + PKCE
                         │ 5. Create AuthSession
                         │ 6. Issue tokens (access + refresh + id)
                         │ 7. Publish TokenIssued event
                         ▼
                    ┌──────────┐
                    │  Client  │
                    │ (tokens) │
                    └──────────┘
```

### 4.2 权限检查

```
                    ┌──────────┐
                    │  Client  │
                    │ (Bearer) │
                    └────┬─────┘
                         │ 1. GET /v1/organizations/{orgId}/members
                         ▼
              ┌──────────────────────┐
              │   Auth Middleware     │
              │  (validate JWT)      │
              └──────────┬───────────┘
                         │ 2. Extract userId, scopes from token
                         ▼
              ┌──────────────────────┐
              │   Authz Middleware    │
              └──────────┬───────────┘
                         │ 3. PermissionChecker.Check(
                         │      user:{userId}, "member", org:{orgId})
                         ▼
              ┌──────────────────────┐
              │  Authorization BC    │
              │  (OpenFGA Check)     │
              └──────────┬───────────┘
                         │ 4. allowed=true
                         ▼
              ┌──────────────────────┐
              │  Organization BC     │
              │  (MembershipService) │
              └──────────────────────┘
```

---

## 5. 数据库设计概要

```sql
-- Identity BC
CREATE TABLE users (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email       VARCHAR(255) NOT NULL UNIQUE,
    display_name VARCHAR(255),
    status      VARCHAR(20) NOT NULL DEFAULT 'pending',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE user_profiles (
    user_id     UUID PRIMARY KEY REFERENCES users(id),
    first_name  VARCHAR(100),
    last_name   VARCHAR(100),
    phone       VARCHAR(50),
    avatar_url  TEXT,
    locale      VARCHAR(10) DEFAULT 'en',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE machine_accounts (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        VARCHAR(255) NOT NULL,
    description TEXT,
    org_id      UUID NOT NULL,
    status      VARCHAR(20) NOT NULL DEFAULT 'active',
    created_by  UUID NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(org_id, name)
);

-- Organization BC
CREATE TABLE organizations (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        VARCHAR(255) NOT NULL UNIQUE,
    display_name VARCHAR(255),
    parent_id   UUID REFERENCES organizations(id),
    status      VARCHAR(20) NOT NULL DEFAULT 'active',
    settings    JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      UUID NOT NULL REFERENCES organizations(id),
    user_id     UUID NOT NULL,
    roles       JSONB NOT NULL DEFAULT '[]',
    joined_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(org_id, user_id)
);

-- Authentication BC
CREATE TABLE oauth_clients (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_name     VARCHAR(255) NOT NULL,
    client_type     VARCHAR(20) NOT NULL,  -- 'confidential' or 'public'
    org_id          UUID NOT NULL,
    redirect_uris   JSONB NOT NULL DEFAULT '[]',
    allowed_scopes  JSONB NOT NULL DEFAULT '[]',
    allowed_grants  JSONB NOT NULL DEFAULT '[]',
    token_config    JSONB NOT NULL DEFAULT '{}',
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE auth_sessions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID,
    client_id   UUID NOT NULL,
    grant_type  VARCHAR(50) NOT NULL,
    status      VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE auth_codes (
    session_id      UUID PRIMARY KEY REFERENCES auth_sessions(id),
    code            VARCHAR(255) NOT NULL UNIQUE,
    code_challenge  VARCHAR(255),
    code_method     VARCHAR(10),
    redirect_uri    TEXT NOT NULL,
    scopes          JSONB NOT NULL DEFAULT '[]',
    used            BOOLEAN NOT NULL DEFAULT false,
    expires_at      TIMESTAMPTZ NOT NULL
);

CREATE TABLE tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id  UUID NOT NULL REFERENCES auth_sessions(id),
    token_type  VARCHAR(20) NOT NULL,  -- 'access', 'refresh', 'id'
    jti         VARCHAR(255) NOT NULL UNIQUE,
    scopes      JSONB NOT NULL DEFAULT '[]',
    issued_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked     BOOLEAN NOT NULL DEFAULT false
);

-- Credential BC
CREATE TABLE credentials (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id        UUID NOT NULL,
    owner_type      VARCHAR(20) NOT NULL,  -- 'user', 'client', 'machine'
    credential_type VARCHAR(20) NOT NULL,  -- 'password', 'secret', 'api_key'
    hashed_value    TEXT NOT NULL,
    hint            VARCHAR(10),
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    expires_at      TIMESTAMPTZ,
    rotation_policy JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at    TIMESTAMPTZ
);

CREATE INDEX idx_credentials_owner ON credentials(owner_id, owner_type);

-- Audit BC
CREATE TABLE audit_events (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type  VARCHAR(100) NOT NULL,
    actor_id    UUID,
    actor_type  VARCHAR(20),
    resource_id UUID,
    resource_type VARCHAR(50),
    org_id      UUID,
    details     JSONB NOT NULL DEFAULT '{}',
    ip_address  INET,
    user_agent  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_events_actor ON audit_events(actor_id, created_at DESC);
CREATE INDEX idx_audit_events_org ON audit_events(org_id, created_at DESC);
CREATE INDEX idx_audit_events_type ON audit_events(event_type, created_at DESC);
```

---

## 6. 实施路线

| 阶段 | 内容 | 涉及 BC | 预计工作量 |
|------|------|---------|-----------|
| **Phase 1** | 项目骨架 + Identity BC + Credential BC | Identity, Credential, Shared | 2 周 |
| **Phase 2** | Organization BC + Membership | Organization | 1 周 |
| **Phase 3** | Authentication BC (OAuth 2.0 + Keycloak) | Authentication | 2 周 |
| **Phase 4** | Authorization BC (OpenFGA 集成) | Authorization | 1 周 |
| **Phase 5** | Provisioning BC (SCIM 2.0) | Provisioning | 1 周 |
| **Phase 6** | Workload Identity BC (SPIRE) | Workload | 1 周 |
| **Phase 7** | Audit BC + Vue.js Admin UI | Audit, Frontend | 2 周 |
| **Phase 8** | 集成测试 + Docker Compose + Helm | All | 1 周 |

---

## 7. 通用语言（Ubiquitous Language）

| 术语 | 定义 |
|------|------|
| **User** | 人类身份，拥有邮箱、密码、Profile，可加入多个 Organization |
| **Machine Account** | 非人类身份，代表自动化工作负载或机器人 |
| **Organization** | 租户边界，拥有成员、角色、策略和资源 |
| **Membership** | 用户在某个 Organization 中的成员关系及角色 |
| **OAuthClient** | 代表一个应用程序的 OAuth 客户端注册 |
| **AuthSession** | 一次认证流程的会话，包含 AuthCode 和 Token |
| **Token** | JWT 格式的访问令牌、刷新令牌或 ID 令牌 |
| **Credential** | 密码、Client Secret 或 API Key 的安全存储 |
| **Scope** | 权限字符串，如 `identity:users:read`，控制 API 访问 |
| **OrgRole** | 组织内的角色，是 Scope 的命名集合 |
| **Tuple** | OpenFGA 中的关系三元组 (user, relation, object) |
| **PermissionCheck** | 检查某用户是否对某资源拥有某关系 |
| **WorkloadEntry** | SPIRE 中的工作负载注册条目 |
| **SVID** | SPIFFE Verifiable Identity Document，工作负载的身份证书 |
| **TrustDomain** | SPIFFE 信任域，如 `spiffe://example.org` |
| **Rotation** | 凭证轮换，旧凭证进入宽限期，新凭证生效 |
| **ACL (Anti-Corruption Layer)** | 防腐层，隔离外部系统模型差异 |
