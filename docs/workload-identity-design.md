# 工作负载身份设计文档 (Workload Identity Design)

> Lazy Rabbit Identity — SPIFFE/SPIRE 工作负载身份子系统详细设计

## 1. 概述

### 1.1 为什么需要工作负载身份

在微服务和云原生架构中，服务间通信的安全性是核心挑战。传统方案（硬编码密钥、环境变量、K8s Secret）存在以下问题：

| 问题 | 说明 |
|------|------|
| 凭证泄露风险 | 长期有效的密钥一旦泄露，攻击窗口无限大 |
| 手动轮换 | 人工轮换证书/密钥容易出错，且有停机风险 |
| 平台锁定 | AWS IAM Role、K8s ServiceAccount 等方案无法跨平台 |
| 鸡生蛋问题 | 要从 Vault 获取密钥，首先需要一个密钥来认证 |
| 缺乏标准 | 各平台的身份方案互不兼容 |

**SPIFFE（Secure Production Identity Framework For Everyone）** 是 CNCF 毕业项目，定义了工作负载身份的开放标准。**SPIRE** 是其参考实现。

### 1.2 SPIFFE 核心概念

```
┌─────────────────────────────────────────────────────────────┐
│                    SPIFFE 标准三要素                          │
│                                                              │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────┐ │
│  │   SPIFFE ID     │  │      SVID       │  │ Workload API│ │
│  │                 │  │                 │  │             │ │
│  │ 身份标识        │  │ 可验证身份文档   │  │ 获取身份接口 │ │
│  │ URI 格式        │  │ X.509 或 JWT    │  │ Unix Socket │ │
│  │                 │  │ 短生命周期      │  │ gRPC 协议   │ │
│  └─────────────────┘  └─────────────────┘  └─────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

**SPIFFE ID** — 工作负载的唯一身份标识：
```
spiffe://<trust-domain>/<path>

示例：
spiffe://lazy-rabbit-studio.top/service/payment
spiffe://lazy-rabbit-studio.top/ns/production/sa/web-server
spiffe://lazy-rabbit-studio.top/org/acme/service/api-gateway
```

**SVID (SPIFFE Verifiable Identity Document)** — 两种形式：

| 类型 | 用途 | 验证方式 | 受众绑定 | 适用场景 |
|------|------|---------|---------|---------|
| X.509-SVID | mTLS (L4) | TLS 握手 | ❌ | 服务间直连 |
| JWT-SVID | HTTP Header (L7) | Token 验证 | ✅ (aud) | API Gateway、L7 代理 |

**Workload API** — 通过 Unix Domain Socket 提供零配置的身份获取和自动轮换。

### 1.3 与其他限界上下文的关系

```
┌──────────────────────────────────────────────────────────────┐
│                                                               │
│  ┌─────────────┐    创建 MachineAccount     ┌─────────────┐ │
│  │ Identity BC │ ─────────────────────────▶ │  Workload   │ │
│  │             │    触发自动注册 SPIRE Entry  │ Identity BC │ │
│  └─────────────┘                             └──────┬──────┘ │
│                                                      │        │
│  ┌─────────────┐    JWT-SVID 作为              │        │
│  │ Authn BC    │ ◀── subject_token ────────────┘        │
│  │             │    (Token Exchange RFC 8693)            │
│  └─────────────┘                                         │
│                                                           │
│  ┌─────────────┐    SPIFFE ID 作为                       │
│  │ Authz BC    │ ◀── OpenFGA user 标识 ──────────────────┘
│  │ (OpenFGA)   │    e.g. user:spiffe://lazy-rabbit-studio.top/svc/a
│  └─────────────┘                                         │
│                                                           │
│  ┌─────────────┐    所有操作发布领域事件                    │
│  │  Audit BC   │ ◀── WorkloadEntryCreated/Revoked ───────┘
│  └─────────────┘                                          │
└──────────────────────────────────────────────────────────────┘
```

**集成点：**

1. **Identity BC → Workload Identity BC**：创建 MachineAccount 时，可自动在 SPIRE 中注册对应的 Workload Entry
2. **Workload Identity BC → Authentication BC**：JWT-SVID 可通过 RFC 8693 Token Exchange 换取 OAuth Access Token
3. **Workload Identity BC → Authorization BC**：SPIFFE ID 作为 OpenFGA 中的 user 标识进行权限检查
4. **Workload Identity BC → Audit BC**：所有注册/撤销操作发布领域事件供审计

---

## 2. 架构设计

### 2.1 整体架构

```
                        ┌─────────────────────────────────────┐
                        │         管理面 (Control Plane)       │
                        │                                      │
                        │  ┌──────────────────────────────┐   │
                        │  │    Identity Server (Go)       │   │
                        │  │    REST API :8080              │   │
                        │  │                                │   │
                        │  │  ┌──────────┐ ┌────────────┐  │   │
                        │  │  │Workload  │ │Trust Domain│  │   │
                        │  │  │Entry Mgmt│ │Management  │  │   │
                        │  │  └────┬─────┘ └─────┬──────┘  │   │
                        │  │       │              │         │   │
                        │  │  ┌────▼──────────────▼──────┐  │   │
                        │  │  │     PostgreSQL :5432      │  │   │
                        │  │  │  (workload_entries,       │  │   │
                        │  │  │   trust_domains)          │  │   │
                        │  │  └──────────────────────────┘  │   │
                        │  └──────────────┬─────────────────┘   │
                        │                 │ SPIRE Server API     │
                        │                 ▼                      │
                        │  ┌──────────────────────────────┐     │
                        │  │      SPIRE Server             │     │
                        │  │      gRPC :8081                │     │
                        │  │                                │     │
                        │  │  ┌────────┐ ┌────────────┐    │     │
                        │  │  │   CA   │ │  Registry   │    │     │
                        │  │  │Manager │ │  (Entries)  │    │     │
                        │  │  └────────┘ └────────────┘    │     │
                        │  │  ┌────────────────────────┐    │     │
                        │  │  │  Node Attestation      │    │     │
                        │  │  │  (join_token plugin)   │    │     │
                        │  │  └────────────────────────┘    │     │
                        │  │  ┌────────────────────────┐    │     │
                        │  │  │  DataStore (PostgreSQL)│    │     │
                        │  │  └────────────────────────┘    │     │
                        │  └──────────────┬─────────────────┘     │
                        └─────────────────┼───────────────────────┘
                                          │ mTLS (Node SVID)
                        ┌─────────────────┼───────────────────────┐
                        │  数据面          │ (Data Plane)           │
                        │                 ▼                        │
                        │  ┌──────────────────────────────┐       │
                        │  │       SPIRE Agent             │       │
                        │  │       (per-node daemon)       │       │
                        │  │                                │       │
                        │  │  ┌────────────┐ ┌──────────┐  │       │
                        │  │  │ Workload   │ │  Cache   │  │       │
                        │  │  │ Attestor   │ │ Manager  │  │       │
                        │  │  │ (unix)     │ │          │  │       │
                        │  │  └────────────┘ └──────────┘  │       │
                        │  │  ┌────────────────────────┐   │       │
                        │  │  │   Workload API (UDS)   │   │       │
                        │  │  │ /tmp/spire-agent/      │   │       │
                        │  │  │   public/api.sock      │   │       │
                        │  │  └──────┬─────────┬───────┘   │       │
                        │  └─────────┼─────────┼───────────┘       │
                        │            │         │                    │
                        │     ┌──────▼───┐ ┌───▼────────┐          │
                        │     │Service A │ │ Service B  │          │
                        │     │(client)  │ │ (server)   │          │
                        │     │          │ │  :8443     │          │
                        │     │ X509-SVID│ │ X509-SVID  │          │
                        │     │ JWT-SVID │ │            │          │
                        │     └────┬─────┘ └─────┬──────┘          │
                        │          │    mTLS     │                 │
                        │          └─────────────┘                 │
                        └──────────────────────────────────────────┘
```

### 2.2 组件职责

| 组件 | 职责 | 技术 |
|------|------|------|
| **SPIRE Server** | CA 管理、注册条目存储、节点证明、SVID 签发 | Go, gRPC |
| **SPIRE Agent** | 工作负载证明、SVID 缓存与分发、自动轮换 | Go, UDS |
| **Identity Server** | 管理面 REST API、注册条目编排、Trust Domain 管理 | Go, gorilla/mux |
| **PostgreSQL** | SPIRE 数据存储 + Identity Server 业务数据 | PostgreSQL 16 |
| **Workload (Service A/B)** | 通过 Workload API 获取 SVID，使用 mTLS 通信 | Go, go-spiffe |

### 2.3 信任链

```
                    Root of Trust
                         │
                         ▼
              ┌──────────────────┐
              │  SPIRE Server CA │
              │  (自签名根证书)   │
              └────────┬─────────┘
                       │ 签发
              ┌────────▼─────────┐
              │  Node SVID       │
              │  (Agent 身份证书) │
              └────────┬─────────┘
                       │ 签发
          ┌────────────┼────────────┐
          ▼            ▼            ▼
    ┌──────────┐ ┌──────────┐ ┌──────────┐
    │ Workload │ │ Workload │ │ Workload │
    │ SVID A   │ │ SVID B   │ │ SVID C   │
    └──────────┘ └──────────┘ └──────────┘

    验证链：
    Workload SVID → Node SVID → SPIRE CA Root
    (Trust Bundle 包含 CA Root，分发给所有 Agent)
```

---

## 3. 主要流程

### 3.1 节点证明流程 (Node Attestation)

```
    SPIRE Agent                    SPIRE Server
        │                              │
        │  1. 携带 Join Token 连接      │
        │─────────────────────────────▶│
        │                              │
        │                              │ 2. 验证 Join Token
        │                              │    (一次性，用后即废)
        │                              │
        │                              │ 3. 为 Agent 签发 Node SVID
        │  4. 返回 Node SVID           │    spiffe://lazy-rabbit-studio.top/
        │◀─────────────────────────────│    spire/agent/join_token/xxx
        │                              │
        │  5. Agent 使用 Node SVID     │
        │     建立 mTLS 长连接          │
        │═════════════════════════════▶│
        │                              │
        │  6. 定期轮换 Node SVID       │
        │◀════════════════════════════▶│
        │                              │
```

**Join Token 生命周期：**
- 由 SPIRE Server 生成，有 TTL（默认 600s）
- 一次性使用，Agent 证明后立即失效
- 适用于 Docker/VM 环境；K8s 环境推荐使用 k8s_psat

### 3.2 工作负载注册流程

```
    Admin/API              Identity Server          SPIRE Server
        │                       │                       │
        │ 1. POST /v1/          │                       │
        │    workload-entries   │                       │
        │──────────────────────▶│                       │
        │                       │                       │
        │                       │ 2. 验证请求            │
        │                       │    - Trust Domain 存在？│
        │                       │    - SPIFFE ID 格式？   │
        │                       │    - Selector 有效？    │
        │                       │                       │
        │                       │ 3. 保存到 PostgreSQL   │
        │                       │    (workload_entries)  │
        │                       │                       │
        │                       │ 4. 调用 SPIRE Server   │
        │                       │    entry create        │
        │                       │──────────────────────▶│
        │                       │                       │
        │                       │ 5. 返回 SPIRE Entry ID│
        │                       │◀──────────────────────│
        │                       │                       │
        │                       │ 6. 更新本地记录        │
        │                       │    (spire_entry_id)   │
        │                       │                       │
        │                       │ 7. 发布领域事件        │
        │                       │    WorkloadEntryCreated│
        │                       │                       │
        │ 8. 返回 201 Created   │                       │
        │◀──────────────────────│                       │
        │                       │                       │
```

### 3.3 工作负载身份获取流程 (X509-SVID)

```
    Workload (Service A)       SPIRE Agent              SPIRE Server
        │                          │                         │
        │ 1. 连接 Workload API     │                         │
        │    (Unix Domain Socket)  │                         │
        │─────────────────────────▶│                         │
        │                          │                         │
        │                          │ 2. 工作负载证明          │
        │                          │    - 获取调用者 PID      │
        │                          │    - 查询进程 UID/GID   │
        │                          │    - 匹配 Selector      │
        │                          │    unix:uid:0 → match!  │
        │                          │                         │
        │                          │ 3. 查找匹配的注册条目    │
        │                          │    → spiffe://lazy-rabbit│
        │                          │      .io/service/svc-a  │
        │                          │                         │
        │                          │ 4. 缓存中有 SVID？      │
        │                          │    ├─ 有且未过期 → 直接返回
        │                          │    └─ 无或即将过期 ↓     │
        │                          │                         │
        │                          │ 5. 向 Server 请求签发    │
        │                          │    CSR (Certificate      │
        │                          │    Signing Request)      │
        │                          │────────────────────────▶│
        │                          │                         │
        │                          │                         │ 6. CA 签发
        │                          │                         │    X.509 证书
        │                          │                         │    SAN: spiffe://
        │                          │                         │    TTL: 1h
        │                          │                         │
        │                          │ 7. 返回 X509-SVID       │
        │                          │◀────────────────────────│
        │                          │                         │
        │ 8. 返回 SVID + 私钥      │                         │
        │    + Trust Bundle        │                         │
        │◀─────────────────────────│                         │
        │                          │                         │
        │ 9. 使用 SVID 建立 mTLS   │                         │
        │                          │                         │
```

### 3.4 服务间 mTLS 认证流程

```
    Service A                                    Service B
    (SVID-A + Trust Bundle)                     (SVID-B + Trust Bundle)
        │                                            │
        │ 1. TLS ClientHello                         │
        │───────────────────────────────────────────▶│
        │                                            │
        │ 2. TLS ServerHello + Server Certificate    │
        │    (SVID-B: spiffe://...service/service-b) │
        │◀───────────────────────────────────────────│
        │                                            │
        │ 3. 验证 Server Certificate                 │
        │    - 用 Trust Bundle 验证证书链             │
        │    - 检查 SAN 中的 SPIFFE ID               │
        │    - 确认属于 lazy-rabbit-studio.top 信任域         │
        │                                            │
        │ 4. Client Certificate                      │
        │    (SVID-A: spiffe://...service/service-a) │
        │───────────────────────────────────────────▶│
        │                                            │
        │                                            │ 5. 验证 Client Certificate
        │                                            │    - 用 Trust Bundle 验证
        │                                            │    - 提取 SPIFFE ID
        │                                            │    - 授权检查
        │                                            │
        │ 6. TLS Finished (mTLS established)         │
        │◀══════════════════════════════════════════▶│
        │                                            │
        │ 7. HTTPS Request                           │
        │    GET /api/data                           │
        │───────────────────────────────────────────▶│
        │                                            │
        │ 8. HTTPS Response                          │
        │    {"your_spiffe_id": "spiffe://...svc-a"} │
        │◀───────────────────────────────────────────│
        │                                            │
```

### 3.5 JWT-SVID 获取与验证流程

```
    Workload           SPIRE Agent         API Gateway        Target Service
        │                   │                   │                   │
        │ 1. FetchJWTSVID   │                   │                   │
        │    audience=       │                   │                   │
        │    "target-svc"   │                   │                   │
        │──────────────────▶│                   │                   │
        │                   │                   │                   │
        │ 2. JWT-SVID       │                   │                   │
        │    {sub: spiffe://│                   │                   │
        │     aud: [target] │                   │                   │
        │     exp: +5min}   │                   │                   │
        │◀──────────────────│                   │                   │
        │                   │                   │                   │
        │ 3. HTTP Request                       │                   │
        │    Authorization: Bearer <JWT-SVID>   │                   │
        │──────────────────────────────────────▶│                   │
        │                   │                   │                   │
        │                   │                   │ 4. 验证 JWT-SVID  │
        │                   │                   │    - 获取 JWKS    │
        │                   │                   │      (Trust Bundle)
        │                   │                   │    - 验证签名     │
        │                   │                   │    - 检查 aud     │
        │                   │                   │    - 检查 exp     │
        │                   │                   │                   │
        │                   │                   │ 5. 转发请求       │
        │                   │                   │──────────────────▶│
        │                   │                   │                   │
        │                   │                   │ 6. 响应           │
        │                   │                   │◀──────────────────│
        │                   │                   │                   │
        │ 7. 响应                                │                   │
        │◀──────────────────────────────────────│                   │
        │                   │                   │                   │
```

### 3.6 SVID 自动轮换流程

```
    Workload              SPIRE Agent              SPIRE Server
        │                      │                        │
        │  (持有 SVID,          │                        │
        │   TTL=1h,             │                        │
        │   已过 50min)         │                        │
        │                      │                        │
        │                      │ 1. 检测到 SVID 即将过期 │
        │                      │    (剩余 < TTL/2)       │
        │                      │                        │
        │                      │ 2. 自动发起 CSR         │
        │                      │───────────────────────▶│
        │                      │                        │
        │                      │                        │ 3. 签发新 SVID
        │                      │                        │    (新的 serial,
        │                      │                        │     新的 TTL=1h)
        │                      │                        │
        │                      │ 4. 收到新 SVID          │
        │                      │◀───────────────────────│
        │                      │                        │
        │                      │ 5. 更新缓存             │
        │                      │    旧 SVID 仍有效       │
        │                      │    (grace period)       │
        │                      │                        │
        │ 6. Workload API 流式 │                        │
        │    推送新 SVID        │                        │
        │◀─────────────────────│                        │
        │                      │                        │
        │ 7. 应用自动使用新 SVID│                        │
        │    (go-spiffe 库自动  │                        │
        │     处理，应用无感知)  │                        │
        │                      │                        │

    时间线：
    ├──────────────────────────────────────────────────────┤
    0min        30min (触发轮换)    50min        60min (过期)
    │           │                   │            │
    │  SVID v1  │  请求新 SVID      │  SVID v2   │  SVID v1 过期
    │           │  SVID v2 签发     │  生效       │
    │           │                   │            │
```

### 3.7 Token Exchange 流程 (JWT-SVID → OAuth Access Token)

```
    Workload              Identity Server          Keycloak/OAuth
        │                      │                        │
        │ 1. 获取 JWT-SVID     │                        │
        │    (from SPIRE Agent)│                        │
        │                      │                        │
        │ 2. POST /v1/oauth/token                       │
        │    grant_type=urn:ietf:params:oauth:           │
        │      grant-type:token-exchange                 │
        │    subject_token=<JWT-SVID>                    │
        │    subject_token_type=urn:ietf:params:oauth:   │
        │      token-type:jwt                            │
        │    requested_token_type=urn:ietf:params:oauth: │
        │      token-type:access_token                   │
        │    scope=identity:users:read                   │
        │──────────────────────▶│                        │
        │                      │                        │
        │                      │ 3. 验证 JWT-SVID        │
        │                      │    - JWKS from SPIRE    │
        │                      │    - 检查 sub (SPIFFE ID)
        │                      │    - 检查 aud           │
        │                      │    - 检查 exp           │
        │                      │                        │
        │                      │ 4. 查找 SPIFFE ID 对应  │
        │                      │    的 MachineAccount    │
        │                      │                        │
        │                      │ 5. 签发 OAuth Access    │
        │                      │    Token               │
        │                      │    sub: machine-acct-id │
        │                      │    scope: requested     │
        │                      │                        │
        │ 6. 返回 Access Token  │                        │
        │◀──────────────────────│                        │
        │                      │                        │
        │ 7. 使用 Access Token  │                        │
        │    调用其他 API       │                        │
        │                      │                        │
```

### 3.8 Trust Domain 联邦流程

```
    Trust Domain A                              Trust Domain B
    (lazy-rabbit-studio.top)                            (partner.com)
        │                                            │
        │  ┌──────────────┐    ┌──────────────┐     │
        │  │SPIRE Server A│    │SPIRE Server B│     │
        │  └──────┬───────┘    └───────┬──────┘     │
        │         │                     │            │
        │         │ 1. 配置联邦关系      │            │
        │         │    bundle_endpoint: │            │
        │         │    https://partner  │            │
        │         │    .com:8443/bundle │            │
        │         │                     │            │
        │         │ 2. 获取对方 Trust    │            │
        │         │    Bundle           │            │
        │         │────────────────────▶│            │
        │         │                     │            │
        │         │ 3. 返回 Trust Bundle│            │
        │         │    (Root CA 证书)   │            │
        │         │◀────────────────────│            │
        │         │                     │            │
        │         │ 4. 存储对方 Bundle   │            │
        │         │    分发给所有 Agent  │            │
        │         │                     │            │
        │                                            │
        │  Service X                    Service Y    │
        │  (SVID from A)               (SVID from B)│
        │         │                     │            │
        │         │ 5. mTLS 连接        │            │
        │         │    X 出示 A 签发的证书            │
        │         │    Y 用 A 的 Bundle 验证          │
        │         │────────────────────▶│            │
        │         │                     │            │
        │         │ 6. 验证通过 ✅       │            │
        │         │◀════════════════════│            │
        │                                            │
```

---

## 4. 数据模型

### 4.1 领域模型 (DDD)

```
┌─────────────────────────────────────────────────────────────┐
│              Workload Identity Bounded Context                │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │           WorkloadEntry (Aggregate Root)              │    │
│  │                                                       │    │
│  │  ID            : string (UUID)                        │    │
│  │  SpiffeId      : SpiffeId (VO)                        │    │
│  │  ParentId      : SpiffeId (VO)                        │    │
│  │  Selectors     : []Selector (VO)                      │    │
│  │  TrustDomain   : TrustDomain (VO)                     │    │
│  │  TTL           : Duration (default 1h)                │    │
│  │  DnsNames      : []string                             │    │
│  │  OrgId         : string                               │    │
│  │  Status        : Active | Revoked                     │    │
│  │  SpireEntryId  : string (SPIRE 返回的 ID)             │    │
│  │  CreatedAt     : time.Time                            │    │
│  │  UpdatedAt     : time.Time                            │    │
│  │                                                       │    │
│  │  Invariants:                                          │    │
│  │  - SpiffeId 必须以 spiffe:// 开头                     │    │
│  │  - SpiffeId 必须属于指定的 TrustDomain                │    │
│  │  - 至少一个 Selector                                  │    │
│  │  - TrustDomain 必须已注册                             │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │         TrustDomainEntry (Aggregate Root)             │    │
│  │                                                       │    │
│  │  ID              : string                             │    │
│  │  Name            : TrustDomain (VO)                   │    │
│  │  Description     : string                             │    │
│  │  BundleEndpoint  : string (URL)                       │    │
│  │  Status          : string                             │    │
│  │  CreatedAt       : time.Time                          │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐    │
│  │       FederationRelationship (Entity)                 │    │
│  │                                                       │    │
│  │  ID              : string                             │    │
│  │  LocalDomain     : TrustDomain                        │    │
│  │  RemoteDomain    : TrustDomain                        │    │
│  │  BundleEndpoint  : string                             │    │
│  │  Status          : string                             │    │
│  │  CreatedAt       : time.Time                          │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                              │
│  Value Objects:                                              │
│  - SpiffeId    : spiffe://trust-domain/path                 │
│  - TrustDomain : e.g. "lazy-rabbit-studio.top"                      │
│  - Selector    : {Type: "unix", Value: "uid:0"}             │
│                                                              │
│  Domain Events:                                              │
│  - WorkloadEntryCreated {EntryID, SpiffeId, OrgId, Time}    │
│  - WorkloadEntryRevoked {EntryID, SpiffeId, Reason, Time}   │
└─────────────────────────────────────────────────────────────┘
```

### 4.2 数据库表

```sql
-- Trust Domain 注册表
CREATE TABLE trust_domains (
    id              VARCHAR(64) PRIMARY KEY,
    name            VARCHAR(255) NOT NULL UNIQUE,
    description     TEXT DEFAULT '',
    bundle_endpoint TEXT DEFAULT '',
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 工作负载注册条目
CREATE TABLE workload_entries (
    id              VARCHAR(64) PRIMARY KEY,
    spiffe_id       TEXT NOT NULL,
    parent_id       TEXT NOT NULL,
    selectors       JSONB NOT NULL DEFAULT '[]',
    trust_domain    VARCHAR(255) NOT NULL,
    ttl_seconds     INTEGER NOT NULL DEFAULT 3600,
    dns_names       JSONB NOT NULL DEFAULT '[]',
    org_id          VARCHAR(64) NOT NULL DEFAULT '',
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    spire_entry_id  VARCHAR(255) DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_we_spiffe_id ON workload_entries(spiffe_id);
CREATE INDEX idx_we_org_id ON workload_entries(org_id);
CREATE INDEX idx_we_trust_domain ON workload_entries(trust_domain);

-- 联邦关系
CREATE TABLE federation_relationships (
    id              VARCHAR(64) PRIMARY KEY,
    local_domain    VARCHAR(255) NOT NULL,
    remote_domain   VARCHAR(255) NOT NULL,
    bundle_endpoint TEXT NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(local_domain, remote_domain)
);

-- 审计日志
CREATE TABLE workload_audit_events (
    id              SERIAL PRIMARY KEY,
    event_type      VARCHAR(100) NOT NULL,
    entry_id        VARCHAR(64),
    spiffe_id       TEXT,
    actor           VARCHAR(255),
    details         JSONB DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_wae_entry ON workload_audit_events(entry_id);
CREATE INDEX idx_wae_type ON workload_audit_events(event_type, created_at DESC);
```

---

## 5. API 设计

### 5.1 工作负载条目管理

#### 创建工作负载条目

```
POST /v1/workload-entries
Content-Type: application/json

{
    "spiffe_id": "spiffe://lazy-rabbit-studio.top/service/payment",
    "parent_id": "spiffe://lazy-rabbit-studio.top/spire/agent/join_token/abc123",
    "selectors": [
        {"type": "unix", "value": "uid:1000"},
        {"type": "unix", "value": "gid:1000"}
    ],
    "trust_domain": "lazy-rabbit-studio.top",
    "ttl_seconds": 3600,
    "dns_names": ["payment", "payment.default.svc"],
    "org_id": "org-acme-001"
}
```

响应：
```json
{
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "spiffe_id": "spiffe://lazy-rabbit-studio.top/service/payment",
    "parent_id": "spiffe://lazy-rabbit-studio.top/spire/agent/join_token/abc123",
    "selectors": [
        {"type": "unix", "value": "uid:1000"},
        {"type": "unix", "value": "gid:1000"}
    ],
    "trust_domain": "lazy-rabbit-studio.top",
    "ttl_seconds": 3600,
    "dns_names": ["payment", "payment.default.svc"],
    "org_id": "org-acme-001",
    "status": "active",
    "spire_entry_id": "entry-xyz-789",
    "created_at": "2026-03-11T23:15:00Z",
    "updated_at": "2026-03-11T23:15:00Z"
}
```

#### 查询工作负载条目

```
GET /v1/workload-entries?org_id=org-acme-001

Response:
{
    "entries": [...],
    "total": 5
}
```

#### 获取单个条目

```
GET /v1/workload-entries/{id}
```

#### 撤销工作负载条目

```
DELETE /v1/workload-entries/{id}

Response:
{
    "status": "revoked",
    "message": "workload entry revoked successfully"
}
```

### 5.2 Trust Domain 管理

#### 创建 Trust Domain

```
POST /v1/trust-domains
Content-Type: application/json

{
    "name": "lazy-rabbit-studio.top",
    "description": "Primary trust domain for Lazy Rabbit Identity",
    "bundle_endpoint": "https://spire-server:8443/bundle"
}
```

#### 列出 Trust Domains

```
GET /v1/trust-domains

Response:
{
    "trust_domains": [
        {
            "id": "td-abc12345",
            "name": "lazy-rabbit-studio.top",
            "description": "Primary trust domain",
            "bundle_endpoint": "https://spire-server:8443/bundle",
            "status": "active",
            "created_at": "2026-03-11T23:15:00Z"
        }
    ],
    "total": 1
}
```

### 5.3 健康检查

```
GET /health

Response:
{
    "status": "healthy",
    "service": "lazy-rabbit-identity-workload"
}
```

---

## 6. 部署架构

### 6.1 Docker Compose 开发环境

```
┌─────────────────────────────────────────────────────────────┐
│                  docker-compose.workload-identity.yml         │
│                                                              │
│  ┌──────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │PostgreSQL│  │ SPIRE Server │  │  Identity Server     │  │
│  │  :5432   │◀─│   :8081      │  │  :8080               │  │
│  │          │  │              │──│  (REST API)           │  │
│  └──────────┘  └──────┬───────┘  └──────────────────────┘  │
│                       │                                      │
│                ┌──────▼───────┐                              │
│                │ SPIRE Agent  │                              │
│                │ (pid: host)  │                              │
│                └──┬───────┬───┘                              │
│                   │  UDS  │                                  │
│           ┌───────▼──┐ ┌──▼────────┐                        │
│           │Service A │ │ Service B  │                        │
│           │(client)  │ │ (server)   │                        │
│           │          │─│  :8443     │                        │
│           └──────────┘ └───────────┘                        │
│                                                              │
│  Volumes:                                                    │
│  - postgres-data       (持久化数据库)                         │
│  - spire-server-socket (Server UDS)                          │
│  - spire-agent-socket  (Agent UDS, 共享给 workload)          │
│  - agent-bootstrap     (bootstrap.crt + join-token)          │
└─────────────────────────────────────────────────────────────┘
```

**启动顺序：**
1. PostgreSQL → 健康检查通过
2. SPIRE Server → 等待 PostgreSQL，健康检查通过
3. SPIRE Agent → 等待 bootstrap.crt 和 join-token
4. Identity Server → 等待 PostgreSQL
5. Service B → 等待 SPIRE Agent
6. Service A → 等待 SPIRE Agent + Service B

### 6.2 Kubernetes 生产环境

```
┌─────────────────────────────────────────────────────────────┐
│                    Kubernetes Cluster                         │
│                                                              │
│  namespace: spire-system                                     │
│  ┌──────────────────────────────────────────────────────┐   │
│  │                                                       │   │
│  │  ┌─────────────────┐     ┌──────────────────────┐    │   │
│  │  │ SPIRE Server    │     │ PostgreSQL           │    │   │
│  │  │ (StatefulSet)   │────▶│ (StatefulSet)        │    │   │
│  │  │ replicas: 3     │     │ replicas: 1          │    │   │
│  │  │ (HA mode)       │     │ PVC: 10Gi            │    │   │
│  │  └────────┬────────┘     └──────────────────────┘    │   │
│  │           │                                           │   │
│  │  ┌────────▼────────┐                                  │   │
│  │  │ SPIRE Agent     │                                  │   │
│  │  │ (DaemonSet)     │  ← 每个 Node 一个 Agent          │   │
│  │  │ hostPID: true   │                                  │   │
│  │  │ hostNetwork: true│                                 │   │
│  │  └────────┬────────┘                                  │   │
│  │           │                                           │   │
│  │  ┌────────▼────────┐                                  │   │
│  │  │ SPIFFE CSI      │  ← 通过 CSI 卷注入 SVID          │   │
│  │  │ Driver          │                                  │   │
│  │  │ (DaemonSet)     │                                  │   │
│  │  └─────────────────┘                                  │   │
│  └──────────────────────────────────────────────────────┘   │
│                                                              │
│  namespace: identity                                         │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  ┌─────────────────┐                                  │   │
│  │  │ Identity Server │                                  │   │
│  │  │ (Deployment)    │                                  │   │
│  │  │ replicas: 2     │                                  │   │
│  │  └─────────────────┘                                  │   │
│  └──────────────────────────────────────────────────────┘   │
│                                                              │
│  namespace: production                                       │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐           │   │
│  │  │ Pod A    │  │ Pod B    │  │ Pod C    │           │   │
│  │  │ ┌──────┐ │  │ ┌──────┐ │  │ ┌──────┐ │           │   │
│  │  │ │ App  │ │  │ │ App  │ │  │ │ App  │ │           │   │
│  │  │ │      │ │  │ │      │ │  │ │      │ │           │   │
│  │  │ │ SVID │ │  │ │ SVID │ │  │ │ SVID │ │           │   │
│  │  │ │(CSI) │ │  │ │(CSI) │ │  │ │(CSI) │ │           │   │
│  │  │ └──────┘ │  │ └──────┘ │  │ └──────┘ │           │   │
│  │  └──────────┘  └──────────┘  └──────────┘           │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

**K8s 部署要点：**

| 组件 | 类型 | 关键配置 |
|------|------|---------|
| SPIRE Server | StatefulSet (3 replicas) | 共享 PostgreSQL，leader election |
| SPIRE Agent | DaemonSet | hostPID, hostNetwork, 挂载 /run/spire |
| SPIFFE CSI Driver | DaemonSet | 通过 CSI 卷将 SVID 注入 Pod |
| Identity Server | Deployment (2 replicas) | 连接 SPIRE Server API |
| Node Attestor | k8s_psat | 使用 Projected ServiceAccount Token |
| Workload Attestor | k8s | 基于 namespace, service account, pod label |

### 6.3 多集群/多云部署

```
┌──────────────────────┐          ┌──────────────────────┐
│   Cluster A (AWS)    │          │   Cluster B (GCP)    │
│   TD: aws.rabbit.io  │          │   TD: gcp.rabbit.io  │
│                      │          │                      │
│  ┌────────────────┐  │          │  ┌────────────────┐  │
│  │ SPIRE Server A │  │          │  │ SPIRE Server B │  │
│  │                │  │  Bundle  │  │                │  │
│  │ Bundle Endpoint│◀─┼──Exchange┼──│ Bundle Endpoint│  │
│  │ :8443/bundle   │──┼─────────┼─▶│ :8443/bundle   │  │
│  └────────────────┘  │          │  └────────────────┘  │
│                      │          │                      │
│  ┌────────┐          │  mTLS   │          ┌────────┐  │
│  │Svc X   │──────────┼─────────┼─────────▶│Svc Y   │  │
│  │(SVID-A)│          │          │          │(SVID-B)│  │
│  └────────┘          │          │          └────────┘  │
└──────────────────────┘          └──────────────────────┘

Nested SPIRE (大规模):
┌──────────────────────────────────────────────┐
│              Root SPIRE Server                │
│              TD: rabbit.io                    │
│                                              │
│  ┌──────────────┐    ┌──────────────┐        │
│  │ Nested Server│    │ Nested Server│        │
│  │ TD: aws.     │    │ TD: gcp.     │        │
│  │ rabbit.io    │    │ rabbit.io    │        │
│  │              │    │              │        │
│  │ ┌──────────┐ │    │ ┌──────────┐ │        │
│  │ │ Agent    │ │    │ │ Agent    │ │        │
│  │ │ ┌──────┐ │ │    │ │ ┌──────┐ │ │        │
│  │ │ │ Wkld │ │ │    │ │ │ Wkld │ │ │        │
│  │ │ └──────┘ │ │    │ │ └──────┘ │ │        │
│  │ └──────────┘ │    │ └──────────┘ │        │
│  └──────────────┘    └──────────────┘        │
└──────────────────────────────────────────────┘
```

---

## 7. 安全考量

### 7.1 核心安全原则

| 原则 | 实现 |
|------|------|
| **私钥不离节点** | SPIRE Agent 在本地生成密钥对，私钥永远不通过网络传输 |
| **短生命周期** | X509-SVID 默认 1 小时，JWT-SVID 默认 5 分钟 |
| **自动轮换** | SVID 到期前自动更新，应用无感知 |
| **最小权限** | Selector 精确匹配，避免过于宽泛的注册条目 |
| **证明链** | Node Attestation → Workload Attestation，双重验证 |
| **审计** | 所有注册/撤销操作记录审计日志 |

### 7.2 Selector 最佳实践

```
✅ 推荐：精确匹配
   -selector unix:uid:1000
   -selector k8s:ns:production -selector k8s:sa:payment-service

⚠️  谨慎：较宽泛
   -selector unix:uid:0  (所有 root 进程)
   -selector k8s:ns:default  (整个 namespace)

❌ 避免：过于宽泛
   (无 selector)  → 不允许
   -selector unix:uid:*  → 不支持通配符
```

### 7.3 威胁模型

| 威胁 | 缓解措施 |
|------|---------|
| Join Token 泄露 | 一次性使用 + 短 TTL (默认 600s) |
| Agent 被攻破 | Agent 只能获取本节点注册的 SVID |
| SVID 泄露 | 短生命周期 (1h)，攻击窗口有限 |
| Server 被攻破 | 使用外部 CA (Vault/AWS PCA)，限制 blast radius |
| 中间人攻击 | mTLS 双向认证，Trust Bundle 验证 |
| 重放攻击 | JWT-SVID 有 exp + aud 绑定 |

---

## 8. 可观测性

### 8.1 关键指标 (Prometheus)

```
# SPIRE Server
spire_server_ca_manager_x509_ca_rotate_total    # CA 轮换次数
spire_server_svid_issued_total                   # SVID 签发总数
spire_server_node_attestation_total              # 节点证明次数
spire_server_registration_entry_total            # 注册条目数

# SPIRE Agent
spire_agent_svid_rotations_total                 # SVID 轮换次数
spire_agent_workload_attestation_total           # 工作负载证明次数
spire_agent_cache_entries                        # 缓存条目数
spire_agent_workload_api_connections             # Workload API 连接数

# Identity Server (自定义)
identity_workload_entries_total{status}          # 工作负载条目数
identity_workload_entry_created_total            # 创建操作计数
identity_workload_entry_revoked_total            # 撤销操作计数
identity_api_request_duration_seconds            # API 延迟
```

### 8.2 健康检查

```bash
# SPIRE Server
spire-server healthcheck -socketPath /tmp/spire-server/private/api.sock

# SPIRE Agent
spire-agent healthcheck -socketPath /tmp/spire-agent/public/api.sock

# Identity Server
curl http://localhost:8080/health
```

### 8.3 日志策略

| 组件 | 日志级别 | 关键日志 |
|------|---------|---------|
| SPIRE Server | INFO (生产) / DEBUG (开发) | CA rotation, entry changes, attestation |
| SPIRE Agent | INFO | SVID rotation, workload attestation, cache updates |
| Identity Server | INFO | API requests, SPIRE operations, domain events |

---

## 9. MVP 范围

### 9.1 MVP 包含

| 功能 | 状态 |
|------|------|
| SPIRE Server + Agent Docker 部署 | ✅ |
| Join Token 节点证明 | ✅ |
| Unix Selector 工作负载证明 | ✅ |
| X509-SVID 签发与自动轮换 | ✅ |
| 服务间 mTLS 通信 (Service A → B) | ✅ |
| JWT-SVID 获取 | ✅ |
| Identity Server REST API (CRUD) | ✅ |
| Trust Domain 管理 | ✅ |
| PostgreSQL 持久化 | ✅ |
| 一键 setup + demo 脚本 | ✅ |

### 9.2 后续阶段

| 阶段 | 功能 | 优先级 |
|------|------|--------|
| Phase 2 | K8s 部署 (Helm Chart, k8s_psat, CSI Driver) | 高 |
| Phase 2 | JWT-SVID → OAuth Token Exchange | 高 |
| Phase 2 | MachineAccount 自动注册 SPIRE Entry | 高 |
| Phase 3 | OpenFGA 集成 (SPIFFE ID 作为 user) | 中 |
| Phase 3 | Trust Domain 联邦 | 中 |
| Phase 3 | 外部 CA 集成 (Vault) | 中 |
| Phase 4 | Envoy SDS 集成 | 低 |
| Phase 4 | Nested SPIRE (多集群) | 低 |
| Phase 4 | Prometheus 指标 + Grafana Dashboard | 低 |

---

## 10. 参考资料

- [SPIFFE 官方规范](https://github.com/spiffe/spiffe/tree/main/standards)
- [SPIRE 文档](https://spiffe.io/docs/latest/spire-about/)
- [go-spiffe 库](https://github.com/spiffe/go-spiffe)
- [SPIRE Helm Charts](https://github.com/spiffe/helm-charts-hardened)
- [RFC 8693 — OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)
- [Lazy Rabbit Identity DDD 设计](./ddd-design.md)
- [安全工程手册 — 第19-21章](../../security-handbook/)
