# SPIFFE 认证 + OpenFGA 授权 集成设计文档

> Lazy Rabbit Identity — 基于 SPIFFE/SPIRE 的工作负载认证与基于 OpenFGA 的细粒度授权

---

## 1. 概述

### 1.1 问题陈述

当前 Workload Identity MVP 的认证和授权存在以下局限：

| 层面 | 当前状态 | 问题 |
|------|---------|------|
| **认证 (AuthN)** | mTLS (X509-SVID) + JWT-SVID | ✅ 已实现，身份可信 |
| **授权 (AuthZ)** | `AuthorizeMemberOf(trustDomain)` | ❌ 只做了 Trust Domain 级别的粗粒度控制 |

也就是说，**只要是 `lazy-rabbit.io` 信任域下的合法工作负载，就能访问所有端点**。这在生产环境中是不可接受的。

我们需要回答的问题是：

```
认证 (AuthN): "你是谁？"
  → SPIFFE ID: spiffe://lazy-rabbit.io/service/service-a

授权 (AuthZ): "你能做什么？"
  → service-a 能调用 service-b 的 /api/data？ ✅
  → service-a 能调用 service-b 的 /api/admin？ ❌
  → service-a 能向 service-b 发送消息？ ✅
  → service-c 能调用 service-b 的 /api/data？ ❌
```

### 1.2 设计目标

1. **身份与权限解耦**：SPIRE 负责"你是谁"，OpenFGA 负责"你能做什么"
2. **零信任原则**：每个请求都验证身份 + 检查权限，不依赖网络位置
3. **细粒度控制**：精确到"哪个服务能访问哪个端点的哪个操作"
4. **声明式策略**：授权模型以代码形式管理，可审计、可测试
5. **低延迟**：AuthZ 检查 < 5ms (p99)，不成为性能瓶颈

### 1.3 整体思路

```
┌─────────────────────────────────────────────────────────────────┐
│                                                                 │
│   请求流程：                                                     │
│                                                                 │
│   Service A ──── mTLS/JWT ────► Service B                       │
│                                    │                            │
│                              ┌─────▼──────┐                    │
│                              │ 1. AuthN   │                    │
│                              │ 提取身份    │                    │
│                              │ SPIFFE ID  │                    │
│                              └─────┬──────┘                    │
│                                    │                            │
│                              ┌─────▼──────┐     ┌──────────┐  │
│                              │ 2. AuthZ   │────►│ OpenFGA  │  │
│                              │ 检查权限    │◄────│ Check()  │  │
│                              └─────┬──────┘     └──────────┘  │
│                                    │                            │
│                              ┌─────▼──────┐                    │
│                              │ 3. 业务逻辑 │                    │
│                              │ 处理请求    │                    │
│                              └────────────┘                    │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## 2. 认证层设计 (AuthN)

### 2.1 双通道认证

Service B 支持两种认证方式，从中提取调用者的 SPIFFE ID：

```
┌──────────────────────────────────────────────────────────────┐
│                    Service B 认证层                           │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐     │
│  │  通道 1: mTLS (X509-SVID)                           │     │
│  │                                                     │     │
│  │  TLS 握手时验证客户端证书                             │     │
│  │  从 SAN URI 提取 SPIFFE ID                          │     │
│  │  r.TLS.PeerCertificates[0].URIs → spiffe://...      │     │
│  │                                                     │     │
│  │  优点: 传输层认证，应用层无需额外处理                  │     │
│  │  缺点: 无 audience 绑定，证书可能被重放               │     │
│  └─────────────────────────────────────────────────────┘     │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐     │
│  │  通道 2: JWT-SVID (Bearer Token)                    │     │
│  │                                                     │     │
│  │  从 Authorization: Bearer <token> 提取 JWT          │     │
│  │  使用 SPIRE Trust Bundle (JWKS) 验证签名             │     │
│  │  检查 audience 是否匹配自己                          │     │
│  │  检查 exp 是否过期                                   │     │
│  │  从 sub claim 提取 SPIFFE ID                        │     │
│  │                                                     │     │
│  │  优点: audience 绑定，适合 L7 代理场景               │     │
│  │  缺点: token 可能泄露（需短 TTL）                    │     │
│  └─────────────────────────────────────────────────────┘     │
│                                                              │
│  ┌─────────────────────────────────────────────────────┐     │
│  │  输出: AuthenticatedIdentity                        │     │
│  │                                                     │     │
│  │  {                                                  │     │
│  │    spiffe_id: "spiffe://lazy-rabbit.io/service/a",  │     │
│  │    trust_domain: "lazy-rabbit.io",                  │     │
│  │    auth_method: "mtls" | "jwt-svid",                │     │
│  │    audience: ["spiffe://...service-b"],  // JWT only│     │
│  │    expiry: "2026-03-12T17:00:00Z",      // JWT only│     │
│  │  }                                                  │     │
│  └─────────────────────────────────────────────────────┘     │
└──────────────────────────────────────────────────────────────┘
```

### 2.2 认证中间件设计

```go
// AuthenticatedIdentity 是认证层的输出，传递给授权层
type AuthenticatedIdentity struct {
    SpiffeID    string   // "spiffe://lazy-rabbit.io/service/service-a"
    TrustDomain string   // "lazy-rabbit.io"
    ServicePath string   // "/service/service-a"
    AuthMethod  string   // "mtls" or "jwt-svid"
    Audience    []string // JWT-SVID audience (if applicable)
    ExpiresAt   time.Time
}

// AuthN 中间件：从请求中提取已认证的身份
func AuthNMiddleware(jwtSource *workloadapi.JWTSource, td spiffeid.TrustDomain) func(http.Handler) http.Handler {
    return func(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            identity, err := extractIdentity(r, jwtSource, td)
            if err != nil {
                writeJSON(w, 401, map[string]string{
                    "error": "authentication_failed",
                    "message": err.Error(),
                })
                return
            }

            // 将身份信息注入 context，供授权层使用
            ctx := context.WithValue(r.Context(), identityKey, identity)
            next.ServeHTTP(w, r.WithContext(ctx))
        })
    }
}

func extractIdentity(r *http.Request, jwtSource *workloadapi.JWTSource, td spiffeid.TrustDomain) (*AuthenticatedIdentity, error) {
    // 优先检查 JWT-SVID (Bearer Token)
    if token := extractBearerToken(r); token != "" {
        audience := fmt.Sprintf("spiffe://%s/service/service-b", td.Name())
        claims, err := jwtsvid.ParseAndValidate(token, jwtSource, []string{audience})
        if err != nil {
            return nil, fmt.Errorf("JWT-SVID validation failed: %w", err)
        }
        return &AuthenticatedIdentity{
            SpiffeID:    claims.ID.String(),
            TrustDomain: claims.ID.TrustDomain().Name(),
            ServicePath: claims.ID.Path(),
            AuthMethod:  "jwt-svid",
            Audience:    claims.Audience,
            ExpiresAt:   claims.Expiry,
        }, nil
    }

    // 回退到 mTLS 客户端证书
    if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
        cert := r.TLS.PeerCertificates[0]
        for _, uri := range cert.URIs {
            if uri.Scheme == "spiffe" {
                id, err := spiffeid.FromURI(uri)
                if err != nil {
                    return nil, fmt.Errorf("invalid SPIFFE ID in cert: %w", err)
                }
                return &AuthenticatedIdentity{
                    SpiffeID:    id.String(),
                    TrustDomain: id.TrustDomain().Name(),
                    ServicePath: id.Path(),
                    AuthMethod:  "mtls",
                    ExpiresAt:   cert.NotAfter,
                }, nil
            }
        }
    }

    return nil, fmt.Errorf("no valid identity found: provide JWT-SVID or mTLS client certificate")
}
```

### 2.3 认证方式选择策略

| 场景 | 推荐认证方式 | 原因 |
|------|-------------|------|
| 服务间直连 (同集群) | mTLS | 传输层认证，零额外开销 |
| 经过 L7 代理/网关 | JWT-SVID | mTLS 在代理处终止，需要 JWT 传递身份 |
| 跨信任域调用 | JWT-SVID | audience 绑定防止 token 被转发到非预期服务 |
| 高安全场景 | mTLS + JWT-SVID | 双重认证：传输层 + 应用层 |
| 消息队列/异步 | JWT-SVID | 消息体中携带 token，消费者验证 |

---

## 3. 授权层设计 (AuthZ)

### 3.1 OpenFGA 授权模型

将 SPIFFE ID 作为 OpenFGA 中的 user 标识，定义服务间的访问关系：

```
model
  schema 1.1

# ─── 工作负载身份类型 ─────────────────────────────────────

type workload
  # 代表一个工作负载，用 SPIFFE ID 的 path 部分作为标识
  # 例如: workload:service/service-a

type trust_domain
  relations
    define admin: [workload]
    define member: [workload] or admin

# ─── 服务端点类型 ─────────────────────────────────────────

type service_endpoint
  relations
    # 哪个服务拥有这个端点
    define service: [workload]
    # 谁可以调用这个端点
    define caller: [workload, trust_domain#member]
    # 谁可以发送数据到这个端点
    define sender: [workload, trust_domain#member]
    # 谁可以读取数据
    define reader: [workload] or caller
    # 谁可以管理这个端点
    define manager: [workload] or service

# ─── 消息通道类型 ─────────────────────────────────────────

type message_channel
  relations
    define owner: [workload]
    define publisher: [workload] or owner
    define subscriber: [workload] or owner
    define admin: [workload] or owner
```

### 3.2 Tuple 数据（授权策略实例化）

```
# ─── 信任域成员 ───
(workload:service/service-a, member, trust_domain:lazy-rabbit.io)
(workload:service/service-b, member, trust_domain:lazy-rabbit.io)

# ─── Service B 的端点所有权 ───
(workload:service/service-b, service, service_endpoint:service-b/api/data)
(workload:service/service-b, service, service_endpoint:service-b/api/secure-data)
(workload:service/service-b, service, service_endpoint:service-b/api/send-message)
(workload:service/service-b, service, service_endpoint:service-b/api/messages)
(workload:service/service-b, service, service_endpoint:service-b/api/admin)

# ─── Service A 的访问权限 ───
# Service A 可以调用 Service B 的 data 和 secure-data 端点
(workload:service/service-a, caller, service_endpoint:service-b/api/data)
(workload:service/service-a, caller, service_endpoint:service-b/api/secure-data)

# Service A 可以向 Service B 发送消息
(workload:service/service-a, sender, service_endpoint:service-b/api/send-message)

# Service A 可以读取消息列表
(workload:service/service-a, reader, service_endpoint:service-b/api/messages)

# ─── Service A 不能访问 admin 端点 ───
# (没有 tuple = 没有权限)

# ─── 消息通道权限 ───
(workload:service/service-b, owner, message_channel:service-b-inbox)
(workload:service/service-a, publisher, message_channel:service-b-inbox)
```

### 3.3 授权检查示例

```
Check: 能否调用？
─────────────────────────────────────────────────────────────
请求: Service A → GET /api/data
身份: spiffe://lazy-rabbit.io/service/service-a
检查: Check(workload:service/service-a, caller, service_endpoint:service-b/api/data)
结果: ✅ allowed (直接 tuple 匹配)

请求: Service A → GET /api/secure-data
身份: spiffe://lazy-rabbit.io/service/service-a
检查: Check(workload:service/service-a, caller, service_endpoint:service-b/api/secure-data)
结果: ✅ allowed (直接 tuple 匹配)

请求: Service A → POST /api/send-message
身份: spiffe://lazy-rabbit.io/service/service-a
检查: Check(workload:service/service-a, sender, service_endpoint:service-b/api/send-message)
结果: ✅ allowed (直接 tuple 匹配)

请求: Service A → GET /api/admin
身份: spiffe://lazy-rabbit.io/service/service-a
检查: Check(workload:service/service-a, caller, service_endpoint:service-b/api/admin)
结果: ❌ denied (无匹配 tuple)

请求: Service C → GET /api/data
身份: spiffe://lazy-rabbit.io/service/service-c
检查: Check(workload:service/service-c, caller, service_endpoint:service-b/api/data)
结果: ❌ denied (无匹配 tuple)
```

### 3.4 SPIFFE ID → OpenFGA User 映射

```
SPIFFE ID 格式:
  spiffe://lazy-rabbit.io/service/service-a
                │                    │
                │                    └── OpenFGA user: workload:service/service-a
                │
                └── OpenFGA object: trust_domain:lazy-rabbit.io

映射规则:
  spiffe://{trust_domain}/{path}
    → user:  workload:{path}
    → domain: trust_domain:{trust_domain}

示例:
  spiffe://lazy-rabbit.io/service/service-a     → workload:service/service-a
  spiffe://lazy-rabbit.io/service/service-b     → workload:service/service-b
  spiffe://lazy-rabbit.io/job/batch-processor   → workload:job/batch-processor
  spiffe://partner.com/service/external-api     → workload:service/external-api
                                                  (需要联邦信任 + 跨域 tuple)
```

### 3.5 授权中间件设计

```go
// AuthZMiddleware 在 AuthN 之后执行，检查已认证身份的访问权限
type AuthZMiddleware struct {
    fgaClient  *openfga.OpenFgaClient
    storeID    string
    modelID    string
}

// RequireEndpointAccess 检查工作负载是否有权访问指定端点
func (m *AuthZMiddleware) RequireEndpointAccess(relation string) func(http.Handler) http.Handler {
    return func(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            identity := getIdentity(r.Context())
            if identity == nil {
                writeJSON(w, 401, map[string]string{"error": "not authenticated"})
                return
            }

            // 将 SPIFFE ID 转换为 OpenFGA user
            user := spiffeIDToFGAUser(identity.SpiffeID)

            // 将请求路径转换为 OpenFGA object
            // 例如: /api/data → service_endpoint:service-b/api/data
            object := pathToFGAObject("service-b", r.URL.Path)

            // 执行 OpenFGA Check
            allowed, err := m.check(r.Context(), user, relation, object)
            if err != nil {
                log.Printf("AuthZ check error: %v", err)
                writeJSON(w, 500, map[string]string{"error": "authorization check failed"})
                return
            }

            if !allowed {
                log.Printf("AuthZ denied: %s cannot %s %s", user, relation, object)
                writeJSON(w, 403, map[string]interface{}{
                    "error":     "forbidden",
                    "message":   fmt.Sprintf("workload %s is not authorized to %s %s", identity.SpiffeID, relation, object),
                    "spiffe_id": identity.SpiffeID,
                    "relation":  relation,
                    "object":    object,
                })
                return
            }

            log.Printf("AuthZ allowed: %s can %s %s", user, relation, object)
            next.ServeHTTP(w, r)
        })
    }
}

func spiffeIDToFGAUser(spiffeID string) string {
    // spiffe://lazy-rabbit.io/service/service-a → workload:service/service-a
    u, _ := url.Parse(spiffeID)
    return "workload:" + strings.TrimPrefix(u.Path, "/")
}

func pathToFGAObject(serviceName, path string) string {
    // /api/data → service_endpoint:service-b/api/data
    return "service_endpoint:" + serviceName + path
}
```

---

## 4. 端到端流程

### 4.1 mTLS + OpenFGA 授权流程

```
Service A                    Service B                    OpenFGA
    │                            │                            │
    │ 1. mTLS 握手               │                            │
    │   (X509-SVID 双向认证)      │                            │
    │═══════════════════════════►│                            │
    │                            │                            │
    │ 2. GET /api/data           │                            │
    │───────────────────────────►│                            │
    │                            │                            │
    │                            │ 3. AuthN: 提取 SPIFFE ID   │
    │                            │    从 TLS PeerCertificates │
    │                            │    → spiffe://lazy-rabbit  │
    │                            │      .io/service/service-a │
    │                            │                            │
    │                            │ 4. AuthZ: OpenFGA Check    │
    │                            │    user: workload:service/ │
    │                            │          service-a         │
    │                            │    relation: caller        │
    │                            │    object: service_endpoint│
    │                            │      :service-b/api/data   │
    │                            │───────────────────────────►│
    │                            │                            │
    │                            │                            │ 5. 图遍历
    │                            │                            │    查找匹配 tuple
    │                            │                            │    → 找到直接 tuple ✅
    │                            │                            │
    │                            │ 6. allowed: true           │
    │                            │◄───────────────────────────│
    │                            │                            │
    │                            │ 7. 执行业务逻辑             │
    │                            │    返回数据                 │
    │                            │                            │
    │ 8. 200 OK                  │                            │
    │   {"data": ...,            │                            │
    │    "auth": {               │                            │
    │      "spiffe_id": "...",   │                            │
    │      "auth_method": "mtls",│                            │
    │      "authz_check": "pass" │                            │
    │    }}                      │                            │
    │◄───────────────────────────│                            │
```

### 4.2 JWT-SVID + OpenFGA 授权流程

```
Service A          SPIRE Agent        Service B                    OpenFGA
    │                   │                 │                            │
    │ 1. FetchJWTSVID   │                 │                            │
    │   audience:       │                 │                            │
    │   service-b       │                 │                            │
    │──────────────────►│                 │                            │
    │                   │                 │                            │
    │ 2. JWT-SVID       │                 │                            │
    │   sub: spiffe://  │                 │                            │
    │   .../service-a   │                 │                            │
    │   aud: service-b  │                 │                            │
    │   exp: +5min      │                 │                            │
    │◄──────────────────│                 │                            │
    │                   │                 │                            │
    │ 3. POST /api/send-message           │                            │
    │    Authorization: Bearer <JWT>      │                            │
    │    Body: {"content": "Hello!"}      │                            │
    │────────────────────────────────────►│                            │
    │                   │                 │                            │
    │                   │                 │ 4. AuthN: 验证 JWT-SVID    │
    │                   │                 │    ParseAndValidate()      │
    │                   │                 │    ✓ 签名 (JWKS)           │
    │                   │                 │    ✓ audience              │
    │                   │                 │    ✓ 未过期                │
    │                   │                 │    → sub: spiffe://...     │
    │                   │                 │      /service/service-a    │
    │                   │                 │                            │
    │                   │                 │ 5. AuthZ: OpenFGA Check    │
    │                   │                 │    user: workload:service/ │
    │                   │                 │          service-a         │
    │                   │                 │    relation: sender        │
    │                   │                 │    object: service_endpoint│
    │                   │                 │      :service-b/api/       │
    │                   │                 │      send-message          │
    │                   │                 │───────────────────────────►│
    │                   │                 │                            │
    │                   │                 │                            │ 6. 查找 tuple
    │                   │                 │                            │    → 匹配 ✅
    │                   │                 │                            │
    │                   │                 │ 7. allowed: true           │
    │                   │                 │◄───────────────────────────│
    │                   │                 │                            │
    │                   │                 │ 8. 处理消息                 │
    │                   │                 │    记录已验证发送者          │
    │                   │                 │                            │
    │ 9. 200 OK                           │                            │
    │   {"status": "received",            │                            │
    │    "verified_sender_id":            │                            │
    │      "spiffe://.../service-a",      │                            │
    │    "authz_decision": "allowed"}     │                            │
    │◄────────────────────────────────────│                            │
```

### 4.3 授权拒绝流程

```
Service C                    Service B                    OpenFGA
    │                            │                            │
    │ 1. GET /api/data           │                            │
    │   (mTLS with valid SVID)   │                            │
    │───────────────────────────►│                            │
    │                            │                            │
    │                            │ 2. AuthN: ✅ 通过           │
    │                            │    SPIFFE ID: spiffe://    │
    │                            │    .../service/service-c   │
    │                            │                            │
    │                            │ 3. AuthZ: OpenFGA Check    │
    │                            │    user: workload:service/ │
    │                            │          service-c         │
    │                            │    relation: caller        │
    │                            │    object: service_endpoint│
    │                            │      :service-b/api/data   │
    │                            │───────────────────────────►│
    │                            │                            │
    │                            │                            │ 4. 查找 tuple
    │                            │                            │    → 无匹配 ❌
    │                            │                            │
    │                            │ 5. allowed: false          │
    │                            │◄───────────────────────────│
    │                            │                            │
    │ 6. 403 Forbidden           │                            │
    │   {"error": "forbidden",   │                            │
    │    "message": "workload    │                            │
    │     spiffe://.../service-c │                            │
    │     is not authorized to   │                            │
    │     caller service_endpoint│                            │
    │     :service-b/api/data",  │                            │
    │    "spiffe_id": "...",     │                            │
    │    "auth_method": "mtls"}  │                            │
    │◄───────────────────────────│                            │
```

### 4.4 动态授权变更流程

```
Admin                Identity Server         OpenFGA           Service B
  │                       │                     │                  │
  │ 1. POST /v1/authz/    │                     │                  │
  │    tuples             │                     │                  │
  │    写入新 tuple:       │                     │                  │
  │    (service-c, caller, │                     │                  │
  │     service-b/api/data)│                     │                  │
  │──────────────────────►│                     │                  │
  │                       │                     │                  │
  │                       │ 2. WriteTuples()    │                  │
  │                       │────────────────────►│                  │
  │                       │                     │                  │
  │                       │ 3. OK               │                  │
  │                       │◄────────────────────│                  │
  │                       │                     │                  │
  │ 4. 201 Created        │                     │                  │
  │◄──────────────────────│                     │                  │
  │                       │                     │                  │
  │                       │                     │                  │
  │  (此后 Service C 的请求立即生效)              │                  │
  │                       │                     │                  │
  │  Service C ─── GET /api/data ──────────────────────────────►  │
  │                       │                     │                  │
  │                       │                     │  Check() → ✅    │
  │                       │                     │◄─────────────────│
  │                       │                     │                  │
  │  Service C ◄── 200 OK ────────────────────────────────────── │
  │                       │                     │                  │

  注意: OpenFGA 的授权变更是即时生效的，无需重启任何服务。
  这与 RBAC 配置文件方式相比是巨大优势。
```

---

## 5. 部署架构

### 5.1 完整 Docker Compose 拓扑

```
┌──────────────────────────────────────────────────────────────────┐
│            docker-compose.workload-identity-authz.yml             │
│                                                                  │
│  ┌──────────┐  ┌──────────────┐  ┌──────────────┐               │
│  │PostgreSQL│  │ SPIRE Server │  │ OpenFGA      │               │
│  │  :5432   │◄─│   :8081      │  │ HTTP :8180   │               │
│  │          │◄─│              │  │ gRPC :8181   │               │
│  │  spire DB│  └──────┬───────┘  │ Play :3000   │               │
│  │  openfga │  ┌──────▼───────┐  └──────┬───────┘               │
│  │  identity│  │ SPIRE Agent  │         │                       │
│  └──────────┘  └──┬───────┬───┘         │                       │
│                   │  UDS  │             │                       │
│           ┌───────▼──┐ ┌──▼────────┐    │                       │
│           │Service A │ │ Service B  │────┘                       │
│           │(client)  │ │ (server)   │  AuthZ Check               │
│           │          │─│  :8443     │                            │
│           └──────────┘ └───────────┘                            │
│                                                                  │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │  Identity Server :8080                                    │   │
│  │  - 工作负载注册 API                                        │   │
│  │  - 授权管理 API (tuple CRUD)                               │   │
│  │  - 连接 SPIRE Server + OpenFGA                            │   │
│  └──────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────┘
```

### 5.2 新增服务配置

```yaml
# docker-compose 中新增的 OpenFGA 相关服务

  openfga-migrate:
    image: openfga/openfga:v1.8.0
    command: migrate
    environment:
      OPENFGA_DATASTORE_ENGINE: postgres
      OPENFGA_DATASTORE_URI: "postgres://spire:spire-secret@postgres:5432/openfga?sslmode=disable"
    depends_on:
      postgres:
        condition: service_healthy

  openfga:
    image: openfga/openfga:v1.8.0
    command: run
    environment:
      OPENFGA_DATASTORE_ENGINE: postgres
      OPENFGA_DATASTORE_URI: "postgres://spire:spire-secret@postgres:5432/openfga?sslmode=disable"
      OPENFGA_PLAYGROUND_ENABLED: "true"
    ports:
      - "8180:8080"   # HTTP API
      - "8181:8081"   # gRPC API
      - "3000:3000"   # Playground UI
    depends_on:
      openfga-migrate:
        condition: service_completed_successfully
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8080/healthz"]
      interval: 5s
      timeout: 3s
      retries: 10
```

### 5.3 初始化流程

```
setup.sh 增强:

1. 启动 PostgreSQL (创建 spire + openfga 两个数据库)
2. 启动 SPIRE Server
3. 启动 OpenFGA (migrate + run)
4. 创建 OpenFGA Store
5. 部署 Authorization Model (model.fga)
6. 写入初始 Tuples (seed tuples)
7. 生成 Join Token，启动 SPIRE Agent
8. 注册 Service A/B/C 的 SPIRE Entry
9. 启动 Service A, B, C
10. 验证: AuthN (SVID 获取) + AuthZ (权限检查)
```

---

## 6. Service B 端点权限矩阵

### 6.1 端点 → 所需权限映射

| 端点 | HTTP 方法 | 认证方式 | OpenFGA Relation | 说明 |
|------|-----------|---------|-----------------|------|
| `/api/data` | GET | mTLS | `caller` | 获取数据 |
| `/api/whoami` | GET | mTLS | `caller` | 查看自己的身份 |
| `/api/secure-data` | GET | JWT-SVID | `caller` | 获取安全数据 |
| `/api/send-message` | POST | JWT-SVID | `sender` | 发送消息 |
| `/api/messages` | GET | JWT-SVID | `reader` | 读取消息列表 |
| `/api/verify-jwt` | GET/POST | JWT-SVID | `caller` | 验证 JWT token |
| `/api/admin` | GET/POST | JWT-SVID | `manager` | 管理操作 |
| `/health` | GET | 无 | 无 | 健康检查（公开） |

### 6.2 服务 → 端点权限矩阵

| 服务 | `/api/data` | `/api/secure-data` | `/api/send-message` | `/api/messages` | `/api/admin` |
|------|:-----------:|:-------------------:|:-------------------:|:---------------:|:------------:|
| service-a | ✅ caller | ✅ caller | ✅ sender | ✅ reader | ❌ |
| service-b | ✅ service | ✅ service | ✅ service | ✅ service | ✅ manager |
| service-c | ❌ | ❌ | ❌ | ❌ | ❌ |

### 6.3 路由注册示例

```go
// Service B 路由注册
mux := http.NewServeMux()

// 公开端点 (无认证无授权)
mux.HandleFunc("/health", handler.handleHealth)

// mTLS 认证 + OpenFGA 授权
mux.Handle("/api/data",
    authnMiddleware(                          // 1. 提取 SPIFFE ID
        authzMiddleware.RequireEndpointAccess("caller")(  // 2. 检查 caller 权限
            http.HandlerFunc(handler.handleData),         // 3. 业务逻辑
        ),
    ),
)

// JWT-SVID 认证 + OpenFGA 授权
mux.Handle("/api/secure-data",
    authnMiddleware(
        authzMiddleware.RequireEndpointAccess("caller")(
            http.HandlerFunc(handler.handleSecureData),
        ),
    ),
)

mux.Handle("/api/send-message",
    authnMiddleware(
        authzMiddleware.RequireEndpointAccess("sender")(
            http.HandlerFunc(handler.handleSendMessage),
        ),
    ),
)

mux.Handle("/api/messages",
    authnMiddleware(
        authzMiddleware.RequireEndpointAccess("reader")(
            http.HandlerFunc(handler.handleListMessages),
        ),
    ),
)

mux.Handle("/api/admin",
    authnMiddleware(
        authzMiddleware.RequireEndpointAccess("manager")(
            http.HandlerFunc(handler.handleAdmin),
        ),
    ),
)
```

---

## 7. 审计与可观测性

### 7.1 审计日志格式

每个请求都记录完整的 AuthN + AuthZ 决策：

```json
{
    "timestamp": "2026-03-12T16:48:00Z",
    "request_id": "req-abc-123",
    "event_type": "authz_decision",

    "authn": {
        "spiffe_id": "spiffe://lazy-rabbit.io/service/service-a",
        "trust_domain": "lazy-rabbit.io",
        "auth_method": "jwt-svid",
        "svid_expiry": "2026-03-12T16:53:00Z"
    },

    "authz": {
        "user": "workload:service/service-a",
        "relation": "sender",
        "object": "service_endpoint:service-b/api/send-message",
        "decision": "allowed",
        "latency_ms": 2
    },

    "request": {
        "method": "POST",
        "path": "/api/send-message",
        "remote_addr": "172.18.0.5:45678"
    }
}
```

### 7.2 关键指标

```
# AuthN 指标
authn_requests_total{method="mtls|jwt-svid", result="success|failure"}
authn_latency_seconds{method="mtls|jwt-svid"}

# AuthZ 指标
authz_checks_total{relation, decision="allowed|denied"}
authz_check_latency_seconds{relation}
authz_openfga_errors_total

# 业务指标
messages_received_total{sender_spiffe_id}
api_requests_total{endpoint, auth_method, authz_decision}
```

---

## 8. 安全考量

### 8.1 威胁与缓解

| 威胁 | 攻击场景 | 缓解措施 |
|------|---------|---------|
| **SVID 伪造** | 攻击者伪造 X509 证书 | SPIRE CA 签发，Trust Bundle 验证链 |
| **JWT 重放** | 截获 JWT-SVID 重放到其他服务 | audience 绑定 + 5 分钟 TTL |
| **权限提升** | 修改 OpenFGA tuple 获取额外权限 | Tuple 写入需要 admin 权限，审计所有变更 |
| **AuthZ 绕过** | 直接访问 OpenFGA 修改权限 | OpenFGA 网络隔离，仅 Identity Server 可访问 |
| **中间人** | 拦截服务间通信 | mTLS 双向认证，所有通信加密 |
| **Confused Deputy** | Service B 被诱导用自己的身份调用 Service C | 每个请求独立 AuthZ 检查，不传递身份 |
| **OpenFGA 不可用** | OpenFGA 宕机导致所有请求失败 | fail-closed (拒绝) + 本地缓存 + 告警 |

### 8.2 Fail-Closed vs Fail-Open

```
OpenFGA 不可用时的策略:

┌─────────────────────────────────────────────────────────┐
│  推荐: Fail-Closed (默认拒绝)                            │
│                                                         │
│  if err := authzCheck(); err != nil {                   │
│      // OpenFGA 不可用                                   │
│      log.Error("authz check failed", "error", err)      │
│      return 503 Service Unavailable                     │
│      // 不是 200 OK！                                    │
│  }                                                      │
│                                                         │
│  原因:                                                   │
│  - 安全优先: 宁可拒绝合法请求，也不放行非法请求            │
│  - 可观测: 503 会触发告警，快速发现问题                    │
│  - 零信任: 无法验证 = 不信任                              │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│  可选: 带缓存的 Fail-Closed                              │
│                                                         │
│  result, cacheHit := localCache.Get(checkKey)           │
│  if cacheHit && !result.Expired() {                     │
│      return result.Allowed  // 使用缓存结果              │
│  }                                                      │
│                                                         │
│  result, err := authzCheck()                            │
│  if err != nil {                                        │
│      if cachedResult, ok := localCache.GetStale(key);   │
│         ok && time.Since(cachedResult.Time) < 5*Minute { │
│          return cachedResult.Allowed  // 使用过期缓存     │
│      }                                                  │
│      return 503  // 无缓存可用，拒绝                     │
│  }                                                      │
│                                                         │
│  localCache.Set(checkKey, result, 30*Second)            │
│  return result.Allowed                                  │
└─────────────────────────────────────────────────────────┘
```

---

## 9. 测试策略

### 9.1 授权模型测试

```yaml
# authz/model_test.fga.yaml
name: Workload AuthZ Model Tests
model_file: model.fga

tuples:
  # Trust domain members
  - user: workload:service/service-a
    relation: member
    object: trust_domain:lazy-rabbit.io
  - user: workload:service/service-b
    relation: member
    object: trust_domain:lazy-rabbit.io

  # Service B endpoint ownership
  - user: workload:service/service-b
    relation: service
    object: service_endpoint:service-b/api/data
  - user: workload:service/service-b
    relation: service
    object: service_endpoint:service-b/api/admin

  # Service A permissions
  - user: workload:service/service-a
    relation: caller
    object: service_endpoint:service-b/api/data
  - user: workload:service/service-a
    relation: sender
    object: service_endpoint:service-b/api/send-message

tests:
  - name: Service A can call data endpoint
    check:
      - user: workload:service/service-a
        relation: caller
        object: service_endpoint:service-b/api/data
        assertion: true

  - name: Service A can send messages
    check:
      - user: workload:service/service-a
        relation: sender
        object: service_endpoint:service-b/api/send-message
        assertion: true

  - name: Service A cannot access admin
    check:
      - user: workload:service/service-a
        relation: caller
        object: service_endpoint:service-b/api/admin
        assertion: false
      - user: workload:service/service-a
        relation: manager
        object: service_endpoint:service-b/api/admin
        assertion: false

  - name: Service B can manage its own admin endpoint
    check:
      - user: workload:service/service-b
        relation: manager
        object: service_endpoint:service-b/api/admin
        assertion: true

  - name: Unknown service has no access
    check:
      - user: workload:service/service-c
        relation: caller
        object: service_endpoint:service-b/api/data
        assertion: false
```

### 9.2 集成测试场景

| 测试场景 | 认证 | 授权 | 预期结果 |
|---------|------|------|---------|
| Service A → `/api/data` (mTLS) | ✅ X509-SVID | ✅ caller tuple | 200 OK |
| Service A → `/api/secure-data` (JWT) | ✅ JWT-SVID | ✅ caller tuple | 200 OK |
| Service A → `/api/send-message` (JWT) | ✅ JWT-SVID | ✅ sender tuple | 200 OK |
| Service A → `/api/admin` (JWT) | ✅ JWT-SVID | ❌ 无 tuple | 403 Forbidden |
| Service C → `/api/data` (mTLS) | ✅ X509-SVID | ❌ 无 tuple | 403 Forbidden |
| 无证书 → `/api/data` | ❌ 无身份 | - | 401 Unauthorized |
| 过期 JWT → `/api/secure-data` | ❌ JWT 过期 | - | 401 Unauthorized |
| 错误 audience JWT → `/api/secure-data` | ❌ audience 不匹配 | - | 401 Unauthorized |
| 动态添加 tuple 后 Service C → `/api/data` | ✅ X509-SVID | ✅ 新 tuple | 200 OK |

---

## 10. 实施计划

### Phase 1: 基础集成 (当前)

- [ ] Docker Compose 中添加 OpenFGA 服务
- [ ] 编写 Authorization Model (`model.fga`)
- [ ] 编写 seed tuples
- [ ] Service B 添加 AuthN 中间件（提取 SPIFFE ID）
- [ ] Service B 添加 AuthZ 中间件（OpenFGA Check）
- [ ] 更新 setup.sh（初始化 OpenFGA store + model + tuples）
- [ ] 更新 demo.sh（展示授权通过/拒绝场景）
- [ ] 添加 Service C（无权限的服务，演示拒绝）

### Phase 2: 增强

- [ ] Identity Server 暴露 AuthZ 管理 API（tuple CRUD）
- [ ] 动态授权变更演示（运行时添加/删除权限）
- [ ] 审计日志记录
- [ ] OpenFGA Playground 集成（可视化权限关系）
- [ ] 模型测试 (`fga model test`)

### Phase 3: 生产就绪

- [ ] AuthZ 结果本地缓存（减少 OpenFGA 调用）
- [ ] Fail-closed 策略 + 降级方案
- [ ] Prometheus 指标暴露
- [ ] 与 Identity BC 的事件同步（MachineAccount 创建 → 自动写入 tuple）
- [ ] CI/CD 中的模型验证和部署

---

## 11. 参考资料

- [SPIFFE 标准](https://github.com/spiffe/spiffe/tree/main/standards) — 工作负载身份规范
- [go-spiffe v2](https://github.com/spiffe/go-spiffe) — Go 语言 SPIFFE 库
- [OpenFGA 文档](https://openfga.dev/docs) — 授权引擎
- [OpenFGA Go SDK](https://github.com/openfga/go-sdk) — Go 语言 OpenFGA 客户端
- [Google Zanzibar 论文](https://research.google/pubs/pub48190/) — OpenFGA 的理论基础
- [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749) — OAuth 2.0
- [RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693) — OAuth 2.0 Token Exchange
- [NIST SP 800-207](https://csrc.nist.gov/publications/detail/sp/800-207/final) — 零信任架构
- [Workload Identity 设计文档](./workload-identity-design.md) — SPIFFE/SPIRE 详细设计
- [Authorization 设计文档](./authorization-design.md) — OpenFGA 授权模型详细设计
