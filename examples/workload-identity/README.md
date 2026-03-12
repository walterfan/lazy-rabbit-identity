# 🐰 Workload Identity MVP — SPIFFE/SPIRE 演示

基于 SPIFFE/SPIRE 的工作负载身份验证演示，展示端到端的服务间安全通信。

## 演示内容

| 场景 | 认证方式 | 说明 |
|------|---------|------|
| Service A → Service B `/api/data` | **mTLS (X509-SVID)** | 双方通过 X509 证书中的 SPIFFE ID 互相认证 |
| Service A → Service B `/api/secure-data` | **JWT-SVID Bearer Token** | Service A 获取 JWT-SVID，Service B 验证签名 |
| Service A → Service B `/api/send-message` | **JWT-SVID Bearer Token** | 消息携带 JWT-SVID，验证后记录发送者身份 |

## 架构

```
                    Trust Domain: lazy-rabbit-studio.top

  ┌──────────────┐     gRPC      ┌──────────────┐
  │ SPIRE Server │◄─────────────►│ SPIRE Agent  │
  │  (CA + Reg)  │  Attestation  │ (per-node)   │
  └──────┬───────┘               └──────┬───────┘
         │                              │ UDS (Unix Domain Socket)
         │                    ┌─────────┼─────────┐
  ┌──────┴───────┐    ┌───────┴──┐  ┌───┴────────┐
  │  PostgreSQL  │    │Service A │  │ Service B   │
  │  (datastore) │    │(client)  │  │ (server)    │
  └──────────────┘    └────┬─────┘  └─────┬──────┘
                           │              │
                           │   mTLS +     │
                           └──JWT-SVID────┘
                           
  ┌──────────────┐
  │  Identity    │  REST API (管理面) :8080
  │  Server      │
  └──────────────┘
```

## 前置条件

- Docker & Docker Compose V2
- Go 1.22+ (仅开发时需要)

## 快速开始

```bash
# 一键启动
make wid-setup

# 查看演示
make wid-demo

# 查看实时日志
make wid-logs

# 停止并清理
make wid-clean
```

## 通信流程详解

### 流程 1: mTLS 通信 (X509-SVID)

```
 Service A                     SPIRE Agent                    Service B
    │                              │                              │
    │──── FetchX509SVID() ────────►│                              │
    │◄─── X509-SVID (cert+key) ───│                              │
    │                              │                              │
    │              ┌───────────────┴──────────────┐               │
    │              │ SVID issued by SPIRE CA      │               │
    │              │ Trust Bundle shared to both   │               │
    │              └───────────────┬──────────────┘               │
    │                              │                              │
    │══════════ mTLS handshake (X509-SVID) ══════════════════════►│
    │   client: spiffe://lazy-rabbit-studio.top/service/a         │
    │                              │                              │
    │◄═══════════════════ mTLS established ═══════════════════════│
    │   server: spiffe://lazy-rabbit-studio.top/service/b         │
    │                              │                              │
    │◄─────────── encrypted channel (bidirectional) ─────────────►│
    │                              │                              │
```

- Service A 和 B 都从 SPIRE Agent 获取 X509-SVID
- 双方在 TLS 握手时交换证书，验证对方的 SPIFFE ID
- 证书由 SPIRE Server (CA) 签发，Trust Bundle 用于验证

### 流程 2: JWT-SVID 认证

```
 Service A                     SPIRE Agent                    Service B
    │                              │                              │
    │──── FetchJWTSVID() ─────────►│                              │
    │     audience: service-b      │                              │
    │◄─── JWT-SVID token ─────────│                              │
    │                              │                              │
    │──── GET /api/secure-data ──────────────────────────────────►│
    │     Authorization: Bearer <JWT-SVID>                        │
    │                              │                              │
    │                              │      ParseAndValidate(token) │
    │                              │◄──── FetchJWTBundles() ──────│
    │                              │───── JWKS (public keys) ────►│
    │                              │                              │
    │                              │         ┌────────────────┐   │
    │                              │         │ Verify JWT sig │   │
    │                              │         │ Check audience │   │
    │                              │         │ Check expiry   │   │
    │                              │         └────────────────┘   │
    │                              │                              │
    │◄──── 200 OK (secure data) ─────────────────────────────────│
    │  verified: spiffe://lazy-rabbit-studio.top/service/a        │
    │                              │                              │
```

- Service A 向 SPIRE Agent 请求 JWT-SVID，指定 audience 为 Service B
- SPIRE Agent 签发 JWT token（包含 SPIFFE ID、audience、过期时间）
- Service A 将 JWT-SVID 放入 `Authorization: Bearer` 头
- Service B 使用 SPIRE Trust Bundle (JWKS) 验证 JWT 签名和 audience

### 流程 3: 消息发送 (JWT-SVID 认证)

```
 Service A                                                Service B
    │                                                         │
    │──── POST /api/send-message ────────────────────────────►│
    │     Authorization: Bearer <JWT-SVID>                    │
    │     Body: {"from":"service-a", "content":"Hello!"}      │
    │                                                         │
    │                                    ┌────────────────┐   │
    │                                    │ 验证 JWT-SVID  │   │
    │                                    │ 提取 SPIFFE ID │   │
    │                                    │ 存储消息+发送者 │   │
    │                                    └────────────────┘   │
    │                                                         │
    │◄──── 200 OK ───────────────────────────────────────────│
    │  {"verified_sender_id": "spiffe://.../service-a"}       │
    │                                                         │
```

## Service B API 端点

| 端点 | 方法 | 认证方式 | 说明 |
|------|------|---------|------|
| `/api/data` | GET | mTLS | 返回数据，从客户端证书提取 SPIFFE ID |
| `/api/whoami` | GET | mTLS | 返回调用者的 SPIFFE ID |
| `/api/secure-data` | GET | JWT-SVID | 验证 JWT token 后返回安全数据 |
| `/api/send-message` | POST | JWT-SVID | 验证 JWT 后接收消息 |
| `/api/messages` | GET | JWT-SVID | 列出所有已接收的消息 |
| `/api/verify-jwt` | GET/POST | JWT-SVID | 验证 JWT-SVID 并返回详细信息 |
| `/health` | GET | 无 | 健康检查 |

## JWT-SVID vs X509-SVID 对比

| 特性 | X509-SVID | JWT-SVID |
|------|-----------|----------|
| 格式 | X.509 证书 + 私钥 | JWT Token (JWS) |
| 传输 | TLS 握手 (mTLS) | HTTP Header (Bearer) |
| 验证 | Trust Bundle (CA 证书) | Trust Bundle (JWKS 公钥) |
| 适用场景 | 服务间直连 | API Gateway、跨网络、L7 代理 |
| 默认 TTL | 1 小时 | 5 分钟 |
| 私钥位置 | 工作负载内存 | 不涉及（仅 token） |
| 中间人风险 | 低（双向认证） | 需防止 token 泄露 |

## 验证步骤

### 1. 检查 SVID 获取

```bash
# 查看 Service A 获取 X509-SVID 和 JWT-SVID 的日志
docker compose -f deployments/docker-compose.workload-identity.yml logs service-a | grep "Got"
```

预期输出:
```
✅ Got X509-SVID:
   SPIFFE ID : spiffe://lazy-rabbit-studio.top/service/service-a
✅ [JWT-SVID] Got JWT-SVID:
   SPIFFE ID : spiffe://lazy-rabbit-studio.top/service/service-a
   Audience  : [spiffe://lazy-rabbit-studio.top/service/service-b]
```

### 2. 检查 mTLS 通信

```bash
docker compose -f deployments/docker-compose.workload-identity.yml logs service-a | grep "mTLS"
```

预期输出:
```
━━━ [mTLS] Calling Service B: GET https://service-b:8443/api/data ━━━
✓ [mTLS] Response: status=200 body={"auth_type":"mtls","your_spiffe_id":"spiffe://lazy-rabbit-studio.top/service/service-a"...}
```

### 3. 检查 JWT-SVID 认证

```bash
docker compose -f deployments/docker-compose.workload-identity.yml logs service-b | grep "JWT"
```

预期输出:
```
✅ [JWT] Validated! Caller: spiffe://lazy-rabbit-studio.top/service/service-a, Audience: [spiffe://lazy-rabbit-studio.top/service/service-b]
✅ [JWT] Message received from service-a (verified: spiffe://lazy-rabbit-studio.top/service/service-a): Hello from Service A!
```

### 4. 检查 SVID 轮换

```bash
docker compose -f deployments/docker-compose.workload-identity.yml logs | grep "🔄"
```

## 清理

```bash
make wid-clean
# 或
docker compose -f deployments/docker-compose.workload-identity.yml down -v
```

## 文件结构

```
examples/workload-identity/
├── README.md                  # 本文档
├── Dockerfile.service         # 多阶段构建 Dockerfile
├── setup.sh                   # 一键启动脚本
├── demo.sh                    # 演示脚本
├── service-a/
│   └── main.go                # mTLS 客户端 + JWT-SVID 发送方
└── service-b/
    └── main.go                # mTLS 服务端 + JWT-SVID 验证方

deployments/
├── docker-compose.workload-identity.yml
├── init-db.sql
└── spire/
    ├── server/server.conf
    └── agent/agent.conf
```
