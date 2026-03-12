#!/bin/bash
set -euo pipefail

# ============================================================
# Lazy Rabbit Identity — Workload Identity MVP Demo
# ============================================================
# Demonstrates:
#   1. mTLS communication (X509-SVID)
#   2. JWT-SVID token exchange and verification
#   3. Message sending with JWT-SVID authentication
# ============================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE_FILE="$PROJECT_ROOT/deployments/docker-compose.workload-identity.yml"

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

section() { echo -e "\n${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"; echo -e "${CYAN}  $*${NC}"; echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}\n"; }
ok()      { echo -e "${GREEN}  ✅ $*${NC}"; }
info()    { echo -e "  $*"; }
warn()    { echo -e "${YELLOW}  ⚠️  $*${NC}"; }

dc() { docker compose -f "$COMPOSE_FILE" "$@"; }

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║  🐰 Lazy Rabbit Identity — Workload Identity Demo          ║${NC}"
echo -e "${GREEN}║     SPIFFE/SPIRE + mTLS + JWT-SVID                         ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════════════════╝${NC}"

# ─── 1. Health Checks ───
section "1. 基础设施健康检查"

echo "  SPIRE Server:"
if dc exec -T spire-server /opt/spire/bin/spire-server healthcheck \
    -socketPath /tmp/spire-server/private/api.sock 2>/dev/null; then
    ok "SPIRE Server healthy"
else
    warn "SPIRE Server not healthy"
fi

echo ""
echo "  SPIRE Agent:"
if dc exec -T spire-agent /opt/spire/bin/spire-agent healthcheck \
    -socketPath /tmp/spire-agent/public/api.sock 2>/dev/null; then
    ok "SPIRE Agent healthy"
else
    warn "SPIRE Agent not healthy"
fi

echo ""
echo "  Identity Server:"
if curl -sf http://localhost:8080/health | python3 -m json.tool 2>/dev/null; then
    ok "Identity Server healthy"
else
    warn "Identity Server not ready"
fi

# ─── 2. Registration Entries ───
section "2. SPIRE 注册条目 (Registration Entries)"
info "这些条目定义了哪些工作负载可以获取哪个 SPIFFE ID"
echo ""
dc exec -T spire-server /opt/spire/bin/spire-server entry show \
    -socketPath /tmp/spire-server/private/api.sock 2>/dev/null || echo "  (no entries)"

# ─── 3. mTLS Demo ───
section "3. mTLS 通信演示 (X509-SVID)"
info "Service A 使用 X509-SVID 通过 mTLS 调用 Service B"
info "查看 Service A 日志中的 [mTLS] 标记:"
echo ""
dc logs --tail=15 service-a 2>/dev/null | grep -E "\[mTLS\]|X509-SVID" | tail -10 || echo "  (waiting for logs...)"

echo ""
info "Service B 收到的 mTLS 请求:"
dc logs --tail=15 service-b 2>/dev/null | grep -E "\[mTLS\]|X509-SVID" | tail -5 || echo "  (waiting for logs...)"

# ─── 4. JWT-SVID Demo ───
section "4. JWT-SVID 认证演示"
info "Service A 从 SPIRE Agent 获取 JWT-SVID，携带 Bearer token 调用 Service B"
info "Service B 使用 SPIRE 的 Trust Bundle (JWKS) 验证 JWT-SVID"
echo ""

info "📤 Service A 获取 JWT-SVID 并发送请求:"
dc logs --tail=30 service-a 2>/dev/null | grep -E "\[JWT" | tail -10 || echo "  (waiting for JWT logs...)"

echo ""
info "📥 Service B 验证 JWT-SVID 并处理请求:"
dc logs --tail=30 service-b 2>/dev/null | grep -E "\[JWT\]" | tail -10 || echo "  (waiting for JWT logs...)"

# ─── 5. Message Exchange Demo ───
section "5. 消息交换演示 (JWT-SVID 认证)"
info "Service A 携带 JWT-SVID 向 Service B 发送消息"
info "Service B 验证 JWT-SVID 后接收消息，记录已验证的发送者身份"
echo ""

info "📨 消息发送日志:"
dc logs --tail=30 service-a 2>/dev/null | grep -iE "message|send" | tail -5 || echo "  (no messages yet)"

echo ""
info "📬 消息接收日志:"
dc logs --tail=30 service-b 2>/dev/null | grep -iE "message received" | tail -5 || echo "  (no messages received)"

# ─── 6. SVID Rotation ───
section "6. SVID 自动轮换状态"
info "SPIRE Agent 会在 SVID 过期前自动轮换证书"
echo ""

info "Service A SVID 状态:"
dc logs --tail=20 service-a 2>/dev/null | grep "🔄" | tail -3 || echo "  (no rotation yet)"

echo ""
info "Service B SVID 状态:"
dc logs --tail=20 service-b 2>/dev/null | grep "🔄" | tail -3 || echo "  (no rotation yet)"

# ─── 7. Identity Server API ───
section "7. Identity Server REST API"

info "创建 Trust Domain:"
curl -sf -X POST http://localhost:8080/v1/trust-domains \
    -H "Content-Type: application/json" \
    -d '{
        "name": "lazy-rabbit-studio.top",
        "description": "Primary trust domain",
        "bundle_endpoint": "https://spire-server:8443/bundle"
    }' | python3 -m json.tool 2>/dev/null || echo "  (may already exist)"

echo ""
info "注册工作负载条目:"
curl -sf -X POST http://localhost:8080/v1/workload-entries \
    -H "Content-Type: application/json" \
    -d '{
        "spiffe_id": "spiffe://lazy-rabbit-studio.top/service/demo-service",
        "parent_id": "spiffe://lazy-rabbit-studio.top/spire/agent/join_token/demo",
        "selectors": [{"type": "unix", "value": "uid:1000"}],
        "trust_domain": "lazy-rabbit-studio.top",
        "ttl_seconds": 3600,
        "dns_names": ["demo-service"],
        "org_id": "org-001"
    }' | python3 -m json.tool 2>/dev/null || echo "  (failed or already exists)"

echo ""
info "列出所有工作负载条目:"
curl -sf http://localhost:8080/v1/workload-entries | python3 -m json.tool 2>/dev/null || echo "  (no entries)"

echo ""
info "列出 Trust Domains:"
curl -sf http://localhost:8080/v1/trust-domains | python3 -m json.tool 2>/dev/null || echo "  (no domains)"

# ─── Summary ───
section "📊 架构总览"
cat << 'EOF'

  ┌─────────────────────────────────────────────────────────────┐
  │                    Trust Domain: lazy-rabbit-studio.top              │
  │                                                             │
  │  ┌──────────────┐     gRPC      ┌──────────────┐           │
  │  │ SPIRE Server │◄─────────────►│ SPIRE Agent  │           │
  │  │  (CA + Reg)  │  Attestation  │ (per-node)   │           │
  │  └──────┬───────┘               └──────┬───────┘           │
  │         │                              │ UDS                │
  │         │                    ┌─────────┼─────────┐         │
  │         │                    │         │         │         │
  │  ┌──────┴───────┐    ┌──────┴──┐  ┌───┴────┐    │         │
  │  │  PostgreSQL  │    │Service A│  │Service B│    │         │
  │  │  (datastore) │    │(client) │  │(server) │    │         │
  │  └──────────────┘    └────┬────┘  └────┬────┘    │         │
  │                           │            │         │         │
  │                           │  ┌─────────┘         │         │
  │                           │  │                   │         │
  │                      ┌────┴──┴────┐              │         │
  │                      │  mTLS +    │              │         │
  │                      │  JWT-SVID  │              │         │
  │                      └────────────┘              │         │
  │                                                  │         │
  │  ┌──────────────┐                                │         │
  │  │  Identity    │  REST API (管理面)              │         │
  │  │  Server      │  :8080                         │         │
  │  └──────────────┘                                │         │
  └─────────────────────────────────────────────────────────────┘

  通信流程:
  ─────────
  1. [X509-SVID] Service A ──mTLS──► Service B /api/data
     双方通过 X509 证书中的 SPIFFE ID 互相认证

  2. [JWT-SVID]  Service A ──Bearer Token──► Service B /api/secure-data
     Service A 从 SPIRE Agent 获取 JWT-SVID
     Service B 用 SPIRE Trust Bundle (JWKS) 验证签名

  3. [消息发送]  Service A ──JWT + Message──► Service B /api/send-message
     消息携带 JWT-SVID，Service B 验证后记录已验证的发送者身份

EOF

echo ""
echo -e "${CYAN}  可用命令:${NC}"
echo "  ─────────"
echo "  查看实时日志:  docker compose -f $COMPOSE_FILE logs -f service-a service-b"
echo "  查看 JWT 日志: docker compose -f $COMPOSE_FILE logs -f | grep JWT"
echo "  停止环境:      docker compose -f $COMPOSE_FILE down -v"
echo ""
