#!/bin/bash
set -euo pipefail

# ============================================================
# Lazy Rabbit Identity — Workload Identity MVP Setup
# ============================================================
# This script bootstraps the entire SPIRE + workload identity
# demo environment using Docker Compose.
# ============================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE_FILE="$PROJECT_ROOT/deployments/docker-compose.workload-identity.yml"
TRUST_DOMAIN="lazy-rabbit-studio.top"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log()  { echo -e "${CYAN}[$(date +%H:%M:%S)]${NC} $*"; }
ok()   { echo -e "${GREEN}[$(date +%H:%M:%S)] ✅ $*${NC}"; }
warn() { echo -e "${YELLOW}[$(date +%H:%M:%S)] ⚠️  $*${NC}"; }
err()  { echo -e "${RED}[$(date +%H:%M:%S)] ❌ $*${NC}"; }

# ─── Step 0: Pre-checks ───
log "Checking prerequisites..."
command -v docker >/dev/null 2>&1 || { err "Docker is required but not installed."; exit 1; }
command -v docker compose >/dev/null 2>&1 || { err "Docker Compose V2 is required."; exit 1; }
ok "Prerequisites OK"

# ─── Step 1: Start infrastructure (Postgres + SPIRE Server) ───
log "Starting infrastructure services..."
docker compose -f "$COMPOSE_FILE" up -d postgres spire-server

log "Waiting for SPIRE Server to be healthy..."
for i in $(seq 1 60); do
    if docker compose -f "$COMPOSE_FILE" exec -T spire-server \
        /opt/spire/bin/spire-server healthcheck \
        -socketPath /tmp/spire-server/private/api.sock 2>/dev/null; then
        ok "SPIRE Server is healthy"
        break
    fi
    if [ "$i" -eq 60 ]; then
        err "SPIRE Server failed to start within 60s"
        docker compose -f "$COMPOSE_FILE" logs spire-server
        exit 1
    fi
    sleep 2
done

# ─── Step 2: Extract Trust Bundle for Agent bootstrap ───
log "Extracting Trust Bundle for Agent bootstrap..."
docker compose -f "$COMPOSE_FILE" exec -T spire-server \
    /opt/spire/bin/spire-server bundle show \
    -socketPath /tmp/spire-server/private/api.sock \
    -format pem > /tmp/bootstrap.crt

# Copy bootstrap cert into agent-bootstrap volume
AGENT_CONTAINER=$(docker compose -f "$COMPOSE_FILE" ps -q spire-agent 2>/dev/null || true)
if [ -z "$AGENT_CONTAINER" ]; then
    # Start agent container (it will wait for bootstrap.crt)
    docker compose -f "$COMPOSE_FILE" up -d spire-agent
    sleep 2
    AGENT_CONTAINER=$(docker compose -f "$COMPOSE_FILE" ps -q spire-agent)
fi

docker cp /tmp/bootstrap.crt "$AGENT_CONTAINER":/opt/spire/conf/agent/bootstrap.crt
ok "Trust Bundle copied to Agent"

# ─── Step 3: Generate Join Token and start Agent ───
log "Generating Join Token..."
JOIN_TOKEN=$(docker compose -f "$COMPOSE_FILE" exec -T spire-server \
    /opt/spire/bin/spire-server token generate \
    -socketPath /tmp/spire-server/private/api.sock \
    -ttl 3600 | grep "Token:" | awk '{print $2}' | tr -d '\r')

if [ -z "$JOIN_TOKEN" ]; then
    err "Failed to generate join token"
    exit 1
fi
ok "Join Token generated: ${JOIN_TOKEN:0:8}..."

# Write join token to agent container
docker exec "$AGENT_CONTAINER" sh -c "echo '$JOIN_TOKEN' > /opt/spire/conf/agent/join-token"
ok "Join Token written to Agent"

log "Waiting for SPIRE Agent to be healthy..."
for i in $(seq 1 60); do
    if docker compose -f "$COMPOSE_FILE" exec -T spire-agent \
        /opt/spire/bin/spire-agent healthcheck \
        -socketPath /tmp/spire-agent/public/api.sock 2>/dev/null; then
        ok "SPIRE Agent is healthy"
        break
    fi
    if [ "$i" -eq 60 ]; then
        warn "SPIRE Agent may still be starting (check logs)"
        break
    fi
    sleep 2
done

# ─── Step 4: Create Registration Entries ───
log "Creating workload registration entries..."

# Get the agent SPIFFE ID
AGENT_SPIFFE_ID="spiffe://${TRUST_DOMAIN}/spire/agent/join_token/$(echo $JOIN_TOKEN | head -c 8)"

# Register Service A
docker compose -f "$COMPOSE_FILE" exec -T spire-server \
    /opt/spire/bin/spire-server entry create \
    -socketPath /tmp/spire-server/private/api.sock \
    -spiffeID "spiffe://${TRUST_DOMAIN}/service/service-a" \
    -parentID "spiffe://${TRUST_DOMAIN}/spire/agent/join_token/${JOIN_TOKEN}" \
    -selector "unix:uid:0" \
    -dns "service-a" \
    -ttl 3600 || warn "Service A entry may already exist"

ok "Registered: spiffe://${TRUST_DOMAIN}/service/service-a"

# Register Service B
docker compose -f "$COMPOSE_FILE" exec -T spire-server \
    /opt/spire/bin/spire-server entry create \
    -socketPath /tmp/spire-server/private/api.sock \
    -spiffeID "spiffe://${TRUST_DOMAIN}/service/service-b" \
    -parentID "spiffe://${TRUST_DOMAIN}/spire/agent/join_token/${JOIN_TOKEN}" \
    -selector "unix:uid:0" \
    -dns "service-b" \
    -ttl 3600 || warn "Service B entry may already exist"

ok "Registered: spiffe://${TRUST_DOMAIN}/service/service-b"

# ─── Step 5: Start application services ───
log "Starting Identity Server, Service A, and Service B..."
docker compose -f "$COMPOSE_FILE" up -d identity-server service-b service-a

# ─── Step 6: Verify ───
log "Waiting for services to start..."
sleep 10

echo ""
echo "============================================================"
echo -e "${GREEN}  🐰 Lazy Rabbit Identity — Workload Identity MVP${NC}"
echo "============================================================"
echo ""

# Check Identity Server
if curl -sf http://localhost:8080/health >/dev/null 2>&1; then
    ok "Identity Server: http://localhost:8080/health"
else
    warn "Identity Server may still be starting"
fi

# List entries
echo ""
log "SPIRE Registration Entries:"
docker compose -f "$COMPOSE_FILE" exec -T spire-server \
    /opt/spire/bin/spire-server entry show \
    -socketPath /tmp/spire-server/private/api.sock 2>/dev/null || true

echo ""
echo "============================================================"
echo -e "${CYAN}  Next steps:${NC}"
echo "  1. Check logs:  docker compose -f $COMPOSE_FILE logs -f"
echo "  2. Run demo:    bash $SCRIPT_DIR/demo.sh"
echo "  3. Stop:        docker compose -f $COMPOSE_FILE down -v"
echo "============================================================"
