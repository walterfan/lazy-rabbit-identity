# ============================================================
# Lazy Rabbit Identity — Makefile
# ============================================================

.PHONY: help build test lint clean
.PHONY: wid-up wid-down wid-setup wid-demo wid-logs wid-clean

COMPOSE_WID = deployments/docker-compose.workload-identity.yml

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

# ─── Build ───

build: ## Build all Go binaries
	go build -o bin/identity-server ./cmd/identity-server
	go build -o bin/service-a ./examples/workload-identity/service-a
	go build -o bin/service-b ./examples/workload-identity/service-b

test: ## Run all tests
	go test ./... -v -count=1

lint: ## Run linter
	golangci-lint run ./...

clean: ## Clean build artifacts
	rm -rf bin/

# ─── Workload Identity MVP ───

wid-up: ## Start workload identity stack (docker compose)
	docker compose -f $(COMPOSE_WID) up -d

wid-down: ## Stop workload identity stack
	docker compose -f $(COMPOSE_WID) down

wid-clean: ## Stop and remove all volumes
	docker compose -f $(COMPOSE_WID) down -v

wid-setup: ## Full setup: start infra + bootstrap SPIRE + register workloads
	bash examples/workload-identity/setup.sh

wid-demo: ## Run the demo script
	bash examples/workload-identity/demo.sh

wid-logs: ## Tail all service logs
	docker compose -f $(COMPOSE_WID) logs -f

wid-logs-services: ## Tail only service-a and service-b logs
	docker compose -f $(COMPOSE_WID) logs -f service-a service-b

wid-entries: ## List SPIRE registration entries
	docker compose -f $(COMPOSE_WID) exec -T spire-server \
		/opt/spire/bin/spire-server entry show \
		-socketPath /tmp/spire-server/private/api.sock

wid-health: ## Check health of all components
	@echo "=== Identity Server ===" && curl -sf http://localhost:8080/health | python3 -m json.tool || echo "NOT READY"
	@echo "=== SPIRE Server ===" && docker compose -f $(COMPOSE_WID) exec -T spire-server /opt/spire/bin/spire-server healthcheck -socketPath /tmp/spire-server/private/api.sock || echo "NOT READY"
	@echo "=== SPIRE Agent ===" && docker compose -f $(COMPOSE_WID) exec -T spire-agent /opt/spire/bin/spire-agent healthcheck -socketPath /tmp/spire-agent/public/api.sock || echo "NOT READY"
