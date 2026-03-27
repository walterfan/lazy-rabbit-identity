# ============================================================
# Lazy Rabbit Identity Server — Multi-stage Dockerfile
# ============================================================
# Stage 1: Build the Go binary
# Stage 2: Minimal runtime image
# ============================================================

# ─── Build Stage ───
FROM golang:1.22-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /build

# Cache dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the identity server binary
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -o /build/bin/identity-server ./cmd/identity-server

# ─── Runtime Stage ───
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata wget

WORKDIR /app

# Copy binary from builder
COPY --from=builder /build/bin/identity-server /app/identity-server

# Copy migrations
COPY --from=builder /build/migrations /app/migrations

# Copy config files
COPY --from=builder /build/configs /app/configs

EXPOSE 8080

ENTRYPOINT ["/app/identity-server"]
