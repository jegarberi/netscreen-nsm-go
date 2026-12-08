# netscreen-nsm-go Docker image
# Multi-stage build for production deployment

# Stage 1: Build
FROM golang:1.26-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /build

# Copy go mod files first for better caching
COPY go.mod go.sum* ./
RUN go mod download

# Copy Go source code
COPY . .

# Build with CGO disabled (SQLite pure Go implementation)
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64
RUN go build -ldflags="-s -w -X 'main.Version=\$(git describe --tags --always 2>/dev/null || echo dev)' \
    -extldflags '-static'" \
    ./cmd/nsm

# Stage 2: Production
FROM alpine:3.20 AS runtime

RUN apk add --no-cache \
    ca-certificates \
    tzdata \
    sqlite \
    && rm -rf /var/cache/apk/*

# Set labels
LABEL org.label-schema.name="netscreen-nsm-go" \
      org.label-schema.description="Network Security Manager for ScreenOS devices" \
      org.label-schema.version="0.1.0" \
      org.label-schema.schema-version="1.0" \
      org.label-schema.docker-source="main"

# Non-root user (security best practice)
RUN addgroup -g 1000 -S nsm && \
    adduser -u 1000 -S -H -G nsm nsm

COPY --from=builder /build/nsm /usr/local/bin/nsm

# Create database and logs directory
RUN mkdir -p /data /var/log/nsm && \
    chown -R nsm:nsm /data /var/log/nsm

USER nsm

EXPOSE 8080 7800 11122

WORKDIR /data

# Health check (will fail until database is created)
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["/usr/local/bin/nsm", "-help-probe", "health"] || exit 1

ENTRYPOINT ["nsm"]
CMD ["-web", "0.0.0.0:8080", "-db", "/data/fw_data.db", "-nsm", "-nsm-host", "0.0.0.0"]
