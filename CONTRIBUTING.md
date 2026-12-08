# Contributing to netscreen-nsm-go

Thank you for your interest in contributing! This document outlines the contribution workflow, coding standards, and project roadmap.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Workflow](#development-workflow)
- [Coding Standards](#coding-standards)
- [Testing](#testing)
- [Pull Request Guidelines](#pull-request-guidelines)
- [Documentation](#documentation)
- [Roadmap](#roadmap)

## Code of Conduct

Be respectful and constructive. We use the [Contributor Covenant v2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).

## Getting Started

### Prerequisites

- Go 1.26+
- Git
- `go install` for dependencies (or a modern toolchain with SQLite support)

### Setting Up Your Environment

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/netscreen-nsm-go.git
cd netscreen-nsm-go

# Run tests to ensure your environment is correct
go test -race ./...

# Make changes and run tests again
go test -race -v ./...
```

## Development Workflow

### Branch Strategy

We follow a simplified GitFlow:

- `main` - Stable release branch
- `develop` - Integration branch for features in development
- `feature/*` - Feature branches from `develop`
- `fix/*` - Hotfixes from the latest stable tag
- `docs/*` - Documentation-only changes

### Commit Messages

Use conventional commits:

```
feat: add new scheduled job type [N#123]
fix: resolve panic in policy alignment [N#124]
docs: update USAGE.md with examples [N#125]
refactor: simplify NSP codec [N#126]
test: add coverage for handshake edge cases
```

## Coding Standards

### Go Formatting & Linting

```bash
gofmt -w .
golangci-lint run
```

- All code must pass `go vet` and `go build ./...`
- Use `//` for single-line comments (Go standard)
- Maximum line length: 100 characters (but prefer shorter for readability)

### Error Handling

```go
// ❌ Don't panic in user-facing code
if err != nil {
    return nil, fmt.Errorf("failed to connect: %w", err)
}

// ✅ Do handle errors gracefully with recovery in worker goroutines
defer func() {
    if r := recover(); r != nil {
        log.Printf("[worker] recovered from panic: %v", r)
    }
}()
```

### Testing Requirements

- Every new feature needs at least one test
- Tests must be table-driven where appropriate
- Use `-race` flag for concurrency validation: `go test -race ./...`

## Testing

### Local Testing

```bash
# Run all tests with race detection
go test -race -coverprofile=coverage.out ./...
go tool cover -html=coverage.out

# Run specific package
go test -v ./internal/fw/...

# Fuzzing for protocol codec
go test -fuzz=FuzzNSPMessage -fuzztime=10s
```

### CI Testing (GitHub Actions)

Tests run on:
- Go 1.26, 1.27, 1.28 (latest minor releases)
- Linux (Ubuntu LTS), macOS, Windows runners

See `.github/workflows/*.yml` for test matrices.

## Pull Request Guidelines

### Before Submitting

- [ ] All tests pass: `go test -race ./...`
- [ ] No linting issues: `golangci-lint run`
- [ ] Documentation updated or added
- [ ] Commit messages follow conventional commits format
- [ ] PR title describes the change clearly

### Review Process

1. Submit PR against `develop` (or `main` for hotfixes)
2. CI runs automatically (build, test, lint)
3. Core maintainers review within 48 hours
4. Address feedback iteratively
5. Merge once approved and CI passes

### Code Review Checklist

- [ ] No sensitive data (API keys, secrets) in code
- [ ] Error messages are user-friendly when appropriate
- [ ] Complex functions have explanatory comments
- [ ] New features follow existing patterns
- [ ] No unnecessary dependencies added

## Documentation

### What to Update

When making changes:

1. **Code Changes** - Update relevant `.md` files
2. **API Changes** - Update protocol docs in `NSP-protocol.md`
3. **Command-Line Changes** - Update README.md and USAGE.md flags section
4. **New Features** - Add to CHANGELOG.md under [Unreleased]

### Documentation Style

- Write for the intended audience (network engineers, security researchers)
- Use code blocks for commands and Go snippets
- Link related documentation sections
- Keep examples minimal but complete

Example doc addition:

```markdown
## Policy Alignment

The `/operations` page allows comparing running config vs backup and applying
diffs atomically.

### Usage

```bash
nsm -web 127.0.0.1:8080 \
    -db fw_data.db \
    -align 192.168.1.0/24
```

See [USAGE.md](../USAGE.md#policy-alignment) for full reference.
```

## Roadmap

### v0.2 (Target: Q1 2027)

- Multi-user SQLite with role-based access
- Prometheus metrics endpoint
- REST API alongside HTTP handlers
- Docker images and Kubernetes manifests

### v0.3 (Planned)

- HA deployment mode (multiple nsmd instances)
- Backup to S3/MinIO
- Log aggregation via NATS/Kafka
- Config versioning with Git-like diff history

### Long-term Vision

- Enterprise deployment features
- Plugin system for custom ops
- Bridge to Juniper Mist/Central APIs
- Real-time collaboration on large-scale environments (10k+ devices)

## Reporting Issues

- Use GitHub [Issues](https://github.com/YOUR_USERNAME/netscreen-nsm-go/issues)
- Include reproduction steps and `nsm -version` output
- For security issues, use email or private GH Security Advisory

---

Thank you for contributing! 🚀
