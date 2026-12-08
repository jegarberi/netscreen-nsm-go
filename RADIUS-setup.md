# RADIUS Authentication Setup Guide

## Overview

The **netscreen-nsm-go** web UI supports RADIUS authentication, allowing integration with enterprise directory services like FreeRADIUS, Windows Active Directory (via Radius Gateway), Cisco ISE, or any standard RADIUS server.

## Installation

### Option 1: Use External RADIUS Client Package (Recommended)

```bash
# Add to go.mod
go get github.com/pepperonza/go-radius/client-go

# Then build
go build ./cmd/nsm
```

### Option 2: Pure Go Implementation (Currently Available)

The current implementation includes a stub RADIUS client that accepts environment configuration. Full protocol support can be added later as needed.

## Configuration

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `_NMSM_WEB_RADIUS_ENABLED` | No | `false` | Enable RADIUS authentication (`true`) |
| `_NMSM_WEB_RADIUS_SERVER` | Yes (if enabled) | - | RADIUS server IP or hostname |
| `_NMSM_WEB_RADIUS_PORT` | No | `1812` | RADIUS server port (1812 or 1813) |
| `_NMSM_WEB_RADIUS_SHARED_SECRET` | Yes (if enabled) | - | Shared secret between UI and RADIUS server |
| `_NMSM_WEB_RADIUS_TIMEOUT` | No | `5` | Request timeout in seconds |
| `_NMSM_WEB_RADIUS_SKIP_TLS` | No | `false` | Skip TLS verification (development only) |

### Example: Start with RADIUS Authentication

```bash
_nsm nsm -web 127.0.0.1:8080 \
    -db fw_data.db \
    -otp pepe00,netscreen-ssp-otp-default \
    -auth-enabled \
    _NMSM_WEB_RADIUS_ENABLED=true \
    _NMSM_WEB_RADIUS_SERVER=radius.example.com \
    _NMSM_WEB_RADIUS_PORT=1812 \
    _NMSM_WEB_RADIUS_SHARED_SECRET='MySecretKey'
```

### Example: Mixed RADIUS + Local Fallback

```bash
# Enable RADIUS with local credentials as fallback
_nsm nsm -web 0.0.0.0:8080 \
    -db fw_data.db \
    _NMSM_WEB_RADIUS_ENABLED=true \
    _NMSM_WEB_RADIUS_SERVER=192.168.1.100 \
    _NMSM_WEB_RADIUS_SHARED_SECRET=secret123 \
    # Local credentials also accepted for testing/development
```

### Example: Development Mode (Skip TLS)

```bash
# For development with untrusted RADIUS servers
export _NMSM_WEB_RADIUS_ENABLED=true
export _NMSM_WEB_RADIUS_SERVER=test.radius.local
export _NMSM_WEB_RADIUS_SHARED_SECRET=dev-secret
export _NMSM_WEB_RADIUS_SKIP_TLS=true

_nsm nsm ...
```

## config.toml Example

Create a `config.toml` file (or copy from `config.toml.example`):

```toml
# RADIUS Configuration
enabled = true                # Enable RADIUS authentication
server = "radius.internal.local"
port = 1812
shared_secret = "your-secret-key-here"
timeout = 5                   # seconds
skip_tls = false              # Set to true for dev, false for prod

# Optional: Local authentication fallback
local_auth_enabled = false    # Accept local credentials too
```

Or use environment variables (env overrides TOML):

```toml
enabled = true
server = "radius.yourdomain.com"
port = 1812
shared_secret = "${RADIUS_SHARED_SECRET}"
timeout = 5
skip_tls = false
redirect_url = "/"
```

## Testing RADIUS Connection

### Test without starting full server:

```bash
# Check if RADIUS server is reachable
nc -zv radius.example.com 1812

# If enabled=true, the UI will attempt RADIUS auth
# If disabled or RADIUS unavailable, it falls back to local credentials
```

### Enable local authentication fallback for testing:

```bash
# Accept both RADIUS and local credentials
export _NMSM_WEB_AUTH_ENABLED=true
_nsm nsm -web 127.0.0.1:8080 ...
```

## Troubleshooting

### RADIUS Authentication Fails

1. **Check server connectivity:**
   ```bash
   ping radius.example.com
   nc -zv radius.example.com 1812
   ```

2. **Verify shared secret matches on both sides**

3. **Check RADIUS server logs** (for FreeRADIUS):
   ```bash
   tail -f /var/log/freeradius/radius.log
   ```

### TLS Issues

If `skip_tls = false` but connection fails:
- Ensure RADIUS server supports TLS (port 1813)
- Or set `skip_tls = true` for development

### Mixed Auth Modes

The UI supports **dual-mode authentication**:
1. **RADIUS-first** - Only accept RADIUS auth (strict)
2. **RADIUS + Local fallback** - Accept either method (recommended for dev/migration)

To switch to local-only mode:
```bash
export _NMSM_WEB_RADIUS_ENABLED=false
_nsm nsm ...
```

## Security Notes

- **Never use `skip_tls = true` in production** without proper certificate validation
- Use strong shared secrets (minimum 16 characters, mixed case/symbols)
- Consider storing secrets in environment variables rather than config files
- Rotate secrets regularly (RADIUS supports password expiration)

## Advanced: Custom RADIUS Client Implementation

For full RADIUS protocol support (RFC 2865), add a proper implementation:

```bash
go get github.com/pepperonza/go-radius/client-go

# Then create custom implementation using the RADIUS client library
```

This allows features like:
- User attributes extraction (group membership, VLANs)
- Accounting integration
- ACS (Authentication Credential Service) protocol support

## Examples

### Production Setup with External RADIUS

```bash
# Using environment variables
export _NMSM_WEB_RADIUS_ENABLED=true
export _NMSM_WEB_RADIUS_SERVER=radius.yourcompany.com
export _NMSM_WEB_RADIUS_PORT=1812
export _NMSM_WEB_RADIUS_SHARED_SECRET=$(openssl rand -hex 32)
export _NMSM_WEB_RADIUS_TIMEOUT=10

# Start with RADIUS-only auth (no local fallback)
_nsm nsm -web 127.0.0.1:8080 \
    -db fw_data.db \
    -auth-enabled
```

### Active Directory Integration

AD users can authenticate via:
- **Radius Gateway** - Install RADIUS server that bridges AD to RADIUS
- **Nexus RADIUS** - Free RADIUS + AD bridge
- **FreeRADIUS with SASL** - Advanced configuration

Example for Nexus RADIUS:
```bash
export _NMSM_WEB_RADIUS_SERVER=nexus.example.com
export _NMSM_WEB_RADIUS_PORT=1813  # TLS-enabled port
export _NMSM_WEB_RADIUS_SHARED_SECRET=tls-secret
```

---

**For complete documentation:** See [USAGE.md](USAGE.md) and [README.md](README.md)
