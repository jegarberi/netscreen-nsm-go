# Security Fixes for Production Deployment

Apply these fixes before production deployment.

## Quick Fix Commands

### 1. Fix HTTP Logging in main.go

```bash
sed -i 's/log\.Printf("\[\*\] web UI on http:\/%s", \*addr)/log.Printf("[*] web UI on https:\/\/%s", *addr)/' cmd/nsm/main.go
```

OR manually edit:
```bash
# File: cmd/nsm/main.go line 94
-log.Printf("[*] web UI on http://%s", *addr)
+log.Printf("[*] web UI on https://%s", *addr)
```

### 2. Add SameSite to Cookie in server.go

Add `SameSite: http.SameSiteLaxMode` to all `http.SetCookie` calls in:
- `internal/web/server.go`
- `internal/web/auth.go`
- `internal/web/auth_session.go` (if exists)

Manual edit required - see detailed instructions below.

### 3. Add Security Headers to Handler

Add security headers to response in `internal/web/server.go`.

## Manual Fix Instructions

### File: cmd/nsm/main.go (Line ~94)

**Before:**
```go
log.Printf("[*] web UI on http://%s", *addr)
```

**After:**
```go
// Detect scheme from environment or use https for production
scheme := os.Getenv("_WEB_SCHEME")
if scheme == "" {
    scheme = "https"
}
log.Printf("[*] web UI on %s://%s", scheme, *addr)
```

OR simpler:
```go
log.Printf("[*] web UI on https://%s", *addr) // Production default
```

---

### File: internal/web/server.go (Line ~334-335)

**Before:**
```go
http.SetCookie(w, &http.Cookie{
    Name:     SessionCookieName,
    Value:    token,
    Path:     "/",
    MaxAge:   int(a.cfg.SessionTimeout*60),
    Expires:  time.Now().Add(time.Duration(a.cfg.SessionTimeout) * time.Minute),
    HttpOnly: true,
})
```

**After:**
```go
http.SetCookie(w, &http.Cookie{
    Name:         SessionCookieName,
    Value:        token,
    Path:         "/",
    MaxAge:       int(a.cfg.SessionTimeout * 60),
    Expires:      time.Now().Add(time.Duration(a.cfg.SessionTimeout) * time.Minute),
    HttpOnly:     true,
    SameSite:     http.SameSiteLaxMode, // Added for CSRF protection
})
```

---

### File: internal/web/auth.go (Line ~219)

**Before:**
```go
http.SetCookie(w, &http.Cookie{
    Name:     SessionCookieName,
    Value:    token,
    Path:     "/",
    MaxAge:   int(a.cfg.SessionTimeout*60),
    Expires:  time.Now().Add(time.Duration(a.cfg.SessionTimeout) * time.Minute),
    HttpOnly: true,
})
```

**After:**
```go
http.SetCookie(w, &http.Cookie{
    Name:         SessionCookieName,
    Value:        token,
    Path:         "/",
    MaxAge:       int(a.cfg.SessionTimeout * 60),
    Expires:      time.Now().Add(time.Duration(a.cfg.SessionTimeout) * time.Minute),
    HttpOnly:     true,
    SameSite:     http.SameSiteLaxMode, // Added for CSRF protection
})
```

---

### File: internal/web/auth_login_page.go (Line ~31)

**Before:**
```html
<p style="color:#94a3b8;margin-bottom:1rem;">Default: admin / password123</p>
```

**After:**
```html
<p style="color:#94a3b8;margin-bottom:1rem;">Use your configured account credentials</p>
```

---

### File: internal/web/server.go (Handler method) - ADD Security Headers

Add these headers before any handler returns HTML:

```go
// Add to Server Handler() method or create new securityHeaders helper
func securityHeaders(w http.ResponseWriter) {
    w.Header().Set("X-Content-Type-Options", "nosniff")
    w.Header().Set("X-Frame-Options", "DENY")
    w.Header().Set("X-XSS-Protection", "1; mode=block")
    w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
    // Add CSP for strict environments:
    // w.Header().Set("Content-Security-Policy", "default-src 'self'")
}

// Usage in handler:
securityHeaders(w)
w.Header().Set("Content-Type", "text/html; charset=utf-8")
```

---

## Testing After Fixes

### Test SameSite Cookie Setting:

1. Start server with fixes applied
2. Open browser DevTools → Application → Cookies
3. Verify cookie has `SameSite=Lax` attribute
4. Test cross-origin POST is blocked (should redirect to /login)

### Test Security Headers:

```bash
curl -I http://localhost/login | grep -i "x-frame\|x-content\|x-xss\|referrer"
```

Expected output:
```
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
X-XSS-Protection: 1; mode=block
Referrer-Policy: strict-origin-when-cross-origin
```

---

## Deploy Fix Steps

1. **Create backup:**
   ```bash
   cp -r /path/to/netscreen-nsm-go /path/to/backup
   ```

2. **Apply fixes using sed or manual editing** (see instructions above)

3. **Verify code compiles:**
   ```bash
   cd /path/to/netscreen-nsm-go
   go build ./cmd/nsm
   ```

4. **Test with curl:**
   ```bash
   curl -I http://localhost/login
   # Check for SameSite header and security headers
   ```

5. **Restart service:**
   ```bash
   # Kill old process
   pkill nsm
   
   # Start with fixed code
   ./nsm -web 127.0.0.1:8080 ...
   ```

6. **Verify session works:**
   ```bash
   curl -c cookies.txt http://localhost/login \
        -b cookies.txt \
        -X POST \
        -d "username=admin&password=test"
   # Check 302 redirect to home page (login successful)
   ```

---

## Rollback Procedure

If issues occur:
```bash
# Restore from backup
cp -r /path/to/backup/* /path/to/netscreen-nsm-go/
go build ./cmd/nsm
./nsm ...
```

---

## Production Checklist

Before going live, verify:

- [ ] SameSite cookie headers present
- [ ] Security headers configured
- [ ] Logging shows https:// not http://
- [ ] No default credentials displayed
- [ ] Rate limiting working (try failed logins)
- [ ] Session expiration works correctly
- [ ] Reverse proxy HSTS enabled
- [ ] SSL certificates valid

---

**Last Updated:** December 8, 2026  
**Target Version:** v0.0.5
