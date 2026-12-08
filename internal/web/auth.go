package web

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const SessionCookieName = "nsm_session"

var errNoSecretKey ErrorType = ErrorType{"auth enabled but secret key not configured"}

const prefix = "_NMSM_WEB_AUTH_"

type ErrorType struct{ msg string }
func (e ErrorType) Error() string { return e.msg }

// AuthConfig holds authentication and session settings.
type AuthConfig struct {
	Enabled          bool     // Enable login protection
	SecretKey        string   // For HMAC session validation; auto-generated if not set
	SessionTimeout   int      // Session timeout in minutes (default: 60)
	MaxAttempts      int      // Max failed login attempts (0 = unlimited)
	LockoutDuration  int      // Lockout duration in minutes (0 = disabled)
	DefaultRedirect  string   // URL to redirect after logout
}

// AuthHandler handles login and session management.
type AuthHandler struct {
	cfg   *AuthConfig
	mu    sync.Mutex
	attempts map[string]int // ip+user -> failed count
	locks    map[string]*Lock // ip+user -> lockout
}

// Lock represents a lockout period.
type Lock struct {
	Till time.Time
}

// Init initializes the auth handler.
func (a *AuthHandler) Init() error {
	if a.cfg != nil && a.cfg.Enabled && a.cfg.SecretKey == "" {
		return errNoSecretKey
	}
	a.attempts = make(map[string]int)
	a.locks = make(map[string]*Lock)
	return nil
}

// NewAuthConfig initializes auth from environment variables.
func NewAuthConfig() (*AuthConfig, error) {
	c := &AuthConfig{
		SessionTimeout:   60,
		MaxAttempts:      3,
		LockoutDuration:  5,
		DefaultRedirect:  "/",
	}

	prefix := "_NMSM_WEB_AUTH_"
	
	enabledStr := os.Getenv(prefix + "ENABLED")
	if enabledStr != "" && strings.ToLower(enabledStr) == "true" {
		c.Enabled = true
	} else {
		return c, nil // Auth disabled by default
	}

	timeoutStr := os.Getenv(prefix + "SESSION_TIMEOUT")
	if timeoutStr != "" {
		t, err := strconv.Atoi(timeoutStr)
		if err == nil && t > 0 {
			c.SessionTimeout = t
		}
	}

	maxAttemptsStr := os.Getenv(prefix + "MAX_ATTEMPTS")
	if maxAttemptsStr != "" {
		a, err := strconv.Atoi(maxAttemptsStr)
		if err == nil && a >= 0 {
			c.MaxAttempts = a
		}
	}

	lockoutStr := os.Getenv(prefix + "LOCKOUT_DURATION")
	if lockoutStr != "" {
		l, err := strconv.Atoi(lockoutStr)
		if err == nil && l >= 0 {
			c.LockoutDuration = l
		}
	}

	redirectStr := os.Getenv(prefix + "REDIRECT")
	if redirectStr != "" && redirectStr != "/" {
		c.DefaultRedirect = redirectStr
	}

	return c, nil
}

// GenerateSecretKey creates a random 32-byte key for session validation.
func GenerateSecretKey() string {
	key := os.Getenv(prefix + "SECRET_KEY")
	if len(key) > 0 && strings.Trim(key, " ") != "" {
		return key
	}

	host, _ := os.Hostname()
	pid := os.Getpid()
	
	b := make([]byte, 32)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString([]byte(host + "-" + strconv.Itoa(pid)))
}

// randomBytes returns random bytes for token generation.
func (a *AuthHandler) randomBytes(n int) []byte {
	if n <= 0 {
		return nil
	}
	
	b := make([]byte, n)
	rand.Read(b)
	return b
}
