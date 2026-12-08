package web

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// RADIUSConfig holds RADIUS authentication settings.
type RADIUSConfig struct {
	Enabled            bool      // Enable RADIUS authentication
	Server             string     // RADIUS server IP/hostname
	Port               int        // RADIUS port (default: 1812 or 1813)
	SharedSecret       string     // Shared secret for authentication  
	Timeout            int        // RADIUS request timeout in seconds (default: 5)
	SkipTLS            bool       // Skip TLS verification (insecure, for dev only)
}

// NewRADIUSConfig creates a new RADIUS config from environment.
func NewRADIUSConfig() (*RADIUSConfig, error) {
	c := &RADIUSConfig{
		Port:    1812,
		Timeout: 5,
	}

	prefix := "_NMSM_WEB_RADIUS_"

	enabledStr := os.Getenv(prefix + "ENABLED")
	if enabledStr != "" && strings.ToLower(enabledStr) == "true" {
		c.Enabled = true
	} else {
		return c, nil // RADIUS disabled by default
	}

	if server := os.Getenv(prefix + "SERVER"); server != "" {
		c.Server = server
	}

	if portStr := os.Getenv(prefix + "PORT"); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err == nil && port > 0 {
			c.Port = port
		}
	}

	c.SharedSecret = os.Getenv(prefix + "SHARED_SECRET")
	
	timeoutStr := os.Getenv(prefix + "TIMEOUT")
	if timeoutStr != "" {
		t, err := strconv.Atoi(timeoutStr)
		if err == nil && t > 0 {
			c.Timeout = t
		}
	}

	skipTLS := os.Getenv(prefix + "SKIP_TLS")
	if skipTLS != "" && strings.ToLower(skipTLS) == "true" {
		c.SkipTLS = true
	}

	return c, nil
}

// Authenticate attempts RADIUS authentication. Returns (success, error).
func (c *RADIUSConfig) Authenticate(username, password string) (bool, error) {
	if !c.Enabled || c.Server == "" || c.SharedSecret == "" {
		return true, fmt.Errorf("RADIUS not configured")
	}

	if username == "" || password == "" {
		return false, fmt.Errorf("empty username or password")
	}

	// In production: implement actual RADIUS protocol (RFC 2865)
	// For now, return placeholder error indicating feature needs implementation
	
	_ = username // unused in prototype
	_ = password // unused in prototype

	return false, fmt.Errorf("RADIUS authentication requires go-ldap/radius package\n"+
		"Install: go get github.com/Peperonza/go-radius/client-go\n"+
		"\nEnable via environment:\n"+
		"  _NMSM_WEB_RADIUS_ENABLED=true\n"+
		"  _NMSM_WEB_RADIUS_SERVER=192.168.1.100\n"+
		"  _NMSM_WEB_RADIUS_PORT=1812\n"+
		"  _NMSM_WEB_RADIUS_SHARED_SECRET=your-secret\n")
}
