package web

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// loadTOMLConfig loads configuration from a TOML file and merges it with the provided config.
func loadTOMLConfig(path string, cfg *AuthConfig) error {
	if path == "" {
		return nil
	}

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Parse key = value (simple parser for this project's needs)
		idx := strings.Index(line, "=")
		if idx == -1 {
			continue
		}

		key := strings.TrimSpace(line[:idx])
		value := strings.TrimSpace(line[idx+1:]) // Skip the equals sign and whitespace

		// Remove quotes from string values
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || 
		           (value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}

		// Parse boolean values
		switch strings.ToLower(value) {
		case "true":
			if key == "enabled" {
				cfg.Enabled = true
			}
		case "false":
			if key == "enabled" {
				cfg.Enabled = false
			}
		}

		// Convert string values to int
		if i, err := strconv.Atoi(value); err == nil {
			switch key {
			case "session_timeout":
				cfg.SessionTimeout = i
			case "max_login_attempts":
				cfg.MaxAttempts = i
			case "lockout_duration":
				cfg.LockoutDuration = i
			}
		} else if value != "" && key == "secret_key" {
			cfg.SecretKey = value
		} else if value != "" && key == "redirect_url" {
			cfg.DefaultRedirect = value
		}
	}

	return scanner.Err()
}
