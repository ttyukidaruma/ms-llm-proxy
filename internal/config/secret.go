package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadSecret reads a secret value from systemd's CREDENTIALS_DIRECTORY (LoadCredential)
// if present, falling back to the environment variable named envName.
// This supports ASVS v5.0 V13.3 by allowing secrets to stay out of process environments.
func LoadSecret(envName string) (string, error) {
	envName = strings.TrimSpace(envName)
	if envName == "" {
		return "", fmt.Errorf("secret env name must not be empty")
	}

	if credDir := strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY")); credDir != "" {
		candidates := []string{
			strings.ToLower(envName),
			envName,
		}
		for _, name := range candidates {
			if filepath.Base(name) != name || strings.Contains(name, "..") {
				continue
			}
			fullPath := filepath.Join(credDir, name)
			//nolint:gosec // G703: CREDENTIALS_DIRECTORY is a trusted systemd path and name is validated as a base filename
			data, err := os.ReadFile(fullPath)
			if err == nil {
				if val := strings.TrimSpace(string(data)); val != "" {
					return val, nil
				}
			}
		}
	}

	if val := strings.TrimSpace(os.Getenv(envName)); val != "" {
		return val, nil
	}
	return "", fmt.Errorf("secret %q is not set in CREDENTIALS_DIRECTORY or environment", envName)
}
