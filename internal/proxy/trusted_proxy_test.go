package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/ratelimit"
)

func TestTrustedProxiesIsolatesClientRateLimitsAndAuditIP(t *testing.T) {
	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_TRUSTED_PROXY_KEY", "k")

	cfg := &config.Config{
		Server: config.ServerConfig{
			AuthFailureRPM: 1, // 1 auth failure per IP before 429
			TrustedProxies: []string{"10.10.0.0/16"},
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: "https://example.openai.azure.com",
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth:            config.FoundryAuthConfig{Mode: config.FoundryAuthModeAPIKey, APIKeyEnv: "TEST_TRUSTED_PROXY_KEY"},
			ModelMappings:   map[string]config.ModelMapping{"gpt-5": {Deployment: "d1"}},
		},
		Audit: config.AuditConfig{EnablePayloadCapture: false},
		Users: []config.UserConfig{
			{
				UserID:                "alice",
				RPMLimit:              60,
				MaxConcurrentRequests: 4,
				AllowedModels:         []string{"gpt-5"},
				Keys: []config.KeyConfig{
					{
						KeyID:        keyID,
						APIKeySHA256: shaHex,
						ExpiresAt:    time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
					},
				},
			},
		},
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	fa, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fa)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1. Client A (203.0.113.10) behind trusted LB 10.10.1.5 fails auth -> 401, then gets 429.
	reqA1 := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	reqA1.RemoteAddr = "10.10.1.5:40001"
	reqA1.Header.Set("X-Forwarded-For", "203.0.113.10")
	recA1 := httptest.NewRecorder()
	mux.ServeHTTP(recA1, reqA1)
	if recA1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for client A1, got %d", recA1.Code)
	}

	reqA2 := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	reqA2.RemoteAddr = "10.10.1.5:40002"
	reqA2.Header.Set("X-Forwarded-For", "203.0.113.10")
	reqA2.Header.Set("Authorization", "Bearer "+token)
	recA2 := httptest.NewRecorder()
	mux.ServeHTTP(recA2, reqA2)
	if recA2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for throttled client A2, got %d", recA2.Code)
	}

	// 2. Client B (203.0.113.20) behind the SAME trusted LB is NOT affected by client A's throttling!
	reqB := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	reqB.RemoteAddr = "10.10.1.5:40003"
	reqB.Header.Set("X-Forwarded-For", "203.0.113.20")
	reqB.Header.Set("Authorization", "Bearer "+token)
	recB := httptest.NewRecorder()
	mux.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("expected 200 for client B behind same LB, got %d", recB.Code)
	}

	// 3. Audit log for client A1 must record 203.0.113.10, NOT 10.10.1.5.
	foundRealIP := false
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err == nil {
			if entry["remote_addr"] == "203.0.113.10" {
				foundRealIP = true
			}
		}
	}
	if !foundRealIP {
		t.Fatalf("expected audit log to contain extracted client IP 203.0.113.10, got:\n%s", logBuf.String())
	}

	// 4. Untrusted direct peer (198.51.100.50) attempting to spoof X-Forwarded-For is ignored.
	logBuf.Reset()
	reqSpoof := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	reqSpoof.RemoteAddr = "198.51.100.50:55555"
	reqSpoof.Header.Set("X-Forwarded-For", "203.0.113.99")
	recSpoof := httptest.NewRecorder()
	mux.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recSpoof.Code)
	}
	if strings.Contains(logBuf.String(), "203.0.113.99") || !strings.Contains(logBuf.String(), "198.51.100.50:55555") {
		t.Fatalf("untrusted peer spoofed remote_addr in audit log:\n%s", logBuf.String())
	}
}
