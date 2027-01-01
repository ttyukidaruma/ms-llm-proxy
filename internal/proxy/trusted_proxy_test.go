package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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
	reqA1ID := recA1.Header().Get("X-Request-Id")
	if reqA1ID == "" {
		t.Fatal("expected X-Request-Id header for client A1")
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

	// 3. Audit log specifically for client A1's request must record 203.0.113.10 and outcome=auth_failed, NOT 10.10.1.5.
	foundA1Entry := false
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err == nil {
			if entry["request_id"] == reqA1ID {
				foundA1Entry = true
				if entry["remote_addr"] != "203.0.113.10" || entry["outcome"] != "auth_failed" {
					t.Fatalf("expected A1 audit entry remote_addr=203.0.113.10 outcome=auth_failed, got %+v", entry)
				}
			}
		}
	}
	if !foundA1Entry {
		t.Fatalf("expected audit log entry for A1 request_id=%s, got:\n%s", reqA1ID, logBuf.String())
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

	// 5. Read-endpoint rejection (GET /v1/models/{model} forbidden) records resolved client IP.
	logBuf.Reset()
	reqForbidden := httptest.NewRequest(http.MethodGet, "/v1/models/other-model", nil)
	reqForbidden.RemoteAddr = "10.10.1.5:40004"
	reqForbidden.Header.Set("X-Forwarded-For", "203.0.113.30")
	reqForbidden.Header.Set("Authorization", "Bearer "+token)
	recForbidden := httptest.NewRecorder()
	mux.ServeHTTP(recForbidden, reqForbidden)
	if recForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unpermitted model, got %d", recForbidden.Code)
	}
	if !strings.Contains(logBuf.String(), `"remote_addr":"203.0.113.30"`) {
		t.Fatalf("expected resolved remote_addr 203.0.113.30 on handleGetModel reject, got:\n%s", logBuf.String())
	}
}

type reloadTriggerReader struct {
	onRead func()
	data   *strings.Reader
	fired  bool
}

func (r *reloadTriggerReader) Read(p []byte) (int, error) {
	if !r.fired {
		r.fired = true
		if r.onRead != nil {
			r.onRead()
		}
	}
	return r.data.Read(p)
}

func TestTrustedProxiesLogRejectReusesRequestSnapshotAcrossHotReload(t *testing.T) {
	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_TRUSTED_PROXY_RELOAD_KEY", "k")

	makeCfg := func(trusted []string) *config.Config {
		cfg := &config.Config{
			Server: config.ServerConfig{
				AuthFailureRPM: 10,
				TrustedProxies: trusted,
			},
			Foundry: config.FoundryConfig{
				DefaultEndpoint: "https://example.openai.azure.com",
				DefaultAPIStyle: config.APIStyleOpenAIV1,
				Auth:            config.FoundryAuthConfig{Mode: config.FoundryAuthModeAPIKey, APIKeyEnv: "TEST_TRUSTED_PROXY_RELOAD_KEY"},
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
		return cfg
	}

	cfgNoTrust := makeCfg(nil)
	cfgWithTrust := makeCfg([]string{"10.10.0.0/16"})

	var logBuf bytes.Buffer
	al, err := audit.New(cfgNoTrust.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	fa, err := foundry.NewAuthProvider(cfgNoTrust.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	holder := config.NewHolder(cfgNoTrust)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fa)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// Start request with no trusted proxies, then hot-reload trusted_proxies mid-request
	// before logReject is invoked on invalid JSON. Audit must still record the direct peer
	// resolved from the request's initial snapshot, not the post-reload XFF IP.
	body := io.NopCloser(&reloadTriggerReader{
		onRead: func() { holder.Store(cfgWithTrust) },
		data:   strings.NewReader("{invalid-json"),
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", body)
	req.RemoteAddr = "10.10.1.5:41000"
	req.Header.Set("X-Forwarded-For", "203.0.113.77")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d", rec.Code)
	}
	if !strings.Contains(logBuf.String(), `"remote_addr":"10.10.1.5:41000"`) || strings.Contains(logBuf.String(), "203.0.113.77") {
		t.Fatalf("expected logReject to reuse initial snapshot remote_addr 10.10.1.5:41000 across hot reload, got:\n%s", logBuf.String())
	}
}
