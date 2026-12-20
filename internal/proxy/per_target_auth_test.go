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

func TestMultiRegionFailoverUsesPerTargetAPIKey(t *testing.T) {
	var primarySawKey, secondarySawKey string

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primarySawKey = r.Header.Get("api-key")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer primary.Close()

	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondarySawKey = r.Header.Get("api-key")
		if secondarySawKey != "secondary-region-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-secondary",
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "ok"}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
		})
	}))
	defer secondary.Close()

	t.Setenv("TEST_PRIMARY_FOUNDRY_KEY", "primary-region-secret")
	t.Setenv("TEST_SECONDARY_FOUNDRY_KEY", "secondary-region-secret")

	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Foundry: config.FoundryConfig{
			DefaultEndpoint: primary.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_PRIMARY_FOUNDRY_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {
					Targets: []config.ModelTarget{
						{
							ID:         "primary",
							Deployment: "dep-primary",
							Endpoint:   primary.URL,
							Priority:   1,
						},
						{
							ID:         "secondary",
							Deployment: "dep-secondary",
							Endpoint:   secondary.URL,
							APIKeyEnv:  "TEST_SECONDARY_FOUNDRY_KEY",
							Priority:   2,
						},
					},
				},
			},
		},
		Router: config.RouterConfig{
			Strategy:   config.RoutingStrategyPriority,
			NumRetries: 1,
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: false,
		},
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

	allEnvs := cfg.AllAPIKeyEnvs()
	if len(allEnvs) != 2 || allEnvs[0] != "TEST_PRIMARY_FOUNDRY_KEY" || allEnvs[1] != "TEST_SECONDARY_FOUNDRY_KEY" {
		t.Fatalf("unexpected AllAPIKeyEnvs: %v", allEnvs)
	}

	foundryAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	if kr, ok := foundryAuth.(foundry.KeyReloader); ok {
		if err := kr.Reload(allEnvs); err != nil {
			t.Fatalf("preload keys: %v", err)
		}
	}

	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, foundryAuth)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after multi-region failover with per-target api_key_env, got %d: %s", rec.Code, rec.Body.String())
	}
	if primarySawKey != "primary-region-secret" {
		t.Fatalf("expected primary to see primary-region-secret, got %q", primarySawKey)
	}
	if secondarySawKey != "secondary-region-secret" {
		t.Fatalf("expected secondary to see secondary-region-secret, got %q", secondarySawKey)
	}
}
