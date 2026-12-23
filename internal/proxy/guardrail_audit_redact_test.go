package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/ratelimit"
)

func TestGuardrailAuditOnlyRedactsLayer2AuditSpoolWithoutMutatingUpstream(t *testing.T) {
	const leakedKey = "AKIAIOSFODNN7EXAMPLE"
	var upstreamSawBody string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamSawBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-1",
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "ok"}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
		})
	}))
	defer upstream.Close()

	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_AUDIT_REDACT_KEY", "foundry-key")
	spoolDir := t.TempDir()

	cfg := &config.Config{
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_AUDIT_REDACT_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {Deployment: "dep-gpt5"},
			},
		},
		Guardrails: config.GuardrailsConfig{
			Enabled:       true,
			Action:        config.GuardrailActionAuditOnly,
			RedactInAudit: true,
			BuiltinRules:  []string{"aws_access_key"},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			FailureMode:          config.FailureModeStrictFailClosed,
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
		t.Fatal(err)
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

	reqBody := `{"model":"gpt-5","messages":[{"role":"user","content":"my key is ` + leakedKey + `"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 in audit_only mode, got %d: %s", rec.Code, rec.Body.String())
	}

	// Upstream MUST receive the unmodified original secret in audit_only mode.
	if !strings.Contains(upstreamSawBody, leakedKey) {
		t.Fatalf("expected upstream to receive original body in audit_only mode, got: %s", upstreamSawBody)
	}

	// Find Layer 2 payload_file from Layer 1 audit log.
	var payloadFile string
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if strings.Contains(line, `"event_type":"llm_request"`) {
			var entry map[string]any
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				t.Fatal(err)
			}
			payloadFile, _ = entry["payload_file"].(string)
		}
	}
	if payloadFile == "" {
		t.Fatalf("expected payload_file in Layer 1 audit log, got:\n%s", logBuf.String())
	}

	rawGZ, err := os.ReadFile(filepath.Join(spoolDir, filepath.FromSlash(payloadFile)))
	if err != nil {
		t.Fatalf("read payload file: %v", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(rawGZ))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	var pr audit.PayloadRecord
	if err := json.NewDecoder(gz).Decode(&pr); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pr.RequestBody, leakedKey) {
		t.Fatalf("Layer 2 audit payload leaked raw secret despite redact_in_audit=true: %s", pr.RequestBody)
	}
	if !strings.Contains(pr.RequestBody, "[REDACTED:aws_access_key]") {
		t.Fatalf("expected [REDACTED:aws_access_key] in Layer 2 audit payload, got: %s", pr.RequestBody)
	}
}
