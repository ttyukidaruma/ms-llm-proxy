//go:build live

package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/ratelimit"
)

// TestLiveMicrosoftFoundryE2E runs an end-to-end smoke test against a real Microsoft Foundry endpoint.
//
// Usage:
//
//	LIVE_FOUNDRY_ENDPOINT="https://<resource>.openai.azure.com" \
//	LIVE_FOUNDRY_DEPLOYMENT="<deployment-name>" \
//	LIVE_FOUNDRY_API_KEY="<api-key>" \
//	go test -tags=live -v -run TestLiveMicrosoftFoundryE2E ./internal/proxy
//
// Optional environment variables:
//
//	LIVE_FOUNDRY_AUTH_MODE      ("api_key" [default] or "managed_identity")
//	LIVE_FOUNDRY_API_STYLE      ("openai_v1" [default] or "azure_openai_legacy")
//	LIVE_FOUNDRY_API_VERSION    (e.g. "2025-01-01-preview" or "preview")
//	LIVE_FOUNDRY_MI_RESOURCE    (e.g. "https://ai.azure.com/" for project endpoints)
//	LIVE_FOUNDRY_MI_CLIENT_ID   (User-Assigned Managed Identity client ID)
//	LIVE_FOUNDRY_SKIP_RESPONSES ("1" to skip /v1/responses check)
func TestLiveMicrosoftFoundryE2E(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("LIVE_FOUNDRY_ENDPOINT"))
	deployment := strings.TrimSpace(os.Getenv("LIVE_FOUNDRY_DEPLOYMENT"))
	if endpoint == "" || deployment == "" {
		t.Skip("LIVE_FOUNDRY_ENDPOINT and LIVE_FOUNDRY_DEPLOYMENT must be set for live tests")
	}

	authMode := strings.TrimSpace(os.Getenv("LIVE_FOUNDRY_AUTH_MODE"))
	if authMode == "" {
		authMode = config.FoundryAuthModeAPIKey
	}
	if authMode == config.FoundryAuthModeAPIKey && strings.TrimSpace(os.Getenv("LIVE_FOUNDRY_API_KEY")) == "" {
		t.Fatal("LIVE_FOUNDRY_API_KEY is required when LIVE_FOUNDRY_AUTH_MODE=api_key")
	}

	apiStyle := strings.TrimSpace(os.Getenv("LIVE_FOUNDRY_API_STYLE"))
	if apiStyle == "" {
		apiStyle = config.APIStyleOpenAIV1
	}
	apiVersion := strings.TrimSpace(os.Getenv("LIVE_FOUNDRY_API_VERSION"))
	miResource := strings.TrimSpace(os.Getenv("LIVE_FOUNDRY_MI_RESOURCE"))
	if miResource == "" {
		if strings.Contains(endpoint, ".services.ai.azure.com/api/projects/") {
			miResource = "https://ai.azure.com/"
		} else {
			miResource = "https://cognitiveservices.azure.com/"
		}
	}

	patToken, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spoolDir := t.TempDir()

	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr:                       "127.0.0.1:0",
			MaxRequestBytes:                  10 * 1024 * 1024,
			MaxResponseCaptureBytes:          20 * 1024 * 1024,
			UpstreamResponseHeaderTimeoutSec: 60,
			StreamIdleTimeoutSec:             60,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint:   endpoint,
			DefaultAPIStyle:   apiStyle,
			DefaultAPIVersion: apiVersion,
			Auth: config.FoundryAuthConfig{
				Mode:                    authMode,
				APIKeyEnv:               "LIVE_FOUNDRY_API_KEY",
				ManagedIdentityClientID: strings.TrimSpace(os.Getenv("LIVE_FOUNDRY_MI_CLIENT_ID")),
				ManagedIdentityResource: miResource,
			},
			ModelMappings: map[string]config.ModelMapping{
				"live-model": {
					Deployment:              deployment,
					APIStyle:                apiStyle,
					APIVersion:              apiVersion,
					ManagedIdentityResource: miResource,
				},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			AsyncQueueSize:       32,
			WorkerCount:          2,
			FailureMode:          config.FailureModeGracefulFailClosed,
			QueueWaitTimeoutSec:  5,
			MaxConsecutiveErrors: 3,
		},
		Users: []config.UserConfig{
			{
				UserID:                "live-smoke-user",
				RPMLimit:              30,
				MaxConcurrentRequests: 4,
				AllowedModels:         []string{"live-model"},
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
		t.Fatalf("config validation failed: %v", err)
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatalf("NewAuthProvider: %v", err)
	}
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fAuth)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	client := &http.Client{Timeout: 60 * time.Second}

	// 1. /healthz and /readyz
	for _, ep := range []string{"/healthz", "/readyz"} {
		resp, err := client.Get(srv.URL + ep)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: resp=%v err=%v", ep, resp, err)
		}
		resp.Body.Close()
	}

	// 2. Non-streaming /v1/chat/completions
	chatReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{
		"model": "live-model",
		"messages": [{"role": "user", "content": "Reply with exactly OK"}],
		"max_completion_tokens": 512
	}`))
	chatReq.Header.Set("Authorization", "Bearer "+patToken)
	chatReq.Header.Set("Content-Type", "application/json")
	chatResp, err := client.Do(chatReq)
	if err != nil {
		t.Fatalf("chat completions request error: %v", err)
	}
	chatBody, _ := io.ReadAll(chatResp.Body)
	chatResp.Body.Close()
	if chatResp.StatusCode != http.StatusOK {
		t.Fatalf("chat completions HTTP %d: %s", chatResp.StatusCode, string(chatBody))
	}

	// 3. Streaming SSE /v1/chat/completions
	sseReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{
		"model": "live-model",
		"stream": true,
		"messages": [{"role": "user", "content": "Reply with exactly OK"}],
		"max_completion_tokens": 512
	}`))
	sseReq.Header.Set("Authorization", "Bearer "+patToken)
	sseReq.Header.Set("Content-Type", "application/json")
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE chat completions error: %v", err)
	}
	if sseResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(sseResp.Body)
		sseResp.Body.Close()
		t.Fatalf("SSE chat completions HTTP %d: %s", sseResp.StatusCode, string(b))
	}
	var sseLines int
	sc := bufio.NewScanner(sseResp.Body)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "data:") {
			sseLines++
		}
	}
	sseResp.Body.Close()
	if sseLines == 0 {
		t.Fatal("expected SSE data lines from /v1/chat/completions")
	}

	// 4. Streaming SSE /v1/responses (optional skip if deployment doesn't support Responses API)
	expected200 := 2
	if os.Getenv("LIVE_FOUNDRY_SKIP_RESPONSES") != "1" {
		expected200 = 3
		rReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/responses", strings.NewReader(`{
			"model": "live-model",
			"stream": true,
			"input": "Reply with exactly OK",
			"max_output_tokens": 512
		}`))
		rReq.Header.Set("Authorization", "Bearer "+patToken)
		rReq.Header.Set("Content-Type", "application/json")
		rResp, err := client.Do(rReq)
		if err != nil {
			t.Fatalf("SSE responses error: %v", err)
		}
		rBody, _ := io.ReadAll(rResp.Body)
		rResp.Body.Close()
		if rResp.StatusCode != http.StatusOK {
			t.Fatalf("SSE /v1/responses HTTP %d: %s", rResp.StatusCode, string(rBody))
		}
	}

	srv.Close()
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatalf("audit Shutdown: %v", err)
	}

	// 5. Verify Layer 1 token counts + Layer 2 gzip SHA-256 + zero secret leakage
	logMu.Lock()
	rawLogs := logBuf.String()
	logMu.Unlock()

	secretKey := os.Getenv("LIVE_FOUNDRY_API_KEY")
	if (secretKey != "" && strings.Contains(rawLogs, secretKey)) || strings.Contains(rawLogs, patToken) {
		t.Fatal("CRITICAL: secret leaked into Layer 1 logs")
	}

	var okCount int
	for _, line := range strings.Split(strings.TrimSpace(rawLogs), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSON log line: %v", err)
		}
		if rec["event_type"] != "llm_request" {
			continue
		}
		if int(rec["status_code"].(float64)) != http.StatusOK {
			continue
		}
		okCount++
		pt := int64(rec["prompt_tokens"].(float64))
		ct := int64(rec["completion_tokens"].(float64))
		if pt <= 0 || ct <= 0 {
			t.Errorf("expected non-zero token counts for %v, got prompt=%d completion=%d", rec["endpoint_path"], pt, ct)
		}

		relFile, _ := rec["payload_file"].(string)
		wantSHA, _ := rec["payload_sha256"].(string)
		gzBytes, err := os.ReadFile(filepath.Join(spoolDir, filepath.FromSlash(relFile)))
		if err != nil {
			t.Fatalf("read spool file: %v", err)
		}
		sum := sha256.Sum256(gzBytes)
		if hex.EncodeToString(sum[:]) != wantSHA {
			t.Fatalf("SHA-256 mismatch on live payload %s", relFile)
		}
		gzr, err := gzip.NewReader(bytes.NewReader(gzBytes))
		if err != nil {
			t.Fatalf("gzip reader: %v", err)
		}
		plain, _ := io.ReadAll(gzr)
		_ = gzr.Close()
		if (secretKey != "" && strings.Contains(string(plain), secretKey)) || strings.Contains(string(plain), patToken) {
			t.Fatalf("CRITICAL: secret leaked into Layer 2 payload %s", relFile)
		}
	}

	if okCount != expected200 {
		t.Fatalf("expected %d audited HTTP 200 records, got %d\nlogs:\n%s", expected200, okCount, rawLogs)
	}
}
