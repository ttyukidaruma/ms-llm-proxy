package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/ratelimit"
)

func TestProxyMultiEndpointSSEAndAudit(t *testing.T) {
	const foundryMasterKey = "foundry-master-key-never-leak"
	t.Setenv("TEST_PROXY_FOUNDRY_KEY", foundryMasterKey)

	// Mock Foundry #1 (OpenAI v1 compatible: handles gpt-5 chat/completions SSE + responses SSE)
	chunkGate := make(chan struct{})
	var foundry1Mu sync.Mutex
	var lastChatReqBody map[string]any
	var lastRespReqBody map[string]any

	foundry1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("api-key") != foundryMasterKey {
			http.Error(w, "bad foundry key", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "caller auth leaked to upstream", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)

		switch r.URL.Path {
		case "/openai/v1/chat/completions":
			foundry1Mu.Lock()
			lastChatReqBody = m
			foundry1Mu.Unlock()

			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)

			fmt.Fprint(w, "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n")
			flusher.Flush()

			// Wait until test client confirms it received chunk 1 immediately (proving zero buffering).
			select {
			case <-chunkGate:
			case <-time.After(3 * time.Second):
			}

			fmt.Fprint(w, "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"World\"}}],\"usage\":{\"prompt_tokens\":111,\"completion_tokens\":22}}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
			flusher.Flush()

		case "/openai/v1/responses":
			foundry1Mu.Lock()
			lastRespReqBody = m
			foundry1Mu.Unlock()

			if _, hasStreamOpts := m["stream_options"]; hasStreamOpts {
				http.Error(w, "stream_options not supported on /responses", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "event: response.completed\n")
			fmt.Fprint(w, "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":333,\"output_tokens\":44}}}\n\n")
			flusher.Flush()

		default:
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer foundry1.Close()

	// Mock Foundry #2 (Legacy Azure OpenAI endpoint on a distinct host for model-based routing)
	foundry2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/openai/deployments/foundry-gpt4o-jp/chat/completions" {
			http.Error(w, "unexpected legacy path: "+r.URL.Path, http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("api-version") != "2025-01-01-preview" {
			http.Error(w, "missing api-version", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"leg-1","choices":[{"message":{"content":"legacy ok"}}],"usage":{"prompt_tokens":50,"completion_tokens":10}}`))
	}))
	defer foundry2.Close()

	aliceToken, aliceKeyID, aliceSHA, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := t.TempDir()
	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr:                       "127.0.0.1:0",
			MaxRequestBytes:                  10 * 1024 * 1024,
			MaxResponseCaptureBytes:          20 * 1024 * 1024,
			UpstreamResponseHeaderTimeoutSec: 10,
			StreamIdleTimeoutSec:             10,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint:   foundry1.URL,
			DefaultAPIStyle:   config.APIStyleOpenAIV1,
			DefaultAPIVersion: "2025-01-01-preview",
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_PROXY_FOUNDRY_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {
					Deployment: "foundry-gpt5-prod",
					APIStyle:   config.APIStyleOpenAIV1,
				},
				"gpt-4o": {
					Deployment: "foundry-gpt4o-jp",
					Endpoint:   foundry2.URL,
					APIStyle:   config.APIStyleAzureOpenAILegacy,
					APIVersion: "2025-01-01-preview",
				},
				"forbidden-model": {
					Deployment: "foundry-secret",
				},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			AsyncQueueSize:       32,
			WorkerCount:          2,
			FailureMode:          config.FailureModeGracefulFailClosed,
			QueueWaitTimeoutSec:  2,
			MaxConsecutiveErrors: 3,
		},
		Users: []config.UserConfig{
			{
				UserID:                "alice",
				RPMLimit:              20,
				MaxConcurrentRequests: 4,
				AllowedModels:         []string{"gpt-5", "gpt-4o"},
				Keys: []config.KeyConfig{
					{
						KeyID:           aliceKeyID,
						APIKeySHA256:    aliceSHA,
						ParsedExpiresAt: time.Now().Add(24 * time.Hour),
					},
				},
			},
		},
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	slogger := slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil))

	auditLogger, err := audit.New(cfg.Audit, slogger)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatalf("NewAuthProvider: %v", err)
	}
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), auditLogger, fAuth)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	proxySrv := httptest.NewServer(mux)
	defer proxySrv.Close()

	client := proxySrv.Client()

	// 1. /healthz & /readyz
	for _, ep := range []string{"/healthz", "/readyz"} {
		resp, err := client.Get(proxySrv.URL + ep)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: resp=%v err=%v", ep, resp, err)
		}
		resp.Body.Close()
	}

	// 2. GET /v1/models returns only alice's allowed models
	reqModels, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/v1/models", nil)
	reqModels.Header.Set("Authorization", "Bearer "+aliceToken)
	respModels, err := client.Do(reqModels)
	if err != nil || respModels.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/models failed: %v", err)
	}
	var modelsList struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.NewDecoder(respModels.Body).Decode(&modelsList)
	respModels.Body.Close()
	if len(modelsList.Data) != 2 || modelsList.Data[0].ID != "gpt-4o" || modelsList.Data[1].ID != "gpt-5" {
		t.Fatalf("unexpected /v1/models list: %+v", modelsList.Data)
	}

	// 3. Unauthorized (401) & Forbidden model (403)
	req401, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	resp401, _ := client.Do(req401)
	if resp401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp401.StatusCode)
	}
	resp401.Body.Close()

	req403, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"forbidden-model"}`))
	req403.Header.Set("Authorization", "Bearer "+aliceToken)
	req403.Header.Set("Content-Type", "application/json")
	resp403, _ := client.Do(req403)
	if resp403.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp403.StatusCode)
	}
	resp403.Body.Close()

	// 4. OpenAI v1 SSE streaming (/v1/chat/completions) - verify immediate flush & stream_options injection
	reqSSE, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	reqSSE.Header.Set("Authorization", "Bearer "+aliceToken)
	reqSSE.Header.Set("Content-Type", "application/json")
	respSSE, err := client.Do(reqSSE)
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	if respSSE.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d", respSSE.StatusCode)
	}
	reader := bufio.NewReader(respSSE.Body)
	firstLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(firstLine, "Hello ") {
		t.Fatalf("expected immediate first SSE chunk before gate release, got %q err=%v", firstLine, err)
	}
	// Release second chunk now that first chunk arrived immediately!
	close(chunkGate)
	_, _ = io.ReadAll(reader)
	respSSE.Body.Close()

	foundry1Mu.Lock()
	if lastChatReqBody["model"] != "foundry-gpt5-prod" {
		t.Fatalf("expected rewritten deployment model foundry-gpt5-prod, got %v", lastChatReqBody["model"])
	}
	so, ok := lastChatReqBody["stream_options"].(map[string]any)
	if !ok || so["include_usage"] != true {
		t.Fatalf("expected stream_options.include_usage=true injected, got %v", lastChatReqBody["stream_options"])
	}
	foundry1Mu.Unlock()

	// 5. OpenAI v1 Responses API SSE (/v1/responses) - must NOT inject stream_options & must extract input/output tokens
	reqResp, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/responses", strings.NewReader(`{"model":"gpt-5","stream":true,"input":"hello"}`))
	reqResp.Header.Set("Authorization", "Bearer "+aliceToken)
	reqResp.Header.Set("Content-Type", "application/json")
	respResp, err := client.Do(reqResp)
	if err != nil || respResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/responses failed: resp=%v err=%v", respResp, err)
	}
	_, _ = io.ReadAll(respResp.Body)
	respResp.Body.Close()

	foundry1Mu.Lock()
	if lastRespReqBody["model"] != "foundry-gpt5-prod" {
		t.Fatalf("responses model rewrite failed: %v", lastRespReqBody["model"])
	}
	foundry1Mu.Unlock()

	// 6. Legacy Azure OpenAI on distinct endpoint (gpt-4o -> foundry2)
	reqLeg, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"legacy"}]}`))
	reqLeg.Header.Set("Authorization", "Bearer "+aliceToken)
	reqLeg.Header.Set("Content-Type", "application/json")
	respLeg, err := client.Do(reqLeg)
	if err != nil || respLeg.StatusCode != http.StatusOK {
		t.Fatalf("legacy request failed: resp=%v err=%v", respLeg, err)
	}
	legBody, _ := io.ReadAll(respLeg.Body)
	respLeg.Body.Close()
	if !strings.Contains(string(legBody), "legacy ok") {
		t.Fatalf("unexpected legacy body: %s", string(legBody))
	}

	// Stop HTTP server first so all handlers complete before draining audit workers.
	proxySrv.Close()

	// Flush all async audit jobs via Shutdown and verify Layer 1 + Layer 2 integrity.
	if err := auditLogger.Shutdown(context.Background()); err != nil {
		t.Fatalf("audit Shutdown: %v", err)
	}

	logMu.Lock()
	rawLogs := logBuf.String()
	logMu.Unlock()

	if strings.Contains(rawLogs, foundryMasterKey) || strings.Contains(rawLogs, aliceToken) {
		t.Fatal("CRITICAL: secret leaked into Layer 1 slog output")
	}

	var foundChatUsage, foundRespUsage, foundLegacyUsage, found401, found403 bool
	for _, line := range strings.Split(strings.TrimSpace(rawLogs), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSON log line: %v", err)
		}
		status := int(rec["status_code"].(float64))
		pt := int64(rec["prompt_tokens"].(float64))
		ct := int64(rec["completion_tokens"].(float64))

		if status == 401 {
			found401 = true
		}
		if status == 403 {
			found403 = true
		}
		if status == 200 {
			relFile, _ := rec["payload_file"].(string)
			wantSHA, _ := rec["payload_sha256"].(string)
			fullPath := filepath.Join(spoolDir, filepath.FromSlash(relFile))
			gzBytes, err := os.ReadFile(fullPath)
			if err != nil {
				t.Fatalf("read spool file %s: %v", fullPath, err)
			}
			sum := sha256.Sum256(gzBytes)
			if hex.EncodeToString(sum[:]) != wantSHA {
				t.Fatalf("SHA-256 mismatch for %s", relFile)
			}
			gzr, _ := gzip.NewReader(bytes.NewReader(gzBytes))
			plain, _ := io.ReadAll(gzr)
			_ = gzr.Close()
			if strings.Contains(string(plain), foundryMasterKey) || strings.Contains(string(plain), aliceToken) {
				t.Fatalf("CRITICAL: secret leaked into Layer 2 payload %s", relFile)
			}
			if pt == 111 && ct == 22 {
				foundChatUsage = true
			}
			if pt == 333 && ct == 44 {
				foundRespUsage = true
			}
			if pt == 50 && ct == 10 {
				foundLegacyUsage = true
			}
		}
	}

	if !found401 || !found403 || !foundChatUsage || !foundRespUsage || !foundLegacyUsage {
		t.Fatalf("missing expected audit records: 401=%v 403=%v chatUsage=%v respUsage=%v legacyUsage=%v\nlogs:\n%s",
			found401, found403, foundChatUsage, foundRespUsage, foundLegacyUsage, rawLogs)
	}
}

type syncWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func TestProxyFailClosedRateLimitAndTruncation(t *testing.T) {
	t.Setenv("TEST_PROXY_FOUNDRY_KEY2", "foundry-key-2")

	var upstreamHits int
	var upstreamMu sync.Mutex
	largeResp := `{"id":"big","choices":[{"message":{"content":"` + strings.Repeat("A", 2048) + `"}}],"usage":{"prompt_tokens":10,"completion_tokens":20}}`

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamMu.Lock()
		upstreamHits++
		upstreamMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(largeResp))
	}))
	defer upstream.Close()

	tok, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := t.TempDir()
	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr:                       "127.0.0.1:0",
			MaxRequestBytes:                  256, // small limit to test 413
			MaxResponseCaptureBytes:          128, // small capture cap to test truncation
			UpstreamResponseHeaderTimeoutSec: 5,
			StreamIdleTimeoutSec:             5,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_PROXY_FOUNDRY_KEY2",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {Deployment: "d-gpt5"},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			AsyncQueueSize:       8,
			WorkerCount:          1,
			FailureMode:          config.FailureModeStrictFailClosed,
			MinFreeBytes:         1024 * 1024,
			MaxConsecutiveErrors: 1,
		},
		Users: []config.UserConfig{
			{
				UserID:                "bob",
				RPMLimit:              1,
				MaxConcurrentRequests: 1,
				AllowedModels:         []string{"gpt-5"},
				Keys: []config.KeyConfig{
					{
						KeyID:           keyID,
						APIKeySHA256:    shaHex,
						ParsedExpiresAt: time.Now().Add(time.Hour),
					},
				},
			},
		},
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fAuth)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	// 1. Oversized request returns 413 without hitting upstream.
	bigReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","pad":"`+strings.Repeat("X", 512)+`"}`))
	bigReq.Header.Set("Authorization", "Bearer "+tok)
	bigReq.Header.Set("Content-Type", "application/json")
	bigResp, err := client.Do(bigReq)
	if err != nil || bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got resp=%v err=%v", bigResp, err)
	}
	bigResp.Body.Close()

	// 2. Simulate disk low -> /readyz=503 and LLM request blocked with 503 before upstream!
	al.SetFreeBytesFunc(func(string) (uint64, error) { return 100, nil })
	rdyResp, _ := client.Get(srv.URL + "/readyz")
	if rdyResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 when disk low, got %d", rdyResp.StatusCode)
	}
	rdyResp.Body.Close()

	// Use a separate user or check before RPM consumed: wait - RPM=1 is checked before audit admission.
	// Reset disk healthy first to test truncation, then test 429 on 2nd request, and test Fail-Closed on fresh limiter.
	al.SetFreeBytesFunc(func(string) (uint64, error) { return 100 * 1024 * 1024, nil })

	// 3. First valid request succeeds with full body delivered to client, while audit marks response_truncated=true.
	req1, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	req1.Header.Set("Authorization", "Bearer "+tok)
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := client.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got resp=%v err=%v", resp1, err)
	}
	gotBody, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if string(gotBody) != largeResp {
		t.Fatalf("client must receive full untruncated response even when capture caps memory")
	}

	// 4. Second request exceeds RPM=1 -> 429 Too Many Requests.
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := client.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got resp=%v err=%v", resp2, err)
	}
	resp2.Body.Close()

	// 5. Fresh handler to verify 503 Fail-Closed blocks request before reaching upstream.
	h2, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fAuth)
	if err != nil {
		t.Fatal(err)
	}
	mux2 := http.NewServeMux()
	h2.RegisterRoutes(mux2)
	srv2 := httptest.NewServer(mux2)
	defer srv2.Close()

	al.SetFreeBytesFunc(func(string) (uint64, error) { return 100, nil })
	req503, _ := http.NewRequest(http.MethodPost, srv2.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	req503.Header.Set("Authorization", "Bearer "+tok)
	req503.Header.Set("Content-Type", "application/json")
	resp503, err := srv2.Client().Do(req503)
	if err != nil || resp503.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Fail-Closed, got resp=%v err=%v", resp503, err)
	}
	resp503.Body.Close()

	upstreamMu.Lock()
	hits := upstreamHits
	upstreamMu.Unlock()
	if hits != 1 {
		t.Fatalf("expected upstream to be hit exactly once (not on 413/429/503), got %d", hits)
	}

	srv2.Close()
	srv.Close()
	_ = al.Shutdown(context.Background())

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	for _, want := range []string{`"response_truncated":true`, `"outcome":"rate_limited"`, `"outcome":"audit_blocked"`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected %s in audit logs:\n%s", want, logs)
		}
	}
}

func TestExtractUsageDetailsCachedTokens(t *testing.T) {
	chatJSON := []byte(`{"id":"1","usage":{"prompt_tokens":1000,"completion_tokens":200,"prompt_tokens_details":{"cached_tokens":600}}}`)
	u1 := ExtractUsageDetails("application/json", chatJSON)
	if u1.PromptTokens != 1000 || u1.CachedTokens != 600 || u1.CompletionTokens != 200 {
		t.Fatalf("unexpected chat usage details: %+v", u1)
	}

	respSSE := []byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":800,\"output_tokens\":150,\"input_tokens_details\":{\"cached_tokens\":300}}}}\n\n")
	u2 := ExtractUsageDetails("text/event-stream", respSSE)
	if u2.PromptTokens != 800 || u2.CachedTokens != 300 || u2.CompletionTokens != 150 {
		t.Fatalf("unexpected responses SSE usage details: %+v", u2)
	}
}

func TestPerUserBudgetEnforcementRolloverAndReload(t *testing.T) {
	t.Setenv("TEST_BUDGET_FOUNDRY_KEY", "budget-foundry-key")

	// Each upstream call consumes 500,000 prompt tokens (250,000 cached) + 50,000 completion tokens.
	// Pricing: input=$2.00/1M, cached=$0.40/1M, output=$8.00/1M
	// Cost per call = (250k*2 + 250k*0.4 + 50k*8)/1M = (0.50 + 0.10 + 0.40) = $1.00
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"id": "chat-budget",
			"choices": [{"message": {"content": "ok"}}],
			"usage": {
				"prompt_tokens": 500000,
				"completion_tokens": 50000,
				"prompt_tokens_details": {"cached_tokens": 250000}
			}
		}`))
	}))
	defer upstream.Close()

	aliceTok, aliceKeyID, aliceSHA, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bobTok, bobKeyID, bobSHA, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	cachedRate := 0.40
	aliceMonthly := 2.00
	aliceDaily := 1.00
	bobMonthly := 5.00

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	setTime := func(ts time.Time) {
		clockMu.Lock()
		curTime = ts
		clockMu.Unlock()
	}

	makeCfg := func(aMonth, aDay float64) *config.Config {
		am, ad := aMonth, aDay
		bm := bobMonthly
		cr := cachedRate
		return &config.Config{
			Server: config.ServerConfig{
				ListenAddr:                       "127.0.0.1:0",
				MaxRequestBytes:                  10 * 1024 * 1024,
				MaxResponseCaptureBytes:          20 * 1024 * 1024,
				UpstreamResponseHeaderTimeoutSec: 10,
				StreamIdleTimeoutSec:             10,
			},
			Foundry: config.FoundryConfig{
				DefaultEndpoint: upstream.URL,
				DefaultAPIStyle: config.APIStyleOpenAIV1,
				Auth: config.FoundryAuthConfig{
					Mode:      config.FoundryAuthModeAPIKey,
					APIKeyEnv: "TEST_BUDGET_FOUNDRY_KEY",
				},
				ModelMappings: map[string]config.ModelMapping{
					"gpt-5": {
						Deployment:            "foundry-gpt5",
						InputCostPer1MTokens:  2.00,
						CachedInputCostPer1M:  &cr,
						OutputCostPer1MTokens: 8.00,
					},
				},
			},
			Audit: config.AuditConfig{
				EnablePayloadCapture: false,
				FailureMode:          config.FailureModeGracefulFailClosed,
			},
			Budget: config.BudgetConfig{
				Timezone: "UTC",
			},
			Users: []config.UserConfig{
				{
					UserID:                "alice",
					RPMLimit:              100,
					MaxConcurrentRequests: 10,
					AllowedModels:         []string{"gpt-5"},
					MonthlyBudgetUSD:      &am,
					DailyBudgetUSD:        &ad,
					Keys: []config.KeyConfig{{
						KeyID:           aliceKeyID,
						APIKeySHA256:    aliceSHA,
						ParsedExpiresAt: time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
					}},
				},
				{
					UserID:                "bob",
					RPMLimit:              100,
					MaxConcurrentRequests: 10,
					AllowedModels:         []string{"gpt-5"},
					MonthlyBudgetUSD:      &bm,
					Keys: []config.KeyConfig{{
						KeyID:           bobKeyID,
						APIKeySHA256:    bobSHA,
						ParsedExpiresAt: time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
					}},
				},
			},
		}
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	al, err := audit.New(config.AuditConfig{EnablePayloadCapture: false}, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	budgetPath := filepath.Join(t.TempDir(), "budget.json")
	tracker, err := budget.Open(budgetPath)
	if err != nil {
		t.Fatal(err)
	}

	holder := config.NewHolder(makeCfg(aliceMonthly, aliceDaily))
	fAuth, err := foundry.NewAuthProvider(holder.Get().Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(
		holder,
		auth.NewAuthenticator(holder, nil),
		ratelimit.New(),
		al,
		fAuth,
		WithBudgetTracker(tracker),
		WithNowFunc(nowFn),
	)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	sendChat := func(tok string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("POST chat: %v", err)
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body
	}

	// 1. Alice call #1 on Dec 30 -> succeeds ($1.00 spent today, $1.00 spent this month)
	if status, _ := sendChat(aliceTok); status != http.StatusOK {
		t.Fatalf("expected 200 for alice call #1, got %d", status)
	}

	// 2. Alice call #2 on Dec 30 -> blocked by daily limit ($1.00 / $1.00) with 429 + insufficient_quota
	status, body := sendChat(aliceTok)
	if status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on daily budget exceeded, got %d", status)
	}
	errObj, _ := body["error"].(map[string]any)
	if errObj["type"] != "insufficient_quota" || !strings.Contains(fmt.Sprint(errObj["message"]), "Daily") {
		t.Fatalf("unexpected error payload on daily budget exceeded: %+v", body)
	}

	// 3. Bob is unaffected by Alice's budget limit
	if status, _ := sendChat(bobTok); status != http.StatusOK {
		t.Fatalf("expected 200 for bob while alice is over budget, got %d", status)
	}

	// 4. Advance to Dec 31 -> Alice's daily limit resets; call #3 succeeds ($1.00 today, $2.00 monthly)
	setTime(time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC))
	if status, _ := sendChat(aliceTok); status != http.StatusOK {
		t.Fatalf("expected 200 for alice after daily rollover, got %d", status)
	}

	// 5. Alice call #4 on Dec 31 -> blocked by monthly limit ($2.00 / $2.00)
	status, body = sendChat(aliceTok)
	if status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on monthly budget exceeded, got %d", status)
	}
	errObj, _ = body["error"].(map[string]any)
	if errObj["type"] != "insufficient_quota" || !strings.Contains(fmt.Sprint(errObj["message"]), "Monthly") {
		t.Fatalf("unexpected error payload on monthly budget exceeded: %+v", body)
	}

	// 6. Hot-reload config increasing Alice's monthly & daily budgets -> immediately unblocked
	holder.Store(makeCfg(5.00, 3.00))
	if status, _ := sendChat(aliceTok); status != http.StatusOK {
		t.Fatalf("expected 200 for alice after hot-reload budget increase, got %d", status)
	}

	// 7. Advance to next month (Jan 1, 2027) -> monthly total resets cleanly
	setTime(time.Date(2027, 1, 1, 0, 1, 0, 0, time.UTC))
	holder.Store(makeCfg(1.00, 1.00))
	if status, _ := sendChat(aliceTok); status != http.StatusOK {
		t.Fatalf("expected 200 for alice after monthly rollover, got %d", status)
	}

	// 8. Verify Layer 1 audit log contains estimated_cost_usd, cached_prompt_tokens, monthly_spent_usd, and budget_exceeded
	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	for _, want := range []string{
		`"outcome":"budget_exceeded"`,
		`"cached_prompt_tokens":250000`,
		`"estimated_cost_usd":1`,
		`"monthly_spent_usd":2`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected %s in audit logs:\n%s", want, logs)
		}
	}
}

func TestBuildUpstreamRequestFoundrySpecs(t *testing.T) {
	// 1. OpenAI v1 default (Implicit Versioning: must omit api-version even if default_api_version is populated)
	u1, b1, err := buildUpstreamRequest(
		config.ResolvedModelRoute{
			RequestedModel: "gpt-5",
			Deployment:     "foundry-gpt5",
			Endpoint:       "https://res.openai.azure.com",
			APIStyle:       config.APIStyleOpenAIV1,
			APIVersion:     "2025-01-01-preview",
		},
		mustParseURL(t, "/v1/responses"),
		map[string]any{"model": "gpt-5", "input": "hi"},
		[]byte(`{"model":"gpt-5","input":"hi"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if u1.String() != "https://res.openai.azure.com/openai/v1/responses" {
		t.Fatalf("unexpected v1 URL: %s", u1.String())
	}
	if !strings.Contains(string(b1), `"model":"foundry-gpt5"`) {
		t.Fatalf("expected model rewritten in v1 body: %s", string(b1))
	}

	// 2. OpenAI v1 on Foundry project endpoint with explicit api-version=preview
	u2, _, err := buildUpstreamRequest(
		config.ResolvedModelRoute{
			RequestedModel:     "gpt-5-preview",
			Deployment:         "foundry-gpt5-prev",
			Endpoint:           "https://res.services.ai.azure.com/api/projects/proj1",
			APIStyle:           config.APIStyleOpenAIV1,
			APIVersion:         "preview",
			ExplicitAPIVersion: "preview",
		},
		mustParseURL(t, "/v1/responses"),
		map[string]any{"model": "gpt-5-preview", "input": "hi"},
		[]byte(`{"model":"gpt-5-preview","input":"hi"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if u2.String() != "https://res.services.ai.azure.com/api/projects/proj1/openai/v1/responses?api-version=preview" {
		t.Fatalf("unexpected project preview URL: %s", u2.String())
	}

	// 3. Legacy Azure OpenAI /v1/responses uses /openai/responses?api-version=... (no /deployments/ segment)
	u3, b3, err := buildUpstreamRequest(
		config.ResolvedModelRoute{
			RequestedModel: "gpt-4o",
			Deployment:     "foundry-gpt4o",
			Endpoint:       "https://res.openai.azure.com",
			APIStyle:       config.APIStyleAzureOpenAILegacy,
			APIVersion:     "2025-03-01-preview",
		},
		mustParseURL(t, "/v1/responses"),
		map[string]any{"model": "gpt-4o", "input": "hi"},
		[]byte(`{"model":"gpt-4o","input":"hi"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if u3.String() != "https://res.openai.azure.com/openai/responses?api-version=2025-03-01-preview" {
		t.Fatalf("unexpected legacy responses URL: %s", u3.String())
	}
	if !strings.Contains(string(b3), `"model":"foundry-gpt4o"`) {
		t.Fatalf("expected model rewritten in legacy responses body: %s", string(b3))
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestProxyUpstreamErrors429_400_503And502(t *testing.T) {
	const secretKey = "foundry-secret-key-upstream-err"
	t.Setenv("TEST_UPSTREAM_ERR_KEY", secretKey)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		switch m["model"] {
		case "dep-429":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "17")
			w.Header().Set("api-key", "should-be-stripped")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":"429","message":"Requests to the ChatCompletions_Create Operation have exceeded token rate limit."}}`))
		case "dep-400":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":"content_filter","message":"The response was filtered due to content policy."}}`))
		case "dep-503":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"service_unavailable","message":"Backend overloaded"}}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"ok"}`))
		}
	}))
	defer upstream.Close()

	// Create and immediately close a server to get an unreachable port for 502 test.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	tok, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := t.TempDir()
	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr:                       "127.0.0.1:0",
			MaxRequestBytes:                  10 * 1024 * 1024,
			MaxResponseCaptureBytes:          10 * 1024 * 1024,
			UpstreamResponseHeaderTimeoutSec: 5,
			StreamIdleTimeoutSec:             5,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_UPSTREAM_ERR_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"m-429": {Deployment: "dep-429"},
				"m-400": {Deployment: "dep-400"},
				"m-503": {Deployment: "dep-503"},
				"m-502": {Deployment: "dep-502", Endpoint: deadURL},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			AsyncQueueSize:       32,
			WorkerCount:          2,
			FailureMode:          config.FailureModeGracefulFailClosed,
			QueueWaitTimeoutSec:  2,
			MaxConsecutiveErrors: 3,
		},
		Users: []config.UserConfig{
			{
				UserID:                "alice",
				RPMLimit:              100,
				MaxConcurrentRequests: 2,
				AllowedModels:         []string{"*"},
				Keys: []config.KeyConfig{
					{
						KeyID:           keyID,
						APIKeySHA256:    shaHex,
						ParsedExpiresAt: time.Now().Add(time.Hour),
					},
				},
			},
		},
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	lim := ratelimit.New()
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), lim, al, fAuth)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	client := srv.Client()

	postModel := func(model string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"`+model+`","messages":[{"role":"user","content":"test"}]}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s error: %v", model, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// 1. Upstream 429 must pass through status, Retry-After, and error body, while stripping api-key.
	r429, b429 := postModel("m-429")
	if r429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", r429.StatusCode)
	}
	if r429.Header.Get("Retry-After") != "17" {
		t.Fatalf("expected Retry-After=17, got %q", r429.Header.Get("Retry-After"))
	}
	if r429.Header.Get("api-key") != "" {
		t.Fatalf("expected api-key response header stripped, got %q", r429.Header.Get("api-key"))
	}
	if !strings.Contains(b429, "token rate limit") {
		t.Fatalf("unexpected 429 body: %s", b429)
	}

	// 2. Upstream 400 (content filter)
	r400, b400 := postModel("m-400")
	if r400.StatusCode != http.StatusBadRequest || !strings.Contains(b400, "content_filter") {
		t.Fatalf("expected 400 content_filter, got %d %s", r400.StatusCode, b400)
	}

	// 3. Upstream 503
	r503, b503 := postModel("m-503")
	if r503.StatusCode != http.StatusServiceUnavailable || !strings.Contains(b503, "Backend overloaded") {
		t.Fatalf("expected 503 passthrough, got %d %s", r503.StatusCode, b503)
	}

	// 4. Upstream unreachable -> 502 Bad Gateway (no secret/internal leak)
	r502, b502 := postModel("m-502")
	if r502.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d (%s)", r502.StatusCode, b502)
	}
	if strings.Contains(b502, secretKey) || strings.Contains(b502, deadURL) {
		t.Fatalf("502 response leaked secret or internal URL: %s", b502)
	}

	// 5. Invalid JSON (400), missing model (400), and unmapped model (404)
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{not-json`, http.StatusBadRequest},
		{`{"model":"gpt-5"} {"trailing":true}`, http.StatusBadRequest},
		{`{"messages":[]}`, http.StatusBadRequest},
		{`{"model":"unmapped-model"}`, http.StatusNotFound},
	} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("body %s: expected %d, got %d", tc.body, tc.want, resp.StatusCode)
		}
	}

	if lim.ActiveCount("alice") != 0 {
		t.Fatalf("expected concurrency counter released to 0, got %d", lim.ActiveCount("alice"))
	}

	srv.Close()
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatalf("audit Shutdown: %v", err)
	}

	logMu.Lock()
	rawLogs := logBuf.String()
	logMu.Unlock()

	if strings.Contains(rawLogs, secretKey) {
		t.Fatal("CRITICAL: Foundry API key leaked into audit logs")
	}

	seenStatus := map[int]bool{}
	for _, line := range strings.Split(strings.TrimSpace(rawLogs), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("parse log line: %v", err)
		}
		st := int(rec["status_code"].(float64))
		seenStatus[st] = true
		if st == http.StatusTooManyRequests && rec["model_requested"] == "m-429" {
			if rec["outcome"] != "upstream_error" {
				t.Fatalf("expected outcome=upstream_error for upstream 429, got %v", rec["outcome"])
			}
			relFile, _ := rec["payload_file"].(string)
			wantSHA, _ := rec["payload_sha256"].(string)
			gzBytes, err := os.ReadFile(filepath.Join(spoolDir, filepath.FromSlash(relFile)))
			if err != nil {
				t.Fatalf("expected Layer 2 payload persisted for upstream 429: %v", err)
			}
			sum := sha256.Sum256(gzBytes)
			if hex.EncodeToString(sum[:]) != wantSHA {
				t.Fatalf("SHA-256 mismatch on upstream 429 payload")
			}
		}
	}
	for _, want := range []int{429, 400, 503, 502, 404} {
		if !seenStatus[want] {
			t.Fatalf("expected status_code %d in audit logs:\n%s", want, rawLogs)
		}
	}
}

func TestProxyConcurrencyLimit429AndSSEClientAbort(t *testing.T) {
	t.Setenv("TEST_ABORT_KEY", "foundry-key-abort")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		if m["stream"] == true {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"partial-chunk\"}}]}\n\n")
			flusher.Flush()
			// Hold open until client disconnects or safety timeout expires.
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"after-abort","usage":{"prompt_tokens":5,"completion_tokens":3}}`))
	}))
	defer upstream.Close()

	tok, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := t.TempDir()
	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr:                       "127.0.0.1:0",
			MaxRequestBytes:                  10 * 1024 * 1024,
			MaxResponseCaptureBytes:          10 * 1024 * 1024,
			UpstreamResponseHeaderTimeoutSec: 5,
			StreamIdleTimeoutSec:             5,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_ABORT_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {Deployment: "d-gpt5"},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			AsyncQueueSize:       16,
			WorkerCount:          2,
			FailureMode:          config.FailureModeGracefulFailClosed,
			QueueWaitTimeoutSec:  2,
			MaxConsecutiveErrors: 3,
		},
		Users: []config.UserConfig{
			{
				UserID:                "carol",
				RPMLimit:              100,
				MaxConcurrentRequests: 1, // strictly 1 concurrent request
				AllowedModels:         []string{"gpt-5"},
				Keys: []config.KeyConfig{
					{
						KeyID:           keyID,
						APIKeySHA256:    shaHex,
						ParsedExpiresAt: time.Now().Add(time.Hour),
					},
				},
			},
		},
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	lim := ratelimit.New()
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), lim, al, fAuth)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	client := srv.Client()

	// 1. Start SSE request #1 and read its first chunk so it is actively holding the concurrency slot.
	ctx1, cancel1 := context.WithCancel(context.Background())
	req1, _ := http.NewRequestWithContext(ctx1, http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","stream":true}`))
	req1.Header.Set("Authorization", "Bearer "+tok)
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := client.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("SSE #1 failed: resp=%v err=%v", resp1, err)
	}
	line, err := bufio.NewReader(resp1.Body).ReadString('\n')
	if err != nil || !strings.Contains(line, "partial-chunk") {
		t.Fatalf("expected partial-chunk, got %q err=%v", line, err)
	}

	// 2. While SSE #1 is active, request #2 MUST be rejected with 429 (concurrency limit).
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := client.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 concurrency limit on #2, got resp=%v err=%v", resp2, err)
	}
	resp2Body, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.Header.Get("Retry-After") != "1" {
		t.Fatalf("expected Retry-After=1 on concurrency 429, got %q", resp2.Header.Get("Retry-After"))
	}
	if !strings.HasPrefix(resp2.Header.Get("X-Request-Id"), "req_") {
		t.Fatalf("expected X-Request-Id on concurrency 429, got %q", resp2.Header.Get("X-Request-Id"))
	}
	if !strings.Contains(string(resp2Body), "Concurrent request limit exceeded") {
		t.Fatalf("expected concurrency-specific error message, got: %s", string(resp2Body))
	}

	// 3. Client aborts SSE #1 mid-stream.
	cancel1()
	resp1.Body.Close()

	// Wait for proxy handler to observe client disconnect and release concurrency slot.
	deadline := time.Now().Add(3 * time.Second)
	for lim.ActiveCount("carol") > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if lim.ActiveCount("carol") != 0 {
		t.Fatalf("concurrency slot not released after client abort (active=%d)", lim.ActiveCount("carol"))
	}

	// 4. Request #3 now succeeds.
	req3, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	req3.Header.Set("Authorization", "Bearer "+tok)
	req3.Header.Set("Content-Type", "application/json")
	resp3, err := client.Do(req3)
	if err != nil || resp3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on #3 after abort release, got resp=%v err=%v", resp3, err)
	}
	resp3.Body.Close()

	srv.Close()
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	logMu.Lock()
	rawLogs := logBuf.String()
	logMu.Unlock()

	var sawAborted, sawConcurrency429 bool
	for _, l := range strings.Split(strings.TrimSpace(rawLogs), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatal(err)
		}
		if rec["outcome"] == "rate_limited" && int(rec["status_code"].(float64)) == 429 {
			sawConcurrency429 = true
		}
		if rec["aborted"] == true && rec["outcome"] == "client_aborted" {
			sawAborted = true
			relFile, _ := rec["payload_file"].(string)
			gzBytes, err := os.ReadFile(filepath.Join(spoolDir, filepath.FromSlash(relFile)))
			if err != nil {
				t.Fatalf("read aborted payload: %v", err)
			}
			gzr, _ := gzip.NewReader(bytes.NewReader(gzBytes))
			plain, _ := io.ReadAll(gzr)
			_ = gzr.Close()
			if !strings.Contains(string(plain), "partial-chunk") {
				t.Fatalf("expected partial-chunk preserved in aborted Layer 2 payload: %s", string(plain))
			}
		}
	}
	if !sawAborted || !sawConcurrency429 {
		t.Fatalf("expected sawAborted=%v sawConcurrency429=%v\nlogs:\n%s", sawAborted, sawConcurrency429, rawLogs)
	}
}

func TestProxyStreamIdleTimeout(t *testing.T) {
	t.Setenv("TEST_IDLE_KEY", "foundry-key-idle")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		fmt.Fprint(w, "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n")
		flusher.Flush()
		// Stall longer than StreamIdleTimeoutSec (1s).
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer upstream.Close()

	tok, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr:                       "127.0.0.1:0",
			MaxRequestBytes:                  10 * 1024 * 1024,
			MaxResponseCaptureBytes:          10 * 1024 * 1024,
			UpstreamResponseHeaderTimeoutSec: 5,
			StreamIdleTimeoutSec:             1, // 1s idle timeout
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_IDLE_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {Deployment: "d-gpt5"},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: false,
			FailureMode:          config.FailureModeGracefulFailClosed,
		},
		Users: []config.UserConfig{
			{
				UserID:                "dave",
				RPMLimit:              60,
				MaxConcurrentRequests: 1,
				AllowedModels:         []string{"gpt-5"},
				Keys: []config.KeyConfig{
					{
						KeyID:           keyID,
						APIKeySHA256:    shaHex,
						ParsedExpiresAt: time.Now().Add(time.Hour),
					},
				},
			},
		},
	}

	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	lim := ratelimit.New()
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), lim, al, fAuth)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)

	start := time.Now()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","stream":true}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	elapsed := time.Since(start)

	if elapsed > 3500*time.Millisecond {
		t.Fatalf("expected stream idle timeout around ~1s, took %s", elapsed)
	}

	srv.Close()
	_ = al.Shutdown(context.Background())

	if lim.ActiveCount("dave") != 0 {
		t.Fatalf("expected concurrency slot released after idle timeout, got %d", lim.ActiveCount("dave"))
	}
}

func TestASVSL2ProxyControlsAndSecurityMiddleware(t *testing.T) {
	t.Setenv("TEST_ASVS_FOUNDRY_KEY", "foundry-key-asvs")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer upstream.Close()

	tok, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr:                       "127.0.0.1:0",
			MaxRequestBytes:                  1024 * 1024,
			MaxResponseCaptureBytes:          1024 * 1024,
			UpstreamResponseHeaderTimeoutSec: 5,
			StreamIdleTimeoutSec:             5,
			AuthFailureRPM:                   2,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_ASVS_FOUNDRY_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {Deployment: "d-gpt5"},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: false,
			FailureMode:          config.FailureModeGracefulFailClosed,
		},
		Users: []config.UserConfig{
			{
				UserID:                "alice",
				RPMLimit:              2,
				MaxConcurrentRequests: 2,
				AllowedModels:         []string{"gpt-5"},
				Keys: []config.KeyConfig{
					{
						KeyID:           keyID,
						APIKeySHA256:    shaHex,
						ParsedExpiresAt: time.Now().Add(time.Hour),
					},
				},
			},
		},
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	slogger := slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil))
	al, err := audit.New(cfg.Audit, slogger)
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fAuth)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	mux.HandleFunc("GET /panic-test", func(w http.ResponseWriter, r *http.Request) {
		panic("sensitive internal boom")
	})

	wrapped := SecurityMiddleware(mux, true, al)
	srv := httptest.NewServer(wrapped)
	defer srv.Close()
	client := srv.Client()

	// 1. Security headers (V3.4.1 HSTS, V3.4.4 nosniff, V3.4.5 Referrer-Policy, V3.4.6 XFO, V14.3 Cache-Control)
	hz, err := client.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	hz.Body.Close()
	if hz.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header: %q", hz.Header.Get("X-Content-Type-Options"))
	}
	if hz.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy: %q", hz.Header.Get("Referrer-Policy"))
	}
	if hz.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: %q", hz.Header.Get("X-Frame-Options"))
	}
	if hz.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("missing Cache-Control: %q", hz.Header.Get("Cache-Control"))
	}
	if !strings.Contains(hz.Header.Get("Strict-Transport-Security"), "max-age=31536000") {
		t.Fatalf("missing HSTS header: %q", hz.Header.Get("Strict-Transport-Security"))
	}

	// 2. Panic recovery (V16.5): must return generic 500 without leaking panic string and emit audit log.
	pResp, err := client.Get(srv.URL + "/panic-test")
	if err != nil {
		t.Fatal(err)
	}
	pBody, _ := io.ReadAll(pResp.Body)
	pResp.Body.Close()
	if pResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on panic, got %d", pResp.StatusCode)
	}
	if strings.Contains(string(pBody), "sensitive internal boom") {
		t.Fatalf("panic recovery leaked internal message: %s", string(pBody))
	}

	// 3. Content-Type validation (V4.1/V4.2): non-JSON returns 415; application/json; charset=utf-8 succeeds.
	req415, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	req415.Header.Set("Authorization", "Bearer "+tok)
	req415.Header.Set("Content-Type", "text/plain")
	resp415, err := client.Do(req415)
	if err != nil {
		t.Fatal(err)
	}
	resp415.Body.Close()
	if resp415.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain, got %d", resp415.StatusCode)
	}

	reqJSON, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	reqJSON.Header.Set("Authorization", "Bearer "+tok)
	reqJSON.Header.Set("Content-Type", "application/json; charset=utf-8")
	respJSON, err := client.Do(reqJSON)
	if err != nil {
		t.Fatal(err)
	}
	respJSON.Body.Close()
	if respJSON.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for application/json; charset=utf-8, got %d", respJSON.StatusCode)
	}

	// 4. GET /v1/models enforces per-user RPM (V2.2): RPM=2 -> 1st chat used 1 token, 1st /v1/models uses 2nd, next /v1/models -> 429.
	m1, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/models", nil)
	m1.Header.Set("Authorization", "Bearer "+tok)
	mr1, _ := client.Do(m1)
	mr1.Body.Close()
	if mr1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on first /v1/models, got %d", mr1.StatusCode)
	}
	m2, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/models", nil)
	m2.Header.Set("Authorization", "Bearer "+tok)
	mr2, _ := client.Do(m2)
	mr2Body, _ := io.ReadAll(mr2.Body)
	mr2.Body.Close()
	if mr2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on /v1/models RPM exhaustion, got %d", mr2.StatusCode)
	}
	if mr2.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on RPM 429 response")
	}
	if !strings.HasPrefix(mr2.Header.Get("X-Request-Id"), "req_") {
		t.Fatalf("expected X-Request-Id header on 429 response, got %q", mr2.Header.Get("X-Request-Id"))
	}
	if !strings.Contains(string(mr2Body), "requests per minute") {
		t.Fatalf("expected RPM-specific 429 error message, got: %s", string(mr2Body))
	}

	// 5. Pre-auth IP brute-force protection (V6.3.1): AuthFailureRPM=2 -> 2x 401, then 3rd returns 429.
	for i := 0; i < 2; i++ {
		bad, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
		bad.Header.Set("Authorization", "Bearer fpk_k_bad_secret")
		bad.Header.Set("Content-Type", "application/json")
		r, err := client.Do(bad)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, r.StatusCode)
		}
		if !strings.HasPrefix(r.Header.Get("X-Request-Id"), "req_") {
			t.Fatalf("expected X-Request-Id on 401 response, got %q", r.Header.Get("X-Request-Id"))
		}
	}
	blocked, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	blocked.Header.Set("Authorization", "Bearer fpk_k_bad_secret")
	blocked.Header.Set("Content-Type", "application/json")
	rb, err := client.Do(blocked)
	if err != nil {
		t.Fatal(err)
	}
	rb.Body.Close()
	if rb.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated auth failures, got %d", rb.StatusCode)
	}
	if rb.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on auth failure 429 response")
	}
	if !strings.HasPrefix(rb.Header.Get("X-Request-Id"), "req_") {
		t.Fatalf("expected X-Request-Id header on auth failure 429 response, got %q", rb.Header.Get("X-Request-Id"))
	}

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	for _, want := range []string{"http_panic", "unsupported_media_type", "auth_rate_limited"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected %q in audit logs:\n%s", want, logs)
		}
	}
}




