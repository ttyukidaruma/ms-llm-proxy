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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/metrics"
	"ms-llm-proxy/internal/ratelimit"
	"ms-llm-proxy/internal/router"
)

func TestMultiDeploymentFailoverAndCooldown(t *testing.T) {
	var primaryHits, secondaryHits atomic.Int32

	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"message":"rate limited"}}`)
	}))
	defer primarySrv.Close()

	secondarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondaryHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"ok","choices":[{"message":{"content":"from-secondary"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
	}))
	defer secondarySrv.Close()

	tok, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_FAILOVER_KEY", "secret-foundry-key")

	cfgJSON := `{
		"foundry": {
			"auth": {"mode": "api_key", "api_key_env": "TEST_FAILOVER_KEY"},
			"model_mappings": {
				"gpt-5": {
					"targets": [
						{"id": "t-primary", "deployment": "d-pri", "endpoint": "` + primarySrv.URL + `", "priority": 1},
						{"id": "t-secondary", "deployment": "d-sec", "endpoint": "` + secondarySrv.URL + `", "priority": 2}
					]
				}
			}
		},
		"router": {"strategy": "priority", "allowed_fails": 1, "cooldown_sec": 60},
		"audit": {"enable_payload_capture": false},
		"users": [{
			"user_id": "alice",
			"rpm_limit": 60,
			"max_concurrent_requests": 4,
			"allowed_models": ["gpt-5"],
			"keys": [{"key_id": "` + keyID + `", "api_key_sha256": "` + shaHex + `", "expires_at": "2030-01-01T00:00:00Z"}]
		}]
	}`
	cfg, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var logMu sync.Mutex
	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	reg := metrics.NewRegistry(al.IsHealthy, al.DroppedCount)
	h, err := NewHandler(config.NewHolder(cfg), auth.NewAuthenticator(config.NewHolder(cfg), nil), ratelimit.New(), al, fAuth, WithMetrics(reg))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(SecurityMiddleware(mux, false, al))
	defer srv.Close()

	// Request 1: hits primary (429 + Retry-After) -> enters cooldown -> seamlessly fails over to secondary (200).
	req1, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
	req1.Header.Set("Authorization", "Bearer "+tok)
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || !strings.Contains(string(b1), "from-secondary") {
		t.Fatalf("expected 200 failover response from secondary, got %d body=%s", resp1.StatusCode, string(b1))
	}
	if resp1.Header.Get("X-Proxy-Attempted-Retries") != "1" || resp1.Header.Get("X-Proxy-Model") != "gpt-5" {
		t.Fatalf("unexpected retry headers: retries=%q model=%q", resp1.Header.Get("X-Proxy-Attempted-Retries"), resp1.Header.Get("X-Proxy-Model"))
	}

	// Request 2: primary is in cooldown, so it must route directly to secondary without hitting primary again!
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi2"}]}`))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on request 2, got %d", resp2.StatusCode)
	}
	if primaryHits.Load() != 1 || secondaryHits.Load() != 2 {
		t.Fatalf("expected primary=1 (cooled down) and secondary=2, got primary=%d secondary=%d", primaryHits.Load(), secondaryHits.Load())
	}

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logs, `"action":"deployment_cooldown"`) {
		t.Fatalf("expected deployment_cooldown control log:\n%s", logs)
	}
}

func TestAuthorizedVsUnauthorizedModelFallbackASVSV8(t *testing.T) {
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"message":"gpt-5 unavailable"}}`)
	}))
	defer primarySrv.Close()

	var fallbackSeenModel atomic.Value
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqMap map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqMap)
		if m, ok := reqMap["model"].(string); ok {
			fallbackSeenModel.Store(m)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"fb","choices":[{"message":{"content":"from-gpt4o"}}],"usage":{"prompt_tokens":1000000,"completion_tokens":0}}`)
	}))
	defer fallbackSrv.Close()

	aliceTok, aliceID, aliceSHA, _ := auth.GenerateKey()
	bobTok, bobID, bobSHA, _ := auth.GenerateKey()
	t.Setenv("TEST_FB_KEY", "secret-key")

	cfgJSON := `{
		"foundry": {
			"auth": {"mode": "api_key", "api_key_env": "TEST_FB_KEY"},
			"model_mappings": {
				"gpt-5": {
					"deployment": "d-5",
					"endpoint": "` + primarySrv.URL + `",
					"fallback_models": ["gpt-4o"],
					"input_cost_per_1m_tokens": 10.0
				},
				"gpt-4o": {
					"deployment": "gpt-4o",
					"endpoint": "` + fallbackSrv.URL + `",
					"input_cost_per_1m_tokens": 2.0
				}
			}
		},
		"audit": {"enable_payload_capture": false},
		"users": [
			{
				"user_id": "alice",
				"rpm_limit": 60,
				"allowed_models": ["gpt-5", "gpt-4o"],
				"keys": [{"key_id": "` + aliceID + `", "api_key_sha256": "` + aliceSHA + `", "expires_at": "2030-01-01T00:00:00Z"}]
			},
			{
				"user_id": "bob",
				"rpm_limit": 60,
				"allowed_models": ["gpt-5"],
				"keys": [{"key_id": "` + bobID + `", "api_key_sha256": "` + bobSHA + `", "expires_at": "2030-01-01T00:00:00Z"}]
			}
		]
	}`
	cfg, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var logMu sync.Mutex
	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	tracker, _ := budget.Open("")
	reg := metrics.NewRegistry(al.IsHealthy, al.DroppedCount)
	fAuth, _ := foundry.NewAuthProvider(cfg.Foundry.Auth)
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fAuth,
		WithBudgetTracker(tracker),
		WithMetrics(reg),
		WithRouter(router.New()),
	)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(SecurityMiddleware(mux, false, al))
	defer srv.Close()

	// Alice is authorized for gpt-4o -> fallback succeeds and bills gpt-4o pricing ($2.00, NOT $10.00!).
	reqA, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
	reqA.Header.Set("Authorization", "Bearer "+aliceTok)
	reqA.Header.Set("Content-Type", "application/json")
	respA, err := http.DefaultClient.Do(reqA)
	if err != nil {
		t.Fatal(err)
	}
	bodyA, _ := io.ReadAll(respA.Body)
	respA.Body.Close()
	if respA.StatusCode != http.StatusOK || !strings.Contains(string(bodyA), "from-gpt4o") {
		t.Fatalf("expected Alice to fall back to gpt-4o, got %d body=%s", respA.StatusCode, string(bodyA))
	}
	if respA.Header.Get("X-Proxy-Model") != "gpt-4o" || respA.Header.Get("X-Proxy-Attempted-Fallbacks") != "1" {
		t.Fatalf("unexpected fallback headers: model=%q fb=%q", respA.Header.Get("X-Proxy-Model"), respA.Header.Get("X-Proxy-Attempted-Fallbacks"))
	}
	if gotModel, _ := fallbackSeenModel.Load().(string); gotModel != "gpt-4o" {
		t.Fatalf("expected fallback upstream request body model=gpt-4o, got %q", gotModel)
	}
	// Wait briefly for the server handler to finish post-response budget recording.
	var snapA budget.Snapshot
	deadline := time.Now().Add(2 * time.Second)
	for {
		snapA = tracker.GetSnapshot("alice", time.Now().UTC(), time.UTC, 0, 0)
		if snapA.MonthlySpentUSD > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if snapA.MonthlySpentUSD < 1.99 || snapA.MonthlySpentUSD > 2.01 {
		t.Fatalf("expected Alice billed at gpt-4o price ($2.00), got $%.4f", snapA.MonthlySpentUSD)
	}

	// Bob is NOT authorized for gpt-4o -> ASVS V8: MUST NOT fall back to gpt-4o! Must receive 503.
	reqB, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
	reqB.Header.Set("Authorization", "Bearer "+bobTok)
	reqB.Header.Set("Content-Type", "application/json")
	respB, err := http.DefaultClient.Do(reqB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respB.Body)
	respB.Body.Close()
	if respB.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("ASVS V8 violation: Bob must NOT fail over to unauthorized gpt-4o, got %d", respB.StatusCode)
	}

	srv.Close()
	_ = al.Shutdown(context.Background())

	var prom bytes.Buffer
	reg.WritePrometheus(&prom)
	if !strings.Contains(prom.String(), `foundry_proxy_upstream_fallbacks_total{from_model="gpt-5",to_model="gpt-4o"} 1`) {
		t.Fatalf("expected fallback metric in prometheus output:\n%s", prom.String())
	}
	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logs, `"model_served":"gpt-4o"`) {
		t.Fatalf("expected model_served=gpt-4o in audit log:\n%s", logs)
	}
}

func TestForceStreamOptionsIncludeUsagePreventsBudgetBypassASVSV2(t *testing.T) {
	var seenIncludeUsage atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if so, ok := body["stream_options"].(map[string]any); ok {
			if inc, _ := so["include_usage"].(bool); inc {
				seenIncludeUsage.Store(true)
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")
		_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":0}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer upstream.Close()

	tok, keyID, shaHex, _ := auth.GenerateKey()
	t.Setenv("TEST_SO_KEY", "secret-key")
	cfgJSON := `{
		"foundry": {
			"default_endpoint": "` + upstream.URL + `",
			"auth": {"mode": "api_key", "api_key_env": "TEST_SO_KEY"},
			"model_mappings": {
				"gpt-5": {"deployment": "d-5", "input_cost_per_1m_tokens": 5.0}
			}
		},
		"audit": {"enable_payload_capture": false},
		"users": [{
			"user_id": "alice",
			"rpm_limit": 60,
			"monthly_budget_usd": 5.0,
			"allowed_models": ["gpt-5"],
			"keys": [{"key_id": "` + keyID + `", "api_key_sha256": "` + shaHex + `", "expires_at": "2030-01-01T00:00:00Z"}]
		}]
	}`
	cfg, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	al, _ := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	defer al.Shutdown(context.Background())
	tracker, _ := budget.Open("")
	fAuth, _ := foundry.NewAuthProvider(cfg.Foundry.Auth)
	holder := config.NewHolder(cfg)
	h, _ := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fAuth, WithBudgetTracker(tracker))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(SecurityMiddleware(mux, false, al))
	defer srv.Close()

	// Caller attempts to bypass budget tracking by explicitly passing include_usage: false!
	bypassBody := `{"model":"gpt-5","stream":true,"stream_options":{"include_usage":false},"messages":[{"role":"user","content":"bypass"}]}`
	req1, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(bypassBody))
	req1.Header.Set("Authorization", "Bearer "+tok)
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on first request, got %d", resp1.StatusCode)
	}
	if !seenIncludeUsage.Load() {
		t.Fatal("ASVS V2.2 violation: proxy did not override stream_options.include_usage=false to true")
	}

	// Second request MUST now be blocked by $5.00 budget!
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(bypassBody))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 budget exceeded after forced usage capture, got %d", resp2.StatusCode)
	}
}

func TestTPMLimitGuardrailsGovernanceAliasesAndUsageAPI(t *testing.T) {
	var reqBodyMu sync.Mutex
	var upstreamReqBody map[string]any
	var upstreamHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		var decoded map[string]any
		_ = json.NewDecoder(r.Body).Decode(&decoded)
		reqBodyMu.Lock()
		upstreamReqBody = decoded
		reqBodyMu.Unlock()
		// Deliberately emit hostile headers that the proxy MUST strip/not allow to weaken ASVS headers.
		w.Header().Set("Set-Cookie", "evil=1")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"resp1","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":300,"completion_tokens":300}}`)
	}))
	defer upstream.Close()

	tok, keyID, shaHex, _ := auth.GenerateKey()
	t.Setenv("TEST_ALL_KEY", "secret-key")
	spoolDir := t.TempDir()

	cfgJSON := `{
		"foundry": {
			"default_endpoint": "` + upstream.URL + `",
			"auth": {"mode": "api_key", "api_key_env": "TEST_ALL_KEY"},
			"model_mappings": {
				"gpt-5": {
					"deployment": "d-gpt5",
					"aliases": ["default-chat"],
					"drop_params": ["temperature"],
					"default_params": {"reasoning_effort": "medium"},
					"max_tokens_cap": 1024,
					"input_cost_per_1m_tokens": 2.0,
					"output_cost_per_1m_tokens": 8.0
				},
				"admin-only": {
					"deployment": "d-admin"
				}
			}
		},
		"guardrails": {
			"enabled": true,
			"action": "block",
			"builtin_rules": ["aws_access_key", "proxy_pat"]
		},
		"audit": {
			"enable_payload_capture": true,
			"payload_spool_dir": "` + filepath.ToSlash(spoolDir) + `",
			"failure_mode": "strict_fail_closed"
		},
		"users": [{
			"user_id": "alice",
			"rpm_limit": 60,
			"tpm_limit": 500,
			"max_concurrent_requests": 4,
			"monthly_budget_usd": 50.0,
			"allowed_models": ["gpt-5"],
			"keys": [{"key_id": "` + keyID + `", "api_key_sha256": "` + shaHex + `", "expires_at": "2030-01-01T00:00:00Z"}]
		}]
	}`
	cfg, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var logMu sync.Mutex
	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	tracker, _ := budget.Open("")
	holder := config.NewHolder(cfg)
	fAuth, _ := foundry.NewAuthProvider(cfg.Foundry.Auth)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fAuth, WithBudgetTracker(tracker))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(SecurityMiddleware(mux, false, al))
	defer srv.Close()

	// 1. GET /v1/models lists both gpt-5 and alias default-chat (never admin-only).
	reqList, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/models", nil)
	reqList.Header.Set("Authorization", "Bearer "+tok)
	respList, err := http.DefaultClient.Do(reqList)
	if err != nil {
		t.Fatal(err)
	}
	listBody, _ := io.ReadAll(respList.Body)
	respList.Body.Close()
	if respList.StatusCode != http.StatusOK || !strings.Contains(string(listBody), "default-chat") || strings.Contains(string(listBody), "admin-only") {
		t.Fatalf("unexpected /v1/models response: status=%d body=%s", respList.StatusCode, string(listBody))
	}

	// 2. GET /v1/models/{model}: authorized alias -> 200, unauthorized model -> 403.
	reqGetOK, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/models/default-chat", nil)
	reqGetOK.Header.Set("Authorization", "Bearer "+tok)
	respGetOK, _ := http.DefaultClient.Do(reqGetOK)
	respGetOK.Body.Close()
	if respGetOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for GET /v1/models/default-chat, got %d", respGetOK.StatusCode)
	}
	reqGetDeny, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/models/admin-only", nil)
	reqGetDeny.Header.Set("Authorization", "Bearer "+tok)
	respGetDeny, _ := http.DefaultClient.Do(reqGetDeny)
	respGetDeny.Body.Close()
	if respGetDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized model, got %d", respGetDeny.StatusCode)
	}

	// 3. Guardrail block: request with AWS key blocked with 400 before reaching upstream; secret NEVER in logs!
	reqBlocked, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"default-chat","messages":[{"role":"user","content":"AWS key AKIAIOSFODNN7EXAMPLE"}]}`))
	reqBlocked.Header.Set("Authorization", "Bearer "+tok)
	reqBlocked.Header.Set("Content-Type", "application/json")
	respBlocked, err := http.DefaultClient.Do(reqBlocked)
	if err != nil {
		t.Fatal(err)
	}
	respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 guardrail_blocked, got %d", respBlocked.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatal("blocked guardrail request must never reach upstream")
	}
	logMu.Lock()
	if strings.Contains(logBuf.String(), "AKIAIOSFODNN7EXAMPLE") {
		logMu.Unlock()
		t.Fatal("ASVS V14/V16 violation: blocked secret leaked into Layer 1 audit log")
	}
	if !strings.Contains(logBuf.String(), `"guardrail_action":"block"`) || !strings.Contains(logBuf.String(), `"aws_access_key"`) {
		logMu.Unlock()
		t.Fatalf("expected guardrail metadata in Layer 1 log:\n%s", logBuf.String())
	}
	logMu.Unlock()

	// 4. Valid request via alias with dropped param, default param, max_tokens_cap, and hostile upstream headers.
	reqOK, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"default-chat","temperature":0.9,"max_completion_tokens":8192,"messages":[{"role":"user","content":"hello"}]}`))
	reqOK.Header.Set("Authorization", "Bearer "+tok)
	reqOK.Header.Set("Content-Type", "application/json")
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respOK.Body)
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid alias request, got %d", respOK.StatusCode)
	}
	reqBodyMu.Lock()
	snapBody := upstreamReqBody
	reqBodyMu.Unlock()
	if _, hasTemp := snapBody["temperature"]; hasTemp {
		t.Fatalf("expected temperature dropped by drop_params, got %+v", snapBody)
	}
	if snapBody["reasoning_effort"] != "medium" {
		t.Fatalf("expected default reasoning_effort=medium, got %+v", snapBody)
	}
	if int(snapBody["max_completion_tokens"].(float64)) != 1024 {
		t.Fatalf("expected max_completion_tokens capped to 1024, got %+v", snapBody["max_completion_tokens"])
	}
	if respOK.Header.Get("Set-Cookie") != "" {
		t.Fatalf("ASVS V3 violation: upstream Set-Cookie was not stripped")
	}
	if respOK.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("ASVS V14 violation: upstream weakened Cache-Control to %q", respOK.Header.Get("Cache-Control"))
	}
	if respOK.Header.Get("X-RateLimit-Limit-Tokens") != "500" {
		t.Fatalf("expected X-RateLimit-Limit-Tokens=500, got %q", respOK.Header.Get("X-RateLimit-Limit-Tokens"))
	}

	// 5. TPM exceeded on next request (600 tokens consumed > 500 TPM limit) -> 429 + Retry-After!
	reqTPM, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"second"}]}`))
	reqTPM.Header.Set("Authorization", "Bearer "+tok)
	reqTPM.Header.Set("Content-Type", "application/json")
	respTPM, err := http.DefaultClient.Do(reqTPM)
	if err != nil {
		t.Fatal(err)
	}
	respTPM.Body.Close()
	if respTPM.StatusCode != http.StatusTooManyRequests || respTPM.Header.Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After on TPM exhaustion, got status=%d retry-after=%q", respTPM.StatusCode, respTPM.Header.Get("Retry-After"))
	}

	// 6. GET /v1/me/usage returns caller's own spend, per-model breakdown, and limits with Cache-Control: no-store.
	reqUsage, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/me/usage", nil)
	reqUsage.Header.Set("Authorization", "Bearer "+tok)
	respUsage, err := http.DefaultClient.Do(reqUsage)
	if err != nil {
		t.Fatal(err)
	}
	usageBody, _ := io.ReadAll(respUsage.Body)
	respUsage.Body.Close()
	if respUsage.StatusCode != http.StatusOK || respUsage.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected /v1/me/usage response: status=%d cc=%q", respUsage.StatusCode, respUsage.Header.Get("Cache-Control"))
	}
	var usageResp struct {
		UserID   string `json:"user_id"`
		TPMLimit int    `json:"tpm_limit"`
		Budget   struct {
			RequestCount int64 `json:"request_count"`
			ByModel      []struct {
				Model string `json:"model"`
			} `json:"by_model"`
		} `json:"budget"`
	}
	if err := json.Unmarshal(usageBody, &usageResp); err != nil {
		t.Fatalf("unmarshal /v1/me/usage: %v", err)
	}
	if usageResp.UserID != "alice" || usageResp.TPMLimit != 500 || usageResp.Budget.RequestCount != 1 || len(usageResp.Budget.ByModel) != 1 || usageResp.Budget.ByModel[0].Model != "gpt-5" {
		t.Fatalf("unexpected /v1/me/usage payload: %+v (raw=%s)", usageResp, string(usageBody))
	}

	// 7. Hot-reload guardrails to action="redact", redact_in_audit=true and verify both upstream & Layer 2 spool are redacted!
	cfg2 := *cfg
	cfg2.Guardrails.Action = config.GuardrailActionRedact
	cfg2.Guardrails.RedactInAudit = true
	// Give Alice unlimited TPM for the redaction test.
	usersCopy := append([]config.UserConfig(nil), cfg.Users...)
	usersCopy[0].TPMLimit = 0
	cfg2.Users = usersCopy
	holder.Store(&cfg2)

	leakedPAT := "fpk_k_0123456789ab_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
	reqRedact, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"my token `+leakedPAT+`"}]}`))
	reqRedact.Header.Set("Authorization", "Bearer "+tok)
	reqRedact.Header.Set("Content-Type", "application/json")
	respRedact, err := http.DefaultClient.Do(reqRedact)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respRedact.Body)
	respRedact.Body.Close()
	if respRedact.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on redact mode, got %d", respRedact.StatusCode)
	}
	reqBodyMu.Lock()
	upstreamJSON, _ := json.Marshal(upstreamReqBody)
	reqBodyMu.Unlock()
	if strings.Contains(string(upstreamJSON), leakedPAT) || !strings.Contains(string(upstreamJSON), "[REDACTED:proxy_pat]") {
		t.Fatalf("expected upstream request redacted, got: %s", string(upstreamJSON))
	}

	srv.Close()
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatalf("audit shutdown: %v", err)
	}

	// Verify Layer 2 spool file ALSO redacted leakedPAT because redact_in_audit=true!
	var foundRedactedSpool bool
	_ = filepath.Walk(spoolDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".json.gz") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil
		}
		plain, _ := io.ReadAll(gz)
		_ = gz.Close()
		if strings.Contains(string(plain), leakedPAT) {
			t.Errorf("ASVS V14 violation: leakedPAT persisted unredacted in Layer 2 spool %s", path)
		}
		if strings.Contains(string(plain), "[REDACTED:proxy_pat]") {
			foundRedactedSpool = true
		}
		return nil
	})
	if !foundRedactedSpool {
		t.Fatal("expected redacted Layer 2 spool payload")
	}
}
