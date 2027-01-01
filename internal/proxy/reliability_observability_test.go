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
	"sync/atomic"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/metrics"
	"ms-llm-proxy/internal/ratelimit"
)

func TestStreamIdleTimeoutDistinctFromClientAbort(t *testing.T) {
	// Upstream starts SSE response then hangs until request context is canceled.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n")
		flusher.Flush()
		<-r.Context().Done()
	}))
	defer upstream.Close()

	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_IDLE_FOUNDRY_KEY", "k")

	cfg := &config.Config{
		Server: config.ServerConfig{
			StreamIdleTimeoutSec: 1, // 1s idle timeout
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_IDLE_FOUNDRY_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {Deployment: "dep-gpt5"},
			},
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
	reg := metrics.NewRegistry(al.IsHealthy, al.DroppedCount)
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fa, WithMetrics(reg))
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	var entry map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if strings.Contains(line, `"event_type":"llm_request"`) {
			_ = json.Unmarshal([]byte(line), &entry)
		}
	}
	if entry == nil {
		t.Fatalf("missing llm_request audit entry: %s", logBuf.String())
	}
	if got := entry["outcome"]; got != "stream_idle_timeout" {
		t.Fatalf("expected outcome=stream_idle_timeout, got %v", got)
	}
	if _, hasTTFB := entry["upstream_ttfb_ms"]; !hasTTFB {
		t.Fatalf("expected upstream_ttfb_ms in audit entry, got %+v", entry)
	}

	var prom bytes.Buffer
	reg.WritePrometheus(&prom)
	if !strings.Contains(prom.String(), `outcome="stream_idle_timeout"`) {
		t.Fatalf("expected stream_idle_timeout outcome in prometheus metrics:\n%s", prom.String())
	}
	if !strings.Contains(prom.String(), `foundry_proxy_upstream_ttfb_seconds_count{model="gpt-5"} 1`) {
		t.Fatalf("expected upstream TTFB metric in prometheus output:\n%s", prom.String())
	}
}

func TestMultiTargetWrapAroundRetryAppliesBackoff(t *testing.T) {
	var t1Calls, t2Calls atomic.Int32
	t1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := t1Calls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"ok","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":5}}`)
	}))
	defer t1.Close()

	t2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t2Calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer t2.Close()

	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_BACKOFF_FOUNDRY_KEY", "k")

	cfg := &config.Config{
		Foundry: config.FoundryConfig{
			DefaultEndpoint: t1.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_BACKOFF_FOUNDRY_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {
					Targets: []config.ModelTarget{
						{ID: "t1", Deployment: "d1", Endpoint: t1.URL, Priority: 1},
						{ID: "t2", Deployment: "d2", Endpoint: t2.URL, Priority: 2},
					},
				},
			},
		},
		Router: config.RouterConfig{
			Strategy:          config.RoutingStrategyPriority,
			NumRetries:        2, // 3 attempts total: t1 -> t2 -> t1 (wrap-around)
			RetryBackoffMS:    80,
			MaxRetryBackoffMS: 200,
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

	start := time.Now()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on 3rd attempt, got %d", rec.Code)
	}
	if t1Calls.Load() != 2 || t2Calls.Load() != 1 {
		t.Fatalf("expected t1=2 t2=1, got t1=%d t2=%d", t1Calls.Load(), t2Calls.Load())
	}
	if elapsed < 70*time.Millisecond {
		t.Fatalf("expected wrap-around backoff >= 70ms before retrying t1, elapsed=%s", elapsed)
	}
}

func TestReadEndpointMetricsAndRejectLatencyWithFixedClock(t *testing.T) {
	fixedTime := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_READ_METRICS_KEY", "k")

	cfg := &config.Config{
		Foundry: config.FoundryConfig{
			DefaultEndpoint: "https://example.openai.azure.com",
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_READ_METRICS_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {Deployment: "dep-gpt5"},
			},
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
						ExpiresAt:    fixedTime.Add(24 * time.Hour).Format(time.RFC3339),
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
	reg := metrics.NewRegistry(al.IsHealthy, al.DroppedCount)
	holder := config.NewHolder(cfg)
	h, err := NewHandler(
		holder,
		auth.NewAuthenticator(holder, nil),
		ratelimit.New(),
		al,
		fa,
		WithMetrics(reg),
		WithNowFunc(func() time.Time { return fixedTime }),
	)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1. Authorized read endpoints
	for _, path := range []string{"/v1/models", "/v1/models/gpt-5", "/v1/me/usage"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", path, rec.Code)
		}
	}

	// 2. Unauthorized reject with fixed historical clock (2020-01-01) must record accurate small latency_ms
	reqBad := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recBad.Code)
	}

	var rejectEntry map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if strings.Contains(line, `"outcome":"auth_failed"`) {
			_ = json.Unmarshal([]byte(line), &rejectEntry)
		}
	}
	if rejectEntry == nil {
		t.Fatalf("expected auth_failed audit entry, got:\n%s", logBuf.String())
	}
	latMS, _ := rejectEntry["latency_ms"].(float64)
	if latMS < 0 || latMS > 5000 {
		t.Fatalf("expected monotonic small latency_ms, got %v (clock bug)", latMS)
	}

	var prom bytes.Buffer
	reg.WritePrometheus(&prom)
	out := prom.String()
	for _, want := range []string{
		`foundry_proxy_requests_total{endpoint="/v1/models",model="unknown",outcome="ok",status_class="2xx"} 1`,
		`foundry_proxy_requests_total{endpoint="/v1/models",model="unknown",outcome="auth_failed",status_class="4xx"} 1`,
		`foundry_proxy_requests_total{endpoint="/v1/models/{model}",model="gpt-5",outcome="ok",status_class="2xx"} 1`,
		`foundry_proxy_requests_total{endpoint="/v1/me/usage",model="unknown",outcome="ok",status_class="2xx"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected prometheus output to contain %q, got:\n%s", want, out)
		}
	}

	// 3. Unknown / forbidden model lookup must NOT echo untrusted model text into Prometheus labels.
	reqUnknown := httptest.NewRequest(http.MethodGet, "/v1/models/pii-user-secret-model", nil)
	reqUnknown.Header.Set("Authorization", "Bearer "+token)
	recUnknown := httptest.NewRecorder()
	mux.ServeHTTP(recUnknown, reqUnknown)
	if recUnknown.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unpermitted unknown model, got %d", recUnknown.Code)
	}

	prom.Reset()
	reg.WritePrometheus(&prom)
	if strings.Contains(prom.String(), "pii-user-secret-model") {
		t.Fatalf("untrusted model lookup text leaked into Prometheus labels:\n%s", prom.String())
	}
	if !strings.Contains(prom.String(), `foundry_proxy_requests_total{endpoint="/v1/models/{model}",model="unknown",outcome="forbidden",status_class="4xx"} 1`) {
		t.Fatalf("expected bounded unknown model label for forbidden lookup:\n%s", prom.String())
	}
}

type slowResponseWriter struct {
	*httptest.ResponseRecorder
	delay time.Duration
}

func (s *slowResponseWriter) Write(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.ResponseRecorder.Write(p)
}

func (s *slowResponseWriter) Flush() {
	s.ResponseRecorder.Flush()
}

func TestDownstreamBackpressureNotAttributedToUpstreamIdleTimeout(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_SLOW_CLIENT_KEY", "k")

	cfg := &config.Config{
		Server: config.ServerConfig{
			StreamIdleTimeoutSec: 1,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_SLOW_CLIENT_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {Deployment: "dep-gpt5"},
			},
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

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := &slowResponseWriter{ResponseRecorder: httptest.NewRecorder(), delay: 1150 * time.Millisecond}
	mux.ServeHTTP(rec, req)

	var entry map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if strings.Contains(line, `"event_type":"llm_request"`) {
			_ = json.Unmarshal([]byte(line), &entry)
		}
	}
	if entry == nil {
		t.Fatalf("missing llm_request audit entry: %s", logBuf.String())
	}
	if got := entry["outcome"]; got != "ok" {
		t.Fatalf("expected outcome=ok for slow downstream client, got %v", got)
	}
}

func TestFallbackTargetWithReusedIDDoesNotInheritBackoff(t *testing.T) {
	primaryFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer primaryFail.Close()

	fallbackOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"fb","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}`)
	}))
	defer fallbackOK.Close()

	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_FB_REUSED_ID_KEY", "k")

	cfg := &config.Config{
		Foundry: config.FoundryConfig{
			DefaultEndpoint: primaryFail.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_FB_REUSED_ID_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {
					Targets: []config.ModelTarget{
						{ID: "shared", Deployment: "d1", Endpoint: primaryFail.URL, Priority: 1},
					},
					FallbackModels: []string{"gpt-4o"},
				},
				"gpt-4o": {
					Targets: []config.ModelTarget{
						{ID: "shared", Deployment: "d-fb", Endpoint: fallbackOK.URL, Priority: 1},
					},
				},
			},
		},
		Router: config.RouterConfig{
			Strategy:          config.RoutingStrategyPriority,
			NumRetries:        1,
			RetryBackoffMS:    500,
			MaxRetryBackoffMS: 2000,
		},
		Audit: config.AuditConfig{EnablePayloadCapture: false},
		Users: []config.UserConfig{
			{
				UserID:                "alice",
				RPMLimit:              60,
				MaxConcurrentRequests: 4,
				AllowedModels:         []string{"gpt-5", "gpt-4o"},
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

	start := time.Now()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from fallback model, got %d", rec.Code)
	}
	if elapsed >= 400*time.Millisecond {
		t.Fatalf("expected immediate failover to distinct fallback model target with reused ID, elapsed=%s", elapsed)
	}
}
