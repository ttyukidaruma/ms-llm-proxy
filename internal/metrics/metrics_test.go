package metrics

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRegistryPrometheusOutputAndConcurrency(t *testing.T) {
	reg := NewRegistry(func() bool { return true }, func() int64 { return 2 })
	reg.SetAuditSpoolMetricsFuncs(
		func() int { return 5 },
		func() int { return 256 },
		func() (uint64, bool) { return 4294967296, true },
	)
	expTime := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	reg.SetTLSCertExpiryFunc(func() time.Time { return expTime })

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dec := reg.IncInflight()
			defer dec()
			reg.ObserveRequest("/v1/chat/completions", "gpt-5", "ok", 200, 150*time.Millisecond)
			reg.ObserveUpstreamTTFB("gpt-5", 80*time.Millisecond)
			reg.ObserveTokensAndCost("gpt-5", 1000, 200, 500, 6_000_000)
			reg.ObserveRetries("gpt-5", 1)
			reg.ObserveFallback("gpt-5", "gpt-4o")
			reg.ObserveGuardrail("aws_access_key", "block")
		}()
	}
	wg.Wait()

	var buf bytes.Buffer
	reg.WritePrometheus(&buf)
	out := buf.String()

	for _, want := range []string{
		"foundry_proxy_inflight_requests 0",
		"foundry_proxy_tls_cert_expiry_timestamp_seconds 1811808000",
		"foundry_proxy_audit_healthy 1",
		"foundry_proxy_audit_dropped_total 2",
		"foundry_proxy_audit_queue_length 5",
		"foundry_proxy_audit_queue_capacity 256",
		"foundry_proxy_audit_spool_free_bytes 4294967296",
		`foundry_proxy_requests_total{endpoint="/v1/chat/completions",model="gpt-5",outcome="ok",status_class="2xx"} 8`,
		`foundry_proxy_request_duration_seconds_count{endpoint="/v1/chat/completions"} 8`,
		`foundry_proxy_upstream_ttfb_seconds_count{model="gpt-5"} 8`,
		`foundry_proxy_tokens_total{model="gpt-5",type="prompt"} 8000`,
		`foundry_proxy_tokens_total{model="gpt-5",type="cached"} 1600`,
		`foundry_proxy_tokens_total{model="gpt-5",type="completion"} 4000`,
		`foundry_proxy_estimated_cost_usd_total{model="gpt-5"} 0.048000`,
		`foundry_proxy_upstream_retries_total{model="gpt-5"} 8`,
		`foundry_proxy_upstream_fallbacks_total{from_model="gpt-5",to_model="gpt-4o"} 8`,
		`foundry_proxy_guardrail_triggers_total{action="block",rule="aws_access_key"} 8`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected prometheus output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestMetricsHTTPHandlerAuthAndBruteForceASVS(t *testing.T) {
	reg := NewRegistry(func() bool { return true }, func() int64 { return 0 })
	h := reg.HTTPHandler("super-secret-metrics-token", 2)

	// Method not allowed.
	reqPost := httptest.NewRequest(http.MethodPost, "/metrics", nil)
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /metrics, got %d", recPost.Code)
	}

	// Missing token -> 401.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqNoAuth.RemoteAddr = "10.0.0.10:1234"
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recNoAuth.Code)
	}

	// Wrong token -> 401, exhausts authFailureRPM=2.
	reqBad := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqBad.RemoteAddr = "10.0.0.10:5678"
	reqBad.Header.Set("Authorization", "Bearer wrong-token")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong token, got %d", recBad.Code)
	}

	// 3rd request from same IP -> 429 brute-force throttle (ASVS V6.3.1).
	reqThrottled := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqThrottled.RemoteAddr = "10.0.0.10:9999"
	reqThrottled.Header.Set("Authorization", "Bearer super-secret-metrics-token")
	recThrottled := httptest.NewRecorder()
	h.ServeHTTP(recThrottled, reqThrottled)
	if recThrottled.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after brute-force failures, got %d", recThrottled.Code)
	}
	if recThrottled.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 /metrics response")
	}

	// Valid token from clean IP -> 200 + Cache-Control: no-store + Prometheus text.
	reqOK := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqOK.RemoteAddr = "10.0.0.20:4444"
	reqOK.Header.Set("Authorization", "Bearer super-secret-metrics-token")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid metrics token, got %d", recOK.Code)
	}
	if recOK.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", recOK.Header().Get("Cache-Control"))
	}
	if !strings.Contains(recOK.Body.String(), "foundry_proxy_audit_healthy 1") {
		t.Fatalf("unexpected metrics body: %s", recOK.Body.String())
	}
}

func TestRegistryCardinalityOverflowAggregation(t *testing.T) {
	reg := NewRegistry(func() bool { return true }, func() int64 { return 0 })
	for i := 0; i < maxLabelCardinality+5; i++ {
		mdl := "model-" + string(rune('a'+(i%26))) + "-" + string(rune('0'+(i/26)%10)) + "-" + string(rune('0'+(i/260)%10))
		reg.ObserveRequest("/v1/chat/completions", mdl, "ok", 200, 10*time.Millisecond)
		reg.ObserveUpstreamTTFB(mdl, 10*time.Millisecond)
	}

	var buf bytes.Buffer
	reg.WritePrometheus(&buf)
	out := buf.String()
	if !strings.Contains(out, `foundry_proxy_requests_total{endpoint="other",model="other",outcome="overflow",status_class="2xx"} 5`) {
		t.Fatalf("expected overflow aggregation counter = 5, got:\n%s", out)
	}
	if !strings.Contains(out, `foundry_proxy_upstream_ttfb_seconds_count{model="other"} 5`) {
		t.Fatalf("expected upstream TTFB overflow histogram count = 5, got:\n%s", out)
	}
}
