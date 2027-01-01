package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/ratelimit"
)

func TestStreamUsageParserChunkBoundariesAndAutoDetect(t *testing.T) {
	sse := strings.Join([]string{
		`data: {"id":"chatcmpl-1","choices":[{"delta":{"content":"hello"}}]}`,
		``,
		`data: {"id":"chatcmpl-1","choices":[],"usage":{"prompt_tokens":1200,"completion_tokens":300,"prompt_tokens_details":{"cached_tokens":400}}}`,
		``,
		`data: [DONE]`,
		``,
	}, "\n")

	for _, ct := range []string{"text/event-stream", "text/event-stream; charset=utf-8", ""} {
		for _, chunkSize := range []int{1, 3, 7, 32, len(sse)} {
			p := NewStreamUsageParser(ct)
			raw := []byte(sse)
			for i := 0; i < len(raw); i += chunkSize {
				end := i + chunkSize
				if end > len(raw) {
					end = len(raw)
				}
				p.Feed(raw[i:end])
			}
			p.Finish()

			u, ok := p.Usage()
			if !ok {
				t.Fatalf("ct=%q chunkSize=%d: expected usage found", ct, chunkSize)
			}
			if !p.IsSSE() {
				t.Fatalf("ct=%q chunkSize=%d: expected IsSSE()==true", ct, chunkSize)
			}
			if u.PromptTokens != 1200 || u.CachedTokens != 400 || u.CompletionTokens != 300 {
				t.Fatalf("ct=%q chunkSize=%d: unexpected usage %+v", ct, chunkSize, u)
			}
		}
	}
}

func TestStreamUsageParserSkipsOversizedLineAndExtractsFinalUsage(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(`data: {"blob":"`)
	buf.Write(bytes.Repeat([]byte("A"), maxSSELineBytes+128))
	buf.WriteString("\"}\n\n")
	buf.WriteString("event: response.completed\n")
	buf.WriteString(`data: {"type":"response.completed","response":{"usage":{"input_tokens":2500,"output_tokens":600,"input_tokens_details":{"cached_tokens":500}}}}` + "\n\n")

	// Via ExtractUsageDetails
	u := ExtractUsageDetails("text/event-stream", buf.Bytes())
	if u.PromptTokens != 2500 || u.CachedTokens != 500 || u.CompletionTokens != 600 {
		t.Fatalf("ExtractUsageDetails failed after oversized SSE line: got %+v", u)
	}

	// Via incremental StreamUsageParser
	p := NewStreamUsageParser("text/event-stream")
	raw := buf.Bytes()
	const step = 32 * 1024
	for i := 0; i < len(raw); i += step {
		end := i + step
		if end > len(raw) {
			end = len(raw)
		}
		p.Feed(raw[i:end])
	}
	p.Finish()
	su, ok := p.Usage()
	if !ok || su != u {
		t.Fatalf("StreamUsageParser mismatch: ok=%v got=%+v want=%+v", ok, su, u)
	}
}

func TestCaptureReadCloserSkipsBufferingWhenPayloadCaptureDisabledForSSE(t *testing.T) {
	sse := "data: {\"choices\":[{\"delta\":{\"content\":\"" + strings.Repeat("x", 4096) + "\"}}]}\n\n" +
		"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50}}\n\n" +
		"data: [DONE]\n"

	var (
		gotData     []byte
		gotTotal    int64
		gotTrunc    bool
		gotUsage    Usage
		gotHasUsage bool
	)
	rc := newCaptureReadCloser(
		io.NopCloser(strings.NewReader(sse)),
		1024,
		false, // payload capture disabled
		"text/event-stream",
		0,
		nil,
		nil,
		nil,
		func(captured []byte, total int64, truncated bool, su Usage, hasSU bool) {
			gotData = captured
			gotTotal = total
			gotTrunc = truncated
			gotUsage = su
			gotHasUsage = hasSU
		},
	)
	all, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if string(all) != sse {
		t.Fatalf("stream passthrough corrupted")
	}
	if len(gotData) != 0 {
		t.Fatalf("expected 0 buffered bytes when payload capture disabled for SSE, got %d", len(gotData))
	}
	if gotTotal != int64(len(sse)) {
		t.Fatalf("expected total=%d, got %d", len(sse), gotTotal)
	}
	if gotTrunc {
		t.Fatalf("expected truncated=false when payload capture disabled")
	}
	if !gotHasUsage || gotUsage.PromptTokens != 100 || gotUsage.CompletionTokens != 50 {
		t.Fatalf("expected streaming usage (100, 50), got has=%v %+v", gotHasUsage, gotUsage)
	}
}

func TestTruncatedSSEStreamStillAccountsTPMAndBudget(t *testing.T) {
	// Upstream emits an SSE stream larger than max_response_capture_bytes (512 bytes),
	// with the final usage chunk placed well past the truncation boundary.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		chunk := "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"" + strings.Repeat("Z", 300) + "\"}}]}\n\n"
		for i := 0; i < 6; i++ {
			_, _ = io.WriteString(w, chunk)
			flusher.Flush()
		}
		_, _ = io.WriteString(w, `data: {"id":"1","choices":[],"usage":{"prompt_tokens":100000,"completion_tokens":50000,"prompt_tokens_details":{"cached_tokens":20000}}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	token, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cachedRate := 1.0
	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr:              "127.0.0.1:0",
			MaxRequestBytes:         1 << 20,
			MaxResponseCaptureBytes: 512, // Intentionally tiny to force Layer 2 truncation
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_TRUNC_FOUNDRY_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5": {
					Deployment:            "dep-gpt5",
					InputCostPer1MTokens:  2.0,
					CachedInputCostPer1M:  &cachedRate,
					OutputCostPer1MTokens: 10.0,
				},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      t.TempDir(),
			FailureMode:          config.FailureModeStrictFailClosed,
		},
		Users: []config.UserConfig{
			{
				UserID:                "alice",
				RPMLimit:              60,
				TPMLimit:              100000, // Will be exhausted by 150,000 tokens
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
	t.Setenv("TEST_TRUNC_FOUNDRY_KEY", "secret-key")
	foundryAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	tracker, err := budget.Open("")
	if err != nil {
		t.Fatal(err)
	}
	limiter := ratelimit.New()
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), limiter, al, foundryAuth, WithBudgetTracker(tracker))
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

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify budget spend was accounted despite truncation:
	// uncached = 80,000 * $2/1M = $0.16; cached = 20,000 * $1/1M = $0.02; completion = 50,000 * $10/1M = $0.50 => $0.68
	snap := tracker.GetSnapshot("alice", time.Now().UTC(), time.UTC, 0, 0)
	if snap.PromptTokens != 100000 || snap.CachedTokens != 20000 || snap.CompletionTokens != 50000 {
		t.Fatalf("expected full tokens accounted on truncated stream, got %+v", snap)
	}
	if math.Abs(snap.MonthlySpentUSD-0.68) > 1e-6 {
		t.Fatalf("expected $0.68 spend, got $%.6f", snap.MonthlySpentUSD)
	}

	// Verify Layer 1 audit recorded both response_truncated=true and exact token counts.
	var auditEntry map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if strings.Contains(line, `"event_type":"llm_request"`) {
			if err := json.Unmarshal([]byte(line), &auditEntry); err != nil {
				t.Fatalf("unmarshal audit log: %v", err)
			}
		}
	}
	if auditEntry == nil {
		t.Fatalf("expected llm_request audit entry, got:\n%s", logBuf.String())
	}
	if trunc, _ := auditEntry["response_truncated"].(bool); !trunc {
		t.Fatalf("expected response_truncated=true, got %+v", auditEntry["response_truncated"])
	}
	if pt, _ := auditEntry["prompt_tokens"].(float64); pt != 100000 {
		t.Fatalf("expected prompt_tokens=100000, got %v", auditEntry["prompt_tokens"])
	}

	// Verify TPM bucket was deducted (next request immediately hits 429 TPM).
	req2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","stream":false,"messages":[{"role":"user","content":"hi"}]}`))
	req2.Header.Set("Authorization", "Bearer "+token)
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 TPM after truncated stream deduction, got %d", rec2.Code)
	}
}

func TestStreamUsageParserLeadingWhitespaceDoesNotExhaustProbe(t *testing.T) {
	usageLine := `data: {"id":"chatcmpl-ws","choices":[],"usage":{"prompt_tokens":321,"completion_tokens":45}}` + "\n\n" + "data: [DONE]\n"

	tests := []struct {
		name   string
		chunks []string
		wantOK bool
		wantSS bool
	}{
		{
			name:   "60 spaces plus split data prefix across 64-byte boundary",
			chunks: []string{strings.Repeat(" ", 60) + "data", ": " + `{"id":"chatcmpl-ws","choices":[],"usage":{"prompt_tokens":321,"completion_tokens":45}}` + "\n\ndata: [DONE]\n"},
			wantOK: true,
			wantSS: true,
		},
		{
			name:   "64 leading spaces before data event",
			chunks: []string{strings.Repeat(" ", 64), usageLine},
			wantOK: true,
			wantSS: true,
		},
		{
			name:   "128 mixed whitespace bytes before event prefix split across chunks",
			chunks: []string{strings.Repeat(" \t\r\n", 32), "ev", "ent", ": message\n", usageLine},
			wantOK: true,
			wantSS: true,
		},
		{
			name:   "leading whitespace before SSE comment line",
			chunks: []string{strings.Repeat(" ", 80), ": keep-alive\n\n", usageLine},
			wantOK: true,
			wantSS: true,
		},
		{
			name:   "leading whitespace before non-SSE JSON",
			chunks: []string{strings.Repeat(" ", 80), `{"usage":{"prompt_tokens":10,"completion_tokens":5}}`},
			wantOK: false,
			wantSS: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := NewStreamUsageParser("")
			for _, ch := range tc.chunks {
				p.Feed([]byte(ch))
			}
			p.Finish()

			if p.IsSSE() != tc.wantSS {
				t.Fatalf("IsSSE()=%v, want %v", p.IsSSE(), tc.wantSS)
			}
			u, ok := p.Usage()
			if ok != tc.wantOK {
				t.Fatalf("Usage() ok=%v, want %v (usage=%+v)", ok, tc.wantOK, u)
			}
			if tc.wantOK && (u.PromptTokens != 321 || u.CompletionTokens != 45) {
				t.Fatalf("unexpected usage %+v", u)
			}
		})
	}
}

func TestExtractUsageDetailsSSELeadingComment(t *testing.T) {
	body := []byte(": keep-alive\n\n" +
		`data: {"id":"1","choices":[],"usage":{"prompt_tokens":77,"completion_tokens":13}}` + "\n\n" +
		"data: [DONE]\n")

	u := ExtractUsageDetails("", body)
	if u.PromptTokens != 77 || u.CompletionTokens != 13 {
		t.Fatalf("ExtractUsageDetails failed on comment-prefixed SSE without Content-Type: got %+v", u)
	}
}

type chunkedReader struct {
	chunks [][]byte
	idx    int
}

func (r *chunkedReader) Read(p []byte) (int, error) {
	if r.idx >= len(r.chunks) {
		return 0, io.EOF
	}
	n := copy(p, r.chunks[r.idx])
	r.chunks[r.idx] = r.chunks[r.idx][n:]
	if len(r.chunks[r.idx]) == 0 {
		r.idx++
	}
	return n, nil
}

func (r *chunkedReader) Close() error { return nil }

func TestCaptureReadCloserResetsTruncatedWhenSSEDetectedLater(t *testing.T) {
	src := &chunkedReader{
		chunks: [][]byte{
			[]byte("   "), // exceeds maxCapture=2 while mode is still unknown
			[]byte("da"),
			[]byte("ta: " + `{"choices":[],"usage":{"prompt_tokens":42,"completion_tokens":8}}` + "\n\ndata: [DONE]\n"),
		},
	}

	var (
		gotData     []byte
		gotTrunc    bool
		gotUsage    Usage
		gotHasUsage bool
	)
	rc := newCaptureReadCloser(
		src,
		2,     // intentionally tiny so initial unknown chunk marks truncated=true
		false, // payload capture disabled
		"",    // no Content-Type hint
		0,
		nil,
		nil,
		nil,
		func(captured []byte, _ int64, truncated bool, su Usage, hasSU bool) {
			gotData = captured
			gotTrunc = truncated
			gotUsage = su
			gotHasUsage = hasSU
		},
	)
	if _, err := io.ReadAll(rc); err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(gotData) != 0 {
		t.Fatalf("expected 0 captured bytes, got %d", len(gotData))
	}
	if gotTrunc {
		t.Fatalf("expected truncated=false after SSE detection with payload capture disabled")
	}
	if !gotHasUsage || gotUsage.PromptTokens != 42 || gotUsage.CompletionTokens != 8 {
		t.Fatalf("unexpected usage: has=%v %+v", gotHasUsage, gotUsage)
	}
}
