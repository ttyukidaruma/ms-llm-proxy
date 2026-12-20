package foundry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ms-llm-proxy/internal/config"
)

func TestStaticAPIKeyProvider(t *testing.T) {
	t.Setenv("TEST_FOUNDRY_KEY", "super-secret-foundry-key")
	p, err := NewStaticAPIKeyProvider("TEST_FOUNDRY_KEY")
	if err != nil {
		t.Fatalf("NewStaticAPIKeyProvider: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://example.openai.azure.com/openai/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer user-pat")
	if err := p.ApplyAuth(context.Background(), req, ""); err != nil {
		t.Fatalf("ApplyAuth: %v", err)
	}
	if req.Header.Get("Authorization") != "" {
		t.Fatal("expected Authorization header to be stripped")
	}
	if got := req.Header.Get("api-key"); got != "super-secret-foundry-key" {
		t.Fatalf("expected api-key header, got %q", got)
	}
}

func TestStaticAPIKeyProviderPerTargetAndReload(t *testing.T) {
	t.Setenv("TEST_DEFAULT_KEY", "default-key-v1")
	t.Setenv("TEST_EASTUS2_KEY", "eastus2-key-v1")

	p, err := NewStaticAPIKeyProvider("TEST_DEFAULT_KEY")
	if err != nil {
		t.Fatalf("NewStaticAPIKeyProvider: %v", err)
	}
	if err := p.Reload([]string{"TEST_DEFAULT_KEY", "TEST_EASTUS2_KEY"}); err != nil {
		t.Fatalf("initial Reload: %v", err)
	}

	req1, _ := http.NewRequest(http.MethodPost, "https://primary.openai.azure.com/openai/v1/chat/completions", nil)
	if err := p.ApplyAuthForTarget(context.Background(), req1, "", ""); err != nil {
		t.Fatalf("ApplyAuthForTarget default: %v", err)
	}
	if got := req1.Header.Get("api-key"); got != "default-key-v1" {
		t.Fatalf("expected default-key-v1, got %q", got)
	}

	req2, _ := http.NewRequest(http.MethodPost, "https://eastus2.openai.azure.com/openai/v1/chat/completions", nil)
	if err := p.ApplyAuthForTarget(context.Background(), req2, "", "TEST_EASTUS2_KEY"); err != nil {
		t.Fatalf("ApplyAuthForTarget eastus2: %v", err)
	}
	if got := req2.Header.Get("api-key"); got != "eastus2-key-v1" {
		t.Fatalf("expected eastus2-key-v1, got %q", got)
	}

	// Rotate both keys and reload.
	t.Setenv("TEST_DEFAULT_KEY", "default-key-v2")
	t.Setenv("TEST_EASTUS2_KEY", "eastus2-key-v2")
	if err := p.Reload([]string{"TEST_DEFAULT_KEY", "TEST_EASTUS2_KEY"}); err != nil {
		t.Fatalf("Reload v2: %v", err)
	}

	req3, _ := http.NewRequest(http.MethodPost, "https://eastus2.openai.azure.com/openai/v1/chat/completions", nil)
	if err := p.ApplyAuthForTarget(context.Background(), req3, "", "TEST_EASTUS2_KEY"); err != nil {
		t.Fatalf("ApplyAuthForTarget v2: %v", err)
	}
	if got := req3.Header.Get("api-key"); got != "eastus2-key-v2" {
		t.Fatalf("expected eastus2-key-v2 after reload, got %q", got)
	}

	// Failed reload (missing secret) must preserve existing keys.
	if err := p.Reload([]string{"TEST_DEFAULT_KEY", "TEST_MISSING_SECRET_XYZ"}); err == nil {
		t.Fatal("expected Reload error for missing secret")
	}
	req4, _ := http.NewRequest(http.MethodPost, "https://eastus2.openai.azure.com/openai/v1/chat/completions", nil)
	if err := p.ApplyAuthForTarget(context.Background(), req4, "", "TEST_EASTUS2_KEY"); err != nil {
		t.Fatalf("ApplyAuthForTarget after failed reload: %v", err)
	}
	if got := req4.Header.Get("api-key"); got != "eastus2-key-v2" {
		t.Fatalf("expected previous key eastus2-key-v2 preserved, got %q", got)
	}
}

func TestManagedIdentityProviderIMDS(t *testing.T) {
	var calls atomic.Int32
	var currentTimeMu sync.Mutex
	curTime := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	imdsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Header.Get("Metadata") != "true" {
			http.Error(w, "missing Metadata header", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("api-version") != "2018-02-01" {
			http.Error(w, "wrong api-version", http.StatusBadRequest)
			return
		}
		res := r.URL.Query().Get("resource")
		if res != "https://cognitiveservices.azure.com/" && res != "https://ai.azure.com/" {
			http.Error(w, "wrong resource: "+res, http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("client_id") != "uami-client-123" {
			http.Error(w, "wrong client_id", http.StatusBadRequest)
			return
		}
		// Simulate transient 503 on first attempt to verify retry logic.
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}

		currentTimeMu.Lock()
		exp := curTime.Add(30 * time.Minute).Unix()
		currentTimeMu.Unlock()

		time.Sleep(20 * time.Millisecond) // widen window for single-flight test
		tokPrefix := "mi-cog-"
		if res == "https://ai.azure.com/" {
			tokPrefix = "mi-ai-"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": tokPrefix + strconv.Itoa(int(n)),
			"expires_on":   strconv.FormatInt(exp, 10),
		})
	}))
	defer imdsSrv.Close()

	// Even if HTTP_PROXY is set in environment, IMDS transport must keep Proxy == nil.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")

	p, err := NewManagedIdentityProvider(config.FoundryAuthConfig{
		Mode:                    config.FoundryAuthModeManagedIdentity,
		ManagedIdentityClientID: "uami-client-123",
		ManagedIdentityResource: "https://cognitiveservices.azure.com/",
		IMDSEndpoint:            imdsSrv.URL,
	})
	if err != nil {
		t.Fatalf("NewManagedIdentityProvider: %v", err)
	}
	if p.Transport().Proxy != nil {
		t.Fatal("CRITICAL: IMDS transport Proxy must be nil")
	}
	p.nowFn = func() time.Time {
		currentTimeMu.Lock()
		defer currentTimeMu.Unlock()
		return curTime
	}

	// Fire 10 concurrent Token() calls; single-flight + 1 retry should result in exactly 2 IMDS HTTP calls.
	var wg sync.WaitGroup
	tokens := make([]string, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok, err := p.Token(context.Background())
			if err != nil {
				t.Errorf("Token #%d failed: %v", idx, err)
				return
			}
			tokens[idx] = tok
		}(i)
	}
	wg.Wait()

	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 IMDS calls (1 retry + single-flight), got %d", got)
	}
	for i, tok := range tokens {
		if tok != "mi-cog-2" {
			t.Fatalf("token[%d] = %q, want mi-cog-2", i, tok)
		}
	}

	// ApplyAuth must use cached token without calling IMDS again.
	req, _ := http.NewRequest(http.MethodPost, "https://example.openai.azure.com/openai/v1/chat/completions", nil)
	req.Header.Set("api-key", "should-be-removed")
	if err := p.ApplyAuth(context.Background(), req, ""); err != nil {
		t.Fatalf("ApplyAuth: %v", err)
	}
	if req.Header.Get("api-key") != "" || req.Header.Get("Authorization") != "Bearer mi-cog-2" {
		t.Fatalf("unexpected headers: api-key=%q auth=%q", req.Header.Get("api-key"), req.Header.Get("Authorization"))
	}
	if calls.Load() != 2 {
		t.Fatalf("expected cached token reuse, got %d calls", calls.Load())
	}

	// Per-model resource override for Foundry project endpoints (https://ai.azure.com/) caches separately.
	reqProj, _ := http.NewRequest(http.MethodPost, "https://example.services.ai.azure.com/api/projects/p1/openai/v1/responses", nil)
	if err := p.ApplyAuth(context.Background(), reqProj, "https://ai.azure.com/"); err != nil {
		t.Fatalf("ApplyAuth with ai.azure.com override: %v", err)
	}
	if got := reqProj.Header.Get("Authorization"); got != "Bearer mi-ai-3" {
		t.Fatalf("expected Bearer mi-ai-3, got %q", got)
	}
	// Second call for https://ai.azure.com/ uses cached token without another IMDS call.
	if err := p.ApplyAuth(context.Background(), reqProj, "https://ai.azure.com/"); err != nil {
		t.Fatalf("ApplyAuth cached ai.azure.com: %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 total IMDS calls, got %d", calls.Load())
	}

	// Advance clock within proactive refresh margin (26 minutes -> 4 min left < 5 min margin).
	currentTimeMu.Lock()
	curTime = curTime.Add(26 * time.Minute)
	currentTimeMu.Unlock()

	tok4, err := p.Token(context.Background())
	if err != nil {
		t.Fatalf("proactive refresh failed: %v", err)
	}
	if tok4 != "mi-cog-4" || calls.Load() != 4 {
		t.Fatalf("expected refreshed token mi-cog-4 (calls=4), got %q (calls=%d)", tok4, calls.Load())
	}
}
