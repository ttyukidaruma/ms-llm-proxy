package oidcui

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
	"ms-llm-proxy/internal/ratelimit"
)

func newTestHardeningHandler(t *testing.T, maxPATs int, authRPM int) (*Handler, *patstore.Store, *bytes.Buffer) {
	t.Helper()
	store, err := patstore.Open(filepath.Join(t.TempDir(), "pats.json"))
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	al, err := audit.New(config.AuditConfig{EnablePayloadCapture: false}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Shutdown(context.Background()) })

	loginAEAD, err := deriveAESGCM("0123456789abcdef0123456789abcdef", "test-login")
	if err != nil {
		t.Fatal(err)
	}
	sessAEAD, err := deriveAESGCM("0123456789abcdef0123456789abcdef", "test-sess")
	if err != nil {
		t.Fatal(err)
	}

	mp := maxPATs
	cfg := &config.Config{
		Server: config.ServerConfig{
			AuthFailureRPM: authRPM,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: "https://example.openai.azure.com",
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth:            config.FoundryAuthConfig{Mode: config.FoundryAuthModeAPIKey, APIKeyEnv: "K"},
			ModelMappings:   map[string]config.ModelMapping{"gpt-5": {Deployment: "d1"}},
		},
		Audit: config.AuditConfig{EnablePayloadCapture: false},
		OIDC: config.OIDCConfig{
			PATMaxTTLDays:                90,
			MaxPATsPerUser:               &mp,
			DefaultRPMLimit:              60,
			DefaultMaxConcurrentRequests: 4,
			DefaultAllowedModels:         []string{"gpt-5"},
			SessionIdleTimeoutMin:        60,
			SessionMaxLifetimeMin:        1440,
		},
	}
	cfg.ApplyDefaults()

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := &Handler{
		cfgHolder:         config.NewHolder(cfg),
		store:             store,
		auditLogger:       al,
		loginAEAD:         loginAEAD,
		sessionAEAD:       sessAEAD,
		secureCookies:     false,
		loginCookieName:   loginCookieBaseName,
		sessionCookieName: sessionCookieBaseName,
		expectedOrigin:    "http://localhost",
		authIPLimiter:     ratelimit.NewIPRateLimiter(),
		nowFn:             func() time.Time { return now },
		sessions:          make(map[string]*serverSession),
		pendingStates:     make(map[string]time.Time),
	}
	return h, store, &logBuf
}

func makeTestSessionCookie(t *testing.T, h *Handler, userID, csrf string) *http.Cookie {
	t.Helper()
	now := h.nowFn().UTC()
	sid := "sess-" + userID
	h.putSession(&serverSession{
		SessionID:         sid,
		UserID:            userID,
		DisplayName:       userID + "@example.com",
		CSRFToken:         csrf,
		CreatedAt:         now,
		LastActivityAt:    now,
		AbsoluteExpiresAt: now.Add(time.Hour),
	}, now)
	val, err := sealJSON(h.sessionAEAD, sessionCookiePayload{SessionID: sid, UserID: userID})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: h.sessionCookieName, Value: val}
}

func TestOIDCFormBodySizeLimit(t *testing.T) {
	h, _, logBuf := newTestHardeningHandler(t, 20, 60)
	cookie := makeTestSessionCookie(t, h, "alice", "csrf-123")

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	oversized := url.Values{
		"csrf_token": {"csrf-123"},
		"ttl_days":   {"30"},
		"label":      {strings.Repeat("a", maxFormBodyBytes+1024)},
	}.Encode()
	req := httptest.NewRequest(http.MethodPost, "/ui/pats", strings.NewReader(oversized))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized form body, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logBuf.String(), `"result":"form_too_large"`) {
		t.Fatalf("expected form_too_large audit log, got:\n%s", logBuf.String())
	}
}

func TestOIDCMemoryBoundedEvictionForUnexpiredEntries(t *testing.T) {
	h, _, _ := newTestHardeningHandler(t, 20, 60)
	now := h.nowFn().UTC()

	// Fill sessions beyond maxTrackedSessions with unexpired entries.
	for i := 0; i < maxTrackedSessions+5; i++ {
		h.putSession(&serverSession{
			SessionID:         fmt.Sprintf("s-%d", i),
			UserID:            "u",
			CSRFToken:         "c",
			CreatedAt:         now,
			LastActivityAt:    now.Add(time.Duration(i) * time.Millisecond),
			AbsoluteExpiresAt: now.Add(time.Hour),
		}, now)
	}
	h.mu.Lock()
	sessCount := len(h.sessions)
	_, hasOldest := h.sessions["s-0"]
	h.mu.Unlock()
	if sessCount != maxTrackedSessions {
		t.Fatalf("expected sessions capped at %d, got %d", maxTrackedSessions, sessCount)
	}
	if hasOldest {
		t.Fatal("expected oldest session s-0 to be evicted")
	}

	// Fill pendingStates beyond maxPendingStates with unexpired entries.
	for i := 0; i < maxPendingStates+5; i++ {
		h.recordPendingState(fmt.Sprintf("st-%d", i), now.Add(time.Minute+time.Duration(i)*time.Millisecond))
	}
	h.mu.Lock()
	stateCount := len(h.pendingStates)
	_, hasOldestState := h.pendingStates["st-0"]
	h.mu.Unlock()
	if stateCount != maxPendingStates {
		t.Fatalf("expected pendingStates capped at %d, got %d", maxPendingStates, stateCount)
	}
	if hasOldestState {
		t.Fatal("expected earliest-expiring pending state st-0 to be evicted")
	}
}

func TestOIDCAuthRateLimitSetsRetryAfter(t *testing.T) {
	h, _, _ := newTestHardeningHandler(t, 20, 1) // 1 RPM
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1st request consumes the single token
	r1 := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	r1.RemoteAddr = "10.1.2.3:1111"
	w1 := httptest.NewRecorder()
	mux.ServeHTTP(w1, r1)
	if w1.Code != http.StatusFound {
		t.Fatalf("expected 302 on first login, got %d", w1.Code)
	}

	// 2nd request hits 429 with Retry-After
	r2 := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	r2.RemoteAddr = "10.1.2.3:2222"
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, r2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second login, got %d", w2.Code)
	}
	if w2.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on /auth/login 429")
	}

	// Callback also hits 429 with Retry-After
	r3 := httptest.NewRequest(http.MethodGet, "/auth/callback?code=x&state=y", nil)
	r3.RemoteAddr = "10.1.2.3:3333"
	w3 := httptest.NewRecorder()
	mux.ServeHTTP(w3, r3)
	if w3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on callback, got %d", w3.Code)
	}
	if w3.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on /auth/callback 429")
	}
}

func TestOIDCMaxPATsPerUserAndBulkRevokeAll(t *testing.T) {
	h, store, logBuf := newTestHardeningHandler(t, 2, 60)
	aliceCookie := makeTestSessionCookie(t, h, "alice", "csrf-alice")
	bobCookie := makeTestSessionCookie(t, h, "bob", "csrf-bob")

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	issuePAT := func(cookie *http.Cookie, csrf, label string) *httptest.ResponseRecorder {
		form := url.Values{
			"csrf_token": {csrf},
			"ttl_days":   {"30"},
			"label":      {label},
		}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/ui/pats", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Alice issues 2 PATs (reaches max_pats_per_user=2)
	if rec := issuePAT(aliceCookie, "csrf-alice", "pat-1"); rec.Code != http.StatusOK {
		t.Fatalf("pat-1 expected 200, got %d", rec.Code)
	}
	if rec := issuePAT(aliceCookie, "csrf-alice", "pat-2"); rec.Code != http.StatusOK {
		t.Fatalf("pat-2 expected 200, got %d", rec.Code)
	}
	// Bob issues 1 PAT
	if rec := issuePAT(bobCookie, "csrf-bob", "bob-1"); rec.Code != http.StatusOK {
		t.Fatalf("bob-1 expected 200, got %d", rec.Code)
	}

	// Alice's 3rd PAT is rejected
	rec3 := issuePAT(aliceCookie, "csrf-alice", "pat-3")
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when exceeding max_pats_per_user=2, got %d", rec3.Code)
	}
	if !strings.Contains(logBuf.String(), `"action":"pat_issue_denied"`) {
		t.Fatalf("expected pat_issue_denied audit log, got:\n%s", logBuf.String())
	}

	// Dashboard shows Revoke All button for Alice
	reqUI := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	reqUI.AddCookie(aliceCookie)
	recUI := httptest.NewRecorder()
	mux.ServeHTTP(recUI, reqUI)
	if !strings.Contains(recUI.Body.String(), "/ui/pats/revoke-all") {
		t.Fatal("expected dashboard to display Revoke All Active Tokens form")
	}

	// Alice bulk-revokes all her active PATs
	revokeForm := url.Values{"csrf_token": {"csrf-alice"}}.Encode()
	reqRevAll := httptest.NewRequest(http.MethodPost, "/ui/pats/revoke-all", strings.NewReader(revokeForm))
	reqRevAll.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRevAll.AddCookie(aliceCookie)
	recRevAll := httptest.NewRecorder()
	mux.ServeHTTP(recRevAll, reqRevAll)
	if recRevAll.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on revoke-all, got %d", recRevAll.Code)
	}
	if !strings.Contains(logBuf.String(), `"action":"pat_revoked_all"`) || !strings.Contains(logBuf.String(), `count=2 key_ids=`) {
		t.Fatalf("expected pat_revoked_all count=2 with key_ids audit log, got:\n%s", logBuf.String())
	}
	if got := store.CountActiveByUser("alice", h.nowFn().UTC()); got != 0 {
		t.Fatalf("expected 0 active PATs for alice, got %d", got)
	}
	if got := store.CountActiveByUser("bob", h.nowFn().UTC()); got != 1 {
		t.Fatalf("expected bob's PAT unaffected, got %d", got)
	}

	// Alice can now issue a new PAT again
	if rec := issuePAT(aliceCookie, "csrf-alice", "pat-after-revoke"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after revoke-all, got %d", rec.Code)
	}
}

func TestOIDCFormBodySizeLimitMultipartBypassBlocked(t *testing.T) {
	h, _, logBuf := newTestHardeningHandler(t, 20, 60)
	cookie := makeTestSessionCookie(t, h, "alice", "csrf-123")

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	body := strings.Repeat("x", maxFormBodyBytes+1024)
	req := httptest.NewRequest(http.MethodPost, "/auth/logout?csrf_token=csrf-123", strings.NewReader(body))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=abc")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized multipart body, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logBuf.String(), `"result":"form_too_large"`) {
		t.Fatalf("expected form_too_large audit log, got:\n%s", logBuf.String())
	}
}

func TestOIDCMaxPATsPerUserAtomicUnderConcurrency(t *testing.T) {
	h, store, _ := newTestHardeningHandler(t, 2, 60)
	cookie := makeTestSessionCookie(t, h, "alice", "csrf-alice")

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	var wg sync.WaitGroup
	var succeeded atomic.Int32
	var rejected atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			form := url.Values{
				"csrf_token": {"csrf-alice"},
				"ttl_days":   {"30"},
				"label":      {fmt.Sprintf("concurrent-%d", idx)},
			}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/ui/pats", strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusOK:
				succeeded.Add(1)
			case http.StatusBadRequest:
				rejected.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if got := succeeded.Load(); got != 2 {
		t.Fatalf("expected exactly 2 concurrent PAT creations to succeed, got %d", got)
	}
	if got := rejected.Load(); got != 6 {
		t.Fatalf("expected 6 concurrent PAT creations to be rejected, got %d", got)
	}
	if got := store.CountActiveByUser("alice", h.nowFn().UTC()); got != 2 {
		t.Fatalf("expected store active count = 2, got %d", got)
	}
}
