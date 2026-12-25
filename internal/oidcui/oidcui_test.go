package oidcui

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
)

func signRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": kid,
	})
	payloadJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	h := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCLoginIssueAndRevokePAT(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const kid = "test-key-1"
	const clientID = "test-client-id"
	const clientSecret = "test-client-secret"

	var idpMu sync.Mutex
	var savedNonce string
	var savedChallenge string
	var idpURL string

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                idpURL,
				"authorization_endpoint":                idpURL + "/authorize",
				"token_endpoint":                        idpURL + "/token",
				"jwks_uri":                              idpURL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"kty": "RSA",
						"kid": kid,
						"use": "sig",
						"alg": "RS256",
						"n":   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
						"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
					},
				},
			})
		case "/authorize":
			q := r.URL.Query()
			idpMu.Lock()
			savedNonce = q.Get("nonce")
			savedChallenge = q.Get("code_challenge")
			idpMu.Unlock()
			redir, _ := url.Parse(q.Get("redirect_uri"))
			rq := redir.Query()
			rq.Set("code", "auth-code-123")
			rq.Set("state", q.Get("state"))
			redir.RawQuery = rq.Encode()
			http.Redirect(w, r, redir.String(), http.StatusFound)
		case "/token":
			_ = r.ParseForm()
			// Verify PKCE S256 challenge matches verifier.
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			idpMu.Lock()
			wantChallenge := savedChallenge
			nonce := savedNonce
			idpMu.Unlock()
			if gotChallenge != wantChallenge {
				http.Error(w, "PKCE mismatch", http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			idTok := signRS256JWT(t, rsaKey, kid, map[string]any{
				"iss":                idpURL,
				"sub":                "sub-alice",
				"aud":                clientID,
				"exp":                now.Add(time.Hour).Unix(),
				"iat":                now.Unix(),
				"nonce":              nonce,
				"preferred_username": "alice@example.co.jp",
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "idp-access-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
				"id_token":     idTok,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	t.Setenv("TEST_OIDC_SECRET", clientSecret)
	t.Setenv("TEST_SESSION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef")

	patPath := filepath.Join(t.TempDir(), "pats.json")
	store, err := patstore.Open(patPath)
	if err != nil {
		t.Fatalf("patstore.Open: %v", err)
	}

	var logBuf bytes.Buffer
	auditLogger, err := audit.New(config.AuditConfig{
		EnablePayloadCapture: false,
		FailureMode:          config.FailureModeGracefulFailClosed,
	}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	defer auditLogger.Shutdown(context.Background())

	var appSrvURL string
	mux := http.NewServeMux()
	appSrv := httptest.NewServer(mux)
	defer appSrv.Close()
	appSrvURL = appSrv.URL

	monthlyLimit := 50.0
	dailyLimit := 5.0
	cfg := &config.Config{
		OIDC: config.OIDCConfig{
			Enabled:                      true,
			IssuerURL:                    idpURL,
			ClientID:                     clientID,
			ClientSecretEnv:              "TEST_OIDC_SECRET",
			RedirectURL:                  appSrvURL + "/auth/callback",
			SessionKeyEnv:                "TEST_SESSION_KEY",
			PATStorePath:                 patPath,
			PATMaxTTLDays:                90,
			DefaultRPMLimit:              60,
			DefaultTPMLimit:              100000,
			DefaultMaxConcurrentRequests: 4,
			DefaultAllowedModels:         []string{"gpt-5", "gpt-4o"},
			DefaultMonthlyBudgetUSD:      &monthlyLimit,
			DefaultDailyBudgetUSD:        &dailyLimit,
		},
	}
	holder := config.NewHolder(cfg)

	budgetTracker, err := budget.Open("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := budgetTracker.RecordForModel("sub-alice", "gpt-5", time.Now().UTC(), time.UTC, 10000, 0, 2000, budget.USDToNanoUSD(5.0)); err != nil {
		t.Fatal(err)
	}

	uiHandler, err := New(context.Background(), holder, store, auditLogger, &Options{
		HTTPClient:    idp.Client(),
		BudgetTracker: budgetTracker,
	})
	if err != nil {
		t.Fatalf("oidcui.New: %v", err)
	}
	uiHandler.RegisterRoutes(mux)

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	// 1. Trigger OIDC login flow -> redirect to IdP -> callback -> redirect to /ui/
	resp, err := browser.Get(appSrvURL + "/auth/login")
	if err != nil {
		t.Fatalf("GET /auth/login: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "alice@example.co.jp") {
		t.Fatalf("expected signed-in dashboard, status=%d body=%s", resp.StatusCode, string(bodyBytes))
	}
	html := string(bodyBytes)
	for _, want := range []string{"Usage &amp; Budget", "$5.0000", "/ $50.00", "/ $5.00", "[Limit Reached]", "gpt-5"} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected %q in OIDC dashboard budget section, got:\n%s", want, html)
		}
	}

	// Extract CSRF token from rendered HTML.
	csrfRe := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := csrfRe.FindSubmatch(bodyBytes)
	if len(m) < 2 {
		t.Fatalf("csrf_token not found in dashboard HTML")
	}
	csrfToken := string(m[1])

	// 2. CSRF protection check: invalid CSRF must return 403.
	badResp, err := browser.PostForm(appSrvURL+"/ui/pats", url.Values{
		"csrf_token": {"invalid"},
		"ttl_days":   {"30"},
	})
	if err != nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on bad CSRF, got resp=%v err=%v", badResp, err)
	}
	badResp.Body.Close()

	// 3. Issue PAT with valid CSRF.
	createResp, err := browser.PostForm(appSrvURL+"/ui/pats", url.Values{
		"csrf_token": {csrfToken},
		"label":      {"dev-laptop"},
		"ttl_days":   {"30"},
	})
	if err != nil {
		t.Fatalf("POST /ui/pats: %v", err)
	}
	createBody, _ := io.ReadAll(createResp.Body)
	createResp.Body.Close()
	if createResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on PAT creation, got %d: %s", createResp.StatusCode, string(createBody))
	}

	tokRe := regexp.MustCompile(`(fpk_k_[0-9a-f]+_[A-Za-z0-9_-]+)`)
	tm := tokRe.FindSubmatch(createBody)
	if len(tm) < 2 {
		t.Fatalf("expected newly issued PAT in response HTML: %s", string(createBody))
	}
	issuedToken := string(tm[1])
	keyID, _, ok := auth.ParseToken(issuedToken)
	if !ok {
		t.Fatalf("issued token failed ParseToken: %q", issuedToken)
	}

	// 3b. Least-privilege PAT model scoping (ASVS v5.0 V8.2):
	// Attempting to request a model outside default_allowed_models must fail with 400.
	escResp, err := browser.PostForm(appSrvURL+"/ui/pats", url.Values{
		"csrf_token": {csrfToken},
		"label":      {"escalated"},
		"ttl_days":   {"10"},
		"models":     {"gpt-5", "unauthorized-admin-model"},
	})
	if err != nil {
		t.Fatalf("POST /ui/pats escalated: %v", err)
	}
	escResp.Body.Close()
	if escResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when requesting unpermitted model scope, got %d", escResp.StatusCode)
	}

	// Narrowing to an allowed subset ("gpt-5") succeeds and records only that subset.
	scopedResp, err := browser.PostForm(appSrvURL+"/ui/pats", url.Values{
		"csrf_token": {csrfToken},
		"label":      {"scoped-only"},
		"ttl_days":   {"10"},
		"models":     {"gpt-5"},
	})
	if err != nil {
		t.Fatalf("POST /ui/pats scoped: %v", err)
	}
	scopedBody, _ := io.ReadAll(scopedResp.Body)
	scopedResp.Body.Close()
	if scopedResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for scoped PAT, got %d: %s", scopedResp.StatusCode, string(scopedBody))
	}
	if sm := tokRe.FindSubmatch(scopedBody); len(sm) >= 2 {
		scopedPrincipal, _, err := auth.NewAuthenticator(holder, store).Authenticate(string(sm[1]), time.Now().UTC())
		if err != nil {
			t.Fatalf("Authenticate scoped PAT: %v", err)
		}
		if !scopedPrincipal.AllowsModel("gpt-5") || scopedPrincipal.AllowsModel("gpt-4o") {
			t.Fatalf("expected PAT strictly scoped to [gpt-5], got %v", scopedPrincipal.AllowedModels)
		}
		if scopedPrincipal.TPMLimit != 100000 {
			t.Fatalf("expected PAT TPMLimit=100000, got %d", scopedPrincipal.TPMLimit)
		}
	} else {
		t.Fatalf("scoped PAT token not found in HTML")
	}

	// 4. Verify the issued PAT authenticates via auth.Authenticator under immutable OIDC sub (ASVS v5.0 V10.5.2).
	authenticator := auth.NewAuthenticator(holder, store)
	principal, gotID, err := authenticator.Authenticate(issuedToken, time.Now().UTC())
	if err != nil || gotID != keyID || principal.UserID != "sub-alice" {
		t.Fatalf("Authenticate issued PAT failed: p=%+v id=%q err=%v", principal, gotID, err)
	}

	// 5. Revoke PAT via Web UI and verify immediate rejection.
	revResp, err := browser.PostForm(appSrvURL+"/ui/pats/revoke", url.Values{
		"csrf_token": {csrfToken},
		"key_id":     {keyID},
	})
	if err != nil {
		t.Fatalf("POST /ui/pats/revoke: %v", err)
	}
	revResp.Body.Close()
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after redirect from revoke, got %d", revResp.StatusCode)
	}

	if _, _, err := authenticator.Authenticate(issuedToken, time.Now().UTC()); err != auth.ErrKeyRevoked {
		t.Fatalf("expected ErrKeyRevoked after UI revocation, got %v", err)
	}

	// 6. Verify Control Plane audit logs recorded oidc_login, csrf_rejected, pat_issued, pat_revoked.
	logs := logBuf.String()
	for _, action := range []string{"oidc_login", "csrf_rejected", "pat_issued", "pat_revoked"} {
		if !strings.Contains(logs, action) {
			t.Fatalf("expected control_event %q in audit logs:\n%s", action, logs)
		}
	}
}

func TestOIDC_ASVSL2_SessionLifecycleCSPAndReplayDefense(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const kid = "asvs-key-1"
	const clientID = "asvs-client"
	const clientSecret = "asvs-secret"

	var idpMu sync.Mutex
	var savedNonce, savedChallenge, idpURL string
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                idpURL,
				"authorization_endpoint":                idpURL + "/authorize",
				"token_endpoint":                        idpURL + "/token",
				"jwks_uri":                              idpURL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
				}},
			})
		case "/authorize":
			q := r.URL.Query()
			idpMu.Lock()
			savedNonce = q.Get("nonce")
			savedChallenge = q.Get("code_challenge")
			idpMu.Unlock()
			redir, _ := url.Parse(q.Get("redirect_uri"))
			rq := redir.Query()
			rq.Set("code", "code-xyz")
			rq.Set("state", q.Get("state"))
			redir.RawQuery = rq.Encode()
			http.Redirect(w, r, redir.String(), http.StatusFound)
		case "/token":
			_ = r.ParseForm()
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			idpMu.Lock()
			wantChallenge := savedChallenge
			nonce := savedNonce
			idpMu.Unlock()
			if gotChallenge != wantChallenge {
				http.Error(w, "PKCE mismatch", http.StatusBadRequest)
				return
			}
			// Token expiry uses real time so go-oidc verifier accepts it.
			rt := time.Now().UTC()
			idTok := signRS256JWT(t, rsaKey, kid, map[string]any{
				"iss":                idpURL,
				"sub":                "immutable-sub-999",
				"aud":                clientID,
				"exp":                rt.Add(time.Hour).Unix(),
				"iat":                rt.Unix(),
				"nonce":              nonce,
				"preferred_username": "bob@example.co.jp",
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok", "token_type": "Bearer", "expires_in": 3600, "id_token": idTok,
			})
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	t.Setenv("TEST_ASVS_OIDC_SECRET", clientSecret)
	t.Setenv("TEST_ASVS_SESSION_KEY", "abcdef0123456789abcdef0123456789abcdef0123456789")

	store, err := patstore.Open(filepath.Join(t.TempDir(), "pats.json"))
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	auditLogger, err := audit.New(config.AuditConfig{EnablePayloadCapture: false}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer auditLogger.Shutdown(context.Background())

	mux := http.NewServeMux()
	appSrv := httptest.NewServer(mux)
	defer appSrv.Close()

	cfg := &config.Config{
		OIDC: config.OIDCConfig{
			Enabled:                      true,
			IssuerURL:                    idpURL,
			ClientID:                     clientID,
			ClientSecretEnv:              "TEST_ASVS_OIDC_SECRET",
			RedirectURL:                  appSrv.URL + "/auth/callback",
			SessionKeyEnv:                "TEST_ASVS_SESSION_KEY",
			SessionIdleTimeoutMin:        10,
			SessionMaxLifetimeMin:        60,
			PATStorePath:                 filepath.Join(t.TempDir(), "pats.json"),
			PATMaxTTLDays:                90,
			DefaultRPMLimit:              60,
			DefaultMaxConcurrentRequests: 4,
			DefaultAllowedModels:         []string{"gpt-5"},
		},
	}
	holder := config.NewHolder(cfg)
	uiHandler, err := New(context.Background(), holder, store, auditLogger, &Options{
		HTTPClient: idp.Client(),
		NowFn:      getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	uiHandler.RegisterRoutes(mux)

	// 1. Login and inspect CSP nonce (V3.4.3: no 'unsafe-inline', has nonce + object-src 'none' + base-uri 'none').
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	resp, err := browser.Get(appSrv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "style-src 'nonce-") || !strings.Contains(csp, "object-src 'none'") || !strings.Contains(csp, "base-uri 'none'") {
		t.Fatalf("CSP does not meet ASVS v5.0 L2 V3.4.3: %q", csp)
	}

	csrfRe := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	csrfToken := string(csrfRe.FindSubmatch(body)[1])

	// Snapshot session cookie to test post-logout replay (V7.4.1).
	u, _ := url.Parse(appSrv.URL)
	var copiedCookie *http.Cookie
	for _, c := range jar.Cookies(u) {
		if c.Name == sessionCookieBaseName {
			cp := *c
			copiedCookie = &cp
		}
	}
	if copiedCookie == nil {
		t.Fatal("session cookie not found")
	}

	// 2. Control characters in PAT label must be rejected with 400 (V2.1).
	badLabel, _ := browser.PostForm(appSrv.URL+"/ui/pats", url.Values{
		"csrf_token": {csrfToken},
		"label":      {"bad\r\nlabel"},
		"ttl_days":   {"10"},
	})
	badLabel.Body.Close()
	if badLabel.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on control chars in label, got %d", badLabel.StatusCode)
	}

	// 3. Cross-origin Sec-Fetch-Site must be rejected with 403 (V3.5).
	crossReq, _ := http.NewRequest(http.MethodPost, appSrv.URL+"/ui/pats", strings.NewReader(url.Values{
		"csrf_token": {csrfToken},
		"ttl_days":   {"10"},
	}.Encode()))
	crossReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossResp, err := browser.Do(crossReq)
	if err != nil {
		t.Fatal(err)
	}
	crossResp.Body.Close()
	if crossResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site Sec-Fetch-Site, got %d", crossResp.StatusCode)
	}

	// 4. Logout must invalidate session on server side; replaying copied cookie MUST fail (V7.4.1).
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	logoutReq, _ := http.NewRequest(http.MethodPost, appSrv.URL+"/auth/logout", strings.NewReader(url.Values{
		"csrf_token": {csrfToken},
	}.Encode()))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.AddCookie(copiedCookie)
	logoutResp, err := noRedirectClient.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 on logout, got %d", logoutResp.StatusCode)
	}

	replayReq, _ := http.NewRequest(http.MethodGet, appSrv.URL+"/ui/", nil)
	replayReq.AddCookie(copiedCookie)
	replayResp, err := noRedirectClient.Do(replayReq)
	if err != nil {
		t.Fatal(err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusFound || replayResp.Header.Get("Location") != "/auth/login" {
		t.Fatalf("expected replayed logged-out cookie to redirect to /auth/login, got %d loc=%q", replayResp.StatusCode, replayResp.Header.Get("Location"))
	}

	// 5. Server-side idle timeout (V7.3.1): login again, advance 11 min (> 10 min idle) -> session expires.
	jar2, _ := cookiejar.New(nil)
	browser2 := &http.Client{Jar: jar2}
	r2, err := browser2.Get(appSrv.URL + "/auth/login")
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("second login failed: resp=%v err=%v", r2, err)
	}
	r2.Body.Close()

	advance(11 * time.Minute)
	var idleCookie *http.Cookie
	for _, c := range jar2.Cookies(u) {
		if c.Name == sessionCookieBaseName {
			cp := *c
			idleCookie = &cp
		}
	}
	idleReq, _ := http.NewRequest(http.MethodGet, appSrv.URL+"/ui/", nil)
	idleReq.AddCookie(idleCookie)
	idleResp, err := noRedirectClient.Do(idleReq)
	if err != nil {
		t.Fatal(err)
	}
	idleResp.Body.Close()
	if idleResp.StatusCode != http.StatusFound || idleResp.Header.Get("Location") != "/auth/login" {
		t.Fatalf("expected idle-expired session to redirect to /auth/login, got %d", idleResp.StatusCode)
	}

	// 6. IdP error callback must return 401 and log oidc_login_failed (V10.2 / V16.3).
	errResp, err := noRedirectClient.Get(appSrv.URL + "/auth/callback?error=access_denied&error_description=<script>alert(1)</script>")
	if err != nil {
		t.Fatal(err)
	}
	errBody, _ := io.ReadAll(errResp.Body)
	errResp.Body.Close()
	if errResp.StatusCode != http.StatusUnauthorized || strings.Contains(string(errBody), "<script>") {
		t.Fatalf("unexpected IdP error handling: status=%d body=%s", errResp.StatusCode, string(errBody))
	}

	// 7. Verify __Host- cookie prefix is automatically selected for HTTPS redirect_url (V3.3.1/V3.3.3).
	httpsCfg := *cfg
	httpsCfg.OIDC.RedirectURL = "https://proxy.example.co.jp:8443/auth/callback"
	httpsHandler, err := New(context.Background(), config.NewHolder(&httpsCfg), store, auditLogger, &Options{
		HTTPClient: idp.Client(),
		NowFn:      getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(httpsHandler.sessionCookieName, "__Host-") || !strings.HasPrefix(httpsHandler.loginCookieName, "__Host-") {
		t.Fatalf("expected __Host- cookie prefixes for HTTPS, got %q / %q", httpsHandler.sessionCookieName, httpsHandler.loginCookieName)
	}

	logs := logBuf.String()
	for _, want := range []string{"oidc_logout", "session_expired", "oidc_login_failed", "csrf_rejected"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected %q in audit logs:\n%s", want, logs)
		}
	}
}

func TestOIDC_UsabilityImprovements_ASVSL2Compliant(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const kid = "ux-key-1"
	const clientID = "ux-client"
	const clientSecret = "ux-secret"

	var idpMu sync.Mutex
	var savedNonce, savedChallenge, idpURL string
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                idpURL,
				"authorization_endpoint":                idpURL + "/authorize",
				"token_endpoint":                        idpURL + "/token",
				"jwks_uri":                              idpURL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
				}},
			})
		case "/authorize":
			q := r.URL.Query()
			idpMu.Lock()
			savedNonce = q.Get("nonce")
			savedChallenge = q.Get("code_challenge")
			idpMu.Unlock()
			redir, _ := url.Parse(q.Get("redirect_uri"))
			rq := redir.Query()
			rq.Set("code", "code-ux")
			rq.Set("state", q.Get("state"))
			redir.RawQuery = rq.Encode()
			http.Redirect(w, r, redir.String(), http.StatusFound)
		case "/token":
			_ = r.ParseForm()
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			idpMu.Lock()
			wantChallenge := savedChallenge
			nonce := savedNonce
			idpMu.Unlock()
			if gotChallenge != wantChallenge {
				http.Error(w, "PKCE mismatch", http.StatusBadRequest)
				return
			}
			rt := time.Now().UTC()
			idTok := signRS256JWT(t, rsaKey, kid, map[string]any{
				"iss":                idpURL,
				"sub":                "sub-ux-user",
				"aud":                clientID,
				"exp":                rt.Add(time.Hour).Unix(),
				"iat":                rt.Unix(),
				"nonce":              nonce,
				"preferred_username": "ux@example.co.jp",
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok", "token_type": "Bearer", "expires_in": 3600, "id_token": idTok,
			})
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	t.Setenv("TEST_UX_OIDC_SECRET", clientSecret)
	t.Setenv("TEST_UX_SESSION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef")

	store, err := patstore.Open(filepath.Join(t.TempDir(), "pats.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Pre-seed an already-expired PAT for sub-ux-user.
	if err := store.Create(patstore.Record{
		KeyID:        "k_expired1",
		UserID:       "sub-ux-user",
		DisplayName:  "ux@example.co.jp",
		APIKeySHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		Label:        "old-laptop",
		CreatedAt:    now.Add(-48 * time.Hour),
		ExpiresAt:    now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	auditLogger, err := audit.New(config.AuditConfig{EnablePayloadCapture: false}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer auditLogger.Shutdown(context.Background())

	mux := http.NewServeMux()
	appSrv := httptest.NewServer(mux)
	defer appSrv.Close()

	cfg := &config.Config{
		OIDC: config.OIDCConfig{
			Enabled:                      true,
			IssuerURL:                    idpURL,
			ClientID:                     clientID,
			ClientSecretEnv:              "TEST_UX_OIDC_SECRET",
			RedirectURL:                  appSrv.URL + "/auth/callback",
			SessionKeyEnv:                "TEST_UX_SESSION_KEY",
			SessionIdleTimeoutMin:        60,
			SessionMaxLifetimeMin:        1440,
			PATStorePath:                 filepath.Join(t.TempDir(), "pats.json"),
			PATMaxTTLDays:                45,
			DefaultRPMLimit:              180,
			DefaultMaxConcurrentRequests: 16,
			DefaultAllowedModels:         []string{"gpt-5"},
		},
	}
	holder := config.NewHolder(cfg)
	uiHandler, err := New(context.Background(), holder, store, auditLogger, &Options{
		HTTPClient: idp.Client(),
		NowFn:      getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	uiHandler.RegisterRoutes(mux)

	// 1. POST /ui/pats without a valid session must return 401 with HTML re-login link and strict CSP.
	unauthResp, err := http.PostForm(appSrv.URL+"/ui/pats", url.Values{"ttl_days": {"10"}})
	if err != nil {
		t.Fatal(err)
	}
	unauthBody, _ := io.ReadAll(unauthResp.Body)
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated POST /ui/pats, got %d", unauthResp.StatusCode)
	}
	if !strings.Contains(string(unauthBody), `href="/auth/login"`) {
		t.Fatalf("expected re-login link in 401 HTML, got: %s", string(unauthBody))
	}
	if csp := unauthResp.Header.Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "style-src 'nonce-") {
		t.Fatalf("unexpected CSP on 401 page: %q", csp)
	}

	// 2. Login and verify Expired PAT status, session expiry display, and capped TTL default.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	resp, err := browser.Get(appSrv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	dashBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	dashHTML := string(dashBytes)
	if !strings.Contains(dashHTML, "status-expired\">Expired</span>") {
		t.Fatalf("expected Expired badge for expired PAT, got:\n%s", dashHTML)
	}
	if strings.Contains(dashHTML, `value="k_expired1"`) {
		t.Fatalf("did not expect Revoke form for already-expired PAT")
	}
	if !strings.Contains(dashHTML, "Session expires:") || !strings.Contains(dashHTML, "idle timeout: 60 min") {
		t.Fatalf("expected session expiration metadata on dashboard, got:\n%s", dashHTML)
	}
	if !strings.Contains(dashHTML, `value="45"`) {
		t.Fatalf("expected default TTL input capped at pat_max_ttl_days (45), got:\n%s", dashHTML)
	}

	// 3. Issue a new PAT and verify copy buttons, env snippet, and nonce-bound script-src CSP.
	csrfRe := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	csrfToken := string(csrfRe.FindSubmatch(dashBytes)[1])
	createResp, err := browser.PostForm(appSrv.URL+"/ui/pats", url.Values{
		"csrf_token": {csrfToken},
		"label":      {"new-cli"},
		"ttl_days":   {"30"},
	})
	if err != nil {
		t.Fatal(err)
	}
	createBytes, _ := io.ReadAll(createResp.Body)
	createResp.Body.Close()
	createHTML := string(createBytes)
	createCSP := createResp.Header.Get("Content-Security-Policy")
	if strings.Contains(createCSP, "unsafe-inline") || !strings.Contains(createCSP, "script-src 'nonce-") || !strings.Contains(createCSP, "style-src 'nonce-") {
		t.Fatalf("expected nonce-bound script-src and style-src without unsafe-inline, got: %q", createCSP)
	}
	if !strings.Contains(createHTML, `id="copy-pat-btn"`) || !strings.Contains(createHTML, "OPENAI_BASE_URL") || !strings.Contains(createHTML, "OPENAI_API_KEY") {
		t.Fatalf("expected copy button and quick setup snippet on PAT issuance response:\n%s", createHTML)
	}
}

func TestOIDCCallbackFailureAuditUsesResolvedClientIP(t *testing.T) {
	var idpURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idpURL,
				"authorization_endpoint": idpURL + "/authorize",
				"token_endpoint":         idpURL + "/token",
				"jwks_uri":               idpURL + "/jwks",
			})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	t.Setenv("TEST_OIDC_CB_SECRET", "test-secret")
	t.Setenv("TEST_OIDC_CB_SESSION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef")

	var logBuf bytes.Buffer
	auditLogger, err := audit.New(config.AuditConfig{EnablePayloadCapture: false}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer auditLogger.Shutdown(context.Background())

	store, err := patstore.Open(filepath.Join(t.TempDir(), "pats.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Server: config.ServerConfig{
			AuthFailureRPM: 60,
			TrustedProxies: []string{"10.10.0.0/16"},
		},
		OIDC: config.OIDCConfig{
			Enabled:                      true,
			IssuerURL:                    idpURL,
			ClientID:                     "test-client",
			ClientSecretEnv:              "TEST_OIDC_CB_SECRET",
			RedirectURL:                  "http://127.0.0.1:8080/auth/callback",
			SessionKeyEnv:                "TEST_OIDC_CB_SESSION_KEY",
			SessionIdleTimeoutMin:        60,
			SessionMaxLifetimeMin:        1440,
			PATStorePath:                 filepath.Join(t.TempDir(), "pats.json"),
			PATMaxTTLDays:                30,
			DefaultRPMLimit:              60,
			DefaultMaxConcurrentRequests: 4,
			DefaultAllowedModels:         []string{"gpt-5"},
		},
	}
	holder := config.NewHolder(cfg)
	h, err := New(context.Background(), holder, store, auditLogger, &Options{
		HTTPClient: idp.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1. Missing login cookie -> missing_login_state must log resolved client IP, not proxy IP.
	reqMissing := httptest.NewRequest(http.MethodGet, "/auth/callback?state=abc&code=123", nil)
	reqMissing.RemoteAddr = "10.10.1.5:51000"
	reqMissing.Header.Set("X-Forwarded-For", "203.0.113.88")
	recMissing := httptest.NewRecorder()
	mux.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing login state, got %d", recMissing.Code)
	}
	if !strings.Contains(logBuf.String(), "remote=203.0.113.88") || strings.Contains(logBuf.String(), "10.10.1.5") {
		t.Fatalf("expected resolved client IP in missing_login_state audit, got:\n%s", logBuf.String())
	}

	// 2. Tampered login cookie -> invalid_or_expired_state must also log resolved client IP.
	logBuf.Reset()
	reqInvalid := httptest.NewRequest(http.MethodGet, "/auth/callback?state=abc&code=123", nil)
	reqInvalid.RemoteAddr = "10.10.1.5:51001"
	reqInvalid.Header.Set("X-Forwarded-For", "203.0.113.89")
	reqInvalid.AddCookie(&http.Cookie{Name: h.loginCookieName, Value: "tampered-cookie"})
	recInvalid := httptest.NewRecorder()
	mux.ServeHTTP(recInvalid, reqInvalid)
	if recInvalid.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid login state, got %d", recInvalid.Code)
	}
	if !strings.Contains(logBuf.String(), "remote=203.0.113.89") || strings.Contains(logBuf.String(), "10.10.1.5") {
		t.Fatalf("expected resolved client IP in invalid_or_expired_state audit, got:\n%s", logBuf.String())
	}
}
