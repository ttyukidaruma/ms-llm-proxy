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
			DefaultMaxConcurrentRequests: 4,
			DefaultAllowedModels:         []string{"gpt-5"},
		},
	}
	holder := config.NewHolder(cfg)

	uiHandler, err := New(context.Background(), holder, store, auditLogger, &Options{
		HTTPClient: idp.Client(),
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

	// 4. Verify the issued PAT authenticates via auth.Authenticator.
	authenticator := auth.NewAuthenticator(holder, store)
	principal, gotID, err := authenticator.Authenticate(issuedToken, time.Now().UTC())
	if err != nil || gotID != keyID || principal.UserID != "alice@example.co.jp" {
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

	// 6. Verify Control Plane audit logs recorded oidc_login, pat_issued, pat_revoked.
	logs := logBuf.String()
	for _, action := range []string{"oidc_login", "pat_issued", "pat_revoked"} {
		if !strings.Contains(logs, action) {
			t.Fatalf("expected control_event %q in audit logs:\n%s", action, logs)
		}
	}
}
