package oidcui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
)

func TestOIDCClaimEnforcementTenantAMRACR(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const kid = "claims-key-1"
	const clientID = "claims-client-id"
	const clientSecret = "claims-client-secret"

	var mu sync.Mutex
	var savedNonce string
	var extraClaims map[string]any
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
			mu.Lock()
			savedNonce = q.Get("nonce")
			mu.Unlock()
			http.Redirect(w, r, q.Get("redirect_uri")+"?code=auth-code&state="+q.Get("state"), http.StatusFound)
		case "/token":
			now := time.Now().UTC()
			mu.Lock()
			nonce := savedNonce
			claims := map[string]any{
				"iss":                idpURL,
				"sub":                "sub-user-1",
				"aud":                clientID,
				"exp":                now.Add(10 * time.Minute).Unix(),
				"iat":                now.Unix(),
				"nonce":              nonce,
				"preferred_username": "alice@example.com",
			}
			for k, v := range extraClaims {
				claims[k] = v
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at",
				"token_type":   "Bearer",
				"expires_in":   300,
				"id_token":     signRS256JWT(t, rsaKey, kid, claims),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	t.Setenv("TEST_CLAIMS_SECRET", clientSecret)
	t.Setenv("TEST_CLAIMS_SESS_KEY", "0123456789abcdef0123456789abcdef")

	store, err := patstore.Open(filepath.Join(t.TempDir(), "pats.json"))
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	al, err := audit.New(config.AuditConfig{EnablePayloadCapture: false}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	var appSrv *httptest.Server
	cfg := &config.Config{
		Foundry: config.FoundryConfig{
			DefaultEndpoint: "https://example.openai.azure.com",
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth:            config.FoundryAuthConfig{Mode: config.FoundryAuthModeAPIKey, APIKeyEnv: "K"},
			ModelMappings:   map[string]config.ModelMapping{"gpt-5": {Deployment: "d1"}},
		},
		Audit: config.AuditConfig{EnablePayloadCapture: false},
		OIDC: config.OIDCConfig{
			Enabled:              true,
			IssuerURL:            idpURL,
			ClientID:             clientID,
			ClientSecretEnv:      "TEST_CLAIMS_SECRET",
			RedirectURL:          "http://127.0.0.1/auth/callback",
			SessionKeyEnv:        "TEST_CLAIMS_SESS_KEY",
			PATStorePath:         filepath.Join(t.TempDir(), "p.json"),
			DefaultAllowedModels: []string{"gpt-5"},
			AllowedTenantIDs:     []string{"tenant-aaa-111"},
			RequiredAMR:          []string{"mfa", "fido"},
			RequiredACR:          []string{"1", "urn:mace:incommon:iap:silver"},
		},
	}
	cfg.ApplyDefaults()
	holder := config.NewHolder(cfg)

	mux := http.NewServeMux()
	appSrv = httptest.NewServer(mux)
	defer appSrv.Close()

	cfg.OIDC.RedirectURL = appSrv.URL + "/auth/callback"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	h, err := New(context.Background(), holder, store, al, &Options{HTTPClient: idp.Client()})
	if err != nil {
		t.Fatalf("oidcui.New: %v", err)
	}
	h.RegisterRoutes(mux)

	runLogin := func(claims map[string]any) (int, string) {
		t.Helper()
		mu.Lock()
		extraClaims = claims
		mu.Unlock()
		logBuf.Reset()

		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar}
		resp, err := client.Get(appSrv.URL + "/auth/login")
		if err != nil {
			t.Fatalf("GET /auth/login: %v", err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, logBuf.String()
	}

	// 1. Wrong tenant -> 403 tenant_not_allowed
	code, logs := runLogin(map[string]any{
		"tid": "tenant-wrong",
		"amr": []string{"mfa", "fido"},
		"acr": "1",
	})
	if code != http.StatusForbidden || !strings.Contains(logs, `"result":"tenant_not_allowed"`) {
		t.Fatalf("expected 403 tenant_not_allowed, got code=%d logs=%s", code, logs)
	}

	// 2. Missing required AMR ("fido") -> 403 amr_requirement_unmet
	code, logs = runLogin(map[string]any{
		"tid": "TENANT-AAA-111", // case-insensitive GUID match
		"amr": []string{"pwd", "mfa"},
		"acr": "1",
	})
	if code != http.StatusForbidden || !strings.Contains(logs, `"result":"amr_requirement_unmet"`) {
		t.Fatalf("expected 403 amr_requirement_unmet, got code=%d logs=%s", code, logs)
	}

	// 3. Unmet ACR -> 403 acr_requirement_unmet
	code, logs = runLogin(map[string]any{
		"tid": "tenant-aaa-111",
		"amr": []string{"mfa", "fido"},
		"acr": "0",
	})
	if code != http.StatusForbidden || !strings.Contains(logs, `"result":"acr_requirement_unmet"`) {
		t.Fatalf("expected 403 acr_requirement_unmet, got code=%d logs=%s", code, logs)
	}

	// 4. All claims satisfied -> 200 dashboard (/ui/)
	code, logs = runLogin(map[string]any{
		"tid": "TENANT-AAA-111",
		"amr": []string{"pwd", "MFA", "FIDO"},
		"acr": "1",
	})
	if code != http.StatusOK || !strings.Contains(logs, `"action":"oidc_login"`) {
		t.Fatalf("expected 200 and oidc_login success, got code=%d logs=%s", code, logs)
	}

	// 5. Non-string acr / non-array amr fails closed (403) when policy is enabled
	code, logs = runLogin(map[string]any{
		"tid": "tenant-aaa-111",
		"amr": []string{"mfa", "fido"},
		"acr": 1,
	})
	if code != http.StatusForbidden || !strings.Contains(logs, `"result":"acr_requirement_unmet"`) {
		t.Fatalf("expected 403 acr_requirement_unmet for non-string acr when required_acr set, got code=%d logs=%s", code, logs)
	}

	// 6. When optional claim policies are all disabled, non-standard claim types (e.g. numeric acr)
	// must NOT break login decoding (backwards compatibility).
	cfgDisabled := *cfg
	cfgDisabled.OIDC.AllowedTenantIDs = nil
	cfgDisabled.OIDC.RequiredAMR = nil
	cfgDisabled.OIDC.RequiredACR = nil
	holder.Store(&cfgDisabled)

	code, logs = runLogin(map[string]any{
		"tid": 12345,
		"amr": "mfa",
		"acr": 1,
	})
	if code != http.StatusOK || !strings.Contains(logs, `"action":"oidc_login"`) {
		t.Fatalf("expected 200 when optional claim policies are disabled, got code=%d logs=%s", code, logs)
	}
}
