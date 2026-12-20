package oidcui

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
)

const (
	loginCookieName   = "fp_oidc_state"
	sessionCookieName = "fp_session"
	sessionTTL        = 8 * time.Hour
	loginStateTTL     = 10 * time.Minute
)

type loginState struct {
	State     string    `json:"state"`
	Nonce     string    `json:"nonce"`
	Verifier  string    `json:"verifier"`
	ExpiresAt time.Time `json:"expires_at"`
}

type userSession struct {
	UserID    string    `json:"user_id"`
	CSRFToken string    `json:"csrf_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Handler provides Entra ID OIDC authentication and a self-service Web UI for personal PATs.
// OIDC discovery, JWKS rotation, ID Token signature/claim verification, and OAuth2+PKCE are
// delegated strictly to github.com/coreos/go-oidc/v3 and golang.org/x/oauth2.
type Handler struct {
	cfgHolder     *config.Holder
	store         *patstore.Store
	auditLogger   *audit.Logger
	verifier      *oidc.IDTokenVerifier
	oauth2Cfg     oauth2.Config
	aead          cipher.AEAD
	secureCookies bool
	httpClient    *http.Client
	nowFn         func() time.Time
}

// Options configures optional HTTP client / clock overrides (primarily for tests).
type Options struct {
	HTTPClient *http.Client
	NowFn      func() time.Time
}

// New initializes the OIDC provider via discovery and prepares encrypted session handling.
func New(ctx context.Context, cfgHolder *config.Holder, store *patstore.Store, auditLogger *audit.Logger, opts *Options) (*Handler, error) {
	cfg := cfgHolder.Get().OIDC
	clientSecret := strings.TrimSpace(os.Getenv(cfg.ClientSecretEnv))
	if clientSecret == "" {
		return nil, fmt.Errorf("oidc client secret env %q is not set or empty", cfg.ClientSecretEnv)
	}
	sessionSecret := strings.TrimSpace(os.Getenv(cfg.SessionKeyEnv))
	if len(sessionSecret) < 32 {
		return nil, fmt.Errorf("oidc session key env %q must be set and at least 32 characters", cfg.SessionKeyEnv)
	}
	if store == nil {
		return nil, errors.New("patstore must not be nil when OIDC is enabled")
	}

	var httpClient *http.Client
	nowFn := time.Now
	if opts != nil {
		httpClient = opts.HTTPClient
		if opts.NowFn != nil {
			nowFn = opts.NowFn
		}
	}
	if httpClient != nil {
		ctx = oidc.ClientContext(ctx, httpClient)
	}

	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery (%s): %w", cfg.IssuerURL, err)
	}

	keyBytes := sha256.Sum256([]byte(sessionSecret))
	block, err := aes.NewCipher(keyBytes[:])
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}

	redirectParsed, _ := url.Parse(cfg.RedirectURL)
	secureCookies := redirectParsed == nil || strings.EqualFold(redirectParsed.Scheme, "https")

	return &Handler{
		cfgHolder:   cfgHolder,
		store:       store,
		auditLogger: auditLogger,
		verifier:    provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		oauth2Cfg: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: clientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.RedirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		aead:          aead,
		secureCookies: secureCookies,
		httpClient:    httpClient,
		nowFn:         nowFn,
	}, nil
}

// RegisterRoutes registers OIDC login/callback and self-service PAT management routes.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", h.handleLogin)
	mux.HandleFunc("GET /auth/callback", h.handleCallback)
	mux.HandleFunc("POST /auth/logout", h.handleLogout)
	mux.HandleFunc("GET /ui/", h.handleUI)
	mux.HandleFunc("POST /ui/pats", h.handleCreatePAT)
	mux.HandleFunc("POST /ui/pats/revoke", h.handleRevokePAT)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	state, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()

	cookieVal, err := h.seal(loginState{
		State:     state,
		Nonce:     nonce,
		Verifier:  verifier,
		ExpiresAt: h.nowFn().UTC().Add(loginStateTTL),
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     loginCookieName,
		Value:    cookieVal,
		Path:     "/auth",
		MaxAge:   int(loginStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	authURL := h.oauth2Cfg.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(verifier),
		oidc.Nonce(nonce),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (h *Handler) handleCallback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(loginCookieName)
	if err != nil {
		http.Error(w, "missing login state", http.StatusBadRequest)
		return
	}
	var st loginState
	if err := h.open(c.Value, &st); err != nil || h.nowFn().UTC().After(st.ExpiresAt) {
		http.Error(w, "invalid or expired login state", http.StatusBadRequest)
		return
	}

	// Clear one-time login state cookie immediately.
	http.SetCookie(w, &http.Cookie{
		Name:     loginCookieName,
		Value:    "",
		Path:     "/auth",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	gotState := r.URL.Query().Get("state")
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(st.State)) != 1 {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "missing authorization code", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	if h.httpClient != nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, h.httpClient)
	}
	tok, err := h.oauth2Cfg.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusUnauthorized)
		return
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		http.Error(w, "missing id_token", http.StatusUnauthorized)
		return
	}

	idToken, err := h.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		http.Error(w, "invalid id_token", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(st.Nonce)) != 1 {
		http.Error(w, "nonce mismatch", http.StatusUnauthorized)
		return
	}

	var claims struct {
		PreferredUsername string `json:"preferred_username"`
		Email             string `json:"email"`
		Subject           string `json:"sub"`
	}
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "failed to read id_token claims", http.StatusUnauthorized)
		return
	}
	userID := firstNonEmpty(claims.PreferredUsername, claims.Email, claims.Subject)
	if userID == "" {
		http.Error(w, "unable to determine user identity", http.StatusUnauthorized)
		return
	}

	csrfToken, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sessVal, err := h.seal(userSession{
		UserID:    userID,
		CSRFToken: csrfToken,
		ExpiresAt: h.nowFn().UTC().Add(sessionTTL),
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessVal,
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	h.auditLogger.LogControl(slog.LevelInfo, "oidc_login", userID, "", "success", "")
	http.Redirect(w, r, "/ui/", http.StatusFound)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	if !h.verifyCSRF(r, sess.CSRFToken) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
	h.auditLogger.LogControl(slog.LevelInfo, "oidc_logout", sess.UserID, "", "success", "")
	http.Redirect(w, r, "/auth/login", http.StatusFound)
}

func (h *Handler) handleUI(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSession(w, r)
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusFound)
		return
	}
	h.renderDashboard(w, sess, "", "")
}

func (h *Handler) handleCreatePAT(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSession(w, r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.verifyCSRF(r, sess.CSRFToken) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	cfg := h.cfgHolder.Get().OIDC
	ttlDays, err := strconv.Atoi(strings.TrimSpace(r.FormValue("ttl_days")))
	if err != nil || ttlDays < 1 || ttlDays > cfg.PATMaxTTLDays {
		http.Error(w, fmt.Sprintf("ttl_days must be between 1 and %d", cfg.PATMaxTTLDays), http.StatusBadRequest)
		return
	}
	label := strings.TrimSpace(r.FormValue("label"))
	if len(label) > 64 {
		label = label[:64]
	}

	fullToken, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		http.Error(w, "failed to generate key", http.StatusInternalServerError)
		return
	}

	now := h.nowFn().UTC()
	rec := patstore.Record{
		KeyID:         keyID,
		UserID:        sess.UserID,
		APIKeySHA256:  shaHex,
		Label:         label,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Duration(ttlDays) * 24 * time.Hour),
		RPMLimit:      cfg.DefaultRPMLimit,
		MaxConcurrent: cfg.DefaultMaxConcurrentRequests,
		AllowedModels: slices.Clone(cfg.DefaultAllowedModels),
	}
	if err := h.store.Create(rec); err != nil {
		h.auditLogger.LogControl(slog.LevelError, "pat_issued", sess.UserID, keyID, "failed", err.Error())
		http.Error(w, "failed to persist PAT", http.StatusInternalServerError)
		return
	}

	h.auditLogger.LogControl(slog.LevelInfo, "pat_issued", sess.UserID, keyID, "success", fmt.Sprintf("ttl_days=%d", ttlDays))
	h.renderDashboard(w, sess, fullToken, keyID)
}

func (h *Handler) handleRevokePAT(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSession(w, r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.verifyCSRF(r, sess.CSRFToken) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	keyID := strings.TrimSpace(r.FormValue("key_id"))
	if keyID == "" {
		http.Error(w, "key_id is required", http.StatusBadRequest)
		return
	}

	revoked, err := h.store.Revoke(sess.UserID, keyID, h.nowFn().UTC())
	if err != nil {
		h.auditLogger.LogControl(slog.LevelError, "pat_revoked", sess.UserID, keyID, "failed", err.Error())
		http.Error(w, "failed to revoke PAT", http.StatusInternalServerError)
		return
	}
	if !revoked {
		http.Error(w, "key not found", http.StatusNotFound)
		return
	}

	h.auditLogger.LogControl(slog.LevelInfo, "pat_revoked", sess.UserID, keyID, "success", "")
	http.Redirect(w, r, "/ui/", http.StatusSeeOther)
}

func (h *Handler) requireSession(_ http.ResponseWriter, r *http.Request) (*userSession, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, false
	}
	var sess userSession
	if err := h.open(c.Value, &sess); err != nil {
		return nil, false
	}
	if h.nowFn().UTC().After(sess.ExpiresAt) || sess.UserID == "" {
		return nil, false
	}
	return &sess, true
}

func (h *Handler) verifyCSRF(r *http.Request, expected string) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	got := r.FormValue("csrf_token")
	return len(got) > 0 && subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

func (h *Handler) seal(v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, h.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := h.aead.Seal(nonce, nonce, plain, nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (h *Handler) open(encoded string, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	ns := h.aead.NonceSize()
	if len(raw) < ns {
		return errors.New("ciphertext too short")
	}
	plain, err := h.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, dst)
}

func randomURLToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

var uiTemplate = template.Must(template.New("dashboard").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Foundry LLM Proxy - Personal Access Tokens</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 820px; margin: 2rem auto; padding: 0 1rem; color: #1f2937; }
table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
th, td { border: 1px solid #d1d5db; padding: 0.5rem; text-align: left; }
.token-box { background: #fef3c7; border: 1px solid #f59e0b; padding: 1rem; margin: 1rem 0; word-break: break-all; }
.bar { display: flex; justify-content: space-between; align-items: center; }
</style>
</head>
<body>
<div class="bar">
  <h1>Foundry LLM Proxy PAT Management</h1>
  <form method="POST" action="/auth/logout">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <span>Signed in as <strong>{{.UserID}}</strong></span>
    <button type="submit">Logout</button>
  </form>
</div>
{{if .NewToken}}
<div class="token-box">
  <strong>New Personal Access Token ({{.NewKeyID}}) - Shown Once Only:</strong>
  <p><code>{{.NewToken}}</code></p>
</div>
{{end}}
<h2>Issue New PAT</h2>
<form method="POST" action="/ui/pats">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <label>Label: <input type="text" name="label" maxlength="64" placeholder="e.g. opencode-dev"></label>
  <label>TTL (days, max {{.MaxTTLDays}}): <input type="number" name="ttl_days" min="1" max="{{.MaxTTLDays}}" value="30" required></label>
  <button type="submit">Issue Token</button>
</form>
<h2>Your Tokens</h2>
<table>
  <thead><tr><th>Key ID</th><th>Label</th><th>Created (UTC)</th><th>Expires (UTC)</th><th>Status</th><th>Action</th></tr></thead>
  <tbody>
  {{range .Records}}
    <tr>
      <td><code>{{.KeyID}}</code></td>
      <td>{{.Label}}</td>
      <td>{{.CreatedAt.Format "2006-01-02 15:04:05"}}</td>
      <td>{{.ExpiresAt.Format "2006-01-02 15:04:05"}}</td>
      <td>{{if .Revoked}}Revoked{{else}}Active{{end}}</td>
      <td>
        {{if not .Revoked}}
        <form method="POST" action="/ui/pats/revoke">
          <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
          <input type="hidden" name="key_id" value="{{.KeyID}}">
          <button type="submit">Revoke</button>
        </form>
        {{end}}
      </td>
    </tr>
  {{else}}
    <tr><td colspan="6">No tokens issued yet.</td></tr>
  {{end}}
  </tbody>
</table>
</body>
</html>
`))

func (h *Handler) renderDashboard(w http.ResponseWriter, sess *userSession, newToken, newKeyID string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")

	data := struct {
		UserID     string
		CSRFToken  string
		MaxTTLDays int
		NewToken   string
		NewKeyID   string
		Records    []patstore.Record
	}{
		UserID:     sess.UserID,
		CSRFToken:  sess.CSRFToken,
		MaxTTLDays: h.cfgHolder.Get().OIDC.PATMaxTTLDays,
		NewToken:   newToken,
		NewKeyID:   newKeyID,
		Records:    h.store.ListByUser(sess.UserID),
	}
	_ = uiTemplate.Execute(w, data)
}
