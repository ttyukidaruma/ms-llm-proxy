package oidcui

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
	"ms-llm-proxy/internal/ratelimit"
)

const (
	loginCookieBaseName   = "fp_oidc_state"
	sessionCookieBaseName = "fp_session"
	loginStateTTL         = 10 * time.Minute
	defaultIdleTimeout    = 60 * time.Minute
	defaultAbsoluteTTL    = 24 * time.Hour
	maxTrackedSessions    = 10000
	maxPendingStates      = 10000
)

type loginState struct {
	State     string    `json:"state"`
	Nonce     string    `json:"nonce"`
	Verifier  string    `json:"verifier"`
	ExpiresAt time.Time `json:"expires_at"`
}

type sessionCookiePayload struct {
	SessionID string `json:"sid"`
	UserID    string `json:"uid"`
}

type serverSession struct {
	SessionID         string
	UserID            string // Immutable OIDC sub claim (ASVS v5.0 V10.5.2)
	DisplayName       string // Human-friendly display label (preferred_username / email / sub)
	CSRFToken         string
	CreatedAt         time.Time
	LastActivityAt    time.Time
	AbsoluteExpiresAt time.Time
}

// Handler provides Entra ID OIDC authentication and a self-service Web UI for personal PATs.
// OIDC discovery, JWKS rotation, ID Token signature/claim verification, and OAuth2+PKCE are
// delegated strictly to github.com/coreos/go-oidc/v3 and golang.org/x/oauth2.
type Handler struct {
	cfgHolder         *config.Holder
	store             *patstore.Store
	auditLogger       *audit.Logger
	verifier          *oidc.IDTokenVerifier
	oauth2Cfg         oauth2.Config
	loginAEAD         cipher.AEAD
	sessionAEAD       cipher.AEAD
	secureCookies     bool
	loginCookieName   string
	sessionCookieName string
	expectedOrigin    string
	httpClient        *http.Client
	authIPLimiter     *ratelimit.IPRateLimiter
	nowFn             func() time.Time

	mu            sync.Mutex
	sessions      map[string]*serverSession
	pendingStates map[string]time.Time
}

// Options configures optional HTTP client / clock overrides (primarily for tests).
type Options struct {
	HTTPClient *http.Client
	NowFn      func() time.Time
}

// New initializes the OIDC provider via discovery and prepares HKDF-derived encrypted session handling.
func New(ctx context.Context, cfgHolder *config.Holder, store *patstore.Store, auditLogger *audit.Logger, opts *Options) (*Handler, error) {
	cfg := cfgHolder.Get().OIDC
	clientSecret, err := config.LoadSecret(cfg.ClientSecretEnv)
	if err != nil {
		return nil, fmt.Errorf("oidc client secret (%s): %w", cfg.ClientSecretEnv, err)
	}
	sessionSecret, err := config.LoadSecret(cfg.SessionKeyEnv)
	if err != nil || len(sessionSecret) < 32 {
		return nil, fmt.Errorf("oidc session key (%s) must be set and at least 32 characters", cfg.SessionKeyEnv)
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

	// Derive independent AES-256-GCM subkeys via Go stdlib crypto/hkdf (ASVS v5.0 V11.3).
	loginAEAD, err := deriveAESGCM(sessionSecret, "foundry-proxy/oidc-login-state/v1")
	if err != nil {
		return nil, fmt.Errorf("derive login AEAD: %w", err)
	}
	sessionAEAD, err := deriveAESGCM(sessionSecret, "foundry-proxy/oidc-session/v1")
	if err != nil {
		return nil, fmt.Errorf("derive session AEAD: %w", err)
	}

	redirectParsed, _ := url.Parse(cfg.RedirectURL)
	secureCookies := redirectParsed == nil || strings.EqualFold(redirectParsed.Scheme, "https")
	expectedOrigin := ""
	if redirectParsed != nil && redirectParsed.Scheme != "" && redirectParsed.Host != "" {
		expectedOrigin = strings.ToLower(redirectParsed.Scheme) + "://" + strings.ToLower(redirectParsed.Host)
	}

	loginCookie := loginCookieBaseName
	sessionCookie := sessionCookieBaseName
	if secureCookies {
		// Enforce __Host- cookie prefix over HTTPS (ASVS v5.0 V3.3.1 / V3.3.3).
		loginCookie = "__Host-" + loginCookieBaseName
		sessionCookie = "__Host-" + sessionCookieBaseName
	}

	return &Handler{
		cfgHolder:         cfgHolder,
		store:             store,
		auditLogger:       auditLogger,
		verifier:          provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		oauth2Cfg: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: clientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.RedirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		loginAEAD:         loginAEAD,
		sessionAEAD:       sessionAEAD,
		secureCookies:     secureCookies,
		loginCookieName:   loginCookie,
		sessionCookieName: sessionCookie,
		expectedOrigin:    expectedOrigin,
		httpClient:        httpClient,
		authIPLimiter:     ratelimit.NewIPRateLimiter(),
		nowFn:             nowFn,
		sessions:          make(map[string]*serverSession),
		pendingStates:     make(map[string]time.Time),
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
	h.applyBaseSecurityHeaders(w)
	if !h.allowAuthEndpoint(r) {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "rate_limited", "remote="+r.RemoteAddr)
		http.Error(w, "too many login attempts", http.StatusTooManyRequests)
		return
	}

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
	expiresAt := h.nowFn().UTC().Add(loginStateTTL)

	cookieVal, err := sealJSON(h.loginAEAD, loginState{
		State:     state,
		Nonce:     nonce,
		Verifier:  verifier,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	h.recordPendingState(state, expiresAt)

	// Path must be "/" to satisfy __Host- cookie prefix rules over HTTPS.
	http.SetCookie(w, &http.Cookie{
		Name:     h.loginCookieName,
		Value:    cookieVal,
		Path:     "/",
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
	h.applyBaseSecurityHeaders(w)
	if !h.allowAuthEndpoint(r) {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "rate_limited", "remote="+r.RemoteAddr)
		http.Error(w, "too many login attempts", http.StatusTooManyRequests)
		return
	}

	if idpErr := strings.TrimSpace(r.URL.Query().Get("error")); idpErr != "" {
		h.clearCookie(w, h.loginCookieName)
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "idp_error", "code="+sanitizeLogToken(idpErr))
		http.Error(w, "authentication failed at identity provider", http.StatusUnauthorized)
		return
	}

	c, err := r.Cookie(h.loginCookieName)
	if err != nil {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "missing_login_state", "remote="+r.RemoteAddr)
		http.Error(w, "missing login state", http.StatusBadRequest)
		return
	}

	// Clear one-time login state cookie immediately.
	h.clearCookie(w, h.loginCookieName)

	var st loginState
	now := h.nowFn().UTC()
	if err := openJSON(h.loginAEAD, c.Value, &st); err != nil || now.After(st.ExpiresAt) {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "invalid_or_expired_state", "remote="+r.RemoteAddr)
		http.Error(w, "invalid or expired login state", http.StatusBadRequest)
		return
	}

	gotState := r.URL.Query().Get("state")
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(st.State)) != 1 {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "state_mismatch", "remote="+r.RemoteAddr)
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}

	// Enforce server-side single-use of OIDC state to prevent cookie replay (ASVS v5.0 V10.1).
	if !h.consumePendingState(st.State, now) {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "state_replayed_or_unknown", "remote="+r.RemoteAddr)
		http.Error(w, "invalid or already used login state", http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "missing_code", "remote="+r.RemoteAddr)
		http.Error(w, "missing authorization code", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	if h.httpClient != nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, h.httpClient)
	}
	tok, err := h.oauth2Cfg.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "token_exchange_failed", "remote="+r.RemoteAddr)
		http.Error(w, "token exchange failed", http.StatusUnauthorized)
		return
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "missing_id_token", "remote="+r.RemoteAddr)
		http.Error(w, "missing id_token", http.StatusUnauthorized)
		return
	}

	idToken, err := h.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "invalid_id_token", "remote="+r.RemoteAddr)
		http.Error(w, "invalid id_token", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(st.Nonce)) != 1 {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "nonce_mismatch", "remote="+r.RemoteAddr)
		http.Error(w, "nonce mismatch", http.StatusUnauthorized)
		return
	}

	var claims struct {
		PreferredUsername string `json:"preferred_username"`
		Email             string `json:"email"`
		Subject           string `json:"sub"`
	}
	if err := idToken.Claims(&claims); err != nil {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "claims_parse_failed", "remote="+r.RemoteAddr)
		http.Error(w, "failed to read id_token claims", http.StatusUnauthorized)
		return
	}

	// ASVS v5.0 V10.5.2: Identify users strictly by immutable `sub` claim (never mutable email/preferred_username).
	userID := strings.TrimSpace(firstNonEmpty(idToken.Subject, claims.Subject))
	if userID == "" {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "missing_subject", "remote="+r.RemoteAddr)
		http.Error(w, "unable to determine immutable user subject", http.StatusUnauthorized)
		return
	}
	displayName := firstNonEmpty(claims.PreferredUsername, claims.Email, userID)

	sessionID, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csrfToken, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	absTTL := h.sessionMaxLifetime()
	sess := &serverSession{
		SessionID:         sessionID,
		UserID:            userID,
		DisplayName:       displayName,
		CSRFToken:         csrfToken,
		CreatedAt:         now,
		LastActivityAt:    now,
		AbsoluteExpiresAt: now.Add(absTTL),
	}
	h.putSession(sess, now)

	sessCookieVal, err := sealJSON(h.sessionAEAD, sessionCookiePayload{
		SessionID: sessionID,
		UserID:    userID,
	})
	if err != nil {
		h.deleteSession(sessionID)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     h.sessionCookieName,
		Value:    sessCookieVal,
		Path:     "/",
		MaxAge:   int(absTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	h.auditLogger.LogControl(slog.LevelInfo, "oidc_login", userID, "", "success", "display_name="+sanitizeLogToken(displayName))
	http.Redirect(w, r, "/ui/", http.StatusFound)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	h.applyBaseSecurityHeaders(w)
	sess, ok := h.requireSession(w, r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.verifyOriginAndCSRF(r, sess) {
		http.Error(w, "invalid CSRF token or origin", http.StatusForbidden)
		return
	}
	// ASVS v5.0 V7.4.1: Invalidate session on the server side immediately so copied cookies cannot be reused.
	h.deleteSession(sess.SessionID)
	h.clearCookie(w, h.sessionCookieName)
	h.auditLogger.LogControl(slog.LevelInfo, "oidc_logout", sess.UserID, "", "success", "")
	http.Redirect(w, r, "/auth/login", http.StatusFound)
}

func (h *Handler) handleUI(w http.ResponseWriter, r *http.Request) {
	h.applyBaseSecurityHeaders(w)
	sess, ok := h.requireSession(w, r)
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusFound)
		return
	}
	h.renderDashboard(w, sess, "", "")
}

func (h *Handler) handleCreatePAT(w http.ResponseWriter, r *http.Request) {
	h.applyBaseSecurityHeaders(w)
	sess, ok := h.requireSession(w, r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.verifyOriginAndCSRF(r, sess) {
		http.Error(w, "invalid CSRF token or origin", http.StatusForbidden)
		return
	}

	cfg := h.cfgHolder.Get().OIDC
	ttlDays, err := strconv.Atoi(strings.TrimSpace(r.FormValue("ttl_days")))
	if err != nil || ttlDays < 1 || ttlDays > cfg.PATMaxTTLDays {
		http.Error(w, fmt.Sprintf("ttl_days must be between 1 and %d", cfg.PATMaxTTLDays), http.StatusBadRequest)
		return
	}
	label, err := validatePATLabel(r.FormValue("label"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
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
		DisplayName:   sess.DisplayName,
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
	h.applyBaseSecurityHeaders(w)
	sess, ok := h.requireSession(w, r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.verifyOriginAndCSRF(r, sess) {
		http.Error(w, "invalid CSRF token or origin", http.StatusForbidden)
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
		h.auditLogger.LogControl(slog.LevelWarn, "pat_revoke_denied", sess.UserID, keyID, "not_found_or_forbidden", "")
		http.Error(w, "key not found", http.StatusNotFound)
		return
	}

	h.auditLogger.LogControl(slog.LevelInfo, "pat_revoked", sess.UserID, keyID, "success", "")
	http.Redirect(w, r, "/ui/", http.StatusSeeOther)
}

func (h *Handler) requireSession(w http.ResponseWriter, r *http.Request) (*serverSession, bool) {
	c, err := r.Cookie(h.sessionCookieName)
	if err != nil {
		return nil, false
	}
	var payload sessionCookiePayload
	if err := openJSON(h.sessionAEAD, c.Value, &payload); err != nil || payload.SessionID == "" || payload.UserID == "" {
		h.clearCookie(w, h.sessionCookieName)
		return nil, false
	}

	now := h.nowFn().UTC()
	idleTimeout := h.sessionIdleTimeout()

	h.mu.Lock()
	sess, exists := h.sessions[payload.SessionID]
	if !exists || subtle.ConstantTimeCompare([]byte(sess.UserID), []byte(payload.UserID)) != 1 {
		h.mu.Unlock()
		h.clearCookie(w, h.sessionCookieName)
		return nil, false
	}
	if now.After(sess.AbsoluteExpiresAt) {
		delete(h.sessions, payload.SessionID)
		h.mu.Unlock()
		h.clearCookie(w, h.sessionCookieName)
		h.auditLogger.LogControl(slog.LevelInfo, "session_expired", sess.UserID, "", "absolute_timeout", "")
		return nil, false
	}
	if now.Sub(sess.LastActivityAt) > idleTimeout {
		delete(h.sessions, payload.SessionID)
		h.mu.Unlock()
		h.clearCookie(w, h.sessionCookieName)
		h.auditLogger.LogControl(slog.LevelInfo, "session_expired", sess.UserID, "", "idle_timeout", "")
		return nil, false
	}
	sess.LastActivityAt = now
	cp := *sess
	h.mu.Unlock()

	return &cp, true
}

func (h *Handler) verifyOriginAndCSRF(r *http.Request, sess *serverSession) bool {
	// Defense-in-depth origin checks (ASVS v5.0 V3.5).
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "sec_fetch_site_mismatch", "sec_fetch_site="+sanitizeLogToken(sfs))
			return false
		}
	}
	if origin := strings.ToLower(strings.TrimSpace(r.Header.Get("Origin"))); origin != "" && h.expectedOrigin != "" {
		if origin != h.expectedOrigin {
			h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "origin_mismatch", "origin="+sanitizeLogToken(origin))
			return false
		}
	}

	if err := r.ParseForm(); err != nil {
		h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "form_parse_failed", "")
		return false
	}
	got := r.FormValue("csrf_token")
	if len(got) == 0 || subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRFToken)) != 1 {
		h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "token_mismatch", "")
		return false
	}
	return true
}

func (h *Handler) allowAuthEndpoint(r *http.Request) bool {
	rpm := 60
	if cfg := h.cfgHolder.Get(); cfg != nil && cfg.Server.AuthFailureRPM > 0 {
		rpm = cfg.Server.AuthFailureRPM
	}
	return h.authIPLimiter.Allow(r.RemoteAddr, rpm)
}

func (h *Handler) sessionIdleTimeout() time.Duration {
	if cfg := h.cfgHolder.Get(); cfg != nil && cfg.OIDC.SessionIdleTimeoutMin > 0 {
		return time.Duration(cfg.OIDC.SessionIdleTimeoutMin) * time.Minute
	}
	return defaultIdleTimeout
}

func (h *Handler) sessionMaxLifetime() time.Duration {
	if cfg := h.cfgHolder.Get(); cfg != nil && cfg.OIDC.SessionMaxLifetimeMin > 0 {
		return time.Duration(cfg.OIDC.SessionMaxLifetimeMin) * time.Minute
	}
	return defaultAbsoluteTTL
}

func (h *Handler) putSession(sess *serverSession, now time.Time) {
	idle := h.sessionIdleTimeout()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sessions) >= maxTrackedSessions {
		for id, s := range h.sessions {
			if now.After(s.AbsoluteExpiresAt) || now.Sub(s.LastActivityAt) > idle {
				delete(h.sessions, id)
			}
		}
	}
	h.sessions[sess.SessionID] = sess
}

func (h *Handler) deleteSession(sessionID string) {
	h.mu.Lock()
	delete(h.sessions, sessionID)
	h.mu.Unlock()
}

func (h *Handler) recordPendingState(state string, expiresAt time.Time) {
	now := h.nowFn().UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.pendingStates) >= maxPendingStates {
		for k, exp := range h.pendingStates {
			if now.After(exp) {
				delete(h.pendingStates, k)
			}
		}
	}
	h.pendingStates[state] = expiresAt
}

func (h *Handler) consumePendingState(state string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	exp, ok := h.pendingStates[state]
	if !ok {
		return false
	}
	delete(h.pendingStates, state)
	return !now.After(exp)
}

func (h *Handler) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) applyBaseSecurityHeaders(w http.ResponseWriter) {
	hdr := w.Header()
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("X-Frame-Options", "DENY")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Pragma", "no-cache")
	if h.secureCookies {
		hdr.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func deriveAESGCM(secret, info string) (cipher.AEAD, error) {
	derivedKey, err := hkdf.Key(sha256.New, []byte(secret), nil, info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealJSON(aead cipher.AEAD, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, plain, nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openJSON(aead cipher.AEAD, encoded string, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	ns := aead.NonceSize()
	if len(raw) < ns {
		return errors.New("ciphertext too short")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], nil)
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

func validatePATLabel(raw string) (string, error) {
	label := strings.TrimSpace(raw)
	if utf8.RuneCountInString(label) > 64 {
		return "", errors.New("label must be at most 64 characters")
	}
	for _, r := range label {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("label must not contain control characters")
		}
	}
	return label, nil
}

func sanitizeLogToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if b.Len() >= 128 {
			break
		}
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

var uiTemplate = template.Must(template.New("dashboard").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Foundry LLM Proxy - Personal Access Tokens</title>
<style nonce="{{.StyleNonce}}">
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
    <span>Signed in as <strong>{{.DisplayName}}</strong> (<code>{{.UserID}}</code>)</span>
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

func (h *Handler) renderDashboard(w http.ResponseWriter, sess *serverSession, newToken, newKeyID string) {
	styleNonce, err := randomURLToken(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy",
		fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'", styleNonce))

	data := struct {
		UserID      string
		DisplayName string
		CSRFToken   string
		StyleNonce  string
		MaxTTLDays  int
		NewToken    string
		NewKeyID    string
		Records     []patstore.Record
	}{
		UserID:      sess.UserID,
		DisplayName: sess.DisplayName,
		CSRFToken:   sess.CSRFToken,
		StyleNonce:  styleNonce,
		MaxTTLDays:  h.cfgHolder.Get().OIDC.PATMaxTTLDays,
		NewToken:    newToken,
		NewKeyID:    newKeyID,
		Records:     h.store.ListByUser(sess.UserID),
	}
	_ = uiTemplate.Execute(w, data)
}
