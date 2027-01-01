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
	"io"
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
	"ms-llm-proxy/internal/budget"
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
	maxFormBodyBytes      = 64 * 1024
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
	budgetTracker     *budget.Tracker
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
	clientIP          *ratelimit.ClientIPResolver
	nowFn             func() time.Time

	mu            sync.Mutex
	sessions      map[string]*serverSession
	pendingStates map[string]time.Time
}

// Options configures optional dependencies and clock overrides.
type Options struct {
	HTTPClient    *http.Client
	NowFn         func() time.Time
	BudgetTracker *budget.Tracker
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
	var budgetTracker *budget.Tracker
	nowFn := time.Now
	if opts != nil {
		httpClient = opts.HTTPClient
		budgetTracker = opts.BudgetTracker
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
		cfgHolder:     cfgHolder,
		store:         store,
		budgetTracker: budgetTracker,
		auditLogger:   auditLogger,
		verifier:      provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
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
		clientIP:          ratelimit.NewClientIPResolver(),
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
	mux.HandleFunc("POST /ui/pats/revoke-all", h.handleRevokeAllPATs)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	h.applyBaseSecurityHeaders(w)
	clientAddr := h.resolveClientAddr(r)
	if !h.allowAuthEndpoint(clientAddr) {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "rate_limited", "remote="+clientAddr)
		w.Header().Set("Retry-After", strconv.Itoa(h.authRetryAfterSeconds(clientAddr)))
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
	//nolint:gosec // G124: Secure is controlled by h.secureCookies (true on HTTPS; false only in HTTP tests)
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
	clientAddr := h.resolveClientAddr(r)
	if !h.allowAuthEndpoint(clientAddr) {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "rate_limited", "remote="+clientAddr)
		w.Header().Set("Retry-After", strconv.Itoa(h.authRetryAfterSeconds(clientAddr)))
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
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "missing_login_state", "remote="+clientAddr)
		http.Error(w, "missing login state", http.StatusBadRequest)
		return
	}

	// Clear one-time login state cookie immediately.
	h.clearCookie(w, h.loginCookieName)

	var st loginState
	now := h.nowFn().UTC()
	if err := openJSON(h.loginAEAD, c.Value, &st); err != nil || now.After(st.ExpiresAt) {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "invalid_or_expired_state", "remote="+clientAddr)
		http.Error(w, "invalid or expired login state", http.StatusBadRequest)
		return
	}

	gotState := r.URL.Query().Get("state")
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(st.State)) != 1 {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "state_mismatch", "remote="+clientAddr)
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}

	// Enforce server-side single-use of OIDC state to prevent cookie replay (ASVS v5.0 V10.1).
	if !h.consumePendingState(st.State, now) {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "state_replayed_or_unknown", "remote="+clientAddr)
		http.Error(w, "invalid or already used login state", http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "missing_code", "remote="+clientAddr)
		http.Error(w, "missing authorization code", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	if h.httpClient != nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, h.httpClient)
	}
	tok, err := h.oauth2Cfg.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "token_exchange_failed", "remote="+clientAddr)
		http.Error(w, "token exchange failed", http.StatusUnauthorized)
		return
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "missing_id_token", "remote="+clientAddr)
		http.Error(w, "missing id_token", http.StatusUnauthorized)
		return
	}

	idToken, err := h.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "invalid_id_token", "remote="+clientAddr)
		http.Error(w, "invalid id_token", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(st.Nonce)) != 1 {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "nonce_mismatch", "remote="+clientAddr)
		http.Error(w, "nonce mismatch", http.StatusUnauthorized)
		return
	}

	var claims struct {
		PreferredUsername string          `json:"preferred_username"`
		Email             string          `json:"email"`
		Subject           string          `json:"sub"`
		TenantID          json.RawMessage `json:"tid"`
		AMR               json.RawMessage `json:"amr"`
		ACR               json.RawMessage `json:"acr"`
	}
	if err := idToken.Claims(&claims); err != nil {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "claims_parse_failed", "remote="+clientAddr)
		http.Error(w, "failed to read id_token claims", http.StatusUnauthorized)
		return
	}

	// ASVS v5.0 V10.5.2: Identify users strictly by immutable `sub` claim (never mutable email/preferred_username).
	userID := strings.TrimSpace(firstNonEmpty(idToken.Subject, claims.Subject))
	if userID == "" {
		h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", "anonymous", "", "missing_subject", "remote="+clientAddr)
		http.Error(w, "unable to determine immutable user subject", http.StatusUnauthorized)
		return
	}

	// ASVS v5.0 Level 3 (V6.5/V6.7, V9.2): Enforce optional Entra ID tenant, AMR, and ACR claim policies.
	// Policy claims are decoded only when their corresponding policy list is configured, preserving
	// backwards compatibility when optional policies are disabled while remaining fail-closed when enabled.
	oidcCfg := h.cfgHolder.Get().OIDC
	if len(oidcCfg.AllowedTenantIDs) > 0 {
		tid, ok := decodeStringClaim(claims.TenantID)
		if !ok || !containsFoldTrimmed(oidcCfg.AllowedTenantIDs, tid) {
			h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", userID, "", "tenant_not_allowed", "tid="+sanitizeLogToken(tid))
			http.Error(w, "tenant is not permitted by security policy", http.StatusForbidden)
			return
		}
	}
	if len(oidcCfg.RequiredAMR) > 0 {
		amr, ok := decodeStringSliceClaim(claims.AMR)
		if !ok {
			h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", userID, "", "amr_requirement_unmet", "invalid_or_missing_amr")
			http.Error(w, "authentication method does not meet security policy", http.StatusForbidden)
			return
		}
		for _, reqMethod := range oidcCfg.RequiredAMR {
			if !containsFoldTrimmed(amr, reqMethod) {
				h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", userID, "", "amr_requirement_unmet", "missing="+sanitizeLogToken(reqMethod))
				http.Error(w, "authentication method does not meet security policy", http.StatusForbidden)
				return
			}
		}
	}
	if len(oidcCfg.RequiredACR) > 0 {
		acr, ok := decodeStringClaim(claims.ACR)
		if !ok || !containsExactTrimmed(oidcCfg.RequiredACR, acr) {
			h.auditLogger.LogControl(slog.LevelWarn, "oidc_login_failed", userID, "", "acr_requirement_unmet", "acr="+sanitizeLogToken(acr))
			http.Error(w, "authentication context class does not meet security policy", http.StatusForbidden)
			return
		}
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

	//nolint:gosec // G124: Secure is controlled by h.secureCookies (true on HTTPS; false only in HTTP tests)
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
		h.renderSessionExpired(w)
		return
	}
	if !h.verifyOriginAndCSRF(w, r, sess) {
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
		h.renderSessionExpired(w)
		return
	}
	if !h.verifyOriginAndCSRF(w, r, sess) {
		return
	}

	cfg := h.cfgHolder.Get().OIDC
	now := h.nowFn().UTC()
	maxPATs := cfg.EffectiveMaxPATsPerUser()

	ttlDays, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("ttl_days")))
	if err != nil || ttlDays < 1 || ttlDays > cfg.PATMaxTTLDays {
		http.Error(w, fmt.Sprintf("ttl_days must be between 1 and %d", cfg.PATMaxTTLDays), http.StatusBadRequest)
		return
	}
	label, err := validatePATLabel(r.PostFormValue("label"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Optional least-privilege model scoping (ASVS v5.0 V8.2):
	// Users may narrow a PAT to a strict subset of default_allowed_models, never widen it.
	allowedModels := slices.Clone(cfg.DefaultAllowedModels)
	if requested := r.PostForm["models"]; len(requested) > 0 {
		scoped := make([]string, 0, len(requested))
		seen := make(map[string]struct{}, len(requested))
		for _, m := range requested {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			if !slices.Contains(cfg.DefaultAllowedModels, m) {
				http.Error(w, "requested model scope is not permitted", http.StatusBadRequest)
				return
			}
			if _, dup := seen[m]; !dup {
				seen[m] = struct{}{}
				scoped = append(scoped, m)
			}
		}
		if len(scoped) == 0 {
			http.Error(w, "at least one allowed model must be selected", http.StatusBadRequest)
			return
		}
		allowedModels = scoped
	}

	fullToken, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		http.Error(w, "failed to generate key", http.StatusInternalServerError)
		return
	}

	rec := patstore.Record{
		KeyID:         keyID,
		UserID:        sess.UserID,
		DisplayName:   sess.DisplayName,
		APIKeySHA256:  shaHex,
		Label:         label,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Duration(ttlDays) * 24 * time.Hour),
		RPMLimit:      cfg.DefaultRPMLimit,
		TPMLimit:      cfg.DefaultTPMLimit,
		MaxConcurrent: cfg.DefaultMaxConcurrentRequests,
		AllowedModels: allowedModels,
	}
	if err := h.store.CreateWithLimit(rec, maxPATs, now); err != nil {
		if errors.Is(err, patstore.ErrPATLimitExceeded) {
			active := h.store.CountActiveByUser(sess.UserID, now)
			h.auditLogger.LogControl(slog.LevelWarn, "pat_issue_denied", sess.UserID, "", "max_pats_reached", fmt.Sprintf("active=%d max=%d", active, maxPATs))
			http.Error(w, fmt.Sprintf("maximum number of active PATs (%d) reached; revoke an existing token first", maxPATs), http.StatusBadRequest)
			return
		}
		h.auditLogger.LogControl(slog.LevelError, "pat_issued", sess.UserID, keyID, "failed", err.Error())
		http.Error(w, "failed to persist PAT", http.StatusInternalServerError)
		return
	}

	h.auditLogger.LogControl(slog.LevelInfo, "pat_issued", sess.UserID, keyID, "success", fmt.Sprintf("ttl_days=%d models=%d", ttlDays, len(allowedModels)))
	h.renderDashboard(w, sess, fullToken, keyID)
}

func (h *Handler) handleRevokePAT(w http.ResponseWriter, r *http.Request) {
	h.applyBaseSecurityHeaders(w)
	sess, ok := h.requireSession(w, r)
	if !ok {
		h.renderSessionExpired(w)
		return
	}
	if !h.verifyOriginAndCSRF(w, r, sess) {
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

func (h *Handler) handleRevokeAllPATs(w http.ResponseWriter, r *http.Request) {
	h.applyBaseSecurityHeaders(w)
	sess, ok := h.requireSession(w, r)
	if !ok {
		h.renderSessionExpired(w)
		return
	}
	if !h.verifyOriginAndCSRF(w, r, sess) {
		return
	}

	revokedIDs, err := h.store.RevokeAllByUserWithIDs(sess.UserID, h.nowFn().UTC())
	if err != nil {
		h.auditLogger.LogControl(slog.LevelError, "pat_revoked_all", sess.UserID, "", "failed", err.Error())
		http.Error(w, "failed to revoke PATs", http.StatusInternalServerError)
		return
	}

	detail := fmt.Sprintf("count=%d", len(revokedIDs))
	if len(revokedIDs) > 0 {
		detail = fmt.Sprintf("count=%d key_ids=%s", len(revokedIDs), strings.Join(revokedIDs, ","))
	}
	h.auditLogger.LogControl(slog.LevelInfo, "pat_revoked_all", sess.UserID, "", "success", detail)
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

func (h *Handler) verifyOriginAndCSRF(w http.ResponseWriter, r *http.Request, sess *serverSession) bool {
	// Defense-in-depth origin checks (ASVS v5.0 V3.5).
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "sec_fetch_site_mismatch", "sec_fetch_site="+sanitizeLogToken(sfs))
			http.Error(w, "invalid CSRF token or origin", http.StatusForbidden)
			return false
		}
	}
	if origin := strings.ToLower(strings.TrimSpace(r.Header.Get("Origin"))); origin != "" && h.expectedOrigin != "" {
		if origin != h.expectedOrigin {
			h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "origin_mismatch", "origin="+sanitizeLogToken(origin))
			http.Error(w, "invalid CSRF token or origin", http.StatusForbidden)
			return false
		}
	}

	// Enforce a strict 64KB cap on UI form bodies regardless of Content-Type (ASVS v5.0 V2.1 / V4.1).
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "form_too_large", "")
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return false
		}
		h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "form_parse_failed", "")
		http.Error(w, "invalid CSRF token or origin", http.StatusForbidden)
		return false
	}
	if r.Body != nil {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "form_too_large", "")
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return false
			}
			h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "form_parse_failed", "")
			http.Error(w, "invalid CSRF token or origin", http.StatusForbidden)
			return false
		}
	}
	got := r.PostFormValue("csrf_token")
	if len(got) == 0 || subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRFToken)) != 1 {
		h.auditLogger.LogControl(slog.LevelWarn, "csrf_rejected", sess.UserID, "", "token_mismatch", "")
		http.Error(w, "invalid CSRF token or origin", http.StatusForbidden)
		return false
	}
	return true
}

func (h *Handler) resolveClientAddr(r *http.Request) string {
	return h.clientIP.Resolve(h.cfgHolder.Get(), r)
}

func (h *Handler) authEndpointRPM() int {
	rpm := 60
	if cfg := h.cfgHolder.Get(); cfg != nil && cfg.Server.AuthFailureRPM > 0 {
		rpm = cfg.Server.AuthFailureRPM
	}
	return rpm
}

func (h *Handler) allowAuthEndpoint(clientAddr string) bool {
	return h.authIPLimiter.Allow(clientAddr, h.authEndpointRPM())
}

func (h *Handler) authRetryAfterSeconds(clientAddr string) int {
	return h.authIPLimiter.RetryAfterSeconds(clientAddr, h.authEndpointRPM())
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
		// Fallback oldest-activity eviction to guarantee bounded memory under flood conditions.
		for len(h.sessions) >= maxTrackedSessions {
			var oldestID string
			var oldestAt time.Time
			for id, s := range h.sessions {
				if oldestID == "" || s.LastActivityAt.Before(oldestAt) {
					oldestID = id
					oldestAt = s.LastActivityAt
				}
			}
			if oldestID == "" {
				break
			}
			delete(h.sessions, oldestID)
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
		// Fallback earliest-expiry eviction to guarantee bounded memory under /auth/login flood.
		for len(h.pendingStates) >= maxPendingStates {
			var oldestKey string
			var oldestExp time.Time
			for k, exp := range h.pendingStates {
				if oldestKey == "" || exp.Before(oldestExp) {
					oldestKey = k
					oldestExp = exp
				}
			}
			if oldestKey == "" {
				break
			}
			delete(h.pendingStates, oldestKey)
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
	//nolint:gosec // G124: Secure is controlled by h.secureCookies (true on HTTPS; false only in HTTP tests)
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

func decodeStringClaim(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	s = strings.TrimSpace(s)
	return s, s != ""
}

func decodeStringSliceClaim(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err != nil || arr == nil {
		return nil, false
	}
	return arr, true
}

func containsFoldTrimmed(list []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}

func containsExactTrimmed(list []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, item := range list {
		if strings.TrimSpace(item) == target {
			return true
		}
	}
	return false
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

type patViewRecord struct {
	patstore.Record
	Expired    bool
	Status     string
	ModelsText string
}

var sessionExpiredTemplate = template.Must(template.New("session_expired").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Session Expired - Foundry LLM Proxy</title>
<style nonce="{{.StyleNonce}}">
body { font-family: system-ui, sans-serif; max-width: 600px; margin: 3rem auto; padding: 0 1rem; color: #1f2937; }
.card { border: 1px solid #d1d5db; border-radius: 6px; padding: 1.5rem; background: #f9fafb; }
a.btn { display: inline-block; margin-top: 1rem; padding: 0.5rem 1rem; background: #2563eb; color: #ffffff; text-decoration: none; border-radius: 4px; }
</style>
</head>
<body>
<div class="card">
  <h1>Session Expired</h1>
  <p>Your session has expired or you are not signed in. Please sign in again to continue.</p>
  <a class="btn" href="/auth/login">Sign in again</a>
</div>
</body>
</html>
`))

var uiTemplate = template.Must(template.New("dashboard").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Foundry LLM Proxy - Personal Access Tokens</title>
<style nonce="{{.StyleNonce}}">
body { font-family: system-ui, sans-serif; max-width: 860px; margin: 2rem auto; padding: 0 1rem; color: #1f2937; }
table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
th, td { border: 1px solid #d1d5db; padding: 0.5rem; text-align: left; }
.token-box { background: #fef3c7; border: 1px solid #f59e0b; padding: 1rem; margin: 1rem 0; word-break: break-all; }
.budget-box { background: #f9fafb; border: 1px solid #d1d5db; padding: 0.75rem 1rem; margin: 1rem 0; }
.budget-exceeded { color: #b91c1c; font-weight: 600; }
.snippet { background: #f3f4f6; border: 1px solid #d1d5db; padding: 0.75rem; overflow-x: auto; font-size: 0.875rem; }
.bar { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }
.meta { font-size: 0.875rem; color: #4b5563; margin: 0.5rem 0 1rem; }
.status-active { color: #065f46; font-weight: 600; }
.status-expired { color: #92400e; font-weight: 600; }
.status-revoked { color: #991b1b; font-weight: 600; }
.copy-row { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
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
<p class="meta">Session expires: <strong>{{.SessionExpiresAt}}</strong> (idle timeout: {{.SessionIdleMin}} min)</p>
{{if .ShowBudget}}
<div class="budget-box">
  <h2>Usage &amp; Budget</h2>
  <p>
    Monthly ({{.Budget.MonthKey}} {{.Budget.Timezone}}):
    <strong>{{.MonthlySpentText}}</strong>
    {{if .HasMonthlyLimit}}/ {{.MonthlyLimitText}}{{else}}(Unlimited){{end}}
    {{if .MonthlyExceeded}}<span class="budget-exceeded">[Limit Reached]</span>{{end}}
  </p>
  {{if .ShowDaily}}
  <p>
    Daily ({{.Budget.DayKey}} {{.Budget.Timezone}}):
    <strong>{{.DailySpentText}}</strong>
    {{if .HasDailyLimit}}/ {{.DailyLimitText}}{{else}}(Unlimited){{end}}
    {{if .DailyExceeded}}<span class="budget-exceeded">[Limit Reached]</span>{{end}}
  </p>
  {{end}}
  {{if .Budget.ByModel}}
  <table>
    <thead><tr><th>Model</th><th>Requests</th><th>Prompt Tokens</th><th>Completion Tokens</th><th>Monthly Spend</th></tr></thead>
    <tbody>
    {{range .Budget.ByModel}}
      <tr>
        <td><code>{{.Model}}</code></td>
        <td>{{.RequestCount}}</td>
        <td>{{.PromptTokens}}</td>
        <td>{{.CompletionTokens}}</td>
        <td>${{printf "%.4f" .MonthlySpentUSD}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{end}}
</div>
{{end}}
{{if .NewToken}}
<div class="token-box">
  <strong>New Personal Access Token ({{.NewKeyID}}) - Shown Once Only:</strong>
  <div class="copy-row">
    <code id="new-pat-token">{{.NewToken}}</code>
    <button type="button" id="copy-pat-btn">Copy Token</button>
    <span id="copy-pat-status" aria-live="polite"></span>
  </div>
  {{if .APIBaseURL}}
  <p>Quick setup:</p>
  <pre class="snippet" id="pat-env-snippet">export OPENAI_BASE_URL="{{.APIBaseURL}}"
export OPENAI_API_KEY="{{.NewToken}}"</pre>
  <button type="button" id="copy-snippet-btn">Copy Env Snippet</button>
  {{end}}
</div>
{{end}}
<h2>Issue New PAT</h2>
<form method="POST" action="/ui/pats">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <label>Label: <input type="text" name="label" maxlength="64" placeholder="e.g. opencode-dev"></label>
  <label>TTL (days, max {{.MaxTTLDays}}): <input type="number" name="ttl_days" min="1" max="{{.MaxTTLDays}}" value="{{.DefaultTTLDays}}" required></label>
  {{if .DefaultModels}}
  <div>
    <span>Allowed Models (optional subset):</span>
    {{range .DefaultModels}}
    <label><input type="checkbox" name="models" value="{{.}}" checked> <code>{{.}}</code></label>
    {{end}}
  </div>
  {{end}}
  <button type="submit">Issue Token</button>
</form>
<div class="bar">
  <h2>Your Tokens</h2>
  {{if .HasActivePATs}}
  <form method="POST" action="/ui/pats/revoke-all">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <button type="submit">Revoke All Active Tokens</button>
  </form>
  {{end}}
</div>
<table>
  <thead><tr><th>Key ID</th><th>Label</th><th>Models</th><th>Created (UTC)</th><th>Expires (UTC)</th><th>Status</th><th>Action</th></tr></thead>
  <tbody>
  {{range .Records}}
    <tr>
      <td><code>{{.KeyID}}</code></td>
      <td>{{.Label}}</td>
      <td><code>{{.ModelsText}}</code></td>
      <td>{{.CreatedAt.Format "2006-01-02 15:04:05"}}</td>
      <td>{{.ExpiresAt.Format "2006-01-02 15:04:05"}}</td>
      <td>
        {{if .Revoked}}<span class="status-revoked">Revoked</span>{{else if .Expired}}<span class="status-expired">Expired</span>{{else}}<span class="status-active">Active</span>{{end}}
      </td>
      <td>
        {{if and (not .Revoked) (not .Expired)}}
        <form method="POST" action="/ui/pats/revoke">
          <input type="hidden" name="csrf_token" value="{{$.CSRFToken}}">
          <input type="hidden" name="key_id" value="{{.KeyID}}">
          <button type="submit">Revoke</button>
        </form>
        {{end}}
      </td>
    </tr>
  {{else}}
    <tr><td colspan="7">No tokens issued yet.</td></tr>
  {{end}}
  </tbody>
</table>
{{if .NewToken}}
<script nonce="{{.ScriptNonce}}">
(function () {
  function bindCopy(btnId, srcId, statusId) {
    var btn = document.getElementById(btnId);
    var src = document.getElementById(srcId);
    var st = document.getElementById(statusId);
    if (!btn || !src || !navigator.clipboard) return;
    btn.addEventListener("click", function () {
      navigator.clipboard.writeText(src.textContent || "").then(function () {
        if (st) st.textContent = "Copied!";
      });
    });
  }
  bindCopy("copy-pat-btn", "new-pat-token", "copy-pat-status");
  bindCopy("copy-snippet-btn", "pat-env-snippet", "copy-pat-status");
})();
</script>
{{end}}
</body>
</html>
`))

func (h *Handler) renderSessionExpired(w http.ResponseWriter) {
	styleNonce, err := randomURLToken(16)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy",
		fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'", styleNonce))
	w.WriteHeader(http.StatusUnauthorized)
	_ = sessionExpiredTemplate.Execute(w, struct{ StyleNonce string }{StyleNonce: styleNonce})
}

func (h *Handler) renderDashboard(w http.ResponseWriter, sess *serverSession, newToken, newKeyID string) {
	styleNonce, err := randomURLToken(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var scriptNonce string
	csp := fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'", styleNonce)
	if newToken != "" {
		scriptNonce, err = randomURLToken(16)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		csp = fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; script-src 'nonce-%s'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'", styleNonce, scriptNonce)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", csp)

	cfg := h.cfgHolder.Get()
	now := h.nowFn().UTC()
	var (
		showBudget      bool
		showDaily       bool
		snap            budget.Snapshot
		hasMonthlyLimit bool
		hasDailyLimit   bool
		monthlyExceeded bool
		dailyExceeded   bool
	)
	if h.budgetTracker != nil {
		monthlyLimit, dailyLimit := cfg.ResolveUserBudget(sess.UserID, true)
		snap = h.budgetTracker.GetSnapshot(sess.UserID, now, cfg.BudgetLocation(), monthlyLimit, dailyLimit)
		hasMonthlyLimit = monthlyLimit > 0
		hasDailyLimit = dailyLimit > 0
		showBudget = hasMonthlyLimit || hasDailyLimit || snap.MonthlySpentUSD > 0 || snap.DailySpentUSD > 0 || snap.RequestCount > 0
		showDaily = hasDailyLimit || snap.DailySpentUSD > 0
		monthlyExceeded = hasMonthlyLimit && budget.USDToNanoUSD(snap.MonthlySpentUSD) >= budget.USDToNanoUSD(monthlyLimit)
		dailyExceeded = hasDailyLimit && budget.USDToNanoUSD(snap.DailySpentUSD) >= budget.USDToNanoUSD(dailyLimit)
	}

	rawRecords := h.store.ListByUser(sess.UserID)
	viewRecords := make([]patViewRecord, 0, len(rawRecords))
	hasActivePATs := false
	for _, rec := range rawRecords {
		expired := !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt)
		status := "Active"
		if rec.Revoked {
			status = "Revoked"
		} else if expired {
			status = "Expired"
		} else {
			hasActivePATs = true
		}
		viewRecords = append(viewRecords, patViewRecord{
			Record:     rec,
			Expired:    expired,
			Status:     status,
			ModelsText: strings.Join(rec.AllowedModels, ", "),
		})
	}

	maxTTLDays := cfg.OIDC.PATMaxTTLDays
	defaultTTLDays := 90
	if maxTTLDays > 0 && maxTTLDays < defaultTTLDays {
		defaultTTLDays = maxTTLDays
	}

	apiBaseURL := ""
	if h.expectedOrigin != "" {
		apiBaseURL = h.expectedOrigin + "/v1"
	}

	data := struct {
		UserID           string
		DisplayName      string
		CSRFToken        string
		StyleNonce       string
		ScriptNonce      string
		MaxTTLDays       int
		DefaultTTLDays   int
		DefaultModels    []string
		SessionExpiresAt string
		SessionIdleMin   int
		APIBaseURL       string
		NewToken         string
		NewKeyID         string
		Records          []patViewRecord
		HasActivePATs    bool
		ShowBudget       bool
		ShowDaily        bool
		Budget           budget.Snapshot
		HasMonthlyLimit  bool
		HasDailyLimit    bool
		MonthlyExceeded  bool
		DailyExceeded    bool
		MonthlySpentText string
		MonthlyLimitText string
		DailySpentText   string
		DailyLimitText   string
	}{
		UserID:           sess.UserID,
		DisplayName:      sess.DisplayName,
		CSRFToken:        sess.CSRFToken,
		StyleNonce:       styleNonce,
		ScriptNonce:      scriptNonce,
		MaxTTLDays:       maxTTLDays,
		DefaultTTLDays:   defaultTTLDays,
		DefaultModels:    cfg.OIDC.DefaultAllowedModels,
		SessionExpiresAt: sess.AbsoluteExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC"),
		SessionIdleMin:   int(h.sessionIdleTimeout() / time.Minute),
		APIBaseURL:       apiBaseURL,
		NewToken:         newToken,
		NewKeyID:         newKeyID,
		Records:          viewRecords,
		HasActivePATs:    hasActivePATs,
		ShowBudget:       showBudget,
		ShowDaily:        showDaily,
		Budget:           snap,
		HasMonthlyLimit:  hasMonthlyLimit,
		HasDailyLimit:    hasDailyLimit,
		MonthlyExceeded:  monthlyExceeded,
		DailyExceeded:    dailyExceeded,
		MonthlySpentText: fmt.Sprintf("$%.4f", snap.MonthlySpentUSD),
		MonthlyLimitText: fmt.Sprintf("$%.2f", snap.MonthlyLimitUSD),
		DailySpentText:   fmt.Sprintf("$%.4f", snap.DailySpentUSD),
		DailyLimitText:   fmt.Sprintf("$%.2f", snap.DailyLimitUSD),
	}
	_ = uiTemplate.Execute(w, data)
}
