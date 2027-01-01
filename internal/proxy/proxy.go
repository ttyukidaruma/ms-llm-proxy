package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/guardrail"
	"ms-llm-proxy/internal/metrics"
	"ms-llm-proxy/internal/ratelimit"
	"ms-llm-proxy/internal/router"
	"ms-llm-proxy/internal/tlsutil"
)

// Handler implements the Microsoft Foundry LLM reverse proxy HTTP endpoints.
type Handler struct {
	cfgHolder   *config.Holder
	auth        *auth.Authenticator
	limiter     *ratelimit.Limiter
	authFailLim *ratelimit.IPRateLimiter
	clientIP    *ratelimit.ClientIPResolver
	auditLogger *audit.Logger
	foundryAuth foundry.AuthProvider
	budget      *budget.Tracker
	router      *router.Router
	guardrails  *guardrail.Engine
	metrics     *metrics.Registry
	nowFn       func() time.Time
	transport   *http.Transport
}

// Option configures optional Handler dependencies.
type Option func(*Handler)

// WithBudgetTracker enables per-user spending limit enforcement and cost tracking.
func WithBudgetTracker(tracker *budget.Tracker) Option {
	return func(h *Handler) {
		h.budget = tracker
	}
}

// WithRouter injects a custom multi-deployment Router (e.g. with a test clock).
func WithRouter(r *router.Router) Option {
	return func(h *Handler) {
		if r != nil {
			h.router = r
		}
	}
}

// WithMetrics enables Prometheus metrics collection across proxy routes.
func WithMetrics(reg *metrics.Registry) Option {
	return func(h *Handler) {
		h.metrics = reg
	}
}

// WithNowFunc overrides the wall clock used for auth expiration and budget periods (intended for tests).
func WithNowFunc(fn func() time.Time) Option {
	return func(h *Handler) {
		if fn != nil {
			h.nowFn = fn
		}
	}
}

// NewHandler initializes a Handler with a configured upstream HTTP transport.
func NewHandler(
	cfgHolder *config.Holder,
	authenticator *auth.Authenticator,
	limiter *ratelimit.Limiter,
	auditLogger *audit.Logger,
	foundryAuth foundry.AuthProvider,
	opts ...Option,
) (*Handler, error) {
	cfg := cfgHolder.Get()
	clientTLS, err := tlsutil.NewClientTLSConfig(cfg.Foundry.RootCAFile)
	if err != nil {
		return nil, fmt.Errorf("upstream TLS config: %w", err)
	}

	proxyFunc := http.ProxyFromEnvironment
	if cfg.Foundry.ProxyURL != "" {
		parsedProxy, err := url.Parse(cfg.Foundry.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("parse foundry.proxy_url: %w", err)
		}
		proxyFunc = http.ProxyURL(parsedProxy)
	}

	tr := &http.Transport{
		Proxy:                 proxyFunc,
		TLSClientConfig:       clientTLS,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: time.Duration(cfg.Server.UpstreamResponseHeaderTimeoutSec) * time.Second,
	}

	h := &Handler{
		cfgHolder:   cfgHolder,
		auth:        authenticator,
		limiter:     limiter,
		authFailLim: ratelimit.NewIPRateLimiter(),
		clientIP:    ratelimit.NewClientIPResolver(),
		auditLogger: auditLogger,
		foundryAuth: foundryAuth,
		router:      router.New(),
		guardrails:  guardrail.NewEngine(),
		nowFn:       time.Now,
		transport:   tr,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h, nil
}

// RegisterRoutes registers health, usage, model catalog, and LLM API routes on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("GET /readyz", h.handleReadyz)
	mux.HandleFunc("GET /v1/models", h.handleModels)
	mux.HandleFunc("GET /v1/models/{model}", h.handleGetModel)
	mux.HandleFunc("GET /v1/me/usage", h.handleMyUsage)
	mux.HandleFunc("POST /v1/chat/completions", h.handleLLMProxy)
	mux.HandleFunc("POST /v1/responses", h.handleLLMProxy)
	mux.HandleFunc("POST /v1/embeddings", h.handleLLMProxy)
}

func (h *Handler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if !h.auditLogger.IsHealthy() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "not_ready",
			"reason": "audit_spool_unhealthy",
		})
		return
	}
	if err := h.foundryAuth.CheckReady(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "not_ready",
			"reason": "foundry_auth_unavailable",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (h *Handler) authenticateReadEndpoint(
	w http.ResponseWriter,
	r *http.Request,
	now time.Time,
	realStart time.Time,
	reqID string,
	cfg *config.Config,
) (*auth.Principal, string, func(), bool) {
	w.Header().Set("X-Request-Id", reqID)
	clientAddr := h.clientIP.Resolve(cfg, r)
	if h.authFailLim.IsLimited(clientAddr, cfg.Server.AuthFailureRPM) {
		h.logReject(now, realStart, reqID, "", "", clientAddr, r, "", "", "", http.StatusTooManyRequests, "auth_rate_limited", "too many authentication failures from client IP")
		h.metrics.ObserveRequest(r.URL.Path, "", "auth_rate_limited", http.StatusTooManyRequests, time.Since(realStart))
		retryAfter := h.authFailLim.RetryAfterSeconds(clientAddr, cfg.Server.AuthFailureRPM)
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeOpenAIError(w, http.StatusTooManyRequests, "rate_limit_error", "Too many authentication failures. Please try again later.")
		return nil, "", nil, false
	}

	rawToken, err := auth.ExtractBearer(r.Header.Get("Authorization"))
	if err != nil {
		h.authFailLim.Allow(clientAddr, cfg.Server.AuthFailureRPM)
		h.logReject(now, realStart, reqID, "", "", clientAddr, r, "", "", "", http.StatusUnauthorized, "auth_failed", err.Error())
		h.metrics.ObserveRequest(r.URL.Path, "", "auth_failed", http.StatusUnauthorized, time.Since(realStart))
		writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "Invalid or missing API key.")
		return nil, "", nil, false
	}
	principal, keyID, err := h.auth.Authenticate(rawToken, now)
	if err != nil {
		h.authFailLim.Allow(clientAddr, cfg.Server.AuthFailureRPM)
		h.logReject(now, realStart, reqID, "", keyID, clientAddr, r, "", "", "", http.StatusUnauthorized, "auth_failed", err.Error())
		h.metrics.ObserveRequest(r.URL.Path, "", "auth_failed", http.StatusUnauthorized, time.Since(realStart))
		writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "Invalid, revoked, or expired API key.")
		return nil, "", nil, false
	}

	releaseLimit, quota, err := h.limiter.AcquireWithTPM(principal.UserID, principal.RPMLimit, 0, principal.MaxConcurrent)
	if err != nil {
		applyRateLimitHeaders(w.Header(), quota)
		h.logReject(now, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, "", "", "", http.StatusTooManyRequests, "rate_limited", err.Error())
		h.metrics.ObserveRequest(r.URL.Path, "", "rate_limited", http.StatusTooManyRequests, time.Since(realStart))
		h.writeRateLimitError(w, principal.UserID, quota, err)
		return nil, "", nil, false
	}
	applyRateLimitHeaders(w.Header(), quota)
	return principal, clientAddr, releaseLimit, true
}

func (h *Handler) handleModels(w http.ResponseWriter, r *http.Request) {
	realStart := time.Now()
	now := h.nowFn().UTC()
	reqID := audit.NewRequestID(now)
	cfg := h.cfgHolder.Get()

	principal, _, releaseLimit, ok := h.authenticateReadEndpoint(w, r, now, realStart, reqID, cfg)
	if !ok {
		return
	}
	defer releaseLimit()

	modelSet := make(map[string]struct{}, len(cfg.Foundry.ModelMappings))
	for name, mapping := range cfg.Foundry.ModelMappings {
		if principal.AllowsModel(name) {
			modelSet[name] = struct{}{}
		}
		for _, alias := range mapping.Aliases {
			alias = strings.TrimSpace(alias)
			if alias != "" && (principal.AllowsModel(alias) || principal.AllowsModel(name)) {
				modelSet[alias] = struct{}{}
			}
		}
	}
	models := make([]string, 0, len(modelSet))
	for name := range modelSet {
		models = append(models, name)
	}
	slices.Sort(models)

	type modelObj struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		OwnedBy string `json:"owned_by"`
	}
	data := make([]modelObj, 0, len(models))
	for _, m := range models {
		data = append(data, modelObj{
			ID:      m,
			Object:  "model",
			OwnedBy: "microsoft-foundry",
		})
	}
	h.metrics.ObserveRequest(r.URL.Path, "", "ok", http.StatusOK, time.Since(realStart))
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   data,
	})
}

func (h *Handler) handleGetModel(w http.ResponseWriter, r *http.Request) {
	realStart := time.Now()
	now := h.nowFn().UTC()
	reqID := audit.NewRequestID(now)
	cfg := h.cfgHolder.Get()

	principal, clientAddr, releaseLimit, ok := h.authenticateReadEndpoint(w, r, now, realStart, reqID, cfg)
	if !ok {
		return
	}
	defer releaseLimit()

	model := strings.TrimSpace(r.PathValue("model"))
	if model == "" {
		h.metrics.ObserveRequest(r.URL.Path, "", "invalid_request", http.StatusBadRequest, time.Since(realStart))
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Model ID is required.")
		return
	}

	canonical, exists := cfg.CanonicalModelName(model)
	allowed := principal.AllowsModel(model) || (exists && principal.AllowsModel(canonical))
	if !allowed {
		h.logReject(now, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, model, "", "", http.StatusForbidden, "forbidden", "model not allowed")
		h.metrics.ObserveRequest(r.URL.Path, "", "forbidden", http.StatusForbidden, time.Since(realStart))
		writeOpenAIError(w, http.StatusForbidden, "permission_error", "Model is not permitted for this user.")
		return
	}
	if !exists {
		h.logReject(now, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, model, "", "", http.StatusNotFound, "model_not_found", "model not mapped")
		h.metrics.ObserveRequest(r.URL.Path, "", "model_not_found", http.StatusNotFound, time.Since(realStart))
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", "Requested model is not configured.")
		return
	}

	h.metrics.ObserveRequest(r.URL.Path, canonical, "ok", http.StatusOK, time.Since(realStart))
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       model,
		"object":   "model",
		"owned_by": "microsoft-foundry",
	})
}

// handleMyUsage returns ONLY the authenticated caller's own spend, token totals, per-model breakdown,
// and effective rate/budget quotas (ASVS v5.0 V8.2/V8.3: zero IDOR, V14.3: Cache-Control: no-store).
func (h *Handler) handleMyUsage(w http.ResponseWriter, r *http.Request) {
	realStart := time.Now()
	now := h.nowFn().UTC()
	reqID := audit.NewRequestID(now)
	cfg := h.cfgHolder.Get()

	principal, _, releaseLimit, ok := h.authenticateReadEndpoint(w, r, now, realStart, reqID, cfg)
	if !ok {
		return
	}
	defer releaseLimit()

	monthlyLimit, dailyLimit := cfg.ResolveUserBudget(principal.UserID, principal.FromOIDC)
	loc := cfg.BudgetLocation()
	var snap budget.Snapshot
	if h.budget != nil {
		snap = h.budget.GetSnapshot(principal.UserID, now, loc, monthlyLimit, dailyLimit)
	} else {
		nowLocal := now.In(loc)
		snap = budget.Snapshot{
			UserID:          principal.UserID,
			MonthKey:        nowLocal.Format("2006-01"),
			DayKey:          nowLocal.Format("2006-01-02"),
			Timezone:        loc.String(),
			MonthlyLimitUSD: monthlyLimit,
			DailyLimitUSD:   dailyLimit,
		}
	}

	allowed := slices.Clone(principal.AllowedModels)
	slices.Sort(allowed)

	h.metrics.ObserveRequest(r.URL.Path, "", "ok", http.StatusOK, time.Since(realStart))
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":                 principal.UserID,
		"key_id":                  principal.KeyID,
		"allowed_models":          allowed,
		"rpm_limit":               principal.RPMLimit,
		"tpm_limit":               principal.TPMLimit,
		"max_concurrent_requests": principal.MaxConcurrent,
		"budget": map[string]any{
			"month_key":         snap.MonthKey,
			"day_key":           snap.DayKey,
			"timezone":          snap.Timezone,
			"monthly_spent_usd": snap.MonthlySpentUSD,
			"monthly_limit_usd": snap.MonthlyLimitUSD,
			"daily_spent_usd":   snap.DailySpentUSD,
			"daily_limit_usd":   snap.DailyLimitUSD,
			"prompt_tokens":     snap.PromptTokens,
			"cached_tokens":     snap.CachedTokens,
			"completion_tokens": snap.CompletionTokens,
			"request_count":     snap.RequestCount,
			"by_model":          snap.ByModel,
		},
	})
}

func (h *Handler) handleLLMProxy(w http.ResponseWriter, r *http.Request) {
	realStart := time.Now()
	start := h.nowFn().UTC()
	reqID := audit.NewRequestID(start)
	w.Header().Set("X-Request-Id", reqID)
	reqAuth := h.foundryAuth
	var snapBefore foundry.AuthProvider
	if sp, ok := h.foundryAuth.(foundry.SnapshotProvider); ok {
		snapBefore = sp.Snapshot()
	}
	cfg := h.cfgHolder.Get()
	if sp, ok := h.foundryAuth.(foundry.SnapshotProvider); ok {
		snapAfter := sp.Snapshot()
		if snapBefore != nil {
			reqAuth = &chainedAuthProvider{primary: snapBefore, fallback: snapAfter}
		} else {
			reqAuth = snapAfter
		}
	}

	decInflight := h.metrics.IncInflight()
	defer decInflight()

	// 1. Pre-auth brute-force protection (ASVS v5.0 V6.3.1) & personal API key authentication.
	clientAddr := h.clientIP.Resolve(cfg, r)
	if h.authFailLim.IsLimited(clientAddr, cfg.Server.AuthFailureRPM) {
		h.logReject(start, realStart, reqID, "", "", clientAddr, r, "", "", "", http.StatusTooManyRequests, "auth_rate_limited", "too many authentication failures from client IP")
		h.metrics.ObserveRequest(r.URL.Path, "", "auth_rate_limited", http.StatusTooManyRequests, time.Since(realStart))
		retryAfter := h.authFailLim.RetryAfterSeconds(clientAddr, cfg.Server.AuthFailureRPM)
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeOpenAIError(w, http.StatusTooManyRequests, "rate_limit_error", "Too many authentication failures. Please try again later.")
		return
	}
	rawToken, err := auth.ExtractBearer(r.Header.Get("Authorization"))
	if err != nil {
		h.authFailLim.Allow(clientAddr, cfg.Server.AuthFailureRPM)
		h.logReject(start, realStart, reqID, "", "", clientAddr, r, "", "", "", http.StatusUnauthorized, "auth_failed", err.Error())
		h.metrics.ObserveRequest(r.URL.Path, "", "auth_failed", http.StatusUnauthorized, time.Since(realStart))
		writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "Invalid or missing API key.")
		return
	}
	principal, keyID, err := h.auth.Authenticate(rawToken, start)
	if err != nil {
		h.authFailLim.Allow(clientAddr, cfg.Server.AuthFailureRPM)
		h.logReject(start, realStart, reqID, "", keyID, clientAddr, r, "", "", "", http.StatusUnauthorized, "auth_failed", err.Error())
		h.metrics.ObserveRequest(r.URL.Path, "", "auth_failed", http.StatusUnauthorized, time.Since(realStart))
		writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "Invalid, revoked, or expired API key.")
		return
	}

	// 1b. Enforce application/json Content-Type on JSON API endpoints (ASVS v5.0 V4.1/V4.2).
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, "", "", "", http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		h.metrics.ObserveRequest(r.URL.Path, "", "unsupported_media_type", http.StatusUnsupportedMediaType, time.Since(realStart))
		writeOpenAIError(w, http.StatusUnsupportedMediaType, "invalid_request_error", "Content-Type must be application/json.")
		return
	}

	// 2. Enforce max request size via http.MaxBytesReader.
	r.Body = http.MaxBytesReader(w, r.Body, cfg.Server.MaxRequestBytes)
	origBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, "", "", "", http.StatusRequestEntityTooLarge, "request_too_large", err.Error())
			h.metrics.ObserveRequest(r.URL.Path, "", "request_too_large", http.StatusRequestEntityTooLarge, time.Since(realStart))
			writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "Request body exceeds maximum allowed size.")
			return
		}
		h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, "", "", "", http.StatusBadRequest, "invalid_request", err.Error())
		h.metrics.ObserveRequest(r.URL.Path, "", "invalid_request", http.StatusBadRequest, time.Since(realStart))
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Failed to read request body.")
		return
	}

	// 3. Parse JSON body strictly (single JSON object, no trailing tokens) to inspect model & stream flag.
	var bodyMap map[string]any
	if err := decodeStrictJSONObject(origBody, &bodyMap); err != nil {
		h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, "", "", "", http.StatusBadRequest, "invalid_request", "invalid JSON")
		h.metrics.ObserveRequest(r.URL.Path, "", "invalid_request", http.StatusBadRequest, time.Since(realStart))
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Request body must be a valid JSON object.")
		return
	}
	requestedModel, _ := bodyMap["model"].(string)
	requestedModel = strings.TrimSpace(requestedModel)
	if requestedModel == "" {
		h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, "", "", "", http.StatusBadRequest, "invalid_request", "missing model")
		h.metrics.ObserveRequest(r.URL.Path, "", "invalid_request", http.StatusBadRequest, time.Since(realStart))
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Field 'model' is required.")
		return
	}

	// 4. Authorize model access (resolving aliases safely while preserving default-deny ASVS V8.2).
	canonicalModel, modelExists := cfg.CanonicalModelName(requestedModel)
	if !principal.AllowsModel(requestedModel) && (!modelExists || !principal.AllowsModel(canonicalModel)) {
		h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, requestedModel, "", "", http.StatusForbidden, "forbidden", "model not allowed")
		h.metrics.ObserveRequest(r.URL.Path, requestedModel, "forbidden", http.StatusForbidden, time.Since(realStart))
		writeOpenAIError(w, http.StatusForbidden, "permission_error", "Model is not permitted for this user.")
		return
	}

	// 5. Build multi-deployment & authorized fallback routing plan.
	plan, ok := h.router.BuildPlan(cfg, requestedModel, func(m string) bool {
		return principal.AllowsModel(m)
	})
	if !ok || len(plan) == 0 {
		h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, requestedModel, "", "", http.StatusNotFound, "model_not_found", "model not mapped")
		h.metrics.ObserveRequest(r.URL.Path, requestedModel, "model_not_found", http.StatusNotFound, time.Since(realStart))
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", "Requested model is not configured.")
		return
	}
	primaryRoute := plan[0].Route

	// 6. Enforce per-user RPM, TPM, & concurrent request limits (ASVS v5.0 V2.2).
	releaseLimit, quota, err := h.limiter.AcquireWithTPM(principal.UserID, principal.RPMLimit, principal.TPMLimit, principal.MaxConcurrent)
	if err != nil {
		applyRateLimitHeaders(w.Header(), quota)
		h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, requestedModel, primaryRoute.Deployment, primaryRoute.APIStyle, http.StatusTooManyRequests, "rate_limited", err.Error())
		h.metrics.ObserveRequest(r.URL.Path, canonicalModel, "rate_limited", http.StatusTooManyRequests, time.Since(realStart))
		h.writeRateLimitError(w, principal.UserID, quota, err)
		return
	}
	defer releaseLimit()

	// 6b. Enforce per-user monthly and daily spending limits.
	budgetLoc := cfg.BudgetLocation()
	monthlyLimitUSD, dailyLimitUSD := cfg.ResolveUserBudget(principal.UserID, principal.FromOIDC)
	if h.budget != nil {
		if err := h.budget.Check(principal.UserID, start, budgetLoc, monthlyLimitUSD, dailyLimitUSD); err != nil {
			msg := "Budget limit exceeded."
			if errors.Is(err, budget.ErrMonthlyBudgetExceeded) {
				msg = "Monthly budget limit exceeded."
			} else if errors.Is(err, budget.ErrDailyBudgetExceeded) {
				msg = "Daily budget limit exceeded."
			}
			h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, requestedModel, primaryRoute.Deployment, primaryRoute.APIStyle, http.StatusTooManyRequests, "budget_exceeded", err.Error())
			h.metrics.ObserveRequest(r.URL.Path, canonicalModel, "budget_exceeded", http.StatusTooManyRequests, time.Since(realStart))
			writeOpenAIError(w, http.StatusTooManyRequests, "insufficient_quota", msg)
			return
		}
	}

	// 6c. Run pre-call secret & PII guardrails (LiteLLM Guardrails / ASVS v5.0 V14 DLP).
	// Matched secret values are NEVER logged or returned in errors.
	guardRes, bodyRedacted := h.guardrails.InspectRequest(cfg, bodyMap)
	if guardRes.Triggered {
		for _, ruleName := range guardRes.MatchedRules {
			h.metrics.ObserveGuardrail(ruleName, guardRes.Action)
		}
		if guardRes.Blocked {
			h.auditLogger.LogMetaOnly(audit.DataPlaneEntry{
				Timestamp:       start,
				RequestID:       reqID,
				UserID:          principal.UserID,
				KeyID:           principal.KeyID,
				RemoteAddr:      clientAddr,
				EndpointPath:    r.URL.Path,
				ModelRequested:  requestedModel,
				ModelDeployment: primaryRoute.Deployment,
				APIStyle:        primaryRoute.APIStyle,
				StatusCode:      http.StatusBadRequest,
				Outcome:         "guardrail_blocked",
				LatencyMS:       time.Since(realStart).Milliseconds(),
				GuardrailAction: guardRes.Action,
				GuardrailRules:  guardRes.MatchedRules,
				ErrorDetail:     "request blocked by pre-call guardrail",
			})
			h.metrics.ObserveRequest(r.URL.Path, canonicalModel, "guardrail_blocked", http.StatusBadRequest, time.Since(realStart))
			writeOpenAIError(w, http.StatusBadRequest, "guardrail_blocked", "Request blocked by security policy (sensitive data detected).")
			return
		}
	}

	// Prepare base body for forwarding and Layer 2 audit persistence.
	baseForwardBody := origBody
	auditRequestBody := origBody
	if bodyRedacted {
		if encoded, encErr := json.Marshal(bodyMap); encErr == nil {
			baseForwardBody = encoded
			if cfg.Guardrails.RedactInAudit {
				auditRequestBody = encoded
			}
		}
	} else if guardRes.Triggered && cfg.Guardrails.RedactInAudit {
		// In audit_only mode with redact_in_audit=true, forward the original prompt to upstream
		// while redacting secrets before persisting to the Layer 2 audit spool.
		if redactedCopy, changed := h.guardrails.RedactRequestCopy(cfg, bodyMap); changed {
			if encoded, encErr := json.Marshal(redactedCopy); encErr == nil {
				auditRequestBody = encoded
			}
		}
	}

	// 7. Enforce audit admission policy (Graceful / Strict Fail-Closed).
	if err := h.auditLogger.CheckAdmission(r.Context()); err != nil {
		h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, requestedModel, primaryRoute.Deployment, primaryRoute.APIStyle, http.StatusServiceUnavailable, "audit_blocked", err.Error())
		h.metrics.ObserveRequest(r.URL.Path, canonicalModel, "audit_blocked", http.StatusServiceUnavailable, time.Since(realStart))
		writeOpenAIError(w, http.StatusServiceUnavailable, "service_unavailable", "Proxy audit subsystem is unavailable; request blocked by Fail-Closed policy.")
		return
	}

	// Capture sanitized request headers prior to mutation.
	sanitizedReqHeaders := audit.SanitizeHeaders(r.Header)

	// 8. Execute multi-deployment routing with retries, cooldowns, authorized fallbacks, and zero-buffer SSE streaming.
	streamIdleTimeout := time.Duration(cfg.Server.StreamIdleTimeoutSec) * time.Second
	proxyCtx, cancelProxy := context.WithCancel(r.Context())
	defer cancelProxy()

	maxAttempts := len(plan)
	if 1+cfg.Router.NumRetries > maxAttempts {
		maxAttempts = 1 + cfg.Router.NumRetries
	}

	var (
		servedRoute        = primaryRoute
		finalStatus        = http.StatusBadGateway
		finalCT            string
		finalRespBytes     int64
		finalCaptured      []byte
		finalTruncated     bool
		finalStreamUsage   Usage
		finalHasStreamUse  bool
		finalErr           string
		aborted            bool
		streamTimedOut     bool
		hasUpstreamTTFB    bool
		upstreamTTFB       time.Duration
		attemptedRetries   int
		attemptedFallbacks int
		fallbackFromModel  string
	)
	type retryTargetKey struct {
		model    string
		targetID string
	}
	targetAttempts := make(map[retryTargetKey]int, len(plan))
	targetRetryAfter := make(map[retryTargetKey]time.Duration, len(plan))

	cooldownDur := time.Duration(cfg.Router.CooldownSec) * time.Second
	trackCooldown := len(plan) > 1 || hasFailoverConfig(cfg, canonicalModel)

	for attempt := 0; attempt < maxAttempts; attempt++ {
		cand := plan[attempt%len(plan)]
		route := cand.Route
		servedRoute = route
		retryKey := retryTargetKey{model: route.CanonicalModel, targetID: route.TargetID}

		if attempt > 0 {
			if cand.IsFallback && route.CanonicalModel != canonicalModel {
				attemptedFallbacks++
				if fallbackFromModel == "" {
					fallbackFromModel = canonicalModel
				}
			} else {
				attemptedRetries++
			}

			// When revisiting any previously attempted model+target pair (including after cycling
			// through multiple targets), apply bounded exponential backoff respecting its Retry-After.
			// When failing over to a distinct untried healthy target/region/fallback, fail over immediately.
			if prevCount := targetAttempts[retryKey]; prevCount > 0 {
				delay := router.ComputeBackoff(prevCount-1, cfg.Router.RetryBackoffMS, cfg.Router.MaxRetryBackoffMS, targetRetryAfter[retryKey])
				if !sleepWithContext(proxyCtx, delay) {
					aborted = true
					finalStatus = 499
					break
				}
			}
		}
		targetAttempts[retryKey]++
		targetRetryAfter[retryKey] = 0

		targetURL, transformedBody, err := buildUpstreamRequest(route, r.URL, bodyMap, baseForwardBody)
		if err != nil {
			h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, requestedModel, route.Deployment, route.APIStyle, http.StatusInternalServerError, "routing_error", err.Error())
			h.metrics.ObserveRequest(r.URL.Path, canonicalModel, "routing_error", http.StatusInternalServerError, time.Since(realStart))
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to build upstream request.")
			return
		}

		outReq, err := http.NewRequestWithContext(proxyCtx, r.Method, targetURL.String(), bytes.NewReader(transformedBody))
		if err != nil {
			h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, requestedModel, route.Deployment, route.APIStyle, http.StatusInternalServerError, "routing_error", err.Error())
			h.metrics.ObserveRequest(r.URL.Path, canonicalModel, "routing_error", http.StatusInternalServerError, time.Since(realStart))
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to build upstream request.")
			return
		}
		copyRequestHeaders(outReq.Header, r.Header)
		outReq.ContentLength = int64(len(transformedBody))
		outReq.Header.Set("Content-Length", strconv.Itoa(len(transformedBody)))
		outReq.Header.Set("X-Request-Id", reqID)

		var authErr error
		if targetAuth, ok := reqAuth.(foundry.TargetAuthProvider); ok {
			authErr = targetAuth.ApplyAuthForTarget(proxyCtx, outReq, route.ManagedIdentityResource, route.APIKeyEnv)
		} else {
			authErr = reqAuth.ApplyAuth(proxyCtx, outReq, route.ManagedIdentityResource)
		}
		if authErr != nil {
			if attempt+1 < maxAttempts {
				continue
			}
			h.logReject(start, realStart, reqID, principal.UserID, principal.KeyID, clientAddr, r, requestedModel, route.Deployment, route.APIStyle, http.StatusBadGateway, "upstream_auth_error", "failed to acquire foundry credentials")
			h.metrics.ObserveRequest(r.URL.Path, route.CanonicalModel, "upstream_auth_error", http.StatusBadGateway, time.Since(realStart))
			writeOpenAIError(w, http.StatusBadGateway, "upstream_error", "Upstream authentication unavailable.")
			return
		}

		releaseInflight := h.router.AcquireInflight(route.TargetID)
		attemptStart := time.Now()
		resp, rtErr := h.transport.RoundTrip(outReq)
		if rtErr != nil {
			releaseInflight()
			if r.Context().Err() != nil {
				aborted = true
				finalStatus = 499
				finalErr = "client canceled before upstream response"
				break
			}
			if trackCooldown {
				if entered, until := h.router.RecordFailure(route.TargetID, cfg.Router.AllowedFails, cooldownDur, 0); entered {
					h.auditLogger.LogControl(slog.LevelWarn, "deployment_cooldown", "system", "", "entered",
						fmt.Sprintf("model=%s deployment=%s until=%s reason=transport_error", route.CanonicalModel, route.Deployment, until.UTC().Format(time.RFC3339)))
				}
			}
			if attempt+1 < maxAttempts {
				continue
			}
			finalStatus = http.StatusBadGateway
			finalErr = "upstream proxy error"
			writeOpenAIError(w, http.StatusBadGateway, "upstream_error", "Failed to reach Microsoft Foundry upstream.")
			break
		}
		attemptTTFB := time.Since(attemptStart)

		isRetryable := router.IsRetryableStatus(resp.StatusCode)
		if isRetryable {
			ra := router.ParseRetryAfter(resp.Header.Get("Retry-After"), h.nowFn().UTC())
			targetRetryAfter[retryKey] = ra
			if trackCooldown {
				if entered, until := h.router.RecordFailure(route.TargetID, cfg.Router.AllowedFails, cooldownDur, ra); entered {
					h.auditLogger.LogControl(slog.LevelWarn, "deployment_cooldown", "system", "", "entered",
						fmt.Sprintf("model=%s deployment=%s status=%d until=%s", route.CanonicalModel, route.Deployment, resp.StatusCode, until.UTC().Format(time.RFC3339)))
				}
			}
			if attempt+1 < maxAttempts {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
				_ = resp.Body.Close()
				releaseInflight()
				continue
			}
		} else if trackCooldown {
			if h.router.RecordSuccess(route.TargetID) {
				h.auditLogger.LogControl(slog.LevelInfo, "deployment_recovered", "system", "", "healthy",
					fmt.Sprintf("model=%s deployment=%s", route.CanonicalModel, route.Deployment))
			}
		}

		upstreamTTFB = attemptTTFB
		hasUpstreamTTFB = true
		h.metrics.ObserveUpstreamTTFB(route.CanonicalModel, upstreamTTFB)

		// Stream this response directly to the client with zero SSE buffering.
		finalStatus = resp.StatusCode
		finalCT = resp.Header.Get("Content-Type")

		copyResponseHeaders(w.Header(), resp.Header)
		w.Header().Set("X-Request-Id", reqID)
		w.Header().Set("X-Proxy-Model", route.CanonicalModel)
		if attemptedRetries > 0 {
			w.Header().Set("X-Proxy-Attempted-Retries", strconv.Itoa(attemptedRetries))
		}
		if attemptedFallbacks > 0 {
			w.Header().Set("X-Proxy-Attempted-Fallbacks", strconv.Itoa(attemptedFallbacks))
		}
		applyRateLimitHeaders(w.Header(), quota)
		w.WriteHeader(resp.StatusCode)

		var (
			capMu          sync.Mutex
			capturedData   []byte
			totalBytes     int64
			truncated      bool
			streamUsage    Usage
			hasStreamUsage bool
			streamCause    atomic.Int32
		)
		stopClientWatch := context.AfterFunc(r.Context(), func() {
			streamCause.CompareAndSwap(streamEndNone, streamEndClientAborted)
		})
		capRC := newCaptureReadCloser(
			resp.Body,
			cfg.Server.MaxResponseCaptureBytes,
			cfg.Audit.EnablePayloadCapture,
			finalCT,
			streamIdleTimeout,
			r.Context(),
			&streamCause,
			cancelProxy,
			func(data []byte, total int64, trunc bool, su Usage, hasSU bool) {
				capMu.Lock()
				capturedData = data
				totalBytes = total
				truncated = trunc
				streamUsage = su
				hasStreamUsage = hasSU
				capMu.Unlock()
			},
		)

		writeErr := streamResponseWithFlush(w, capRC)
		_ = capRC.Close()
		stopClientWatch()
		releaseInflight()

		capMu.Lock()
		finalCaptured = capturedData
		finalRespBytes = totalBytes
		finalTruncated = truncated
		finalStreamUsage = streamUsage
		finalHasStreamUse = hasStreamUsage
		capMu.Unlock()

		switch streamCause.Load() {
		case streamEndIdleTimeout:
			streamTimedOut = true
			aborted = true
			if finalErr == "" {
				finalErr = "upstream stream idle timeout exceeded"
			}
		case streamEndClientAborted:
			aborted = true
		default:
			if writeErr != nil || r.Context().Err() != nil {
				aborted = true
			}
		}
		break
	}

	// Finalize audit entry, TPM token deduction, budget spend, and Prometheus metrics.
	elapsed := time.Since(realStart)
	latencyMS := elapsed.Milliseconds()
	if r.Context().Err() != nil {
		aborted = true
	}

	var usage Usage
	if finalHasStreamUse {
		usage = finalStreamUsage
	} else {
		usage = ExtractUsageDetails(finalCT, finalCaptured)
	}
	if totalTokens := usage.PromptTokens + usage.CompletionTokens; totalTokens > 0 && principal.TPMLimit > 0 {
		h.limiter.RecordTokens(principal.UserID, principal.TPMLimit, totalTokens)
	}

	costNano := budget.CalculateCostNanoUSD(
		usage.PromptTokens,
		usage.CachedTokens,
		usage.CompletionTokens,
		servedRoute.InputCostPer1MTokens,
		servedRoute.CachedInputCostPer1M,
		servedRoute.OutputCostPer1MTokens,
	)
	estimatedCostUSD := budget.NanoUSDToUSD(costNano)
	var monthlySpentUSD float64
	if h.budget != nil {
		snap, recErr := h.budget.RecordForModel(
			principal.UserID,
			servedRoute.CanonicalModel,
			h.nowFn().UTC(),
			budgetLoc,
			usage.PromptTokens,
			usage.CachedTokens,
			usage.CompletionTokens,
			costNano,
		)
		monthlySpentUSD = snap.MonthlySpentUSD
		if recErr != nil {
			h.auditLogger.LogControl(slog.LevelError, "budget_persist", principal.UserID, principal.KeyID, "failed", recErr.Error())
		}
	}

	outcome := "ok"
	switch {
	case streamTimedOut:
		outcome = "stream_idle_timeout"
	case aborted:
		outcome = "client_aborted"
	case finalErr != "" && finalStatus >= 500:
		outcome = "upstream_error"
	case finalStatus >= 400:
		outcome = "upstream_error"
	}

	h.metrics.ObserveRequest(r.URL.Path, servedRoute.CanonicalModel, outcome, finalStatus, elapsed)
	h.metrics.ObserveTokensAndCost(servedRoute.CanonicalModel, usage.PromptTokens, usage.CachedTokens, usage.CompletionTokens, costNano)
	if attemptedRetries > 0 {
		h.metrics.ObserveRetries(canonicalModel, attemptedRetries)
	}
	if attemptedFallbacks > 0 && fallbackFromModel != "" && servedRoute.CanonicalModel != fallbackFromModel {
		h.metrics.ObserveFallback(fallbackFromModel, servedRoute.CanonicalModel)
	}

	entry := audit.DataPlaneEntry{
		Timestamp:          start,
		RequestID:          reqID,
		UserID:             principal.UserID,
		KeyID:              principal.KeyID,
		RemoteAddr:         clientAddr,
		EndpointPath:       r.URL.Path,
		ModelRequested:     requestedModel,
		ModelServed:        servedRoute.CanonicalModel,
		ModelDeployment:    servedRoute.Deployment,
		APIStyle:           servedRoute.APIStyle,
		StatusCode:         finalStatus,
		Outcome:            outcome,
		LatencyMS:          latencyMS,
		HasUpstreamTTFB:    hasUpstreamTTFB,
		UpstreamTTFBMS:     upstreamTTFB.Milliseconds(),
		PromptTokens:       usage.PromptTokens,
		CachedPromptTokens: usage.CachedTokens,
		CompletionTokens:   usage.CompletionTokens,
		EstimatedCostUSD:   estimatedCostUSD,
		MonthlySpentUSD:    monthlySpentUSD,
		RequestBytes:       int64(len(origBody)),
		ResponseBytes:      finalRespBytes,
		AttemptedRetries:   attemptedRetries,
		AttemptedFallbacks: attemptedFallbacks,
		GuardrailAction:    guardRes.Action,
		GuardrailRules:     guardRes.MatchedRules,
		Aborted:            aborted,
		ResponseTruncated:  finalTruncated,
		ErrorDetail:        finalErr,
	}

	payload := &audit.PayloadRecord{
		RequestID:         reqID,
		Timestamp:         start,
		UserID:            principal.UserID,
		KeyID:             principal.KeyID,
		EndpointPath:      r.URL.Path,
		ModelRequested:    requestedModel,
		ModelServed:       servedRoute.CanonicalModel,
		ModelDeployment:   servedRoute.Deployment,
		RequestHeaders:    sanitizedReqHeaders,
		RequestBody:       string(auditRequestBody),
		ResponseStatus:    finalStatus,
		ResponseBody:      string(finalCaptured),
		Aborted:           aborted,
		ResponseTruncated: finalTruncated,
	}

	_ = h.auditLogger.Record(entry, payload)
}

func buildUpstreamRequest(route config.ResolvedModelRoute, origURL *url.URL, bodyMap map[string]any, origBody []byte) (*url.URL, []byte, error) {
	base, err := url.Parse(route.Endpoint)
	if err != nil {
		return nil, nil, err
	}

	// Clone top-level map so per-target transformations never mutate across retries/fallbacks.
	workMap := make(map[string]any, len(bodyMap)+2)
	for k, v := range bodyMap {
		workMap[k] = v
	}

	mutated := false
	q := origURL.Query()

	// Apply model-level drop_params governance (LiteLLM drop_params).
	for _, dp := range route.DropParams {
		dp = strings.TrimSpace(dp)
		if dp == "" {
			continue
		}
		if _, exists := workMap[dp]; exists {
			delete(workMap, dp)
			mutated = true
		}
	}

	// Apply model-level default_params when unset by caller.
	for k, v := range route.DefaultParams {
		if _, exists := workMap[k]; !exists {
			workMap[k] = v
			mutated = true
		}
	}

	// Enforce max_tokens_cap across Chat Completions and Responses API token limit fields (ASVS V2.2).
	if route.MaxTokensCap > 0 {
		for _, field := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
			if raw, exists := workMap[field]; exists {
				if val, ok := asPositiveInt(raw); ok && val > route.MaxTokensCap {
					workMap[field] = route.MaxTokensCap
					mutated = true
				}
			}
		}
	}

	curModel, _ := workMap["model"].(string)

	switch route.APIStyle {
	case config.APIStyleOpenAIV1:
		// OpenAI v1 compatible endpoint: <endpoint>/openai/v1/...
		// Uses Implicit Versioning by default; attaches api-version only if explicitly set on the model mapping (e.g. "preview").
		base.Path = strings.TrimRight(base.Path, "/") + "/openai" + origURL.Path
		if curModel != route.Deployment {
			workMap["model"] = route.Deployment
			mutated = true
		}
		if route.ExplicitAPIVersion != "" {
			q.Set("api-version", route.ExplicitAPIVersion)
		}

	case config.APIStyleAzureOpenAILegacy:
		if origURL.Path == "/v1/responses" {
			// Legacy Azure OpenAI preview Responses API does not include /deployments/{deployment} in the URL path.
			base.Path = strings.TrimRight(base.Path, "/") + "/openai/responses"
			if curModel != route.Deployment {
				workMap["model"] = route.Deployment
				mutated = true
			}
		} else {
			// Legacy Azure OpenAI endpoint: <endpoint>/openai/deployments/{deployment}/{op}?api-version=...
			opPath := strings.TrimPrefix(origURL.Path, "/v1/")
			base.Path = strings.TrimRight(base.Path, "/") + "/openai/deployments/" + url.PathEscape(route.Deployment) + "/" + opPath
		}
		q.Set("api-version", route.APIVersion)

	default:
		return nil, nil, fmt.Errorf("unsupported api_style %q", route.APIStyle)
	}
	base.RawQuery = q.Encode()

	// ASVS v5.0 V2.2: Always enforce stream_options.include_usage=true on streaming /v1/chat/completions
	// so callers cannot bypass token accounting, TPM limits, or USD spending budgets by passing include_usage=false.
	// Never inject into /v1/responses where stream_options is invalid.
	if origURL.Path == "/v1/chat/completions" {
		if stream, ok := workMap["stream"].(bool); ok && stream {
			existing, exists := workMap["stream_options"]
			if !exists {
				workMap["stream_options"] = map[string]any{"include_usage": true}
				mutated = true
			} else if existingMap, ok := existing.(map[string]any); ok {
				inc, hasInc := existingMap["include_usage"].(bool)
				if !hasInc || !inc {
					cp := make(map[string]any, len(existingMap)+1)
					for k, v := range existingMap {
						cp[k] = v
					}
					cp["include_usage"] = true
					workMap["stream_options"] = cp
					mutated = true
				}
			} else {
				workMap["stream_options"] = map[string]any{"include_usage": true}
				mutated = true
			}
		}
	}

	if !mutated {
		return base, origBody, nil
	}
	encoded, err := json.Marshal(workMap)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal transformed request body: %w", err)
	}
	return base, encoded, nil
}

func hasFailoverConfig(cfg *config.Config, canonicalModel string) bool {
	if cfg == nil {
		return false
	}
	m, ok := cfg.Foundry.ModelMappings[canonicalModel]
	if !ok {
		return false
	}
	return len(m.Targets) > 1 || len(m.FallbackModels) > 0
}

func asPositiveInt(v any) (int, bool) {
	switch tv := v.(type) {
	case float64:
		if tv > 0 {
			return int(tv), true
		}
	case int:
		if tv > 0 {
			return tv, true
		}
	case int64:
		if tv > 0 {
			return int(tv), true
		}
	}
	return 0, false
}

var hopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

var strippedUpstreamReqHeaders = map[string]struct{}{
	"authorization":             {},
	"api-key":                   {},
	"x-api-key":                 {},
	"ocp-apim-subscription-key": {},
	"cookie":                    {},
	"accept-encoding":           {}, // Let http.Transport manage transparent gzip decompression so audit/usage extraction always reads plaintext.
	"host":                      {},
	"content-length":            {},
}

func copyRequestHeaders(dst, src http.Header) {
	connTokens := parseConnectionTokens(src)
	for k, vals := range src {
		lk := strings.ToLower(k)
		if _, hop := hopByHopHeaders[lk]; hop {
			continue
		}
		if _, strip := strippedUpstreamReqHeaders[lk]; strip {
			continue
		}
		if _, ct := connTokens[lk]; ct {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

var strippedUpstreamRespHeaders = map[string]struct{}{
	"authorization": {},
	"api-key":       {},
	"set-cookie":    {},
}

func copyResponseHeaders(dst, src http.Header) {
	connTokens := parseConnectionTokens(src)
	for k, vals := range src {
		lk := strings.ToLower(k)
		if _, hop := hopByHopHeaders[lk]; hop {
			continue
		}
		if _, strip := strippedUpstreamRespHeaders[lk]; strip {
			continue
		}
		if _, ct := connTokens[lk]; ct {
			continue
		}
		// Never allow upstream to weaken our ASVS security headers.
		if lk == "strict-transport-security" || lk == "x-content-type-options" ||
			lk == "x-frame-options" || lk == "referrer-policy" || lk == "cache-control" || lk == "pragma" {
			continue
		}
		dst.Del(k)
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func parseConnectionTokens(h http.Header) map[string]struct{} {
	var out map[string]struct{}
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok != "" {
				if out == nil {
					out = make(map[string]struct{})
				}
				out[tok] = struct{}{}
			}
		}
	}
	return out
}

func streamResponseWithFlush(w http.ResponseWriter, r io.Reader) error {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, readErr := r.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func applyRateLimitHeaders(h http.Header, q ratelimit.QuotaStatus) {
	if q.RPMLimit > 0 {
		h.Set("X-RateLimit-Limit-Requests", strconv.Itoa(q.RPMLimit))
		h.Set("X-RateLimit-Remaining-Requests", strconv.Itoa(q.RPMRemaining))
		if q.RPMResetSec > 0 {
			h.Set("X-RateLimit-Reset-Requests", fmt.Sprintf("%ds", q.RPMResetSec))
		}
	}
	if q.TPMLimit > 0 {
		h.Set("X-RateLimit-Limit-Tokens", strconv.Itoa(q.TPMLimit))
		h.Set("X-RateLimit-Remaining-Tokens", strconv.Itoa(q.TPMRemaining))
		if q.TPMResetSec > 0 {
			h.Set("X-RateLimit-Reset-Tokens", fmt.Sprintf("%ds", q.TPMResetSec))
		}
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (h *Handler) logReject(
	ts time.Time,
	realStart time.Time,
	reqID, userID, keyID, clientAddr string,
	r *http.Request,
	modelReq, modelDep, apiStyle string,
	status int,
	outcome, detail string,
) {
	latencyMS := time.Since(realStart).Milliseconds()
	if latencyMS < 0 {
		latencyMS = 0
	}
	h.auditLogger.LogMetaOnly(audit.DataPlaneEntry{
		Timestamp:       ts,
		RequestID:       reqID,
		UserID:          userID,
		KeyID:           keyID,
		RemoteAddr:      clientAddr,
		EndpointPath:    r.URL.Path,
		ModelRequested:  modelReq,
		ModelDeployment: modelDep,
		APIStyle:        apiStyle,
		StatusCode:      status,
		Outcome:         outcome,
		LatencyMS:       latencyMS,
		ErrorDetail:     detail,
	})
}

const (
	streamEndNone int32 = iota
	streamEndClientAborted
	streamEndIdleTimeout
)

type captureReadCloser struct {
	rc             io.ReadCloser
	maxCapture     int64
	capturePayload bool
	idleTimeout    time.Duration
	clientCtx      context.Context
	cause          *atomic.Int32
	cancelFn       context.CancelFunc
	usageParser    *StreamUsageParser
	onClose        func(captured []byte, total int64, truncated bool, streamUsage Usage, hasStreamUsage bool)

	timedOut  atomic.Bool
	mu        sync.Mutex
	buf       bytes.Buffer
	total     int64
	truncated bool
	timer     *time.Timer
	closeOnce sync.Once
}

func newCaptureReadCloser(
	rc io.ReadCloser,
	maxCapture int64,
	capturePayload bool,
	contentType string,
	idleTimeout time.Duration,
	clientCtx context.Context,
	cause *atomic.Int32,
	cancelFn context.CancelFunc,
	onClose func(captured []byte, total int64, truncated bool, streamUsage Usage, hasStreamUsage bool),
) *captureReadCloser {
	if cause == nil {
		cause = &atomic.Int32{}
	}
	return &captureReadCloser{
		rc:             rc,
		maxCapture:     maxCapture,
		capturePayload: capturePayload,
		idleTimeout:    idleTimeout,
		clientCtx:      clientCtx,
		cause:          cause,
		cancelFn:       cancelFn,
		usageParser:    NewStreamUsageParser(contentType),
		onClose:        onClose,
	}
}

// TimedOut reports whether the upstream stream idle timer fired first and canceled the stream.
func (c *captureReadCloser) TimedOut() bool {
	return c != nil && c.timedOut.Load()
}

func (c *captureReadCloser) armReadTimer() *time.Timer {
	if c.idleTimeout <= 0 || c.cancelFn == nil {
		return nil
	}
	timer := time.AfterFunc(c.idleTimeout, func() {
		if c.clientCtx != nil && c.clientCtx.Err() != nil {
			c.cause.CompareAndSwap(streamEndNone, streamEndClientAborted)
			return
		}
		if c.cause.CompareAndSwap(streamEndNone, streamEndIdleTimeout) {
			c.timedOut.Store(true)
			c.cancelFn()
		}
	})
	c.mu.Lock()
	c.timer = timer
	c.mu.Unlock()
	return timer
}

func (c *captureReadCloser) disarmReadTimer(timer *time.Timer) {
	if timer == nil {
		return
	}
	timer.Stop()
	c.mu.Lock()
	if c.timer == timer {
		c.timer = nil
	}
	c.mu.Unlock()
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	timer := c.armReadTimer()
	n, err := c.rc.Read(p)
	c.disarmReadTimer(timer)
	if n > 0 {
		c.mu.Lock()
		c.total += int64(n)
		if c.usageParser != nil {
			c.usageParser.Feed(p[:n])
		}
		// Skip response buffering when Layer 2 payload capture is disabled and the stream is SSE,
		// because StreamUsageParser extracts usage incrementally without retaining the full stream.
		if c.capturePayload || c.usageParser == nil || !c.usageParser.IsSSE() {
			if c.maxCapture <= 0 {
				c.buf.Write(p[:n])
			} else {
				rem := c.maxCapture - int64(c.buf.Len())
				if rem > 0 {
					toWrite := int64(n)
					if toWrite > rem {
						toWrite = rem
						c.truncated = true
					}
					c.buf.Write(p[:toWrite])
				} else {
					c.truncated = true
				}
			}
		} else if c.buf.Len() > 0 || c.truncated {
			c.buf.Reset()
			c.truncated = false
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *captureReadCloser) Close() error {
	err := c.rc.Close()
	c.closeOnce.Do(func() {
		c.mu.Lock()
		if c.timer != nil {
			c.timer.Stop()
		}
		var streamUsage Usage
		var hasStreamUsage bool
		if c.usageParser != nil {
			c.usageParser.Finish()
			streamUsage, hasStreamUsage = c.usageParser.Usage()
		}
		data := append([]byte(nil), c.buf.Bytes()...)
		total := c.total
		truncated := c.truncated
		c.mu.Unlock()
		if c.onClose != nil {
			c.onClose(data, total, truncated, streamUsage, hasStreamUsage)
		}
	})
	return err
}

func isJSONContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func decodeStrictJSONObject(data []byte, dst *map[string]any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if *dst == nil {
		return errors.New("JSON body must be an object")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *Handler) writeRateLimitError(w http.ResponseWriter, userID string, quota ratelimit.QuotaStatus, limitErr error) {
	retryAfter := quota.RetryAfterSec
	if retryAfter <= 0 {
		retryAfter = h.limiter.RetryAfterSeconds(userID, limitErr)
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	msg := "Rate limit exceeded (requests per minute). Please retry after the indicated delay."
	if errors.Is(limitErr, ratelimit.ErrConcurrencyLimitExceeded) {
		msg = "Concurrent request limit exceeded. Please wait for in-flight requests to complete."
	} else if errors.Is(limitErr, ratelimit.ErrTPMLimitExceeded) {
		msg = "Token rate limit (TPM) exceeded. Please retry after the indicated delay."
	}
	writeOpenAIError(w, http.StatusTooManyRequests, "rate_limit_error", msg)
}

func writeOpenAIError(w http.ResponseWriter, status int, errType, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"message": msg,
			"type":    errType,
		},
	})
}

type chainedAuthProvider struct {
	primary  foundry.AuthProvider
	fallback foundry.AuthProvider
}

func (c *chainedAuthProvider) ApplyAuth(ctx context.Context, req *http.Request, resourceOverride string) error {
	if err := c.primary.ApplyAuth(ctx, req, resourceOverride); err == nil {
		return nil
	}
	return c.fallback.ApplyAuth(ctx, req, resourceOverride)
}

func (c *chainedAuthProvider) ApplyAuthForTarget(ctx context.Context, req *http.Request, resourceOverride, apiKeyEnvOverride string) error {
	if p, ok := c.primary.(foundry.TargetAuthProvider); ok {
		if err := p.ApplyAuthForTarget(ctx, req, resourceOverride, apiKeyEnvOverride); err == nil {
			return nil
		}
	} else if err := c.primary.ApplyAuth(ctx, req, resourceOverride); err == nil {
		return nil
	}
	if f, ok := c.fallback.(foundry.TargetAuthProvider); ok {
		return f.ApplyAuthForTarget(ctx, req, resourceOverride, apiKeyEnvOverride)
	}
	return c.fallback.ApplyAuth(ctx, req, resourceOverride)
}

func (c *chainedAuthProvider) CheckReady(ctx context.Context) error {
	return c.primary.CheckReady(ctx)
}
