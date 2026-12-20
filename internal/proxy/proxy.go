package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/ratelimit"
	"ms-llm-proxy/internal/tlsutil"
)

// Handler implements the Microsoft Foundry LLM reverse proxy HTTP endpoints.
type Handler struct {
	cfgHolder   *config.Holder
	auth        *auth.Authenticator
	limiter     *ratelimit.Limiter
	authFailLim *ratelimit.IPRateLimiter
	auditLogger *audit.Logger
	foundryAuth foundry.AuthProvider
	transport   *http.Transport
}

// NewHandler initializes a Handler with a configured upstream HTTP transport.
func NewHandler(
	cfgHolder *config.Holder,
	authenticator *auth.Authenticator,
	limiter *ratelimit.Limiter,
	auditLogger *audit.Logger,
	foundryAuth foundry.AuthProvider,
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

	return &Handler{
		cfgHolder:   cfgHolder,
		auth:        authenticator,
		limiter:     limiter,
		authFailLim: ratelimit.NewIPRateLimiter(),
		auditLogger: auditLogger,
		foundryAuth: foundryAuth,
		transport:   tr,
	}, nil
}

// RegisterRoutes registers health and LLM API routes on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("GET /readyz", h.handleReadyz)
	mux.HandleFunc("GET /v1/models", h.handleModels)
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

func (h *Handler) handleModels(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	reqID := audit.NewRequestID(now)
	w.Header().Set("X-Request-Id", reqID)
	cfg := h.cfgHolder.Get()

	if h.authFailLim.IsLimited(r.RemoteAddr, cfg.Server.AuthFailureRPM) {
		h.logReject(now, reqID, "", "", r, "", "", "", http.StatusTooManyRequests, "auth_rate_limited", "too many authentication failures from client IP")
		retryAfter := h.authFailLim.RetryAfterSeconds(r.RemoteAddr, cfg.Server.AuthFailureRPM)
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeOpenAIError(w, http.StatusTooManyRequests, "rate_limit_error", "Too many authentication failures. Please try again later.")
		return
	}

	rawToken, err := auth.ExtractBearer(r.Header.Get("Authorization"))
	if err != nil {
		h.authFailLim.Allow(r.RemoteAddr, cfg.Server.AuthFailureRPM)
		h.logReject(now, reqID, "", "", r, "", "", "", http.StatusUnauthorized, "auth_failed", err.Error())
		writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "Invalid or missing API key.")
		return
	}
	principal, keyID, err := h.auth.Authenticate(rawToken, now)
	if err != nil {
		h.authFailLim.Allow(r.RemoteAddr, cfg.Server.AuthFailureRPM)
		h.logReject(now, reqID, "", keyID, r, "", "", "", http.StatusUnauthorized, "auth_failed", err.Error())
		writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "Invalid, revoked, or expired API key.")
		return
	}

	releaseLimit, err := h.limiter.Acquire(principal.UserID, principal.RPMLimit, principal.MaxConcurrent)
	if err != nil {
		h.logReject(now, reqID, principal.UserID, principal.KeyID, r, "", "", "", http.StatusTooManyRequests, "rate_limited", err.Error())
		h.writeRateLimitError(w, principal.UserID, err)
		return
	}
	defer releaseLimit()

	models := make([]string, 0, len(cfg.Foundry.ModelMappings))
	for name := range cfg.Foundry.ModelMappings {
		if principal.AllowsModel(name) {
			models = append(models, name)
		}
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
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   data,
	})
}

func (h *Handler) handleLLMProxy(w http.ResponseWriter, r *http.Request) {
	start := time.Now().UTC()
	reqID := audit.NewRequestID(start)
	w.Header().Set("X-Request-Id", reqID)
	cfg := h.cfgHolder.Get()

	// 1. Pre-auth brute-force protection (ASVS v5.0 V6.3.1) & personal API key authentication.
	if h.authFailLim.IsLimited(r.RemoteAddr, cfg.Server.AuthFailureRPM) {
		h.logReject(start, reqID, "", "", r, "", "", "", http.StatusTooManyRequests, "auth_rate_limited", "too many authentication failures from client IP")
		retryAfter := h.authFailLim.RetryAfterSeconds(r.RemoteAddr, cfg.Server.AuthFailureRPM)
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeOpenAIError(w, http.StatusTooManyRequests, "rate_limit_error", "Too many authentication failures. Please try again later.")
		return
	}
	rawToken, err := auth.ExtractBearer(r.Header.Get("Authorization"))
	if err != nil {
		h.authFailLim.Allow(r.RemoteAddr, cfg.Server.AuthFailureRPM)
		h.logReject(start, reqID, "", "", r, "", "", "", http.StatusUnauthorized, "auth_failed", err.Error())
		writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "Invalid or missing API key.")
		return
	}
	principal, keyID, err := h.auth.Authenticate(rawToken, start)
	if err != nil {
		h.authFailLim.Allow(r.RemoteAddr, cfg.Server.AuthFailureRPM)
		h.logReject(start, reqID, "", keyID, r, "", "", "", http.StatusUnauthorized, "auth_failed", err.Error())
		writeOpenAIError(w, http.StatusUnauthorized, "authentication_error", "Invalid, revoked, or expired API key.")
		return
	}

	// 1b. Enforce application/json Content-Type on JSON API endpoints (ASVS v5.0 V4.1/V4.2).
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, "", "", "", http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		writeOpenAIError(w, http.StatusUnsupportedMediaType, "invalid_request_error", "Content-Type must be application/json.")
		return
	}

	// 2. Enforce max request size via http.MaxBytesReader.
	r.Body = http.MaxBytesReader(w, r.Body, cfg.Server.MaxRequestBytes)
	origBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			h.logReject(start, reqID, principal.UserID, principal.KeyID, r, "", "", "", http.StatusRequestEntityTooLarge, "request_too_large", err.Error())
			writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "Request body exceeds maximum allowed size.")
			return
		}
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, "", "", "", http.StatusBadRequest, "invalid_request", err.Error())
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Failed to read request body.")
		return
	}

	// 3. Parse JSON body strictly (single JSON object, no trailing tokens) to inspect model & stream flag.
	var bodyMap map[string]any
	if err := decodeStrictJSONObject(origBody, &bodyMap); err != nil {
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, "", "", "", http.StatusBadRequest, "invalid_request", "invalid JSON")
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Request body must be a valid JSON object.")
		return
	}
	requestedModel, _ := bodyMap["model"].(string)
	requestedModel = strings.TrimSpace(requestedModel)
	if requestedModel == "" {
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, "", "", "", http.StatusBadRequest, "invalid_request", "missing model")
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Field 'model' is required.")
		return
	}

	// 4. Authorize model access.
	if !principal.AllowsModel(requestedModel) {
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, requestedModel, "", "", http.StatusForbidden, "forbidden", "model not allowed")
		writeOpenAIError(w, http.StatusForbidden, "permission_error", "Model is not permitted for this user.")
		return
	}

	// 5. Resolve Foundry model route.
	route, ok := cfg.ResolveModel(requestedModel)
	if !ok {
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, requestedModel, "", "", http.StatusNotFound, "model_not_found", "model not mapped")
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", "Requested model is not configured.")
		return
	}

	// 6. Enforce per-user RPM & concurrent request limits.
	releaseLimit, err := h.limiter.Acquire(principal.UserID, principal.RPMLimit, principal.MaxConcurrent)
	if err != nil {
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, requestedModel, route.Deployment, route.APIStyle, http.StatusTooManyRequests, "rate_limited", err.Error())
		h.writeRateLimitError(w, principal.UserID, err)
		return
	}
	defer releaseLimit()

	// 7. Enforce audit admission policy (Graceful / Strict Fail-Closed).
	if err := h.auditLogger.CheckAdmission(r.Context()); err != nil {
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, requestedModel, route.Deployment, route.APIStyle, http.StatusServiceUnavailable, "audit_blocked", err.Error())
		writeOpenAIError(w, http.StatusServiceUnavailable, "service_unavailable", "Proxy audit subsystem is unavailable; request blocked by Fail-Closed policy.")
		return
	}

	// 8. Build upstream target URL and transform JSON body.
	targetURL, transformedBody, err := buildUpstreamRequest(route, r.URL, bodyMap, origBody)
	if err != nil {
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, requestedModel, route.Deployment, route.APIStyle, http.StatusInternalServerError, "routing_error", err.Error())
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to build upstream request.")
		return
	}

	// Capture sanitized request headers prior to mutation.
	sanitizedReqHeaders := audit.SanitizeHeaders(r.Header)

	// Shared state captured across ModifyResponse / ErrorHandler.
	var (
		stateMu       sync.Mutex
		statusCode    = http.StatusBadGateway
		contentType   string
		respBytes     int64
		capturedResp  []byte
		respTruncated bool
		upstreamErr   string
		hadResponse   bool
	)

	// Cancel upstream stream if idle between chunks longer than StreamIdleTimeoutSec.
	streamIdleTimeout := time.Duration(cfg.Server.StreamIdleTimeoutSec) * time.Second
	proxyCtx, cancelProxy := context.WithCancel(r.Context())
	defer cancelProxy()

	rp := &httputil.ReverseProxy{
		Transport:     h.transport,
		FlushInterval: -1, // Immediate SSE chunk flushing without buffering.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL = targetURL
			pr.Out.Host = targetURL.Host
			// Remove caller auth credentials before applying Foundry credentials.
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("api-key")
			pr.Out.Header.Del("Cookie")
			pr.Out.Body = io.NopCloser(bytes.NewReader(transformedBody))
			pr.Out.ContentLength = int64(len(transformedBody))
			pr.Out.Header.Set("Content-Length", fmt.Sprintf("%d", len(transformedBody)))
			pr.Out.Header.Set("X-Request-Id", reqID)
		},
		ModifyResponse: func(resp *http.Response) error {
			// Ensure upstream auth headers are never leaked back.
			resp.Header.Del("api-key")
			resp.Header.Del("Authorization")
			resp.Header.Set("X-Request-Id", reqID)

			stateMu.Lock()
			hadResponse = true
			statusCode = resp.StatusCode
			contentType = resp.Header.Get("Content-Type")
			stateMu.Unlock()

			resp.Body = newCaptureReadCloser(
				resp.Body,
				cfg.Server.MaxResponseCaptureBytes,
				streamIdleTimeout,
				cancelProxy,
				func(data []byte, total int64, truncated bool) {
					stateMu.Lock()
					capturedResp = data
					respBytes = total
					respTruncated = truncated
					stateMu.Unlock()
				},
			)
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			stateMu.Lock()
			if !hadResponse {
				if errors.Is(req.Context().Err(), context.Canceled) {
					statusCode = 499
				} else {
					statusCode = http.StatusBadGateway
				}
			}
			// Never include raw error text if it could somehow leak sensitive URLs/headers.
			upstreamErr = "upstream proxy error"
			stateMu.Unlock()

			if !hadResponse && req.Context().Err() == nil {
				writeOpenAIError(rw, http.StatusBadGateway, "upstream_error", "Failed to reach Microsoft Foundry upstream.")
			}
		},
	}

	// Authenticate upstream request right before ReverseProxy executes so auth errors are cleanly handled.
	upstreamReq := r.Clone(proxyCtx)
	if err := h.foundryAuth.ApplyAuth(proxyCtx, upstreamReq, route.ManagedIdentityResource); err != nil {
		h.logReject(start, reqID, principal.UserID, principal.KeyID, r, requestedModel, route.Deployment, route.APIStyle, http.StatusBadGateway, "upstream_auth_error", "failed to acquire foundry credentials")
		writeOpenAIError(w, http.StatusBadGateway, "upstream_error", "Upstream authentication unavailable.")
		return
	}

	// Copy the applied Foundry auth header into Rewrite via closure so Rewrite never drops it.
	appliedAPIKey := upstreamReq.Header.Get("api-key")
	appliedAuth := upstreamReq.Header.Get("Authorization")
	baseRewrite := rp.Rewrite
	rp.Rewrite = func(pr *httputil.ProxyRequest) {
		baseRewrite(pr)
		if appliedAPIKey != "" {
			pr.Out.Header.Set("api-key", appliedAPIKey)
		}
		if appliedAuth != "" {
			pr.Out.Header.Set("Authorization", appliedAuth)
		}
	}

	// httputil.ReverseProxy panics with http.ErrAbortHandler when a client disconnects mid-stream.
	// Intercept it so we ALWAYS persist the partial Layer 1 & Layer 2 audit record before re-panicking.
	var abortPanic any
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					abortPanic = rec
					return
				}
				panic(rec)
			}
		}()
		rp.ServeHTTP(w, upstreamReq)
	}()

	// Finalize audit entry after streaming completes or aborts.
	latencyMS := time.Since(start).Milliseconds()
	aborted := r.Context().Err() != nil || abortPanic != nil

	stateMu.Lock()
	finalStatus := statusCode
	finalCT := contentType
	finalRespBytes := respBytes
	finalCaptured := capturedResp
	finalTruncated := respTruncated
	finalErr := upstreamErr
	stateMu.Unlock()

	promptTokens, completionTokens := ExtractUsage(finalCT, finalCaptured)

	outcome := "ok"
	switch {
	case aborted:
		outcome = "client_aborted"
	case finalErr != "" && finalStatus >= 500:
		outcome = "upstream_error"
	case finalStatus >= 400:
		outcome = "upstream_error"
	}

	entry := audit.DataPlaneEntry{
		Timestamp:         start,
		RequestID:         reqID,
		UserID:            principal.UserID,
		KeyID:             principal.KeyID,
		RemoteAddr:        r.RemoteAddr,
		EndpointPath:      r.URL.Path,
		ModelRequested:    requestedModel,
		ModelDeployment:   route.Deployment,
		APIStyle:          route.APIStyle,
		StatusCode:        finalStatus,
		Outcome:           outcome,
		LatencyMS:         latencyMS,
		PromptTokens:      promptTokens,
		CompletionTokens:  completionTokens,
		RequestBytes:      int64(len(origBody)),
		ResponseBytes:     finalRespBytes,
		Aborted:           aborted,
		ResponseTruncated: finalTruncated,
		ErrorDetail:       finalErr,
	}

	payload := &audit.PayloadRecord{
		RequestID:         reqID,
		Timestamp:         start,
		UserID:            principal.UserID,
		KeyID:             principal.KeyID,
		EndpointPath:      r.URL.Path,
		ModelRequested:    requestedModel,
		ModelDeployment:   route.Deployment,
		RequestHeaders:    sanitizedReqHeaders,
		RequestBody:       string(origBody),
		ResponseStatus:    finalStatus,
		ResponseBody:      string(finalCaptured),
		Aborted:           aborted,
		ResponseTruncated: finalTruncated,
	}

	_ = h.auditLogger.Record(entry, payload)

	if abortPanic != nil {
		panic(abortPanic)
	}
}

func buildUpstreamRequest(route config.ResolvedModelRoute, origURL *url.URL, bodyMap map[string]any, origBody []byte) (*url.URL, []byte, error) {
	base, err := url.Parse(route.Endpoint)
	if err != nil {
		return nil, nil, err
	}

	mutated := false
	q := origURL.Query()

	switch route.APIStyle {
	case config.APIStyleOpenAIV1:
		// OpenAI v1 compatible endpoint: <endpoint>/openai/v1/...
		// Uses Implicit Versioning by default; attaches api-version only if explicitly set on the model mapping (e.g. "preview").
		base.Path = strings.TrimRight(base.Path, "/") + "/openai" + origURL.Path
		if route.Deployment != route.RequestedModel {
			bodyMap["model"] = route.Deployment
			mutated = true
		}
		if route.ExplicitAPIVersion != "" {
			q.Set("api-version", route.ExplicitAPIVersion)
		}

	case config.APIStyleAzureOpenAILegacy:
		if origURL.Path == "/v1/responses" {
			// Legacy Azure OpenAI preview Responses API does not include /deployments/{deployment} in the URL path.
			base.Path = strings.TrimRight(base.Path, "/") + "/openai/responses"
			if route.Deployment != route.RequestedModel {
				bodyMap["model"] = route.Deployment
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

	// Inject stream_options.include_usage=true ONLY for /v1/chat/completions when stream=true and unset.
	// Never inject into /v1/responses where stream_options is invalid.
	if origURL.Path == "/v1/chat/completions" {
		if stream, ok := bodyMap["stream"].(bool); ok && stream {
			if _, exists := bodyMap["stream_options"]; !exists {
				bodyMap["stream_options"] = map[string]any{"include_usage": true}
				mutated = true
			}
		}
	}

	if !mutated {
		return base, origBody, nil
	}
	encoded, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal transformed request body: %w", err)
	}
	return base, encoded, nil
}

func (h *Handler) logReject(
	ts time.Time,
	reqID, userID, keyID string,
	r *http.Request,
	modelReq, modelDep, apiStyle string,
	status int,
	outcome, detail string,
) {
	h.auditLogger.LogMetaOnly(audit.DataPlaneEntry{
		Timestamp:       ts,
		RequestID:       reqID,
		UserID:          userID,
		KeyID:           keyID,
		RemoteAddr:      r.RemoteAddr,
		EndpointPath:    r.URL.Path,
		ModelRequested:  modelReq,
		ModelDeployment: modelDep,
		APIStyle:        apiStyle,
		StatusCode:      status,
		Outcome:         outcome,
		LatencyMS:       time.Since(ts).Milliseconds(),
		ErrorDetail:     detail,
	})
}

type captureReadCloser struct {
	rc          io.ReadCloser
	maxCapture  int64
	idleTimeout time.Duration
	cancelFn    context.CancelFunc
	onClose     func(captured []byte, total int64, truncated bool)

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
	idleTimeout time.Duration,
	cancelFn context.CancelFunc,
	onClose func(captured []byte, total int64, truncated bool),
) *captureReadCloser {
	c := &captureReadCloser{
		rc:          rc,
		maxCapture:  maxCapture,
		idleTimeout: idleTimeout,
		cancelFn:    cancelFn,
		onClose:     onClose,
	}
	if idleTimeout > 0 && cancelFn != nil {
		c.timer = time.AfterFunc(idleTimeout, cancelFn)
	}
	return c
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.timer != nil {
			c.timer.Reset(c.idleTimeout)
		}
		c.total += int64(n)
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
		data := append([]byte(nil), c.buf.Bytes()...)
		total := c.total
		truncated := c.truncated
		c.mu.Unlock()
		if c.onClose != nil {
			c.onClose(data, total, truncated)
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

func (h *Handler) writeRateLimitError(w http.ResponseWriter, userID string, limitErr error) {
	retryAfter := h.limiter.RetryAfterSeconds(userID, limitErr)
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	msg := "Rate limit exceeded (requests per minute). Please retry after the indicated delay."
	if errors.Is(limitErr, ratelimit.ErrConcurrencyLimitExceeded) {
		msg = "Concurrent request limit exceeded. Please wait for in-flight requests to complete."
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
