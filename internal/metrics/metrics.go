package metrics

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ms-llm-proxy/internal/ratelimit"
)

const maxLabelCardinality = 512

var durationBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120}

type reqKey struct {
	endpoint    string
	model       string
	outcome     string
	statusClass string
}

type tokenKey struct {
	model     string
	tokenType string
}

type fallbackKey struct {
	fromModel string
	toModel   string
}

type guardrailKey struct {
	rule   string
	action string
}

type histBucketState struct {
	counts []uint64
	sum    float64
	total  uint64
}

// Registry collects low-cardinality proxy operational metrics and exports Prometheus 0.0.4 text format
// without any external dependencies. No PII (user_id, key_id, remote_addr) is ever used as a label.
type Registry struct {
	inflight atomic.Int64

	auditHealthyFn  func() bool
	auditDroppedFn  func() int64
	auditQueueLenFn func() int
	auditQueueCapFn func() int
	spoolFreeFn     func() (uint64, bool)
	tlsCertExpiryFn func() time.Time

	mu           sync.Mutex
	requests     map[reqKey]uint64
	durations    map[string]*histBucketState // keyed by endpoint
	upstreamTTFB map[string]*histBucketState // keyed by model
	tokens       map[tokenKey]uint64
	costNano     map[string]uint64 // keyed by model (stored as nano-USD)
	retries      map[string]uint64 // keyed by model
	fallbacks    map[fallbackKey]uint64
	guardrails   map[guardrailKey]uint64
}

// NewRegistry creates a new metrics Registry.
func NewRegistry(auditHealthyFn func() bool, auditDroppedFn func() int64) *Registry {
	return &Registry{
		auditHealthyFn: auditHealthyFn,
		auditDroppedFn: auditDroppedFn,
		requests:       make(map[reqKey]uint64),
		durations:      make(map[string]*histBucketState),
		upstreamTTFB:   make(map[string]*histBucketState),
		tokens:         make(map[tokenKey]uint64),
		costNano:       make(map[string]uint64),
		retries:        make(map[string]uint64),
		fallbacks:      make(map[fallbackKey]uint64),
		guardrails:     make(map[guardrailKey]uint64),
	}
}

// SetAuditSpoolMetricsFuncs registers callbacks for Layer 2 audit queue depth, capacity,
// and spool filesystem free space so operators can alert before Fail-Closed triggers.
func (r *Registry) SetAuditSpoolMetricsFuncs(queueLenFn, queueCapFn func() int, spoolFreeFn func() (uint64, bool)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.auditQueueLenFn = queueLenFn
	r.auditQueueCapFn = queueCapFn
	r.spoolFreeFn = spoolFreeFn
	r.mu.Unlock()
}

// SetTLSCertExpiryFunc registers a callback returning the active server TLS certificate's NotAfter time.
func (r *Registry) SetTLSCertExpiryFunc(fn func() time.Time) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.tlsCertExpiryFn = fn
	r.mu.Unlock()
}

// IncInflight increments the active LLM request gauge and returns an idempotent decrement function.
func (r *Registry) IncInflight() func() {
	if r == nil {
		return func() {}
	}
	r.inflight.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			r.inflight.Add(-1)
		})
	}
}

// ObserveRequest records a completed or rejected request's count and latency histogram.
func (r *Registry) ObserveRequest(endpoint, model, outcome string, statusCode int, latency time.Duration) {
	if r == nil {
		return
	}
	ep := normalizeEndpoint(endpoint)
	mdl := sanitizeLabel(model, "unknown")
	out := sanitizeLabel(outcome, "unknown")
	sc := statusClass(statusCode)
	sec := latency.Seconds()
	if sec < 0 {
		sec = 0
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	k := reqKey{endpoint: ep, model: mdl, outcome: out, statusClass: sc}
	if _, exists := r.requests[k]; exists || len(r.requests) < maxLabelCardinality {
		r.requests[k]++
	} else {
		overflowKey := reqKey{endpoint: "other", model: "other", outcome: "overflow", statusClass: sc}
		r.requests[overflowKey]++
	}

	h, ok := r.durations[ep]
	if !ok {
		h = &histBucketState{counts: make([]uint64, len(durationBuckets))}
		r.durations[ep] = h
	}
	for i, ub := range durationBuckets {
		if sec <= ub {
			h.counts[i]++
		}
	}
	h.sum += sec
	h.total++
}

// ObserveUpstreamTTFB records upstream Time-To-First-Byte (response headers) latency by model.
func (r *Registry) ObserveUpstreamTTFB(model string, ttfb time.Duration) {
	if r == nil {
		return
	}
	mdl := sanitizeLabel(model, "unknown")
	sec := ttfb.Seconds()
	if sec < 0 {
		sec = 0
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	h, ok := r.upstreamTTFB[mdl]
	if !ok {
		if len(r.upstreamTTFB) >= maxLabelCardinality {
			mdl = "other"
			h, ok = r.upstreamTTFB[mdl]
		}
		if !ok {
			h = &histBucketState{counts: make([]uint64, len(durationBuckets))}
			r.upstreamTTFB[mdl] = h
		}
	}
	for i, ub := range durationBuckets {
		if sec <= ub {
			h.counts[i]++
		}
	}
	h.sum += sec
	h.total++
}

// ObserveTokensAndCost adds prompt, cached, completion token totals and nano-USD cost for model.
func (r *Registry) ObserveTokensAndCost(model string, prompt, cached, completion, costNanoUSD int64) {
	if r == nil {
		return
	}
	mdl := sanitizeLabel(model, "unknown")

	r.mu.Lock()
	defer r.mu.Unlock()

	addTok := func(typ string, val int64) {
		if val <= 0 {
			return
		}
		k := tokenKey{model: mdl, tokenType: typ}
		if _, exists := r.tokens[k]; exists || len(r.tokens) < maxLabelCardinality {
			r.tokens[k] += uint64(val)
		}
	}
	addTok("prompt", prompt)
	addTok("cached", cached)
	addTok("completion", completion)

	if costNanoUSD > 0 {
		if _, exists := r.costNano[mdl]; exists || len(r.costNano) < maxLabelCardinality {
			r.costNano[mdl] += uint64(costNanoUSD)
		}
	}
}

// ObserveRetries records upstream retry attempts for model.
func (r *Registry) ObserveRetries(model string, count int) {
	if r == nil || count <= 0 {
		return
	}
	mdl := sanitizeLabel(model, "unknown")
	r.mu.Lock()
	if _, exists := r.retries[mdl]; exists || len(r.retries) < maxLabelCardinality {
		r.retries[mdl] += uint64(count)
	}
	r.mu.Unlock()
}

// ObserveFallback records a model fallback transition.
func (r *Registry) ObserveFallback(fromModel, toModel string) {
	if r == nil {
		return
	}
	k := fallbackKey{
		fromModel: sanitizeLabel(fromModel, "unknown"),
		toModel:   sanitizeLabel(toModel, "unknown"),
	}
	r.mu.Lock()
	if _, exists := r.fallbacks[k]; exists || len(r.fallbacks) < maxLabelCardinality {
		r.fallbacks[k]++
	}
	r.mu.Unlock()
}

// ObserveGuardrail records a guardrail trigger event.
func (r *Registry) ObserveGuardrail(ruleName, action string) {
	if r == nil {
		return
	}
	k := guardrailKey{
		rule:   sanitizeLabel(ruleName, "unknown"),
		action: sanitizeLabel(action, "unknown"),
	}
	r.mu.Lock()
	if _, exists := r.guardrails[k]; exists || len(r.guardrails) < maxLabelCardinality {
		r.guardrails[k]++
	}
	r.mu.Unlock()
}

// WritePrometheus writes all collected metrics in Prometheus text exposition format 0.0.4.
func (r *Registry) WritePrometheus(w io.Writer) {
	r.mu.Lock()
	reqSnap := make(map[reqKey]uint64, len(r.requests))
	for k, v := range r.requests {
		reqSnap[k] = v
	}
	durSnap := make(map[string]histBucketState, len(r.durations))
	for k, v := range r.durations {
		durSnap[k] = histBucketState{
			counts: slices.Clone(v.counts),
			sum:    v.sum,
			total:  v.total,
		}
	}
	ttfbSnap := make(map[string]histBucketState, len(r.upstreamTTFB))
	for k, v := range r.upstreamTTFB {
		ttfbSnap[k] = histBucketState{
			counts: slices.Clone(v.counts),
			sum:    v.sum,
			total:  v.total,
		}
	}
	tokSnap := make(map[tokenKey]uint64, len(r.tokens))
	for k, v := range r.tokens {
		tokSnap[k] = v
	}
	costSnap := make(map[string]uint64, len(r.costNano))
	for k, v := range r.costNano {
		costSnap[k] = v
	}
	retrySnap := make(map[string]uint64, len(r.retries))
	for k, v := range r.retries {
		retrySnap[k] = v
	}
	fbSnap := make(map[fallbackKey]uint64, len(r.fallbacks))
	for k, v := range r.fallbacks {
		fbSnap[k] = v
	}
	grSnap := make(map[guardrailKey]uint64, len(r.guardrails))
	for k, v := range r.guardrails {
		grSnap[k] = v
	}
	queueLenFn := r.auditQueueLenFn
	queueCapFn := r.auditQueueCapFn
	spoolFreeFn := r.spoolFreeFn
	tlsExpiryFn := r.tlsCertExpiryFn
	r.mu.Unlock()

	var b strings.Builder

	b.WriteString("# HELP foundry_proxy_inflight_requests Current number of in-flight LLM requests.\n")
	b.WriteString("# TYPE foundry_proxy_inflight_requests gauge\n")
	fmt.Fprintf(&b, "foundry_proxy_inflight_requests %d\n", r.inflight.Load())

	if tlsExpiryFn != nil {
		if exp := tlsExpiryFn(); !exp.IsZero() {
			b.WriteString("# HELP foundry_proxy_tls_cert_expiry_timestamp_seconds Unix timestamp when the active server TLS certificate expires.\n")
			b.WriteString("# TYPE foundry_proxy_tls_cert_expiry_timestamp_seconds gauge\n")
			fmt.Fprintf(&b, "foundry_proxy_tls_cert_expiry_timestamp_seconds %d\n", exp.UTC().Unix())
		}
	}

	if r.auditHealthyFn != nil {
		healthy := 0
		if r.auditHealthyFn() {
			healthy = 1
		}
		b.WriteString("# HELP foundry_proxy_audit_healthy Audit spool health status (1=healthy, 0=unhealthy).\n")
		b.WriteString("# TYPE foundry_proxy_audit_healthy gauge\n")
		fmt.Fprintf(&b, "foundry_proxy_audit_healthy %d\n", healthy)
	}
	if r.auditDroppedFn != nil {
		b.WriteString("# HELP foundry_proxy_audit_dropped_total Total number of dropped Layer 2 audit payloads.\n")
		b.WriteString("# TYPE foundry_proxy_audit_dropped_total counter\n")
		fmt.Fprintf(&b, "foundry_proxy_audit_dropped_total %d\n", r.auditDroppedFn())
	}
	if queueLenFn != nil {
		b.WriteString("# HELP foundry_proxy_audit_queue_length Current number of queued Layer 2 audit jobs.\n")
		b.WriteString("# TYPE foundry_proxy_audit_queue_length gauge\n")
		fmt.Fprintf(&b, "foundry_proxy_audit_queue_length %d\n", queueLenFn())
	}
	if queueCapFn != nil {
		b.WriteString("# HELP foundry_proxy_audit_queue_capacity Configured capacity of the Layer 2 audit queue.\n")
		b.WriteString("# TYPE foundry_proxy_audit_queue_capacity gauge\n")
		fmt.Fprintf(&b, "foundry_proxy_audit_queue_capacity %d\n", queueCapFn())
	}
	if spoolFreeFn != nil {
		if freeBytes, ok := spoolFreeFn(); ok {
			b.WriteString("# HELP foundry_proxy_audit_spool_free_bytes Available free bytes on the Layer 2 audit spool filesystem.\n")
			b.WriteString("# TYPE foundry_proxy_audit_spool_free_bytes gauge\n")
			fmt.Fprintf(&b, "foundry_proxy_audit_spool_free_bytes %d\n", freeBytes)
		}
	}

	if len(reqSnap) > 0 {
		b.WriteString("# HELP foundry_proxy_requests_total Total number of LLM proxy requests.\n")
		b.WriteString("# TYPE foundry_proxy_requests_total counter\n")
		keys := make([]reqKey, 0, len(reqSnap))
		for k := range reqSnap {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b reqKey) int {
			if c := strings.Compare(a.endpoint, b.endpoint); c != 0 {
				return c
			}
			if c := strings.Compare(a.model, b.model); c != 0 {
				return c
			}
			if c := strings.Compare(a.outcome, b.outcome); c != 0 {
				return c
			}
			return strings.Compare(a.statusClass, b.statusClass)
		})
		for _, k := range keys {
			fmt.Fprintf(&b, "foundry_proxy_requests_total{endpoint=%q,model=%q,outcome=%q,status_class=%q} %d\n",
				k.endpoint, k.model, k.outcome, k.statusClass, reqSnap[k])
		}
	}

	if len(durSnap) > 0 {
		b.WriteString("# HELP foundry_proxy_request_duration_seconds LLM proxy request latency distribution in seconds.\n")
		b.WriteString("# TYPE foundry_proxy_request_duration_seconds histogram\n")
		eps := make([]string, 0, len(durSnap))
		for ep := range durSnap {
			eps = append(eps, ep)
		}
		slices.Sort(eps)
		for _, ep := range eps {
			h := durSnap[ep]
			for i, ub := range durationBuckets {
				fmt.Fprintf(&b, "foundry_proxy_request_duration_seconds_bucket{endpoint=%q,le=%q} %d\n",
					ep, strconv.FormatFloat(ub, 'f', -1, 64), h.counts[i])
			}
			fmt.Fprintf(&b, "foundry_proxy_request_duration_seconds_bucket{endpoint=%q,le=\"+Inf\"} %d\n", ep, h.total)
			fmt.Fprintf(&b, "foundry_proxy_request_duration_seconds_sum{endpoint=%q} %.6f\n", ep, h.sum)
			fmt.Fprintf(&b, "foundry_proxy_request_duration_seconds_count{endpoint=%q} %d\n", ep, h.total)
		}
	}

	if len(ttfbSnap) > 0 {
		b.WriteString("# HELP foundry_proxy_upstream_ttfb_seconds Upstream time-to-first-byte (response headers) distribution in seconds by model.\n")
		b.WriteString("# TYPE foundry_proxy_upstream_ttfb_seconds histogram\n")
		models := make([]string, 0, len(ttfbSnap))
		for m := range ttfbSnap {
			models = append(models, m)
		}
		slices.Sort(models)
		for _, m := range models {
			h := ttfbSnap[m]
			for i, ub := range durationBuckets {
				fmt.Fprintf(&b, "foundry_proxy_upstream_ttfb_seconds_bucket{model=%q,le=%q} %d\n",
					m, strconv.FormatFloat(ub, 'f', -1, 64), h.counts[i])
			}
			fmt.Fprintf(&b, "foundry_proxy_upstream_ttfb_seconds_bucket{model=%q,le=\"+Inf\"} %d\n", m, h.total)
			fmt.Fprintf(&b, "foundry_proxy_upstream_ttfb_seconds_sum{model=%q} %.6f\n", m, h.sum)
			fmt.Fprintf(&b, "foundry_proxy_upstream_ttfb_seconds_count{model=%q} %d\n", m, h.total)
		}
	}

	if len(tokSnap) > 0 {
		b.WriteString("# HELP foundry_proxy_tokens_total Total tokens processed by model and type.\n")
		b.WriteString("# TYPE foundry_proxy_tokens_total counter\n")
		keys := make([]tokenKey, 0, len(tokSnap))
		for k := range tokSnap {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b tokenKey) int {
			if c := strings.Compare(a.model, b.model); c != 0 {
				return c
			}
			return strings.Compare(a.tokenType, b.tokenType)
		})
		for _, k := range keys {
			fmt.Fprintf(&b, "foundry_proxy_tokens_total{model=%q,type=%q} %d\n", k.model, k.tokenType, tokSnap[k])
		}
	}

	if len(costSnap) > 0 {
		b.WriteString("# HELP foundry_proxy_estimated_cost_usd_total Total estimated LLM spend in USD by model.\n")
		b.WriteString("# TYPE foundry_proxy_estimated_cost_usd_total counter\n")
		models := make([]string, 0, len(costSnap))
		for m := range costSnap {
			models = append(models, m)
		}
		slices.Sort(models)
		for _, m := range models {
			usd := float64(costSnap[m]) / 1_000_000_000.0
			fmt.Fprintf(&b, "foundry_proxy_estimated_cost_usd_total{model=%q} %.6f\n", m, usd)
		}
	}

	if len(retrySnap) > 0 {
		b.WriteString("# HELP foundry_proxy_upstream_retries_total Total upstream retry attempts by model.\n")
		b.WriteString("# TYPE foundry_proxy_upstream_retries_total counter\n")
		models := make([]string, 0, len(retrySnap))
		for m := range retrySnap {
			models = append(models, m)
		}
		slices.Sort(models)
		for _, m := range models {
			fmt.Fprintf(&b, "foundry_proxy_upstream_retries_total{model=%q} %d\n", m, retrySnap[m])
		}
	}

	if len(fbSnap) > 0 {
		b.WriteString("# HELP foundry_proxy_upstream_fallbacks_total Total model fallback transitions.\n")
		b.WriteString("# TYPE foundry_proxy_upstream_fallbacks_total counter\n")
		keys := make([]fallbackKey, 0, len(fbSnap))
		for k := range fbSnap {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b fallbackKey) int {
			if c := strings.Compare(a.fromModel, b.fromModel); c != 0 {
				return c
			}
			return strings.Compare(a.toModel, b.toModel)
		})
		for _, k := range keys {
			fmt.Fprintf(&b, "foundry_proxy_upstream_fallbacks_total{from_model=%q,to_model=%q} %d\n",
				k.fromModel, k.toModel, fbSnap[k])
		}
	}

	if len(grSnap) > 0 {
		b.WriteString("# HELP foundry_proxy_guardrail_triggers_total Total pre-call guardrail matches by rule and action.\n")
		b.WriteString("# TYPE foundry_proxy_guardrail_triggers_total counter\n")
		keys := make([]guardrailKey, 0, len(grSnap))
		for k := range grSnap {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b guardrailKey) int {
			if c := strings.Compare(a.rule, b.rule); c != 0 {
				return c
			}
			return strings.Compare(a.action, b.action)
		})
		for _, k := range keys {
			fmt.Fprintf(&b, "foundry_proxy_guardrail_triggers_total{action=%q,rule=%q} %d\n",
				k.action, k.rule, grSnap[k])
		}
	}

	_, _ = io.WriteString(w, b.String())
}

// HTTPHandler returns an http.Handler serving Prometheus metrics with optional Bearer token
// authentication (constant-time SHA-256 comparison + IP brute-force throttling per ASVS v5.0 V6.3.1).
func (r *Registry) HTTPHandler(expectedToken string, authFailureRPM int) http.Handler {
	var expectedHash [32]byte
	requireAuth := strings.TrimSpace(expectedToken) != ""
	if requireAuth {
		expectedHash = sha256.Sum256([]byte(expectedToken))
	}
	if authFailureRPM <= 0 {
		authFailureRPM = 30
	}
	ipLim := ratelimit.NewIPRateLimiter()

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if requireAuth {
			if ipLim.IsLimited(req.RemoteAddr, authFailureRPM) {
				retryAfter := ipLim.RetryAfterSeconds(req.RemoteAddr, authFailureRPM)
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
				return
			}
			authHdr := strings.TrimSpace(req.Header.Get("Authorization"))
			parts := strings.SplitN(authHdr, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
				ipLim.Allow(req.RemoteAddr, authFailureRPM)
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			gotHash := sha256.Sum256([]byte(strings.TrimSpace(parts[1])))
			if subtle.ConstantTimeCompare(gotHash[:], expectedHash[:]) != 1 {
				ipLim.Allow(req.RemoteAddr, authFailureRPM)
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		r.WritePrometheus(w)
	})
}

func normalizeEndpoint(path string) string {
	switch path {
	case "/v1/chat/completions", "/v1/responses", "/v1/embeddings", "/v1/models", "/v1/me/usage":
		return path
	default:
		if strings.HasPrefix(path, "/v1/models/") {
			return "/v1/models/{model}"
		}
		return "other"
	}
}

func statusClass(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 300 && code < 400:
		return "3xx"
	case code >= 400 && code < 500:
		return "4xx"
	case code >= 500:
		return "5xx"
	default:
		return "other"
	}
}

func sanitizeLabel(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	if len(s) > 64 {
		s = s[:64]
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == ':' || r == '/' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}
