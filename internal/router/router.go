package router

import (
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ms-llm-proxy/internal/config"
)

const maxCooldownCap = 10 * time.Minute

// Candidate represents a single upstream target attempt in the router's execution plan.
type Candidate struct {
	Route      config.ResolvedModelRoute
	IsFallback bool
}

type targetState struct {
	consecutiveFails int
	cooldownUntil    time.Time
	inCooldown       bool
	inflight         int
}

// Router manages multi-deployment load balancing, in-flight tracking, cooldown circuit-breaking,
// and authorized model fallback planning.
type Router struct {
	mu      sync.Mutex
	targets map[string]*targetState
	rrSeq   map[string]*atomic.Uint64
	nowFn   func() time.Time
}

// New creates a new Router.
func New() *Router {
	return &Router{
		targets: make(map[string]*targetState),
		rrSeq:   make(map[string]*atomic.Uint64),
		nowFn:   time.Now,
	}
}

// SetNowFunc overrides the wall clock (intended for deterministic tests).
func (r *Router) SetNowFunc(fn func() time.Time) {
	r.mu.Lock()
	if fn != nil {
		r.nowFn = fn
	}
	r.mu.Unlock()
}

// BuildPlan produces the ordered list of upstream target candidates for requestedModel.
// Primary healthy targets come first, followed by authorized fallback models' healthy targets.
// Only if every target across primary and authorized fallbacks is in cooldown are cooled-down
// targets included as a last resort (ordered by earliest cooldown expiry).
//
// ASVS v5.0 V8: allowsModel is checked for every fallback model so failover can never bypass
// per-user model authorization.
func (r *Router) BuildPlan(
	cfg *config.Config,
	requestedModel string,
	allowsModel func(model string) bool,
) ([]Candidate, bool) {
	primaryTargets, canonical, ok := cfg.ResolveModelTargets(requestedModel)
	if !ok || len(primaryTargets) == 0 {
		return nil, false
	}

	strategy := cfg.Router.Strategy
	now := r.now()

	primaryHealthy, primaryCooled := r.partitionAndOrder(canonical, primaryTargets, strategy, now)

	var healthyPlan []Candidate
	var cooledPlan []Candidate

	for _, t := range primaryHealthy {
		healthyPlan = append(healthyPlan, Candidate{Route: t, IsFallback: false})
	}
	for _, t := range primaryCooled {
		cooledPlan = append(cooledPlan, Candidate{Route: t, IsFallback: false})
	}

	// Traverse fallback chain (cycle-safe) and strictly verify per-user authorization (ASVS V8).
	visited := map[string]struct{}{canonical: {}}
	queue := append([]string(nil), cfg.FallbackModelsFor(canonical)...)
	for len(queue) > 0 {
		fbName := queue[0]
		queue = queue[1:]

		fbCanonical, exists := cfg.CanonicalModelName(fbName)
		if !exists {
			continue
		}
		if _, seen := visited[fbCanonical]; seen {
			continue
		}
		visited[fbCanonical] = struct{}{}

		if allowsModel != nil && !allowsModel(fbCanonical) && !allowsModel(fbName) {
			continue
		}

		fbTargets, _, ok := cfg.ResolveModelTargets(fbCanonical)
		if !ok || len(fbTargets) == 0 {
			continue
		}
		fbHealthy, fbCooled := r.partitionAndOrder(fbCanonical, fbTargets, strategy, now)
		for _, t := range fbHealthy {
			healthyPlan = append(healthyPlan, Candidate{Route: t, IsFallback: true})
		}
		for _, t := range fbCooled {
			cooledPlan = append(cooledPlan, Candidate{Route: t, IsFallback: true})
		}

		queue = append(queue, cfg.FallbackModelsFor(fbCanonical)...)
	}

	if len(healthyPlan) > 0 {
		return healthyPlan, true
	}
	return cooledPlan, len(cooledPlan) > 0
}

// AcquireInflight marks targetID as having an active request and returns an idempotent release function.
func (r *Router) AcquireInflight(targetID string) func() {
	r.mu.Lock()
	st := r.stateLocked(targetID)
	st.inflight++
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if cur, ok := r.targets[targetID]; ok && cur.inflight > 0 {
				cur.inflight--
			}
			r.mu.Unlock()
		})
	}
}

// RecordSuccess resets failure count and clears cooldown for targetID.
// Returns true if targetID transitioned from cooldown back to healthy.
func (r *Router) RecordSuccess(targetID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	st, ok := r.targets[targetID]
	if !ok {
		return false
	}
	wasCooling := st.inCooldown
	st.consecutiveFails = 0
	st.cooldownUntil = time.Time{}
	st.inCooldown = false
	return wasCooling
}

// RecordFailure records a retryable failure for targetID.
// Returns (enteredCooldown, cooldownUntil) where enteredCooldown is true when the target
// transitions into cooldown.
func (r *Router) RecordFailure(
	targetID string,
	allowedFails int,
	cooldown time.Duration,
	retryAfter time.Duration,
) (bool, time.Time) {
	if allowedFails < 1 {
		allowedFails = 1
	}
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	st := r.stateLocked(targetID)
	st.consecutiveFails++

	// Enter cooldown immediately if upstream gave an explicit Retry-After, or once consecutiveFails >= allowedFails.
	if retryAfter <= 0 && st.consecutiveFails < allowedFails {
		return false, time.Time{}
	}

	dur := cooldown
	if retryAfter > dur {
		dur = retryAfter
	}
	if dur > maxCooldownCap {
		dur = maxCooldownCap
	}

	wasCooling := st.inCooldown && now.Before(st.cooldownUntil)
	st.cooldownUntil = now.Add(dur)
	st.inCooldown = true
	return !wasCooling, st.cooldownUntil
}

// IsInCooldown reports whether targetID is currently cooled down.
func (r *Router) IsInCooldown(targetID string) bool {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.targets[targetID]
	if !ok {
		return false
	}
	return st.inCooldown && now.Before(st.cooldownUntil)
}

func (r *Router) now() time.Time {
	r.mu.Lock()
	fn := r.nowFn
	r.mu.Unlock()
	return fn()
}

func (r *Router) stateLocked(targetID string) *targetState {
	st, ok := r.targets[targetID]
	if !ok {
		st = &targetState{}
		r.targets[targetID] = st
	}
	return st
}

func (r *Router) nextSeq(model string) uint64 {
	r.mu.Lock()
	ctr, ok := r.rrSeq[model]
	if !ok {
		ctr = &atomic.Uint64{}
		r.rrSeq[model] = ctr
	}
	r.mu.Unlock()
	return ctr.Add(1) - 1
}

func (r *Router) partitionAndOrder(
	model string,
	targets []config.ResolvedModelRoute,
	strategy string,
	now time.Time,
) (healthy, cooled []config.ResolvedModelRoute) {
	type cooledEntry struct {
		route config.ResolvedModelRoute
		until time.Time
	}
	inflightMap := make(map[string]int, len(targets))
	var cooledEntries []cooledEntry

	r.mu.Lock()
	for _, t := range targets {
		st, ok := r.targets[t.TargetID]
		if ok {
			inflightMap[t.TargetID] = st.inflight
			if st.inCooldown && now.Before(st.cooldownUntil) {
				cooledEntries = append(cooledEntries, cooledEntry{route: t, until: st.cooldownUntil})
				continue
			}
			// Cooldown expired naturally; allow probing again.
			if st.inCooldown && !now.Before(st.cooldownUntil) {
				st.inCooldown = false
				st.consecutiveFails = 0
			}
		}
		healthy = append(healthy, t)
	}
	r.mu.Unlock()

	slices.SortFunc(cooledEntries, func(a, b cooledEntry) int {
		if a.until.Before(b.until) {
			return -1
		}
		if a.until.After(b.until) {
			return 1
		}
		return 0
	})
	cooled = make([]config.ResolvedModelRoute, 0, len(cooledEntries))
	for _, e := range cooledEntries {
		cooled = append(cooled, e.route)
	}

	if len(healthy) <= 1 {
		return healthy, cooled
	}

	switch strategy {
	case config.RoutingStrategyRoundRobin:
		//nolint:gosec // G115: modulo by len(healthy) (positive int) is guaranteed to fit in int
		start := int(r.nextSeq(model) % uint64(len(healthy)))
		healthy = rotateSlice(healthy, start)

	case config.RoutingStrategyWeighted:
		healthy = orderByWeight(healthy, r.nextSeq(model))

	case config.RoutingStrategyLeastBusy:
		seq := r.nextSeq(model)
		// Rotate first to tie-break fairly when inflight counts are equal.
		//nolint:gosec // G115: modulo by len(healthy) (positive int) is guaranteed to fit in int
		healthy = rotateSlice(healthy, int(seq%uint64(len(healthy))))
		slices.SortStableFunc(healthy, func(a, b config.ResolvedModelRoute) int {
			ia, ib := inflightMap[a.TargetID], inflightMap[b.TargetID]
			if ia < ib {
				return -1
			}
			if ia > ib {
				return 1
			}
			if a.Priority < b.Priority {
				return -1
			}
			if a.Priority > b.Priority {
				return 1
			}
			return 0
		})

	default: // RoutingStrategyPriority
		// Group by ascending priority; within the same priority tier, distribute by weight.
		slices.SortStableFunc(healthy, func(a, b config.ResolvedModelRoute) int {
			if a.Priority < b.Priority {
				return -1
			}
			if a.Priority > b.Priority {
				return 1
			}
			return 0
		})
		seq := r.nextSeq(model)
		var ordered []config.ResolvedModelRoute
		for i := 0; i < len(healthy); {
			j := i + 1
			for j < len(healthy) && healthy[j].Priority == healthy[i].Priority {
				j++
			}
			tier := healthy[i:j]
			if len(tier) > 1 {
				tier = orderByWeight(tier, seq)
			}
			ordered = append(ordered, tier...)
			i = j
		}
		healthy = ordered
	}

	return healthy, cooled
}

func rotateSlice(in []config.ResolvedModelRoute, start int) []config.ResolvedModelRoute {
	n := len(in)
	if n <= 1 || start%n == 0 {
		return in
	}
	start %= n
	out := make([]config.ResolvedModelRoute, 0, n)
	out = append(out, in[start:]...)
	out = append(out, in[:start]...)
	return out
}

// orderByWeight chooses the primary target proportionally to Weight using deterministic modular
// selection on seq, followed by the remaining targets in priority/weight order.
func orderByWeight(in []config.ResolvedModelRoute, seq uint64) []config.ResolvedModelRoute {
	if len(in) <= 1 {
		return in
	}
	totalWeight := 0
	for _, t := range in {
		w := t.Weight
		if w <= 0 {
			w = 1
		}
		totalWeight += w
	}
	if totalWeight <= 0 {
		return in
	}
	//nolint:gosec // G115: modulo by totalWeight (positive int) is guaranteed to fit in int
	slot := int(seq % uint64(totalWeight))
	chosen := 0
	acc := 0
	for i, t := range in {
		w := t.Weight
		if w <= 0 {
			w = 1
		}
		acc += w
		if slot < acc {
			chosen = i
			break
		}
	}
	out := make([]config.ResolvedModelRoute, 0, len(in))
	out = append(out, in[chosen])
	for i, t := range in {
		if i != chosen {
			out = append(out, t)
		}
	}
	return out
}

// IsRetryableStatus reports whether an upstream HTTP status code is eligible for retry/failover.
func IsRetryableStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

const (
	maxRetryAfterSeconds  = int64(math.MaxInt64 / time.Second)
	maxRetryAfterDuration = time.Duration(maxRetryAfterSeconds) * time.Second
)

func isNonNegativeDecimal(s string) bool {
	if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ParseRetryAfter parses an HTTP Retry-After header (delta-seconds or HTTP-date).
// Large delta-seconds values are clamped to prevent int64 time.Duration overflow.
func ParseRetryAfter(val string, now time.Time) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(val, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		if secs > maxRetryAfterSeconds {
			return maxRetryAfterDuration
		}
		return time.Duration(secs) * time.Second
	} else if errors.Is(err, strconv.ErrRange) && isNonNegativeDecimal(val) {
		return maxRetryAfterDuration
	}
	if t, err := http.ParseTime(val); err == nil {
		d := t.Sub(now)
		if d > 0 {
			return d
		}
	}
	return 0
}

// ComputeBackoff returns bounded exponential backoff for retry attempt (0-indexed).
func ComputeBackoff(attempt int, baseMS, maxMS int, retryAfter time.Duration) time.Duration {
	if baseMS <= 0 {
		baseMS = 250
	}
	if maxMS < baseMS {
		maxMS = baseMS
	}
	delay := time.Duration(baseMS) * time.Millisecond
	for i := 0; i < attempt && delay < time.Duration(maxMS)*time.Millisecond; i++ {
		delay *= 2
	}
	maxDur := time.Duration(maxMS) * time.Millisecond
	if retryAfter > delay {
		delay = retryAfter
	}
	if delay > maxDur {
		delay = maxDur
	}
	return delay
}
