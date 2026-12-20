package ratelimit

import (
	"errors"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

var (
	ErrRPMLimitExceeded         = errors.New("rate limit exceeded (rpm)")
	ErrTPMLimitExceeded         = errors.New("rate limit exceeded (tpm)")
	ErrConcurrencyLimitExceeded = errors.New("concurrent request limit exceeded")
)

// QuotaStatus reports the caller's own rate-limit state for OpenAI-compatible X-RateLimit-* headers.
type QuotaStatus struct {
	RPMLimit      int
	RPMRemaining  int
	RPMResetSec   int
	TPMLimit      int
	TPMRemaining  int
	TPMResetSec   int
	RetryAfterSec int
}

type userBucket struct {
	rpm           int
	limiter       *rate.Limiter
	tpm           int
	tpmTokens     float64
	lastTPMRefill time.Time
	active        int
}

// Limiter enforces per-user RPM limits (via golang.org/x/time/rate), TPM limits, and concurrent request limits.
type Limiter struct {
	mu    sync.Mutex
	users map[string]*userBucket
	nowFn func() time.Time
}

// New creates an empty Limiter.
func New() *Limiter {
	return &Limiter{
		users: make(map[string]*userBucket),
		nowFn: time.Now,
	}
}

// SetNowFunc overrides the wall clock (intended for deterministic unit tests).
func (l *Limiter) SetNowFunc(fn func() time.Time) {
	l.mu.Lock()
	if fn != nil {
		l.nowFn = fn
	}
	l.mu.Unlock()
}

// Acquire checks both the user's RPM quota and max concurrent requests.
// On success it returns an idempotent release function that MUST be called when the request finishes.
func (l *Limiter) Acquire(userID string, rpmLimit, maxConcurrent int) (func(), error) {
	rel, _, err := l.AcquireWithTPM(userID, rpmLimit, 0, maxConcurrent)
	return rel, err
}

// AcquireWithTPM checks concurrency, TPM, and RPM quotas and returns a release function plus
// QuotaStatus suitable for X-RateLimit-* and Retry-After response headers.
func (l *Limiter) AcquireWithTPM(userID string, rpmLimit, tpmLimit, maxConcurrent int) (func(), QuotaStatus, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	b, ok := l.users[userID]
	if !ok {
		b = &userBucket{}
		l.users[userID] = b
	}

	l.ensureRPMLocked(b, rpmLimit, now)
	l.refillTPMLocked(b, tpmLimit, now)

	if maxConcurrent > 0 && b.active >= maxConcurrent {
		st := l.snapshotLocked(b, rpmLimit, tpmLimit, now)
		st.RetryAfterSec = 1
		return nil, st, ErrConcurrencyLimitExceeded
	}

	if tpmLimit > 0 && b.tpmTokens < 1.0 {
		st := l.snapshotLocked(b, rpmLimit, tpmLimit, now)
		ratePerSec := float64(tpmLimit) / 60.0
		need := 1.0 - b.tpmTokens
		waitSec := int(math.Ceil(need / ratePerSec))
		if waitSec < 1 {
			waitSec = 1
		}
		st.RetryAfterSec = waitSec
		return nil, st, ErrTPMLimitExceeded
	}

	if rpmLimit > 0 {
		if !b.limiter.AllowN(now, 1) {
			st := l.snapshotLocked(b, rpmLimit, tpmLimit, now)
			ratePerSec := float64(rpmLimit) / 60.0
			need := 1.0 - b.limiter.TokensAt(now)
			if need < 0 {
				need = 1.0
			}
			waitSec := int(math.Ceil(need / ratePerSec))
			if waitSec < 1 {
				waitSec = 1
			}
			st.RetryAfterSec = waitSec
			return nil, st, ErrRPMLimitExceeded
		}
	}

	b.active++
	status := l.snapshotLocked(b, rpmLimit, tpmLimit, now)

	var once sync.Once
	release := func() {
		once.Do(func() {
			l.mu.Lock()
			if cur, exists := l.users[userID]; exists && cur.active > 0 {
				cur.active--
			}
			l.mu.Unlock()
		})
	}
	return release, status, nil
}

// RecordTokens deducts actual consumed tokens (prompt + completion) from the user's TPM bucket.
func (l *Limiter) RecordTokens(userID string, tpmLimit int, tokens int64) QuotaStatus {
	if l == nil || userID == "" || tpmLimit <= 0 || tokens <= 0 {
		return QuotaStatus{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	b, ok := l.users[userID]
	if !ok {
		b = &userBucket{}
		l.users[userID] = b
	}
	l.refillTPMLocked(b, tpmLimit, now)
	b.tpmTokens -= float64(tokens)
	// Bound negative debt to 2x TPM so a single huge request cannot lock out a user indefinitely.
	minFloor := -2.0 * float64(tpmLimit)
	if b.tpmTokens < minFloor {
		b.tpmTokens = minFloor
	}
	return l.snapshotLocked(b, b.rpm, tpmLimit, now)
}

func (l *Limiter) ensureRPMLocked(b *userBucket, rpmLimit int, now time.Time) {
	if rpmLimit <= 0 {
		b.rpm = 0
		b.limiter = nil
		return
	}
	if b.limiter == nil || b.rpm != rpmLimit {
		b.rpm = rpmLimit
		b.limiter = rate.NewLimiter(rate.Limit(float64(rpmLimit)/60.0), rpmLimit)
		// Anchor initial tokens cleanly at now by touching TokensAt.
		_ = b.limiter.TokensAt(now)
	}
}

func (l *Limiter) refillTPMLocked(b *userBucket, tpmLimit int, now time.Time) {
	if tpmLimit <= 0 {
		b.tpm = 0
		b.tpmTokens = 0
		b.lastTPMRefill = time.Time{}
		return
	}
	if b.tpm != tpmLimit || b.lastTPMRefill.IsZero() {
		b.tpm = tpmLimit
		b.tpmTokens = float64(tpmLimit)
		b.lastTPMRefill = now
		return
	}
	elapsed := now.Sub(b.lastTPMRefill).Seconds()
	if elapsed > 0 {
		b.tpmTokens += elapsed * (float64(tpmLimit) / 60.0)
		if b.tpmTokens > float64(tpmLimit) {
			b.tpmTokens = float64(tpmLimit)
		}
		b.lastTPMRefill = now
	}
}

func (l *Limiter) snapshotLocked(b *userBucket, rpmLimit, tpmLimit int, now time.Time) QuotaStatus {
	var st QuotaStatus
	if rpmLimit > 0 && b.limiter != nil {
		st.RPMLimit = rpmLimit
		toks := b.limiter.TokensAt(now)
		rem := int(math.Floor(toks))
		if rem < 0 {
			rem = 0
		}
		st.RPMRemaining = rem
		missing := float64(rpmLimit) - toks
		if missing > 0 {
			st.RPMResetSec = int(math.Ceil(missing / (float64(rpmLimit) / 60.0)))
		}
	}
	if tpmLimit > 0 {
		st.TPMLimit = tpmLimit
		rem := int(math.Floor(b.tpmTokens))
		if rem < 0 {
			rem = 0
		}
		st.TPMRemaining = rem
		missing := float64(tpmLimit) - b.tpmTokens
		if missing > 0 {
			st.TPMResetSec = int(math.Ceil(missing / (float64(tpmLimit) / 60.0)))
		}
	}
	return st
}

// ActiveCount returns the current number of active in-flight requests for userID.
func (l *Limiter) ActiveCount(userID string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.users[userID]; ok {
		return b.active
	}
	return 0
}

// RetryAfterSeconds returns a recommended Retry-After delay in whole seconds (>= 1)
// for a rate-limited request by userID without consuming additional quota.
func (l *Limiter) RetryAfterSeconds(userID string, limitErr error) int {
	if errors.Is(limitErr, ErrConcurrencyLimitExceeded) {
		return 1
	}
	now := l.nowFn()
	l.mu.Lock()
	b, ok := l.users[userID]
	if !ok {
		l.mu.Unlock()
		return 1
	}
	if errors.Is(limitErr, ErrTPMLimitExceeded) && b.tpm > 0 {
		l.refillTPMLocked(b, b.tpm, now)
		need := 1.0 - b.tpmTokens
		ratePerSec := float64(b.tpm) / 60.0
		l.mu.Unlock()
		if need <= 0 || ratePerSec <= 0 {
			return 1
		}
		secs := int(math.Ceil(need / ratePerSec))
		if secs < 1 {
			return 1
		}
		return secs
	}
	lim := b.limiter
	l.mu.Unlock()
	return retryAfterFromLimiter(lim, now)
}

type ipBucket struct {
	rpm      int
	limiter  *rate.Limiter
	lastSeen time.Time
}

// IPRateLimiter enforces per-client-IP rate limits (e.g. authentication failure throttling
// for ASVS v5.0 V6.3.1) with bounded memory eviction.
type IPRateLimiter struct {
	mu       sync.Mutex
	buckets  map[string]*ipBucket
	maxHosts int
	nowFn    func() time.Time
}

// NewIPRateLimiter creates a bounded per-IP rate limiter.
func NewIPRateLimiter() *IPRateLimiter {
	return &IPRateLimiter{
		buckets:  make(map[string]*ipBucket),
		maxHosts: 10000,
		nowFn:    time.Now,
	}
}

// Allow consumes one token for remoteAddr at rpm tokens/minute.
// If rpm <= 0, requests are always allowed.
func (l *IPRateLimiter) Allow(remoteAddr string, rpm int) bool {
	if l == nil || rpm <= 0 {
		return true
	}
	host := extractClientIP(remoteAddr)
	now := l.nowFn()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[host]
	if !ok {
		if len(l.buckets) >= l.maxHosts {
			l.evictStaleLocked(now)
		}
		b = &ipBucket{
			rpm:     rpm,
			limiter: rate.NewLimiter(rate.Limit(float64(rpm)/60.0), rpm),
		}
		l.buckets[host] = b
	} else if b.rpm != rpm {
		b.rpm = rpm
		b.limiter = rate.NewLimiter(rate.Limit(float64(rpm)/60.0), rpm)
	}
	b.lastSeen = now
	return b.limiter.AllowN(now, 1)
}

// IsLimited reports whether remoteAddr has already exhausted its quota without consuming a token.
func (l *IPRateLimiter) IsLimited(remoteAddr string, rpm int) bool {
	if l == nil || rpm <= 0 {
		return false
	}
	host := extractClientIP(remoteAddr)
	now := l.nowFn()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[host]
	if !ok || b.rpm != rpm {
		return false
	}
	return b.limiter.TokensAt(now) < 1.0
}

// RetryAfterSeconds returns a recommended Retry-After delay in whole seconds (>= 1)
// when remoteAddr is rate-limited.
func (l *IPRateLimiter) RetryAfterSeconds(remoteAddr string, rpm int) int {
	if l == nil || rpm <= 0 {
		return 1
	}
	host := extractClientIP(remoteAddr)
	now := l.nowFn()

	l.mu.Lock()
	var lim *rate.Limiter
	if b, ok := l.buckets[host]; ok && b.rpm == rpm {
		lim = b.limiter
	}
	l.mu.Unlock()
	return retryAfterFromLimiter(lim, now)
}

func retryAfterFromLimiter(lim *rate.Limiter, now time.Time) int {
	if lim == nil {
		return 1
	}
	tokens := lim.TokensAt(now)
	ratePerSec := float64(lim.Limit())
	if tokens >= 1.0 || ratePerSec <= 0 {
		return 1
	}
	secs := int(math.Ceil((1.0 - tokens) / ratePerSec))
	if secs < 1 {
		return 1
	}
	return secs
}

func (l *IPRateLimiter) evictStaleLocked(now time.Time) {
	cutoff := now.Add(-15 * time.Minute)
	for k, v := range l.buckets {
		if v.lastSeen.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) >= l.maxHosts {
		// Evict oldest single entry if all entries are recent.
		var oldestKey string
		var oldestTime time.Time
		for k, v := range l.buckets {
			if oldestKey == "" || v.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.lastSeen
			}
		}
		if oldestKey != "" {
			delete(l.buckets, oldestKey)
		}
	}
}

func extractClientIP(remoteAddr string) string {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		return host
	}
	return remoteAddr
}
