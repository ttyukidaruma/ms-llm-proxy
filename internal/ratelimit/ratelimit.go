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
	ErrConcurrencyLimitExceeded = errors.New("concurrent request limit exceeded")
)

type userBucket struct {
	rpm     int
	limiter *rate.Limiter
	active  int
}

// Limiter enforces per-user RPM limits (via golang.org/x/time/rate) and concurrent request limits.
type Limiter struct {
	mu    sync.Mutex
	users map[string]*userBucket
}

// New creates an empty Limiter.
func New() *Limiter {
	return &Limiter{
		users: make(map[string]*userBucket),
	}
}

// Acquire checks both the user's RPM quota and max concurrent requests.
// On success it returns an idempotent release function that MUST be called when the request finishes.
func (l *Limiter) Acquire(userID string, rpmLimit, maxConcurrent int) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.users[userID]
	if !ok {
		b = &userBucket{}
		l.users[userID] = b
	}

	if maxConcurrent > 0 && b.active >= maxConcurrent {
		return nil, ErrConcurrencyLimitExceeded
	}

	if rpmLimit > 0 {
		if b.limiter == nil || b.rpm != rpmLimit {
			b.rpm = rpmLimit
			b.limiter = rate.NewLimiter(rate.Limit(float64(rpmLimit)/60.0), rpmLimit)
		}
		if !b.limiter.Allow() {
			return nil, ErrRPMLimitExceeded
		}
	}

	b.active++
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
	return release, nil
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
	l.mu.Lock()
	var lim *rate.Limiter
	if b, ok := l.users[userID]; ok {
		lim = b.limiter
	}
	l.mu.Unlock()
	return retryAfterFromLimiter(lim, time.Now())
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
