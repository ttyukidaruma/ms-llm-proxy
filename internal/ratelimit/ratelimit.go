package ratelimit

import (
	"errors"
	"sync"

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

	if rpmLimit > 0 {
		if b.limiter == nil || b.rpm != rpmLimit {
			b.rpm = rpmLimit
			b.limiter = rate.NewLimiter(rate.Limit(float64(rpmLimit)/60.0), rpmLimit)
		}
		if !b.limiter.Allow() {
			return nil, ErrRPMLimitExceeded
		}
	}

	if maxConcurrent > 0 && b.active >= maxConcurrent {
		return nil, ErrConcurrencyLimitExceeded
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
