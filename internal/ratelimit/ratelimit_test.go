package ratelimit

import (
	"testing"
	"time"
)

func TestRPMAndConcurrencyLimits(t *testing.T) {
	lim := New()

	// RPM=2, MaxConcurrent=1
	rel1, err := lim.Acquire("alice", 2, 1)
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}
	if lim.ActiveCount("alice") != 1 {
		t.Fatalf("expected active=1, got %d", lim.ActiveCount("alice"))
	}

	// Second concurrent request must fail concurrency check.
	if _, err := lim.Acquire("alice", 2, 1); err != ErrConcurrencyLimitExceeded {
		t.Fatalf("expected ErrConcurrencyLimitExceeded, got %v", err)
	}

	// Release first; second request consumes remaining burst token? Note: the denied concurrency call
	// already consumed an RPM token, so next acquire should hit RPM limit. Let's test RPM separately on bob.
	rel1()
	rel1() // idempotent
	if lim.ActiveCount("alice") != 0 {
		t.Fatalf("expected active=0 after release, got %d", lim.ActiveCount("alice"))
	}

	// Test pure RPM=2, MaxConcurrent=5 on bob
	r1, err := lim.Acquire("bob", 2, 5)
	if err != nil {
		t.Fatalf("bob #1 failed: %v", err)
	}
	defer r1()
	r2, err := lim.Acquire("bob", 2, 5)
	if err != nil {
		t.Fatalf("bob #2 failed: %v", err)
	}
	defer r2()
	if _, err := lim.Acquire("bob", 2, 5); err != ErrRPMLimitExceeded {
		t.Fatalf("expected ErrRPMLimitExceeded on bob #3, got %v", err)
	}
}

func TestIPRateLimiter(t *testing.T) {
	lim := NewIPRateLimiter()
	if lim.IsLimited("10.0.0.5:12345", 2) {
		t.Fatal("fresh IP should not be limited")
	}
	if !lim.Allow("10.0.0.5:12345", 2) || !lim.Allow("10.0.0.5:54321", 2) {
		t.Fatal("first two attempts from same IP across ports should be allowed")
	}
	if !lim.IsLimited("10.0.0.5:9999", 2) {
		t.Fatal("IP should now be limited after exhausting quota")
	}
	if lim.Allow("10.0.0.5:9999", 2) {
		t.Fatal("third attempt from same IP should be denied")
	}
	if !lim.Allow("10.0.0.6:1111", 2) {
		t.Fatal("different IP should remain unaffected")
	}
	if sec := lim.RetryAfterSeconds("10.0.0.5:9999", 2); sec < 1 {
		t.Fatalf("expected RetryAfterSeconds >= 1 for limited IP, got %d", sec)
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	lim := New()
	// RPM=2 -> 1 token every 30s; exhausting burst should yield Retry-After > 1s.
	r1, err := lim.Acquire("charlie", 2, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer r1()
	r2, err := lim.Acquire("charlie", 2, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer r2()
	if _, err := lim.Acquire("charlie", 2, 5); err != ErrRPMLimitExceeded {
		t.Fatalf("expected ErrRPMLimitExceeded, got %v", err)
	}
	if sec := lim.RetryAfterSeconds("charlie", ErrRPMLimitExceeded); sec < 20 || sec > 31 {
		t.Fatalf("expected Retry-After around 30s for RPM=2, got %d", sec)
	}
	if sec := lim.RetryAfterSeconds("charlie", ErrConcurrencyLimitExceeded); sec != 1 {
		t.Fatalf("expected Retry-After=1 for concurrency limit, got %d", sec)
	}
}

func TestTPMLimitAndRefill(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	lim := New()
	lim.SetNowFunc(func() time.Time { return now })

	// TPM=600 (10 tokens/sec), RPM=60, MaxConcurrent=4.
	rel, q, err := lim.AcquireWithTPM("alice", 60, 600, 4)
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}
	if q.TPMLimit != 600 || q.TPMRemaining != 600 || q.RPMLimit != 60 {
		t.Fatalf("unexpected initial quota status: %+v", q)
	}
	rel()

	// Consume 650 tokens (50 tokens over limit -> -50 debt => needs ~6s to recover >= 1 token).
	lim.RecordTokens("alice", 600, 650)

	_, deniedQ, err := lim.AcquireWithTPM("alice", 60, 600, 4)
	if err != ErrTPMLimitExceeded {
		t.Fatalf("expected ErrTPMLimitExceeded, got %v", err)
	}
	if deniedQ.RetryAfterSec < 5 {
		t.Fatalf("expected RetryAfterSec >= 5, got %+v", deniedQ)
	}

	// Advance clock by 6 seconds (+60 tokens -> +10 remaining) -> allowed again!
	now = now.Add(6 * time.Second)
	rel2, okQ, err := lim.AcquireWithTPM("alice", 60, 600, 4)
	if err != nil {
		t.Fatalf("expected acquire after TPM refill, got %v", err)
	}
	defer rel2()
	if okQ.TPMRemaining < 9 {
		t.Fatalf("expected >= 9 remaining tokens after refill, got %+v", okQ)
	}
}

