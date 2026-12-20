package ratelimit

import "testing"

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

