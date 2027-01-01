package router

import (
	"net/http"
	"testing"
	"time"

	"ms-llm-proxy/internal/config"
)

func testRouterConfig(t *testing.T, strategy string) *config.Config {
	t.Helper()
	raw := `{
		"foundry": {
			"default_endpoint": "https://primary.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "KEY"},
			"model_mappings": {
				"gpt-5": {
					"targets": [
						{"id": "east", "deployment": "d-east", "endpoint": "https://east.openai.azure.com", "priority": 1, "weight": 3},
						{"id": "west", "deployment": "d-west", "endpoint": "https://west.openai.azure.com", "priority": 1, "weight": 1},
						{"id": "eu", "deployment": "d-eu", "endpoint": "https://eu.openai.azure.com", "priority": 2, "weight": 1}
					],
					"fallback_models": ["gpt-4o"]
				},
				"gpt-4o": {
					"deployment": "d-4o",
					"fallback_models": ["gpt-5"]
				}
			}
		},
		"router": {
			"strategy": "` + strategy + `",
			"allowed_fails": 2,
			"cooldown_sec": 60
		},
		"audit": {"enable_payload_capture": false}
	}`
	cfg, err := config.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	return cfg
}

func TestRouterStrategies(t *testing.T) {
	t.Run("priority respects tiers and distributes within tier", func(t *testing.T) {
		r := New()
		cfg := testRouterConfig(t, config.RoutingStrategyPriority)
		allowAll := func(string) bool { return true }

		counts := map[string]int{}
		for i := 0; i < 8; i++ {
			plan, ok := r.BuildPlan(cfg, "gpt-5", allowAll)
			if !ok || len(plan) != 4 {
				t.Fatalf("expected 4 candidates (3 primary + 1 fallback), got %d", len(plan))
			}
			// Priority 1 targets (east/west) must always precede priority 2 (eu), which precedes fallback (gpt-4o).
			if plan[2].Route.TargetID != "eu" {
				t.Fatalf("expected eu at index 2 (priority 2), got %s", plan[2].Route.TargetID)
			}
			if !plan[3].IsFallback || plan[3].Route.CanonicalModel != "gpt-4o" {
				t.Fatalf("expected gpt-4o fallback at index 3, got %+v", plan[3])
			}
			counts[plan[0].Route.TargetID]++
		}
		if counts["east"] != 6 || counts["west"] != 2 {
			t.Fatalf("expected weighted 3:1 split in priority 1 tier (6:2), got %+v", counts)
		}
	})

	t.Run("round_robin rotates evenly across all healthy targets", func(t *testing.T) {
		r := New()
		cfg := testRouterConfig(t, config.RoutingStrategyRoundRobin)
		var firsts []string
		for i := 0; i < 3; i++ {
			plan, _ := r.BuildPlan(cfg, "gpt-5", func(string) bool { return false })
			firsts = append(firsts, plan[0].Route.TargetID)
		}
		if firsts[0] != "east" || firsts[1] != "west" || firsts[2] != "eu" {
			t.Fatalf("unexpected round_robin order: %v", firsts)
		}
	})

	t.Run("least_busy picks target with fewest inflight requests", func(t *testing.T) {
		r := New()
		cfg := testRouterConfig(t, config.RoutingStrategyLeastBusy)
		relEast := r.AcquireInflight("east")
		relWest := r.AcquireInflight("west")
		defer relEast()
		defer relWest()

		plan, ok := r.BuildPlan(cfg, "gpt-5", func(string) bool { return false })
		if !ok || plan[0].Route.TargetID != "eu" {
			t.Fatalf("expected eu (0 inflight) first, got %+v", plan[0].Route.TargetID)
		}
	})
}

func TestRouterFallbackEnforcesAuthorizationASVSV8(t *testing.T) {
	r := New()
	cfg := testRouterConfig(t, config.RoutingStrategyPriority)

	// User is ONLY allowed gpt-5, NOT gpt-4o.
	plan, ok := r.BuildPlan(cfg, "gpt-5", func(model string) bool {
		return model == "gpt-5"
	})
	if !ok {
		t.Fatal("expected plan")
	}
	for _, c := range plan {
		if c.Route.CanonicalModel == "gpt-4o" {
			t.Fatalf("ASVS V8 violation: unauthorized fallback model gpt-4o included in plan")
		}
	}
	if len(plan) != 3 {
		t.Fatalf("expected 3 primary targets only, got %d", len(plan))
	}
}

func TestRouterCooldownLifecycleAndCap(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	r := New()
	r.SetNowFunc(func() time.Time { return now })
	cfg := testRouterConfig(t, config.RoutingStrategyPriority)

	// 1st fail with allowed_fails=2 should not enter cooldown yet.
	entered, _ := r.RecordFailure("east", 2, 60*time.Second, 0)
	if entered || r.IsInCooldown("east") {
		t.Fatal("should not enter cooldown after 1st failure when allowed_fails=2")
	}

	// 2nd fail enters cooldown.
	entered, until := r.RecordFailure("east", 2, 60*time.Second, 0)
	if !entered || !r.IsInCooldown("east") || !until.Equal(now.Add(60*time.Second)) {
		t.Fatalf("expected cooldown until +60s, got entered=%v until=%v", entered, until)
	}

	// Plan must bypass cooled-down east.
	plan, ok := r.BuildPlan(cfg, "gpt-5", func(string) bool { return true })
	if !ok {
		t.Fatal("expected plan")
	}
	for _, c := range plan {
		if c.Route.TargetID == "east" {
			t.Fatal("cooled-down target east should be bypassed while healthy targets exist")
		}
	}

	// Maliciously huge Retry-After must be capped at maxCooldownCap (10m).
	_, cappedUntil := r.RecordFailure("west", 2, 60*time.Second, 24*time.Hour)
	if !cappedUntil.Equal(now.Add(maxCooldownCap)) {
		t.Fatalf("expected Retry-After capped at %v, got %v", maxCooldownCap, cappedUntil.Sub(now))
	}

	// Cool down remaining targets so all are cooled -> BuildPlan falls back to earliest-expiring target.
	r.RecordFailure("eu", 1, 30*time.Second, 0)
	r.RecordFailure("gpt-4o#0:d-4o", 1, 120*time.Second, 0)
	lastResort, ok := r.BuildPlan(cfg, "gpt-5", func(string) bool { return true })
	if !ok || len(lastResort) == 0 {
		t.Fatal("expected last-resort cooled plan")
	}
	if lastResort[0].Route.TargetID != "eu" {
		t.Fatalf("expected earliest-expiring target eu first, got %s", lastResort[0].Route.TargetID)
	}

	// Advance clock past east's cooldown -> east becomes healthy again.
	now = now.Add(61 * time.Second)
	if r.IsInCooldown("east") {
		t.Fatal("east cooldown should have expired")
	}
	recovered := r.RecordSuccess("west")
	if !recovered {
		t.Fatal("expected west to report recovered from cooldown")
	}
}

func TestRetryHelpers(t *testing.T) {
	for _, st := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		if !IsRetryableStatus(st) {
			t.Fatalf("expected %d to be retryable", st)
		}
	}
	for _, st := range []int{http.StatusOK, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		if IsRetryableStatus(st) {
			t.Fatalf("expected %d not to be retryable", st)
		}
	}

	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	if d := ParseRetryAfter("15", now); d != 15*time.Second {
		t.Fatalf("expected 15s, got %v", d)
	}
	if d := ParseRetryAfter(now.Add(30*time.Second).Format(http.TimeFormat), now); d != 30*time.Second {
		t.Fatalf("expected 30s from HTTP-date, got %v", d)
	}
	if d := ParseRetryAfter("-5", now); d != 0 {
		t.Fatalf("expected 0 for negative Retry-After, got %v", d)
	}
	wantClamp := time.Duration(9223372036) * time.Second
	for _, oversized := range []string{"10000000000", "18446744074", "99999999999999999999999", "+99999999999999999999999"} {
		if d := ParseRetryAfter(oversized, now); d != wantClamp {
			t.Fatalf("ParseRetryAfter(%q) = %v, want %v", oversized, d, wantClamp)
		}
	}
	for _, malformed := range []string{"999999999999999999999x", "+999999999999999999999x", "-99999999999999999999999"} {
		if d := ParseRetryAfter(malformed, now); d != 0 {
			t.Fatalf("ParseRetryAfter(%q) = %v, want 0", malformed, d)
		}
	}

	if d := ComputeBackoff(0, 200, 1000, 0); d != 200*time.Millisecond {
		t.Fatalf("attempt 0 backoff mismatch: %v", d)
	}
	if d := ComputeBackoff(3, 200, 1000, 0); d != 1000*time.Millisecond {
		t.Fatalf("capped backoff mismatch: %v", d)
	}
	if d := ComputeBackoff(0, 200, 1000, 750*time.Millisecond); d != 750*time.Millisecond {
		t.Fatalf("retry-after backoff mismatch: %v", d)
	}
}
