package budget

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func floatPtr(v float64) *float64 { return &v }

func TestCalculateCostNanoUSD(t *testing.T) {
	// 1) Normal + cached discount + output
	// uncached=600_000 * $2.00/1M = $1.20
	// cached=400_000 * $0.50/1M = $0.20
	// completion=500_000 * $10.00/1M = $5.00
	// total = $6.40
	got := CalculateCostNanoUSD(1_000_000, 400_000, 500_000, 2.0, floatPtr(0.5), 10.0)
	if math.Abs(NanoUSDToUSD(got)-6.40) > 1e-9 {
		t.Fatalf("expected $6.40, got $%.9f (%d nano)", NanoUSDToUSD(got), got)
	}

	// 2) Cached rate nil -> cached tokens billed at input rate
	// total = 1_000_000 * $2.00/1M = $2.00
	gotNilCached := CalculateCostNanoUSD(1_000_000, 400_000, 0, 2.0, nil, 10.0)
	if math.Abs(NanoUSDToUSD(gotNilCached)-2.00) > 1e-9 {
		t.Fatalf("expected $2.00 when cached rate nil, got $%.9f", NanoUSDToUSD(gotNilCached))
	}

	// 3) Cached rate explicitly 0.0 -> cached tokens are free
	// uncached = 600_000 * $2.00/1M = $1.20
	gotFreeCached := CalculateCostNanoUSD(1_000_000, 400_000, 0, 2.0, floatPtr(0.0), 10.0)
	if math.Abs(NanoUSDToUSD(gotFreeCached)-1.20) > 1e-9 {
		t.Fatalf("expected $1.20 when cached rate is 0.0, got $%.9f", NanoUSDToUSD(gotFreeCached))
	}

	// 4) Clamping negative values and cached > prompt
	gotClamp := CalculateCostNanoUSD(100_000, 500_000, -10, 2.0, floatPtr(0.5), 10.0)
	// clamped cached = 100_000 * $0.50/1M = $0.05
	if math.Abs(NanoUSDToUSD(gotClamp)-0.05) > 1e-9 {
		t.Fatalf("expected $0.05 after clamping, got $%.9f", NanoUSDToUSD(gotClamp))
	}
}

func TestTrackerPersistenceRolloverAndLimits(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "state", "budget.json")
	tr, err := Open(storePath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	jst, err := time.LoadLocation("Asia/Tokyo")
	if err != nil {
		t.Fatalf("LoadLocation Asia/Tokyo: %v", err)
	}

	// 2026-12-31 23:30 JST (same calendar month & day in JST, still 2026-12-31 14:30 UTC)
	t1 := time.Date(2026, 12, 31, 23, 30, 0, 0, jst)

	// Record $1.50
	snap, err := tr.Record("alice", t1, jst, 500_000, 100_000, 100_000, USDToNanoUSD(1.50))
	if err != nil {
		t.Fatalf("Record t1: %v", err)
	}
	if snap.MonthKey != "2026-12" || snap.DayKey != "2026-12-31" {
		t.Fatalf("unexpected period keys: %+v", snap)
	}
	if math.Abs(snap.MonthlySpentUSD-1.50) > 1e-9 || math.Abs(snap.DailySpentUSD-1.50) > 1e-9 {
		t.Fatalf("unexpected spend: %+v", snap)
	}

	// File permissions must be 0600.
	info, err := os.Stat(storePath)
	if err != nil {
		t.Fatalf("stat budget store: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}

	// Re-open from disk and verify persistence.
	tr2, err := Open(storePath)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}

	// Within limit ($5 monthly, $2 daily) -> allowed.
	if err := tr2.Check("alice", t1, jst, 5.0, 2.0); err != nil {
		t.Fatalf("expected allowed under limit, got %v", err)
	}
	// Daily limit reached ($5 monthly, $1.50 daily) -> ErrDailyBudgetExceeded.
	if err := tr2.Check("alice", t1, jst, 5.0, 1.50); !errors.Is(err, ErrDailyBudgetExceeded) {
		t.Fatalf("expected ErrDailyBudgetExceeded, got %v", err)
	}
	// Monthly limit reached ($1.50 monthly, $1.50 daily) -> ErrMonthlyBudgetExceeded takes precedence.
	if err := tr2.Check("alice", t1, jst, 1.50, 1.50); !errors.Is(err, ErrMonthlyBudgetExceeded) {
		t.Fatalf("expected ErrMonthlyBudgetExceeded, got %v", err)
	}
	// Unlimited (0, 0) -> always allowed.
	if err := tr2.Check("alice", t1, jst, 0, 0); err != nil {
		t.Fatalf("expected unlimited allowed, got %v", err)
	}

	// Advance 1 hour in JST -> 2027-01-01 00:30 JST (both day & month roll over in JST, even though UTC is still 2026-12-31 15:30).
	t2 := t1.Add(time.Hour)
	if err := tr2.Check("alice", t2, jst, 1.50, 1.50); err != nil {
		t.Fatalf("expected rollover reset in JST, got %v", err)
	}
	snap2 := tr2.GetSnapshot("alice", t2, jst, 1.50, 1.50)
	if snap2.MonthKey != "2027-01" || snap2.DayKey != "2027-01-01" || snap2.MonthlySpentUSD != 0 || snap2.DailySpentUSD != 0 {
		t.Fatalf("expected rolled-over zero snapshot, got %+v", snap2)
	}
}

func TestTrackerDailyResetWithinSameMonth(t *testing.T) {
	tr, err := Open("")
	if err != nil {
		t.Fatal(err)
	}

	day1 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 12, 11, 0, 1, 0, 0, time.UTC)

	if _, err := tr.Record("bob", day1, time.UTC, 1000, 0, 500, USDToNanoUSD(3.0)); err != nil {
		t.Fatal(err)
	}
	if err := tr.Check("bob", day1, time.UTC, 10.0, 3.0); !errors.Is(err, ErrDailyBudgetExceeded) {
		t.Fatalf("expected daily exceeded on day1, got %v", err)
	}
	// Next day in same month: daily resets, monthly retains $3.00.
	if err := tr.Check("bob", day2, time.UTC, 10.0, 3.0); err != nil {
		t.Fatalf("expected daily reset on day2, got %v", err)
	}
	if err := tr.Check("bob", day2, time.UTC, 3.0, 5.0); !errors.Is(err, ErrMonthlyBudgetExceeded) {
		t.Fatalf("expected monthly still exceeded on day2, got %v", err)
	}

	snap, err := tr.Record("bob", day2, time.UTC, 1000, 0, 500, USDToNanoUSD(1.25))
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(snap.MonthlySpentUSD-4.25) > 1e-9 || math.Abs(snap.DailySpentUSD-1.25) > 1e-9 {
		t.Fatalf("unexpected totals on day2: monthly=%.4f daily=%.4f", snap.MonthlySpentUSD, snap.DailySpentUSD)
	}
}

func TestTrackerConcurrentNoRace(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "budget.json")
	tr, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	const workers = 8
	const iters = 15

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iters; j++ {
				_ = tr.Check("alice", now, time.UTC, 1000, 1000)
				if _, err := tr.Record("alice", now, time.UTC, 100, 20, 50, USDToNanoUSD(0.01)); err != nil {
					t.Errorf("Record: %v", err)
				}
				_ = tr.GetSnapshot("alice", now, time.UTC, 1000, 1000)
			}
		}()
	}
	wg.Wait()

	snap := tr.GetSnapshot("alice", now, time.UTC, 1000, 1000)
	want := float64(workers*iters) * 0.01
	if math.Abs(snap.MonthlySpentUSD-want) > 1e-9 {
		t.Fatalf("expected monthly spend %.4f, got %.4f", want, snap.MonthlySpentUSD)
	}
	if snap.RequestCount != workers*iters {
		t.Fatalf("expected request count %d, got %d", workers*iters, snap.RequestCount)
	}
}

func TestTrackerPerModelBreakdownPersistenceAndRollover(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "budget.json")
	tr, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}

	t1 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	if _, err := tr.RecordForModel("alice", "gpt-5", t1, time.UTC, 1000, 200, 500, USDToNanoUSD(2.0)); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordForModel("alice", "gpt-4o", t1, time.UTC, 500, 0, 250, USDToNanoUSD(0.5)); err != nil {
		t.Fatal(err)
	}

	tr2, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	snap := tr2.GetSnapshot("alice", t1, time.UTC, 100, 20)
	if len(snap.ByModel) != 2 {
		t.Fatalf("expected 2 models in breakdown, got %+v", snap.ByModel)
	}
	// Sorted descending by spend: gpt-5 ($2.00) then gpt-4o ($0.50).
	if snap.ByModel[0].Model != "gpt-5" || math.Abs(snap.ByModel[0].MonthlySpentUSD-2.0) > 1e-9 {
		t.Fatalf("unexpected top model breakdown: %+v", snap.ByModel[0])
	}
	if snap.ByModel[1].Model != "gpt-4o" || math.Abs(snap.ByModel[1].MonthlySpentUSD-0.5) > 1e-9 {
		t.Fatalf("unexpected second model breakdown: %+v", snap.ByModel[1])
	}

	// Next month rollover clears per-model breakdown.
	nextMonth := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	snapNext := tr2.GetSnapshot("alice", nextMonth, time.UTC, 100, 20)
	if len(snapNext.ByModel) != 0 {
		t.Fatalf("expected empty ByModel after monthly rollover, got %+v", snapNext.ByModel)
	}
}

func TestCrossInstanceResetPreservesOtherUsersAndReloadAdoptsReset(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "budget.json")
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	proxyTracker, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proxyTracker.Record("alice", now, time.UTC, 1000, 0, 500, USDToNanoUSD(5.00)); err != nil {
		t.Fatal(err)
	}
	if _, err := proxyTracker.Record("bob", now, time.UTC, 1000, 0, 500, USDToNanoUSD(2.00)); err != nil {
		t.Fatal(err)
	}
	if err := proxyTracker.Check("alice", now, time.UTC, 100.0, 5.0); !errors.Is(err, ErrDailyBudgetExceeded) {
		t.Fatalf("expected alice daily budget exceeded before reset, got %v", err)
	}

	// Simulate CLI opening the same budget store and resetting Alice's daily spend.
	cliTracker, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	found, err := cliTracker.ResetUser("alice", "daily")
	if err != nil || !found {
		t.Fatalf("CLI ResetUser failed: found=%v err=%v", found, err)
	}

	// Before SIGHUP, Bob incurs a new billable request on the running proxy.
	// Proxy must reread disk under lock so Alice's reset is NOT overwritten and Bob's spend is preserved.
	if _, err := proxyTracker.Record("bob", now, time.UTC, 500, 0, 250, USDToNanoUSD(1.50)); err != nil {
		t.Fatal(err)
	}

	// Trigger Reload (simulating SIGHUP): Alice must now pass daily budget check and Bob must have $3.50.
	if err := proxyTracker.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if err := proxyTracker.Check("alice", now, time.UTC, 100.0, 5.0); err != nil {
		t.Fatalf("expected alice allowed after reset + reload, got %v", err)
	}
	aliceSnap := proxyTracker.GetSnapshot("alice", now, time.UTC, 100.0, 5.0)
	if aliceSnap.DailySpentUSD != 0 || math.Abs(aliceSnap.MonthlySpentUSD-5.00) > 1e-9 {
		t.Fatalf("unexpected alice snapshot after daily reset: %+v", aliceSnap)
	}
	bobSnap := proxyTracker.GetSnapshot("bob", now, time.UTC, 100.0, 10.0)
	if math.Abs(bobSnap.DailySpentUSD-3.50) > 1e-9 || math.Abs(bobSnap.MonthlySpentUSD-3.50) > 1e-9 {
		t.Fatalf("expected bob spend $3.50 preserved, got %+v", bobSnap)
	}

	// Corrupt disk file -> Reload must fail and keep previous in-memory ledger intact.
	if err := os.WriteFile(storePath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := proxyTracker.Reload(); err == nil {
		t.Fatal("expected Reload to fail on corrupt budget file")
	}
	bobSnapAfterErr := proxyTracker.GetSnapshot("bob", now, time.UTC, 100.0, 10.0)
	if math.Abs(bobSnapAfterErr.MonthlySpentUSD-3.50) > 1e-9 {
		t.Fatalf("expected in-memory ledger retained after failed Reload, got %+v", bobSnapAfterErr)
	}
}

func TestUnpersistedUsageRetainedAcrossLockReadWriteFailuresAndReconciled(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "budget.json")
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	tr, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	// 1. Persist $1.00 successfully to disk.
	if _, err := tr.Record("alice", now, time.UTC, 100, 0, 50, USDToNanoUSD(1.00)); err != nil {
		t.Fatalf("initial Record: %v", err)
	}

	// 2. Simulate lock acquisition failure (replace lock file path with a directory).
	lockPath := storePath + ".lock"
	_ = os.Remove(lockPath)
	if err := os.Mkdir(lockPath, 0o700); err != nil {
		t.Fatal(err)
	}
	snapLockFail, err := tr.Record("alice", now, time.UTC, 100, 0, 50, USDToNanoUSD(1.00))
	if err == nil {
		t.Fatal("expected error when lock file path is a directory")
	}
	if math.Abs(snapLockFail.MonthlySpentUSD-2.00) > 1e-9 {
		t.Fatalf("expected in-memory snapshot $2.00 after lock failure, got %+v", snapLockFail)
	}

	// 3. Restore lock path; Reload must still preserve the unpersisted $1.00 on top of disk $1.00.
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := tr.Reload(); err != nil {
		t.Fatalf("Reload after lock recovery: %v", err)
	}
	snapAfterReload := tr.GetSnapshot("alice", now, time.UTC, 100, 10)
	if math.Abs(snapAfterReload.MonthlySpentUSD-2.00) > 1e-9 {
		t.Fatalf("expected $2.00 preserved across Reload before disk reconciliation, got %+v", snapAfterReload)
	}

	// 4. Next successful Record of $1.00 must reconcile pending usage with disk -> total $3.00 persisted!
	snapReconciled, err := tr.Record("alice", now, time.UTC, 100, 0, 50, USDToNanoUSD(1.00))
	if err != nil {
		t.Fatalf("Record after recovery: %v", err)
	}
	if math.Abs(snapReconciled.MonthlySpentUSD-3.00) > 1e-9 {
		t.Fatalf("expected reconciled total $3.00, got %+v", snapReconciled)
	}

	// Re-open from disk to confirm $3.00 was persisted and not lost.
	tr2, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	persisted := tr2.GetSnapshot("alice", now, time.UTC, 100, 10)
	if math.Abs(persisted.MonthlySpentUSD-3.00) > 1e-9 {
		t.Fatalf("expected $3.00 persisted on disk, got %+v", persisted)
	}
}
