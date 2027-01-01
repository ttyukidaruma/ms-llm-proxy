package filelock

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWithExclusiveSerializesCallers(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "test.lock")

	var inCritical atomic.Int32
	var maxObserved atomic.Int32

	const workers = 6
	const iters = 15
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iters; j++ {
				err := WithExclusive(lockPath, func() error {
					cur := inCritical.Add(1)
					for {
						prev := maxObserved.Load()
						if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
							break
						}
					}
					time.Sleep(time.Millisecond)
					inCritical.Add(-1)
					return nil
				})
				if err != nil {
					t.Errorf("WithExclusive: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	if got := maxObserved.Load(); got != 1 {
		t.Fatalf("expected mutual exclusion (max concurrent=1), observed %d", got)
	}

	info, err := os.Stat(lockPath)
	if err != nil {
		t.Fatalf("stat lockfile: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected lockfile mode 0600, got %o", perm)
	}
}

func TestWithSharedAndReadOnlyFallback(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "ro.lock")

	called := false
	if err := WithShared(lockPath, func() error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("WithShared: %v", err)
	}
	if !called {
		t.Fatal("expected WithShared callback to run")
	}

	// Make directory read-only and verify WithShared still succeeds without creating a new lockfile.
	roDir := filepath.Join(dir, "readonly")
	if err := os.MkdirAll(roDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(roDir, 0o700) }()

	called = false
	if err := WithShared(filepath.Join(roDir, "missing.lock"), func() error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("WithShared on read-only dir failed: %v", err)
	}
	if !called {
		t.Fatal("expected WithShared read-only fallback callback to run")
	}
}
