package audit

import (
	"bytes"
	"context"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ms-llm-proxy/internal/config"
)

func TestSpoolRetentionPruningAndMetricsAccessors(t *testing.T) {
	spoolDir := t.TempDir()
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

	// Create date directories:
	// - 2026/12/12 (8 days old -> strictly before 2026-12-13 cutoff -> pruned)
	// - 2026/11/30 (previous month -> pruned, empty month dir cleaned up)
	// - 2025/12/01 (previous year -> pruned, empty year/month dirs cleaned up)
	// - 2026/12/13 (exactly 7 days old -> kept)
	// - 2026/12/20 (today -> kept)
	// - custom-notes/keep.txt (non-date directory -> untouched)
	dirs := []string{
		"2026/12/12",
		"2026/11/30",
		"2025/12/01",
		"2026/12/13",
		"2026/12/20",
		"custom-notes",
	}
	for _, d := range dirs {
		p := filepath.Join(spoolDir, filepath.FromSlash(d))
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "sample.json.gz"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. retention_days=0 (default WORM-safe) must NOT delete anything.
	var logBuf0 bytes.Buffer
	al0, err := New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolDir,
		AsyncQueueSize:       16,
		WorkerCount:          1,
		FailureMode:          config.FailureModeGracefulFailClosed,
		RetentionDays:        0,
	}, slog.New(slog.NewJSONHandler(&syncLogWriter{mu: &sync.Mutex{}, w: &logBuf0}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	removed0, err := al0.PruneExpired(now)
	if err != nil || removed0 != 0 {
		t.Fatalf("retention_days=0 must remove 0 dirs, got removed=%d err=%v", removed0, err)
	}
	if al0.QueueCapacity() != 16 || al0.QueueLength() != 0 {
		t.Fatalf("unexpected queue metrics: len=%d cap=%d", al0.QueueLength(), al0.QueueCapacity())
	}
	if free, ok := al0.SpoolFreeBytes(); !ok || free == 0 {
		t.Fatalf("expected valid SpoolFreeBytes, got free=%d ok=%v", free, ok)
	}
	_ = al0.Shutdown(context.Background())

	// 2. retention_days=7 prunes strictly older than 2026-12-13.
	// Use a dedicated logger struct / clean spool dir so async startup prune does not race with fixed historical fixtures.
	spoolDir2 := t.TempDir()
	for _, d := range dirs {
		p := filepath.Join(spoolDir2, filepath.FromSlash(d))
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "sample.json.gz"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Empty invalid calendar month directory (2026/99) must NEVER be deleted.
	invalidMonthDir := filepath.Join(spoolDir2, "2026", "99")
	if err := os.MkdirAll(invalidMonthDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var logMu sync.Mutex
	var logBuf bytes.Buffer
	al := &Logger{
		cfg: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir2,
			AsyncQueueSize:       16,
			WorkerCount:          1,
			FailureMode:          config.FailureModeStrictFailClosed,
			RetentionDays:        7,
		},
		slog:       slog.New(slog.NewJSONHandler(&syncLogWriter{mu: &logMu, w: &logBuf}, nil)),
		queue:      make(chan job, 16),
		shutdownCh: make(chan struct{}),
	}

	removed, err := al.PruneExpired(now)
	if err != nil {
		t.Fatalf("PruneExpired: %v", err)
	}
	if removed != 3 {
		t.Fatalf("expected 3 expired date dirs removed, got %d", removed)
	}
	logMu.Lock()
	logOut := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logOut, `"action":"audit_spool_pruned"`) {
		t.Fatalf("expected audit_spool_pruned control event, got:\n%s", logOut)
	}

	for _, gone := range []string{"2026/12/12", "2026/11/30", "2026/11", "2025/12/01", "2025"} {
		if _, err := os.Stat(filepath.Join(spoolDir2, filepath.FromSlash(gone))); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, stat err=%v", gone, err)
		}
	}
	for _, kept := range []string{"2026/12/13/sample.json.gz", "2026/12/20/sample.json.gz", "custom-notes/sample.json.gz", "2026/99"} {
		if _, err := os.Stat(filepath.Join(spoolDir2, filepath.FromSlash(kept))); err != nil {
			t.Fatalf("expected %s to be preserved, stat err=%v", kept, err)
		}
	}

	// 3. Overflowing RetentionDays (e.g. math.MaxInt) must be rejected and never delete current day payloads.
	alOverflow := &Logger{
		cfg: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir2,
			RetentionDays:        math.MaxInt,
		},
		slog:       slog.New(slog.NewJSONHandler(&syncLogWriter{mu: &logMu, w: &logBuf}, nil)),
		shutdownCh: make(chan struct{}),
	}
	if removedOV, err := alOverflow.PruneExpired(now); err == nil || removedOV != 0 {
		t.Fatalf("expected error and 0 removed for math.MaxInt retention_days, got removed=%d err=%v", removedOV, err)
	}
	if _, err := os.Stat(filepath.Join(spoolDir2, "2026", "12", "20", "sample.json.gz")); err != nil {
		t.Fatalf("current day payload must not be removed on overflow retention_days: %v", err)
	}

	// 4. Concurrent PruneExpired and writePayloadAtomic must synchronize safely without ENOENT races.
	spoolDir3 := t.TempDir()
	alConc, err := New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolDir3,
		AsyncQueueSize:       16,
		WorkerCount:          1,
		FailureMode:          config.FailureModeStrictFailClosed,
		RetentionDays:        7,
	}, slog.New(slog.NewJSONHandler(&syncLogWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer alConc.Shutdown(context.Background())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_, _ = alConc.PruneExpired(time.Now().UTC())
		}
	}()
	go func() {
		defer wg.Done()
		ts := time.Now().UTC()
		for i := 0; i < 20; i++ {
			reqID := NewRequestID(ts)
			if _, _, wErr := alConc.writePayloadAtomic(ts, reqID, &PayloadRecord{RequestID: reqID, Timestamp: ts}); wErr != nil {
				t.Errorf("concurrent writePayloadAtomic failed: %v", wErr)
			}
		}
	}()
	wg.Wait()
}
