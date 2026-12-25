package audit

import (
	"bytes"
	"context"
	"log/slog"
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
	var logBuf bytes.Buffer
	al, err := New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolDir,
		AsyncQueueSize:       16,
		WorkerCount:          1,
		FailureMode:          config.FailureModeStrictFailClosed,
		RetentionDays:        7,
	}, slog.New(slog.NewJSONHandler(&syncLogWriter{mu: &sync.Mutex{}, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	// Re-create dirs in case initial startup prune used wall-clock time.Now()
	// (2026-12-20 vs real clock could differ in future years); test PruneExpired deterministically.
	for _, d := range dirs {
		p := filepath.Join(spoolDir, filepath.FromSlash(d))
		_ = os.MkdirAll(p, 0o700)
		_ = os.WriteFile(filepath.Join(p, "sample.json.gz"), []byte("x"), 0o600)
	}
	logBuf.Reset()

	removed, err := al.PruneExpired(now)
	if err != nil {
		t.Fatalf("PruneExpired: %v", err)
	}
	if removed != 3 {
		t.Fatalf("expected 3 expired date dirs removed, got %d", removed)
	}
	if !strings.Contains(logBuf.String(), `"action":"audit_spool_pruned"`) {
		t.Fatalf("expected audit_spool_pruned control event, got:\n%s", logBuf.String())
	}

	for _, gone := range []string{"2026/12/12", "2026/11/30", "2026/11", "2025/12/01", "2025"} {
		if _, err := os.Stat(filepath.Join(spoolDir, filepath.FromSlash(gone))); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, stat err=%v", gone, err)
		}
	}
	for _, kept := range []string{"2026/12/13/sample.json.gz", "2026/12/20/sample.json.gz", "custom-notes/sample.json.gz"} {
		if _, err := os.Stat(filepath.Join(spoolDir, filepath.FromSlash(kept))); err != nil {
			t.Fatalf("expected %s to be preserved, stat err=%v", kept, err)
		}
	}
}
