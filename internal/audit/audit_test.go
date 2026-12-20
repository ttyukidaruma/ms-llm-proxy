package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ms-llm-proxy/internal/config"
)

func TestTwoTierLoggingSHA256AndSanitization(t *testing.T) {
	spoolDir := t.TempDir()
	var logBuf bytes.Buffer
	slogger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	al, err := New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolDir,
		AsyncQueueSize:       16,
		WorkerCount:          2,
		FailureMode:          config.FailureModeGracefulFailClosed,
		QueueWaitTimeoutSec:  2,
		MaxConsecutiveErrors: 3,
	}, slogger)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}

	now := time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC)
	reqID := NewRequestID(now)
	if !strings.HasPrefix(reqID, "req_") || len(reqID) != 30 {
		t.Fatalf("unexpected request_id format: %q", reqID)
	}

	hdrs := http.Header{}
	hdrs.Set("Authorization", "Bearer fpk_k_secret_should_not_appear")
	hdrs.Set("Cookie", "session=topsecret")
	hdrs.Set("api-key", "foundry-master-key")
	hdrs.Set("Content-Type", "application/json")

	entry := DataPlaneEntry{
		Timestamp:        now,
		RequestID:        reqID,
		UserID:           "alice",
		KeyID:            "k_9f2a1c4e",
		RemoteAddr:       "10.0.1.5:12345",
		EndpointPath:     "/v1/chat/completions",
		ModelRequested:   "gpt-5",
		ModelDeployment:  "foundry-gpt5-prod",
		APIStyle:         config.APIStyleOpenAIV1,
		StatusCode:       200,
		Outcome:          "ok",
		LatencyMS:        321,
		PromptTokens:     120,
		CompletionTokens: 45,
		RequestBytes:     64,
		ResponseBytes:    128,
	}
	payload := &PayloadRecord{
		RequestID:       reqID,
		Timestamp:       now,
		UserID:          "alice",
		KeyID:           "k_9f2a1c4e",
		EndpointPath:    "/v1/chat/completions",
		ModelRequested:  "gpt-5",
		ModelDeployment: "foundry-gpt5-prod",
		RequestHeaders:  SanitizeHeaders(hdrs),
		RequestBody:     `{"model":"gpt-5","messages":[{"role":"user","content":"hello"}]}`,
		ResponseStatus:  200,
		ResponseBody:    `{"choices":[{"message":{"content":"world"}}]}`,
	}

	if err := al.Record(entry, payload); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	var logged map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &logged); err != nil {
		t.Fatalf("parse slog JSON: %v (raw=%s)", err, logBuf.String())
	}

	relFile, _ := logged["payload_file"].(string)
	loggedSHA, _ := logged["payload_sha256"].(string)
	if relFile == "" || loggedSHA == "" {
		t.Fatalf("missing payload_file or payload_sha256 in Layer 1 log: %v", logged)
	}

	fullPath := filepath.Join(spoolDir, filepath.FromSlash(relFile))
	info, err := os.Stat(fullPath)
	if err != nil {
		t.Fatalf("stat payload file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}

	rawGZ, err := os.ReadFile(fullPath)
	if err != nil {
		t.Fatalf("read payload gz: %v", err)
	}
	actualSum := sha256.Sum256(rawGZ)
	if got := hex.EncodeToString(actualSum[:]); got != loggedSHA {
		t.Fatalf("payload_sha256 mismatch: layer1=%s actual_gz=%s", loggedSHA, got)
	}

	gzr, err := gzip.NewReader(bytes.NewReader(rawGZ))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	decompressed, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil {
		t.Fatalf("read gzip: %v", err)
	}

	// Ensure no secret headers leaked into Layer 2.
	text := string(decompressed)
	for _, forbidden := range []string{"fpk_k_secret_should_not_appear", "session=topsecret", "foundry-master-key"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("secret leaked into Layer 2 payload: %q", forbidden)
		}
	}

	var restored PayloadRecord
	if err := json.Unmarshal(decompressed, &restored); err != nil {
		t.Fatalf("unmarshal payload record: %v", err)
	}
	if restored.RequestID != reqID || restored.RequestBody != payload.RequestBody || restored.ResponseBody != payload.ResponseBody {
		t.Fatalf("restored payload mismatch: %+v", restored)
	}
}

func TestFailureModesGracefulAndStrictFailClosed(t *testing.T) {
	for _, mode := range []string{config.FailureModeGracefulFailClosed, config.FailureModeStrictFailClosed} {
		t.Run(mode, func(t *testing.T) {
			spoolDir := t.TempDir()
			var logBuf bytes.Buffer
			al, err := New(config.AuditConfig{
				EnablePayloadCapture: true,
				PayloadSpoolDir:      spoolDir,
				AsyncQueueSize:       4,
				WorkerCount:          1,
				FailureMode:          mode,
				QueueWaitTimeoutSec:  1,
				MinFreeBytes:         1024 * 1024, // 1MB threshold
				MaxConsecutiveErrors: 1,
			}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
			if err != nil {
				t.Fatalf("audit.New: %v", err)
			}
			defer al.Shutdown(context.Background())

			// Simulate disk space below threshold.
			al.SetFreeBytesFunc(func(string) (uint64, error) { return 512, nil })

			if err := al.CheckAdmission(context.Background()); err == nil {
				t.Fatalf("mode %s: expected CheckAdmission to reject when disk low", mode)
			}
			if al.IsHealthy() {
				t.Fatalf("mode %s: expected IsHealthy=false when disk low", mode)
			}

			// Simulate recovery.
			al.SetFreeBytesFunc(func(string) (uint64, error) { return 10 * 1024 * 1024, nil })
			if err := al.CheckAdmission(context.Background()); err != nil {
				t.Fatalf("mode %s: expected CheckAdmission to recover, got %v", mode, err)
			}
			if !al.IsHealthy() {
				t.Fatalf("mode %s: expected IsHealthy=true after recovery", mode)
			}
		})
	}
}

func TestConcurrentRecordAndShutdownNoRace(t *testing.T) {
	spoolDir := t.TempDir()
	al, err := New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolDir,
		AsyncQueueSize:       4,
		WorkerCount:          2,
		FailureMode:          config.FailureModeGracefulFailClosed,
		QueueWaitTimeoutSec:  1,
		MaxConsecutiveErrors: 3,
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}

	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			for j := 0; j < 20; j++ {
				now := time.Now().UTC()
				id := NewRequestID(now)
				_ = al.Record(DataPlaneEntry{
					Timestamp: now,
					RequestID: id,
					UserID:    "alice",
					Outcome:   "ok",
				}, &PayloadRecord{
					RequestID:   id,
					Timestamp:   now,
					RequestBody: `{"model":"gpt-5"}`,
				})
			}
			done <- struct{}{}
		}()
	}

	time.Sleep(5 * time.Millisecond)
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}

func TestConsecutiveWriteErrorsAndFailOpenMode(t *testing.T) {
	// Part A: graceful_fail_closed transitions to unhealthy after max_consecutive_errors write failures.
	spoolDir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	// Place a regular file where YYYY directory would be created so MkdirAll deterministically fails (even as root).
	blocker := filepath.Join(spoolDir, "2026")
	if err := os.WriteFile(blocker, []byte("block"), 0o600); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	al, err := New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolDir,
		AsyncQueueSize:       8,
		WorkerCount:          1,
		FailureMode:          config.FailureModeGracefulFailClosed,
		QueueWaitTimeoutSec:  1,
		MaxConsecutiveErrors: 2,
	}, slog.New(slog.NewJSONHandler(&syncLogWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		id := NewRequestID(now)
		_ = al.Record(DataPlaneEntry{
			Timestamp: now,
			RequestID: id,
			UserID:    "alice",
			Outcome:   "ok",
		}, &PayloadRecord{
			RequestID:   id,
			Timestamp:   now,
			RequestBody: `{"model":"gpt-5"}`,
		})
	}

	// Wait until worker processes both failing writes and transitions health to unhealthy.
	deadline := time.Now().Add(2 * time.Second)
	for {
		logMu.Lock()
		txt := logBuf.String()
		logMu.Unlock()
		if strings.Contains(txt, `"action":"audit_health_changed"`) && strings.Contains(txt, `"result":"unhealthy"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected unhealthy health transition after consecutive write errors, logs:\n%s", txt)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Remove blocker and verify CheckAdmission recovers cleanly.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := al.CheckAdmission(context.Background()); err != nil {
		t.Fatalf("expected recovery after removing write blocker, got %v", err)
	}
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Part B: fail_open mode never blocks admission even when disk is low or writes fail.
	spoolOpen := t.TempDir()
	blockerOpen := filepath.Join(spoolOpen, "2026")
	if err := os.WriteFile(blockerOpen, []byte("block"), 0o600); err != nil {
		t.Fatal(err)
	}
	var openBuf bytes.Buffer
	var openMu sync.Mutex
	alOpen, err := New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolOpen,
		AsyncQueueSize:       4,
		WorkerCount:          1,
		FailureMode:          config.FailureModeFailOpen,
		MinFreeBytes:         1024 * 1024,
		MaxConsecutiveErrors: 1,
	}, slog.New(slog.NewJSONHandler(&syncLogWriter{mu: &openMu, w: &openBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	alOpen.SetFreeBytesFunc(func(string) (uint64, error) { return 0, nil })

	if err := alOpen.CheckAdmission(context.Background()); err != nil {
		t.Fatalf("fail_open CheckAdmission must never block, got %v", err)
	}
	id := NewRequestID(now)
	if err := alOpen.Record(DataPlaneEntry{
		Timestamp: now,
		RequestID: id,
		UserID:    "bob",
		Outcome:   "ok",
	}, &PayloadRecord{
		RequestID:   id,
		Timestamp:   now,
		RequestBody: `{"model":"gpt-5"}`,
	}); err != nil {
		t.Fatalf("fail_open Record must not return error, got %v", err)
	}
	if err := alOpen.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	openMu.Lock()
	openLogs := openBuf.String()
	openMu.Unlock()
	if !strings.Contains(openLogs, `"audit_status":"write_failed"`) || !strings.Contains(openLogs, `"level":"WARN"`) {
		t.Fatalf("expected WARN write_failed log in fail_open mode, got:\n%s", openLogs)
	}
}

type syncLogWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (s *syncLogWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}


