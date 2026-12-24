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

func TestHashChainAndVerifyEndToEnd(t *testing.T) {
	spoolDir := t.TempDir()
	var logBuf bytes.Buffer
	sw := &syncLogWriter{mu: &sync.Mutex{}, w: &logBuf}
	t.Setenv("TEST_AUDIT_CHAIN_KEY", "0123456789abcdef0123456789abcdef")

	al, err := New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolDir,
		AsyncQueueSize:       32,
		WorkerCount:          4,
		FailureMode:          config.FailureModeGracefulFailClosed,
		QueueWaitTimeoutSec:  5,
		EnableHashChain:      true,
		ChainHMACKeyEnv:      "TEST_AUDIT_CHAIN_KEY",
	}, slog.New(slog.NewJSONHandler(sw, nil)))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}

	al.LogControl(slog.LevelInfo, "server_start", "system", "", "success", "test")

	// Emit concurrent data plane & control plane records to test strict chain ordering under -race.
	var wg sync.WaitGroup
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			reqID := NewRequestID(now.Add(time.Duration(idx) * time.Millisecond))
			entry := DataPlaneEntry{
				Timestamp:        now,
				RequestID:        reqID,
				UserID:           "alice",
				KeyID:            "k_1",
				EndpointPath:     "/v1/chat/completions",
				ModelRequested:   "gpt-5",
				ModelServed:      "gpt-4o",
				ModelDeployment:  "dep-4o",
				APIStyle:         config.APIStyleOpenAIV1,
				StatusCode:       200,
				Outcome:          "ok",
				LatencyMS:        42,
				PromptTokens:     100,
				CompletionTokens: 50,
				EstimatedCostUSD: 0.00125,
				MonthlySpentUSD:  1.5,
			}
			payload := &PayloadRecord{
				RequestID:       reqID,
				Timestamp:       now,
				UserID:          "alice",
				KeyID:           "k_1",
				EndpointPath:    "/v1/chat/completions",
				ModelRequested:  "gpt-5",
				ModelServed:     "gpt-4o",
				ModelDeployment: "dep-4o",
				RequestBody:     `{"model":"gpt-5","messages":[{"role":"user","content":"<hello>&world"}]}`,
				ResponseStatus:  200,
				ResponseBody:    `{"choices":[]}`,
			}
			if err := al.Record(entry, payload); err != nil {
				t.Errorf("Record %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	rawLogs := logBuf.String()
	hmacKey := []byte("0123456789abcdef0123456789abcdef")

	// 1. Clean verification must pass.
	rep, err := Verify(strings.NewReader(rawLogs), VerifyOptions{
		SpoolDir:     spoolDir,
		CheckOrphans: true,
		VerifyChain:  true,
		ChainHMACKey: hmacKey,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("expected clean verification, got issues=%+v orphans=%v", rep.Issues, rep.OrphanFiles)
	}
	if rep.VerifiedPayloads != 6 || rep.VerifiedChainEntries != 7 || rep.ControlEvents != 1 || rep.DataPlaneEvents != 6 {
		t.Fatalf("unexpected verify counts: %+v", rep)
	}

	// 2. Wrong HMAC key must fail chain verification.
	repBadKey, err := Verify(strings.NewReader(rawLogs), VerifyOptions{
		VerifyChain:  true,
		ChainHMACKey: []byte("wrong-hmac-key-0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if repBadKey.OK() || repBadKey.Issues[0].Category != "chain_hash_mismatch" {
		t.Fatalf("expected chain_hash_mismatch with wrong key, got %+v", repBadKey)
	}

	// 3. Deleting a middle line breaks sequence & prev_hash continuity.
	lines := strings.Split(strings.TrimSpace(rawLogs), "\n")
	deletedLogs := strings.Join(append(append([]string(nil), lines[:2]...), lines[3:]...), "\n") + "\n"
	repDel, err := Verify(strings.NewReader(deletedLogs), VerifyOptions{
		VerifyChain:  true,
		ChainHMACKey: hmacKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if repDel.OK() {
		t.Fatal("expected verification failure when a log line is deleted")
	}

	// 4. Tampering a field on one line breaks chain_hash.
	tamperedLogs := strings.Replace(rawLogs, `"user_id":"alice"`, `"user_id":"mallory"`, 1)
	repTamp, err := Verify(strings.NewReader(tamperedLogs), VerifyOptions{
		VerifyChain:  true,
		ChainHMACKey: hmacKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if repTamp.OK() {
		t.Fatal("expected verification failure when a field is tampered")
	}

	// 5. Adding an orphan .json.gz file in spoolDir is detected.
	orphanPath := filepath.Join(spoolDir, "2026", "12", "20", "req_ORPHAN00000000000000000000.json.gz")
	if err := os.WriteFile(orphanPath, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	repOrph, err := Verify(strings.NewReader(rawLogs), VerifyOptions{
		SpoolDir:     spoolDir,
		CheckOrphans: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if repOrph.OK() || len(repOrph.OrphanFiles) != 1 {
		t.Fatalf("expected 1 orphan file detected, got %+v", repOrph)
	}
	_ = os.Remove(orphanPath)

	// 6. Tampering a real Layer 2 .json.gz file triggers payload_sha256_mismatch.
	matches, err := filepath.Glob(filepath.Join(spoolDir, "2026", "12", "20", "*.json.gz"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected payload files, got %v err=%v", matches, err)
	}
	if err := os.WriteFile(matches[0], []byte("tampered-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	repHash, err := Verify(strings.NewReader(rawLogs), VerifyOptions{
		SpoolDir: spoolDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if repHash.OK() || len(repHash.Issues) != 1 || repHash.Issues[0].Category != "payload_sha256_mismatch" {
		t.Fatalf("expected payload_sha256_mismatch, got %+v", repHash.Issues)
	}
}
