package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

func TestVerifyPhysicalLineNumbers(t *testing.T) {
	input := "\n" +
		"{not-json}\n" +
		"   \n" +
		`{"event_type":"control_event"}` + "\n" +
		`{"event_type":"control_event"} trailing` + "\n"

	rep, err := Verify(strings.NewReader(input), VerifyOptions{})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if rep.TotalLines != 3 {
		t.Fatalf("expected TotalLines=3 (nonempty records), got %d", rep.TotalLines)
	}
	if len(rep.Issues) != 2 {
		t.Fatalf("expected 2 issues, got %+v", rep.Issues)
	}
	if rep.Issues[0].Line != 2 || rep.Issues[0].Category != "json_parse_error" {
		t.Fatalf("expected first issue at physical line 2, got %+v", rep.Issues[0])
	}
	if rep.Issues[1].Line != 5 || rep.Issues[1].Category != "json_parse_error" {
		t.Fatalf("expected second issue at physical line 5, got %+v", rep.Issues[1])
	}
}

func TestVerifyPrerequisiteValidation(t *testing.T) {
	if _, err := Verify(strings.NewReader(""), VerifyOptions{CheckOrphans: true}); err == nil {
		t.Fatal("expected error when CheckOrphans is true with empty SpoolDir")
	}
	if _, err := Verify(strings.NewReader(""), VerifyOptions{CheckOrphans: true, SpoolDir: "   "}); err == nil {
		t.Fatal("expected error when CheckOrphans is true with whitespace SpoolDir")
	}
	if _, err := Verify(strings.NewReader(""), VerifyOptions{ChainHMACKey: []byte("0123456789abcdef")}); err == nil {
		t.Fatal("expected error when ChainHMACKey is set without VerifyChain")
	}
	if _, err := Verify(strings.NewReader(""), VerifyOptions{AllowSessionRestart: true}); err == nil {
		t.Fatal("expected error when AllowSessionRestart is set without VerifyChain")
	}

	// Empty capture with VerifyChain must fail rather than report clean success.
	for _, input := range []string{"", "\n   \n\t\n"} {
		rep, err := Verify(strings.NewReader(input), VerifyOptions{VerifyChain: true})
		if err != nil {
			t.Fatalf("Verify empty log: %v", err)
		}
		if rep.OK() || len(rep.Issues) != 1 || rep.Issues[0].Category != "empty_log" {
			t.Fatalf("expected empty_log issue for VerifyChain on empty input %q, got %+v", input, rep)
		}
	}
}

func TestVerifyStrictJSONAndGzipEOF(t *testing.T) {
	// Layer 1 trailing garbage / extra JSON object must be rejected even without VerifyChain.
	l1Cases := []string{
		`{"event_type":"control_event"} garbage` + "\n",
		`{"event_type":"control_event"}{"event_type":"control_event"}` + "\n",
	}
	for _, tc := range l1Cases {
		rep, err := Verify(strings.NewReader(tc), VerifyOptions{})
		if err != nil {
			t.Fatalf("Verify L1: %v", err)
		}
		if rep.OK() || len(rep.Issues) != 1 || rep.Issues[0].Category != "json_parse_error" {
			t.Fatalf("expected json_parse_error for %q, got %+v", tc, rep)
		}
	}

	makeGzip := func(raw []byte) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	validPayloadBytes := []byte(`{"request_id":"req_1"}`)
	validGzip := makeGzip(validPayloadBytes)

	// Corrupt CRC in the 8-byte gzip trailer (first 4 bytes of trailer are CRC32).
	badCRCGzip := append([]byte(nil), validGzip...)
	badCRCGzip[len(badCRCGzip)-8] ^= 0xff

	// Truncate gzip trailer completely.
	truncatedGzip := append([]byte(nil), validGzip[:len(validGzip)-4]...)

	payloadCases := []struct {
		name         string
		rawBytes     []byte
		wantCategory string
	}{
		{
			name:         "trailing_garbage_inside_gzip",
			rawBytes:     makeGzip([]byte(`{"request_id":"req_1"} garbage`)),
			wantCategory: "payload_corrupt_json",
		},
		{
			name:         "second_json_object_inside_gzip",
			rawBytes:     makeGzip([]byte(`{"request_id":"req_1"}{"request_id":"req_2"}`)),
			wantCategory: "payload_corrupt_json",
		},
		{
			name:         "corrupted_gzip_crc",
			rawBytes:     badCRCGzip,
			wantCategory: "payload_corrupt_gzip",
		},
		{
			name:         "truncated_gzip_trailer",
			rawBytes:     truncatedGzip,
			wantCategory: "payload_corrupt_gzip",
		},
	}

	for _, tc := range payloadCases {
		t.Run(tc.name, func(t *testing.T) {
			spoolDir := t.TempDir()
			rel := "2026/12/20/req_1.json.gz"
			full := filepath.Join(spoolDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, tc.rawBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(tc.rawBytes)
			entry, err := json.Marshal(map[string]any{
				"event_type":     "llm_request",
				"request_id":     "req_1",
				"audit_status":   "persisted",
				"payload_file":   rel,
				"payload_sha256": hex.EncodeToString(sum[:]),
			})
			if err != nil {
				t.Fatal(err)
			}

			rep, err := Verify(bytes.NewReader(append(entry, '\n')), VerifyOptions{SpoolDir: spoolDir})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if rep.OK() || rep.VerifiedPayloads != 0 || len(rep.Issues) != 1 || rep.Issues[0].Category != tc.wantCategory {
				t.Fatalf("expected issue category=%s with VerifiedPayloads=0, got %+v", tc.wantCategory, rep)
			}
		})
	}
}

func TestVerifySpoolSymlinkContainment(t *testing.T) {
	outsideDir := t.TempDir()
	spoolDir := t.TempDir()

	// Create a valid .json.gz outside the spool directory.
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(`{"request_id":"req_escape"}`))
	_ = gz.Close()
	outsideFile := filepath.Join(outsideDir, "secret.json.gz")
	if err := os.WriteFile(outsideFile, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(gzBuf.Bytes())
	shaHex := hex.EncodeToString(sum[:])

	// 1. Direct symlink inside spool pointing outside spool.
	dateDir := filepath.Join(spoolDir, "2026", "12", "20")
	if err := os.MkdirAll(dateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	directLink := filepath.Join(dateDir, "req_escape.json.gz")
	if err := os.Symlink(outsideFile, directLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	// 2. Directory symlink inside spool pointing outside spool.
	dirLink := filepath.Join(spoolDir, "escapedir")
	if err := os.Symlink(outsideDir, dirLink); err != nil {
		t.Fatalf("dir symlink: %v", err)
	}

	for _, rel := range []string{"2026/12/20/req_escape.json.gz", "escapedir/secret.json.gz"} {
		entry, _ := json.Marshal(map[string]any{
			"event_type":     "llm_request",
			"request_id":     "req_escape",
			"audit_status":   "persisted",
			"payload_file":   rel,
			"payload_sha256": shaHex,
		})
		rep, err := Verify(bytes.NewReader(append(entry, '\n')), VerifyOptions{SpoolDir: spoolDir})
		if err != nil {
			t.Fatalf("Verify (%s): %v", rel, err)
		}
		if rep.OK() || rep.VerifiedPayloads != 0 || len(rep.Issues) != 1 || rep.Issues[0].Category != "invalid_payload_path" {
			t.Fatalf("expected invalid_payload_path for symlink %s, got %+v", rel, rep)
		}
	}
}

func TestVerifyProcessRestartSessionsAndSharedSpool(t *testing.T) {
	spoolDir := t.TempDir()
	var combinedLog bytes.Buffer
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	emitRun := func(offset time.Duration) {
		al, err := New(config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			FailureMode:          config.FailureModeStrictFailClosed,
			EnableHashChain:      true,
		}, slog.New(slog.NewJSONHandler(&combinedLog, nil)))
		if err != nil {
			t.Fatalf("audit.New: %v", err)
		}
		al.LogControl(slog.LevelInfo, "server_start", "system", "", "success", "run")
		reqID := NewRequestID(now.Add(offset))
		if err := al.Record(DataPlaneEntry{
			Timestamp:       now.Add(offset),
			RequestID:       reqID,
			UserID:          "alice",
			KeyID:           "k_1",
			EndpointPath:    "/v1/chat/completions",
			ModelRequested:  "gpt-5",
			ModelDeployment: "dep-gpt5",
			APIStyle:        config.APIStyleOpenAIV1,
			StatusCode:      200,
			Outcome:         "ok",
		}, &PayloadRecord{
			RequestID:       reqID,
			Timestamp:       now.Add(offset),
			UserID:          "alice",
			KeyID:           "k_1",
			EndpointPath:    "/v1/chat/completions",
			ModelRequested:  "gpt-5",
			ModelDeployment: "dep-gpt5",
			RequestBody:     `{"model":"gpt-5"}`,
			ResponseStatus:  200,
			ResponseBody:    `{"ok":true}`,
		}); err != nil {
			t.Fatalf("Record: %v", err)
		}
		if err := al.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	}

	// Simulate two consecutive process runs sharing the same spool and combined log stream.
	emitRun(0)
	emitRun(time.Second)

	// Default mode (AllowSessionRestart=false) must flag the restart boundary.
	repStrict, err := Verify(strings.NewReader(combinedLog.String()), VerifyOptions{
		SpoolDir:     spoolDir,
		CheckOrphans: true,
		VerifyChain:  true,
	})
	if err != nil {
		t.Fatalf("Verify strict: %v", err)
	}
	if repStrict.OK() {
		t.Fatalf("expected strict verification to reject restart boundary, got %+v", repStrict)
	}
	hasSessionMismatch := false
	for _, iss := range repStrict.Issues {
		if iss.Category == "chain_session_mismatch" {
			hasSessionMismatch = true
		}
	}
	if !hasSessionMismatch {
		t.Fatalf("expected chain_session_mismatch in strict mode, got %+v", repStrict.Issues)
	}

	// Multi-process mode (AllowSessionRestart=true) must verify both runs and find 0 orphans.
	repRestart, err := Verify(strings.NewReader(combinedLog.String()), VerifyOptions{
		SpoolDir:            spoolDir,
		CheckOrphans:        true,
		VerifyChain:         true,
		AllowSessionRestart: true,
	})
	if err != nil {
		t.Fatalf("Verify AllowSessionRestart: %v", err)
	}
	if !repRestart.OK() {
		t.Fatalf("expected clean multi-process verification, got issues=%+v orphans=%v", repRestart.Issues, repRestart.OrphanFiles)
	}
	if repRestart.ChainSessions != 2 || repRestart.VerifiedChainEntries != 4 || repRestart.VerifiedPayloads != 2 {
		t.Fatalf("unexpected multi-process counts: %+v", repRestart)
	}

	// Replaying session 1 after session 2 must be rejected as chain_session_reused.
	lines := strings.Split(strings.TrimSpace(combinedLog.String()), "\n")
	replayed := strings.Join(append(lines, lines[0]), "\n") + "\n"
	repReused, err := Verify(strings.NewReader(replayed), VerifyOptions{
		VerifyChain:         true,
		AllowSessionRestart: true,
	})
	if err != nil {
		t.Fatalf("Verify reused session: %v", err)
	}
	if repReused.OK() {
		t.Fatalf("expected reused chain_session_id to fail, got %+v", repReused)
	}
	hasReused := false
	for _, iss := range repReused.Issues {
		if iss.Category == "chain_session_reused" {
			hasReused = true
		}
	}
	if !hasReused {
		t.Fatalf("expected chain_session_reused issue, got %+v", repReused.Issues)
	}
}

func TestVerifyPreservesLiteralSpoolDirPath(t *testing.T) {
	base := t.TempDir()
	trimmedDir := filepath.Join(base, "payloads")
	literalDir := filepath.Join(base, "payloads ")
	if err := os.MkdirAll(trimmedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Put an unrelated orphan in the trimmed path so inspecting the wrong dir fails loudly.
	if err := os.WriteFile(filepath.Join(trimmedDir, "wrong_spool.json.gz"), []byte("wrong"), 0o600); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	al, err := New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      literalDir,
		FailureMode:          config.FailureModeStrictFailClosed,
	}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	reqID := NewRequestID(now)
	if err := al.Record(DataPlaneEntry{
		Timestamp:       now,
		RequestID:       reqID,
		UserID:          "alice",
		KeyID:           "k_1",
		EndpointPath:    "/v1/chat/completions",
		ModelRequested:  "gpt-5",
		ModelDeployment: "dep-gpt5",
		APIStyle:        config.APIStyleOpenAIV1,
		StatusCode:      200,
		Outcome:         "ok",
	}, &PayloadRecord{
		RequestID:       reqID,
		Timestamp:       now,
		UserID:          "alice",
		KeyID:           "k_1",
		EndpointPath:    "/v1/chat/completions",
		ModelRequested:  "gpt-5",
		ModelDeployment: "dep-gpt5",
		RequestBody:     `{"model":"gpt-5"}`,
		ResponseStatus:  200,
		ResponseBody:    `{"ok":true}`,
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	rep, err := Verify(strings.NewReader(logBuf.String()), VerifyOptions{
		SpoolDir:     literalDir,
		CheckOrphans: true,
	})
	if err != nil {
		t.Fatalf("Verify literal spool dir: %v", err)
	}
	if !rep.OK() || rep.VerifiedPayloads != 1 || len(rep.OrphanFiles) != 0 {
		t.Fatalf("expected clean verification against literal spool dir %q, got %+v", literalDir, rep)
	}
}

func TestVerifyHMACKeyRotationAcrossSessions(t *testing.T) {
	spoolDir := t.TempDir()
	keyV1 := "hmac-rotation-key-v1-0123456789ab"
	keyV2 := "hmac-rotation-key-v2-fedcba987654"
	t.Setenv("TEST_AUDIT_KEY_V1", keyV1)
	t.Setenv("TEST_AUDIT_KEY_V2", keyV2)

	var combinedLog bytes.Buffer
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	emitRun := func(keyEnv string, offset time.Duration) {
		al, err := New(config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			FailureMode:          config.FailureModeStrictFailClosed,
			EnableHashChain:      true,
			ChainHMACKeyEnv:      keyEnv,
		}, slog.New(slog.NewJSONHandler(&combinedLog, nil)))
		if err != nil {
			t.Fatalf("audit.New(%s): %v", keyEnv, err)
		}
		al.LogControl(slog.LevelInfo, "server_start", "system", "", "success", keyEnv)
		reqID := NewRequestID(now.Add(offset))
		if err := al.Record(DataPlaneEntry{
			Timestamp:       now.Add(offset),
			RequestID:       reqID,
			UserID:          "alice",
			KeyID:           "k_1",
			EndpointPath:    "/v1/chat/completions",
			ModelRequested:  "gpt-5",
			ModelDeployment: "dep-gpt5",
			APIStyle:        config.APIStyleOpenAIV1,
			StatusCode:      200,
			Outcome:         "ok",
		}, &PayloadRecord{
			RequestID:       reqID,
			Timestamp:       now.Add(offset),
			UserID:          "alice",
			KeyID:           "k_1",
			EndpointPath:    "/v1/chat/completions",
			ModelRequested:  "gpt-5",
			ModelDeployment: "dep-gpt5",
			RequestBody:     `{"model":"gpt-5"}`,
			ResponseStatus:  200,
			ResponseBody:    `{"ok":true}`,
		}); err != nil {
			t.Fatalf("Record(%s): %v", keyEnv, err)
		}
		if err := al.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown(%s): %v", keyEnv, err)
		}
	}

	emitRun("TEST_AUDIT_KEY_V1", 0)
	emitRun("TEST_AUDIT_KEY_V2", time.Second)

	// Single key fails because session 1 used keyV1 and session 2 used keyV2.
	repSingle, err := Verify(strings.NewReader(combinedLog.String()), VerifyOptions{
		SpoolDir:            spoolDir,
		CheckOrphans:        true,
		VerifyChain:         true,
		AllowSessionRestart: true,
		ChainHMACKey:        []byte(keyV2),
	})
	if err != nil {
		t.Fatalf("Verify single key: %v", err)
	}
	if repSingle.OK() {
		t.Fatalf("expected single key verification to fail across key rotation, got %+v", repSingle)
	}

	// Candidate key list with AllowSessionRestart verifies both sessions and shared spool in one run.
	repRotated, err := Verify(strings.NewReader(combinedLog.String()), VerifyOptions{
		SpoolDir:            spoolDir,
		CheckOrphans:        true,
		VerifyChain:         true,
		AllowSessionRestart: true,
		ChainHMACKeys:       [][]byte{[]byte(keyV2), []byte(keyV1)},
	})
	if err != nil {
		t.Fatalf("Verify rotated keys: %v", err)
	}
	if !repRotated.OK() || repRotated.ChainSessions != 2 || repRotated.VerifiedChainEntries != 4 || repRotated.VerifiedPayloads != 2 {
		t.Fatalf("expected clean rotated-key verification, got %+v", repRotated)
	}

	// Switching keys mid-session (same chain_session_id) must be rejected.
	lines := strings.Split(strings.TrimSpace(combinedLog.String()), "\n")
	var line2 map[string]any
	dec := json.NewDecoder(strings.NewReader(lines[1]))
	dec.UseNumber()
	if err := dec.Decode(&line2); err != nil {
		t.Fatal(err)
	}
	resignedHash, err := ComputeChainHash(line2, []byte(keyV2))
	if err != nil {
		t.Fatal(err)
	}
	line2["chain_hash"] = resignedHash
	resignedLine2, err := json.Marshal(line2)
	if err != nil {
		t.Fatal(err)
	}
	midSessionSwitch := lines[0] + "\n" + string(resignedLine2) + "\n"
	repMidSwitch, err := Verify(strings.NewReader(midSessionSwitch), VerifyOptions{
		VerifyChain:         true,
		AllowSessionRestart: true,
		ChainHMACKeys:       [][]byte{[]byte(keyV2), []byte(keyV1)},
	})
	if err != nil {
		t.Fatalf("Verify mid-session switch: %v", err)
	}
	if repMidSwitch.OK() || len(repMidSwitch.Issues) != 1 || repMidSwitch.Issues[0].Category != "chain_hash_mismatch" {
		t.Fatalf("expected mid-session key switch to fail with chain_hash_mismatch, got %+v", repMidSwitch)
	}

	// Empty key inside ChainHMACKeys must be rejected.
	if _, err := Verify(strings.NewReader(combinedLog.String()), VerifyOptions{
		VerifyChain:   true,
		ChainHMACKeys: [][]byte{[]byte(keyV2), nil},
	}); err == nil {
		t.Fatal("expected error when ChainHMACKeys contains an empty key")
	}
}
