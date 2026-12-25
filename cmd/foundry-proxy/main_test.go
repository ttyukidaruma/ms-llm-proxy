package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/config"
)

func TestKeygenCLI(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run([]string{"keygen", "--user", "alice", "--days", "30"}, &out, &errBuf); err != nil {
		t.Fatalf("keygen failed: %v (stderr=%s)", err, errBuf.String())
	}
	text := out.String()
	for _, want := range []string{"fpk_k_", "Key ID:", "SHA-256:", `"user_id": "alice"`, `"api_key_sha256":`} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected keygen output to contain %q, got:\n%s", want, text)
		}
	}
}

func TestReloadAllKeepsPreviousConfigOnFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	valid1 := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "FOUNDRY_API_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(valid1), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg1, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("initial Load: %v", err)
	}
	holder := config.NewHolder(cfg1)

	var logBuf bytes.Buffer
	al, err := audit.New(cfg1.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	// Write invalid config and trigger reload: must keep d1 and log failure.
	if err := os.WriteFile(cfgPath, []byte(`{"invalid": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadAll(cfgPath, holder, nil, al)
	if r, ok := holder.Get().ResolveModel("gpt-5"); !ok || r.Deployment != "d1" {
		t.Fatalf("expected old config to remain active after invalid reload, got %+v", r)
	}
	if !strings.Contains(logBuf.String(), `"result":"failed"`) {
		t.Fatalf("expected failed config_reload control event, got:\n%s", logBuf.String())
	}

	// Write updated valid config and trigger reload: must switch to d2.
	valid2 := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "FOUNDRY_API_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d2"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(valid2), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadAll(cfgPath, holder, nil, al)
	if r, ok := holder.Get().ResolveModel("gpt-5"); !ok || r.Deployment != "d2" {
		t.Fatalf("expected new deployment d2 after reload, got %+v", r)
	}
}

func TestValidateCLI(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run([]string{"validate", "--config", "../../config.example.json"}, &out, &errBuf); err != nil {
		t.Fatalf("validate config.example.json failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "config valid:") {
		t.Fatalf("unexpected validate output: %s", out.String())
	}

	badPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"unknown":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"validate", "--config", badPath}, &out, &errBuf); err == nil {
		t.Fatal("expected validate to fail on invalid config")
	}
}

func TestAuditVerifyCLI(t *testing.T) {
	dir := t.TempDir()
	spoolDir := filepath.Join(dir, "spool")
	logPath := filepath.Join(dir, "layer1.jsonl")

	var logBuf bytes.Buffer
	al, err := audit.New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolDir,
		FailureMode:          config.FailureModeStrictFailClosed,
		EnableHashChain:      true,
	}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	reqID := audit.NewRequestID(now)
	if err := al.Record(audit.DataPlaneEntry{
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
	}, &audit.PayloadRecord{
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
		t.Fatal(err)
	}
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, logBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if err := run([]string{"audit-verify", "--log", logPath, "--spool-dir", spoolDir, "--check-orphans", "--verify-chain", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("audit-verify expected pass, got err=%v out=%s stderr=%s", err, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"verified_payloads": 1`) || !strings.Contains(out.String(), `"verified_chain_entries": 1`) {
		t.Fatalf("unexpected audit-verify JSON output:\n%s", out.String())
	}

	// Tamper log file -> audit-verify must return non-nil error.
	tampered := strings.Replace(logBuf.String(), `"user_id":"alice"`, `"user_id":"eve"`, 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"audit-verify", "--log", logPath, "--spool-dir", spoolDir, "--verify-chain"}, &out, &errBuf); err == nil {
		t.Fatalf("expected audit-verify to fail on tampered log, out=%s", out.String())
	}
}

func TestReloadAllRejectsAuditConfigChanges(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	initial := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "FOUNDRY_API_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {"enable_payload_capture": false, "enable_hash_chain": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg1, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("initial Load: %v", err)
	}
	holder := config.NewHolder(cfg1)

	var logBuf bytes.Buffer
	al, err := audit.New(cfg1.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = al.Shutdown(context.Background()) }()

	// Attempt to enable hash chain and change deployment via SIGHUP: must reject and keep old config.
	updated := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "FOUNDRY_API_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d2"}}
		},
		"audit": {"enable_payload_capture": false, "enable_hash_chain": true}
	}`
	if err := os.WriteFile(cfgPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadAll(cfgPath, holder, nil, al)

	if r, ok := holder.Get().ResolveModel("gpt-5"); !ok || r.Deployment != "d1" {
		t.Fatalf("expected old config to remain active when audit settings change on reload, got %+v", r)
	}
	if holder.Get().Audit.EnableHashChain {
		t.Fatal("expected holder Audit.EnableHashChain to remain false")
	}
	if !strings.Contains(logBuf.String(), `"result":"failed"`) || !strings.Contains(logBuf.String(), "require a process restart") {
		t.Fatalf("expected failed config_reload mentioning restart requirement, got:\n%s", logBuf.String())
	}
}

type failingWriter struct {
	failAfter int
	writes    int
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > w.failAfter {
		return 0, errors.New("simulated write failure")
	}
	return len(p), nil
}

func TestAuditVerifyCLIOutputErrorsAndPrerequisites(t *testing.T) {
	dir := t.TempDir()
	spoolDir := filepath.Join(dir, "spool")
	logPath := filepath.Join(dir, "layer1.jsonl")
	emptyLogPath := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(emptyLogPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	al, err := audit.New(config.AuditConfig{
		EnablePayloadCapture: true,
		PayloadSpoolDir:      spoolDir,
		FailureMode:          config.FailureModeStrictFailClosed,
		EnableHashChain:      true,
	}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	al.LogControl(slog.LevelInfo, "server_start", "system", "", "success", "test")
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, logBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	// 1. --check-orphans without --spool-dir must fail.
	if err := run([]string{"audit-verify", "--log", logPath, "--check-orphans"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when --check-orphans is used without --spool-dir")
	}
	// 2. --verify-chain on empty log must fail.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"audit-verify", "--log", emptyLogPath, "--verify-chain"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when --verify-chain is used on empty log")
	}
	// 3. Report write error in JSON mode must propagate on a clean log.
	if err := run([]string{"audit-verify", "--log", logPath, "--verify-chain", "--json"}, &failingWriter{failAfter: 0}, &errBuf); err == nil {
		t.Fatal("expected error when writing JSON report fails")
	}
	// 4. Report write error in text summary mode must propagate on a clean log.
	if err := run([]string{"audit-verify", "--log", logPath, "--verify-chain"}, &failingWriter{failAfter: 0}, &errBuf); err == nil {
		t.Fatal("expected error when writing text summary fails")
	}
	// 5. Report write error when writing orphan line must propagate.
	orphanPath := filepath.Join(spoolDir, "2026", "12", "20", "req_ORPHAN.json.gz")
	if err := os.MkdirAll(filepath.Dir(orphanPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanPath, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"audit-verify", "--log", logPath, "--spool-dir", spoolDir, "--check-orphans"}, &failingWriter{failAfter: 1}, &errBuf); err == nil || !strings.Contains(err.Error(), "write verification orphan") {
		t.Fatalf("expected orphan write error propagation, got: %v", err)
	}

	// 6. --allow-chain-restart requires --verify-chain, and verifies multi-process logs when enabled.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"audit-verify", "--log", logPath, "--allow-chain-restart"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when --allow-chain-restart is used without --verify-chain")
	}

	var run2Buf bytes.Buffer
	al2, err := audit.New(config.AuditConfig{
		EnablePayloadCapture: false,
		EnableHashChain:      true,
	}, slog.New(slog.NewJSONHandler(&run2Buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	al2.LogControl(slog.LevelInfo, "server_start", "system", "", "success", "run2")
	if err := al2.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	multiPath := filepath.Join(dir, "multi.jsonl")
	if err := os.WriteFile(multiPath, append(logBuf.Bytes(), run2Buf.Bytes()...), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"audit-verify", "--log", multiPath, "--verify-chain"}, &out, &errBuf); err == nil {
		t.Fatal("expected single-process verification to fail on multi-process log")
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"audit-verify", "--log", multiPath, "--verify-chain", "--allow-chain-restart", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("expected --allow-chain-restart to verify multi-process log, err=%v out=%s", err, out.String())
	}
	if !strings.Contains(out.String(), `"chain_sessions": 2`) {
		t.Fatalf("expected chain_sessions=2 in JSON output, got:\n%s", out.String())
	}
}
