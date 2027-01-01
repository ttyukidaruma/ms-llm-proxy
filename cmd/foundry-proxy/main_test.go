package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
)

func hasControlLogEvent(t *testing.T, rawLogs, wantAction, wantResult string) bool {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(rawLogs), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("failed to parse JSON log line %q: %v", line, err)
		}
		if rec["action"] == wantAction && rec["result"] == wantResult {
			return true
		}
	}
	return false
}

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
	reloadAll(cfgPath, holder, nil, nil, al)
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
	reloadAll(cfgPath, holder, nil, nil, al)
	if r, ok := holder.Get().ResolveModel("gpt-5"); !ok || r.Deployment != "d2" {
		t.Fatalf("expected new deployment d2 after reload, got %+v", r)
	}
}

func TestReloadAllRotatesFoundryAPIKey(t *testing.T) {
	dir := t.TempDir()
	credDir := filepath.Join(dir, "creds")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(credDir, "test_reload_foundry_key")
	if err := os.WriteFile(keyFile, []byte("key-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "TEST_RELOAD_FOUNDRY_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	holder := config.NewHolder(cfg)
	authProv, err := foundry.NewStaticAPIKeyProvider("TEST_RELOAD_FOUNDRY_KEY")
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	// Rotate credential file and reload.
	if err := os.WriteFile(keyFile, []byte("key-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadAll(cfgPath, holder, nil, authProv, al)
	if !hasControlLogEvent(t, logBuf.String(), "foundry_auth_reload", "success") {
		t.Fatalf("expected control log record with action=foundry_auth_reload and result=success, got:\n%s", logBuf.String())
	}
	req, _ := http.NewRequest(http.MethodPost, "https://example.openai.azure.com/openai/v1/chat/completions", nil)
	if err := authProv.ApplyAuthForTarget(context.Background(), req, "", "TEST_RELOAD_FOUNDRY_KEY"); err != nil {
		t.Fatalf("ApplyAuthForTarget after reload failed: %v", err)
	}
	if got := req.Header.Get("api-key"); got != "key-v2" {
		t.Fatalf("expected rotated api-key key-v2, got %q", got)
	}
}

func TestReloadAllKeepsPreviousRoutesWhenNewCredentialMissing(t *testing.T) {
	dir := t.TempDir()
	credDir := filepath.Join(dir, "creds")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "test_keep_key_a"), []byte("key-a-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	cfgPath := filepath.Join(dir, "config.json")
	cfgV1 := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "TEST_KEEP_KEY_A"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgV1), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	holder := config.NewHolder(cfg)
	authProv, err := foundry.NewStaticAPIKeyProvider("TEST_KEEP_KEY_A")
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	// Update config to reference a missing secret TEST_KEEP_KEY_B and deployment d2.
	cfgV2 := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "TEST_KEEP_KEY_A"},
			"model_mappings": {"gpt-5": {"deployment": "d2", "api_key_env": "TEST_KEEP_KEY_B"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgV2), 0o600); err != nil {
		t.Fatal(err)
	}

	reloadAll(cfgPath, holder, nil, authProv, al)

	// Previous routes (d1 / TEST_KEEP_KEY_A) must remain active so requests do not 502.
	r, ok := holder.Get().ResolveModel("gpt-5")
	if !ok || r.Deployment != "d1" || r.APIKeyEnv != "TEST_KEEP_KEY_A" {
		t.Fatalf("expected previous route d1/TEST_KEEP_KEY_A preserved, got %+v", r)
	}
	if !hasControlLogEvent(t, logBuf.String(), "foundry_auth_reload", "failed") {
		t.Fatalf("expected failed foundry_auth_reload log, got:\n%s", logBuf.String())
	}
	if !hasControlLogEvent(t, logBuf.String(), "config_reload", "failed") {
		t.Fatalf("expected failed config_reload log, got:\n%s", logBuf.String())
	}
	req, _ := http.NewRequest(http.MethodPost, "https://example.openai.azure.com/openai/v1/chat/completions", nil)
	if err := authProv.ApplyAuthForTarget(context.Background(), req, "", r.APIKeyEnv); err != nil {
		t.Fatalf("ApplyAuthForTarget for preserved route failed: %v", err)
	}
	if got := req.Header.Get("api-key"); got != "key-a-v1" {
		t.Fatalf("expected preserved key-a-v1, got %q", got)
	}
}

func TestReloadAllSwitchesDefaultAPIKeyEnvAndRetiresOldSecret(t *testing.T) {
	dir := t.TempDir()
	credDir := filepath.Join(dir, "creds")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyAFile := filepath.Join(credDir, "test_switch_key_a")
	keyBFile := filepath.Join(credDir, "test_switch_key_b")
	if err := os.WriteFile(keyAFile, []byte("key-a-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyBFile, []byte("key-b-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	cfgPath := filepath.Join(dir, "config.json")
	cfgV1 := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "TEST_SWITCH_KEY_A"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgV1), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	holder := config.NewHolder(cfg)
	authProv, err := foundry.NewStaticAPIKeyProvider("TEST_SWITCH_KEY_A")
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	// Switch default api_key_env from A to B and reload.
	cfgV2 := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "TEST_SWITCH_KEY_B"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgV2), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadAll(cfgPath, holder, nil, authProv, al)

	// Retire old default secret A, rotate B to v2, and reload again.
	if err := os.Remove(keyAFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyBFile, []byte("key-b-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logBuf.Reset()
	reloadAll(cfgPath, holder, nil, authProv, al)

	if !hasControlLogEvent(t, logBuf.String(), "foundry_auth_reload", "success") {
		t.Fatalf("expected successful foundry_auth_reload after retiring old default, got:\n%s", logBuf.String())
	}
	if err := authProv.CheckReady(context.Background()); err != nil {
		t.Fatalf("CheckReady failed after retiring old default: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://example.openai.azure.com/openai/v1/chat/completions", nil)
	if err := authProv.ApplyAuth(context.Background(), req, ""); err != nil {
		t.Fatalf("ApplyAuth failed after retiring old default: %v", err)
	}
	if got := req.Header.Get("api-key"); got != "key-b-v2" {
		t.Fatalf("expected key-b-v2, got %q", got)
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

func TestValidateCLICheckSecrets(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "TEST_VALIDATE_FOUNDRY_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {
			"enable_payload_capture": false,
			"enable_hash_chain": true,
			"chain_hmac_key_env": "TEST_VALIDATE_AUDIT_HMAC_KEY"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("TEST_VALIDATE_FOUNDRY_KEY", "")
	t.Setenv("TEST_VALIDATE_AUDIT_HMAC_KEY", "")

	// Offline syntax/structure validation succeeds without runtime secrets.
	var out, errBuf bytes.Buffer
	if err := run([]string{"validate", "--config", cfgPath}, &out, &errBuf); err != nil {
		t.Fatalf("offline validate should succeed, got: %v", err)
	}
	if !strings.Contains(out.String(), "hash_chain=true") {
		t.Fatalf("expected hash_chain=true in validate output, got: %s", out.String())
	}

	// Preflight with --check-secrets fails when secrets are missing.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"validate", "--config", cfgPath, "--check-secrets"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "TEST_VALIDATE_AUDIT_HMAC_KEY") {
		t.Fatalf("expected --check-secrets to fail for missing audit HMAC key, got: %v", err)
	}

	// Preflight fails when audit HMAC key is shorter than 16 bytes.
	t.Setenv("TEST_VALIDATE_FOUNDRY_KEY", "foundry-secret-value")
	t.Setenv("TEST_VALIDATE_AUDIT_HMAC_KEY", "too-short")
	if err := run([]string{"validate", "--config", cfgPath, "--check-secrets"}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "at least 16 bytes") {
		t.Fatalf("expected --check-secrets to reject short audit HMAC key, got: %v", err)
	}

	// Preflight succeeds when all configured secrets meet requirements.
	t.Setenv("TEST_VALIDATE_AUDIT_HMAC_KEY", "0123456789abcdef0123456789abcdef")
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"validate", "--config", cfgPath, "--check-secrets"}, &out, &errBuf); err != nil {
		t.Fatalf("expected --check-secrets to succeed with valid secrets, got: %v", err)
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

func TestReloadAllAppliesSecurityUpdatesWhenAuditConfigChanges(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	initial := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "FOUNDRY_API_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {"enable_payload_capture": false, "enable_hash_chain": false},
		"users": [
			{
				"user_id": "alice",
				"allowed_models": ["gpt-5"],
				"keys": [
					{
						"key_id": "k_alice",
						"api_key_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
						"expires_at": "2027-03-31T23:59:59Z",
						"revoked": false
					}
				]
			}
		]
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

	// Revoke a static API key and change deployment while also editing audit.enable_hash_chain:
	// reloadable security updates MUST still apply, while audit stays at startup config and logs a partial warning.
	updated := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "FOUNDRY_API_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d2"}}
		},
		"audit": {"enable_payload_capture": false, "enable_hash_chain": true},
		"users": [
			{
				"user_id": "alice",
				"allowed_models": ["gpt-5"],
				"keys": [
					{
						"key_id": "k_alice",
						"api_key_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
						"expires_at": "2027-03-31T23:59:59Z",
						"revoked": true
					}
				]
			}
		]
	}`
	if err := os.WriteFile(cfgPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadAll(cfgPath, holder, nil, nil, al)

	activeCfg := holder.Get()
	if r, ok := activeCfg.ResolveModel("gpt-5"); !ok || r.Deployment != "d2" {
		t.Fatalf("expected updated deployment d2 to apply despite audit edit, got %+v", r)
	}
	if len(activeCfg.Users) != 1 || len(activeCfg.Users[0].Keys) != 1 || !activeCfg.Users[0].Keys[0].Revoked {
		t.Fatalf("expected static API key revocation to apply despite audit edit, got %+v", activeCfg.Users)
	}
	if activeCfg.Audit.EnableHashChain {
		t.Fatal("expected holder Audit.EnableHashChain to remain at startup value (false)")
	}
	logText := logBuf.String()
	for _, want := range []string{`"level":"WARN"`, `"result":"partial"`, "enable_hash_chain", "require a process restart"} {
		if !strings.Contains(logText, want) {
			t.Fatalf("expected partial config_reload warning containing %q, got:\n%s", want, logText)
		}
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

func TestAuditVerifyCLIKeyRotation(t *testing.T) {
	dir := t.TempDir()
	spoolDir := filepath.Join(dir, "spool")
	logPath := filepath.Join(dir, "rotated.jsonl")

	t.Setenv("TEST_CLI_HMAC_V1", "cli-rotation-key-v1-0123456789ab")
	t.Setenv("TEST_CLI_HMAC_V2", "cli-rotation-key-v2-fedcba987654")

	var combined bytes.Buffer
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for i, keyEnv := range []string{"TEST_CLI_HMAC_V1", "TEST_CLI_HMAC_V2"} {
		al, err := audit.New(config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			FailureMode:          config.FailureModeStrictFailClosed,
			EnableHashChain:      true,
			ChainHMACKeyEnv:      keyEnv,
		}, slog.New(slog.NewJSONHandler(&combined, nil)))
		if err != nil {
			t.Fatal(err)
		}
		reqID := audit.NewRequestID(now.Add(time.Duration(i) * time.Second))
		if err := al.Record(audit.DataPlaneEntry{
			Timestamp:       now.Add(time.Duration(i) * time.Second),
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
			Timestamp:       now.Add(time.Duration(i) * time.Second),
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
	}
	if err := os.WriteFile(logPath, combined.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// Both comma-separated and repeated --chain-hmac-key-env forms must pass.
	for _, args := range [][]string{
		{"audit-verify", "--log", logPath, "--spool-dir", spoolDir, "--check-orphans", "--verify-chain", "--allow-chain-restart", "--chain-hmac-key-env", "TEST_CLI_HMAC_V2,TEST_CLI_HMAC_V1", "--json"},
		{"audit-verify", "--log", logPath, "--spool-dir", spoolDir, "--check-orphans", "--verify-chain", "--allow-chain-restart", "--chain-hmac-key-env", "TEST_CLI_HMAC_V2", "--chain-hmac-key-env", "TEST_CLI_HMAC_V1", "--json"},
	} {
		var out, errBuf bytes.Buffer
		if err := run(args, &out, &errBuf); err != nil {
			t.Fatalf("audit-verify rotation (%v) failed: %v (stderr=%s)", args, err, errBuf.String())
		}
		if !strings.Contains(out.String(), `"chain_sessions": 2`) || !strings.Contains(out.String(), `"verified_payloads": 2`) {
			t.Fatalf("unexpected rotation output:\n%s", out.String())
		}
	}

	// Trailing comma / empty credential name must fail.
	var out, errBuf bytes.Buffer
	if err := run([]string{"audit-verify", "--log", logPath, "--verify-chain", "--chain-hmac-key-env", "TEST_CLI_HMAC_V2,"}, &out, &errBuf); err == nil {
		t.Fatal("expected error for empty credential name in --chain-hmac-key-env")
	}
}
