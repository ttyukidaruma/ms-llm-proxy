package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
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

func TestOpsCLISubcommandsAndSIGHUPPatStoreReload(t *testing.T) {
	// 1. version
	var out, errBuf bytes.Buffer
	if err := run([]string{"version"}, &out, &errBuf); err != nil {
		t.Fatalf("version: %v", err)
	}
	if !strings.Contains(out.String(), "foundry-proxy version=") {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	// 2. validate --check-runtime (missing secret fails, set secret passes)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.json")
	cfgJSON := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "TEST_RUNTIME_CHECK_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"validate", "--config", cfgPath, "--check-runtime"}, &out, &errBuf); err == nil {
		t.Fatal("expected validate --check-runtime to fail when secret is unset")
	}
	t.Setenv("TEST_RUNTIME_CHECK_KEY", "ok-secret")
	if err := run([]string{"validate", "--config", cfgPath, "--check-runtime"}, &out, &errBuf); err != nil {
		t.Fatalf("expected validate --check-runtime to pass, got %v", err)
	}

	// 3. pat list / revoke / revoke-user / prune + SIGHUP reloadAll
	patPath := filepath.Join(dir, "pats.json")
	runningStore, err := patstore.Open(patPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for _, rec := range []patstore.Record{
		{KeyID: "k_a1", UserID: "alice", APIKeySHA256: sha, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)},
		{KeyID: "k_a2", UserID: "alice", APIKeySHA256: sha, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)},
		{KeyID: "k_old", UserID: "bob", APIKeySHA256: sha, CreatedAt: now.Add(-60 * 24 * time.Hour), ExpiresAt: now.Add(-45 * 24 * time.Hour)},
	} {
		if err := runningStore.Create(rec); err != nil {
			t.Fatal(err)
		}
	}

	out.Reset()
	if err := run([]string{"pat", "list", "--store", patPath}, &out, &errBuf); err != nil {
		t.Fatalf("pat list: %v", err)
	}
	if !strings.Contains(out.String(), "k_a1") || !strings.Contains(out.String(), "k_old") {
		t.Fatalf("unexpected pat list output:\n%s", out.String())
	}

	out.Reset()
	if err := run([]string{"pat", "revoke-user", "--store", patPath, "--user", "alice"}, &out, &errBuf); err != nil {
		t.Fatalf("pat revoke-user: %v", err)
	}
	if !strings.Contains(out.String(), "revoked 2 active key(s)") {
		t.Fatalf("unexpected revoke-user output: %s", out.String())
	}

	// Simulate SIGHUP reloadAll: runningStore must pick up the CLI revocations!
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())
	reloadAll(cfgPath, config.NewHolder(cfg), runningStore, nil, al)
	if rec, ok := runningStore.LookupByKeyID("k_a1"); !ok || !rec.Revoked {
		t.Fatalf("expected runningStore to reflect CLI revocation after SIGHUP reload, got ok=%v rec=%+v", ok, rec)
	}

	out.Reset()
	if err := run([]string{"pat", "prune", "--store", patPath, "--older-than-days", "30"}, &out, &errBuf); err != nil {
		t.Fatalf("pat prune: %v", err)
	}
	if !strings.Contains(out.String(), "pruned 1") {
		t.Fatalf("expected pruned 1 old record, got: %s", out.String())
	}

	// 4. budget list / reset
	budgetPath := filepath.Join(dir, "budget.json")
	tr, err := budget.Open(budgetPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Record("alice", now, time.UTC, 1000, 0, 500, budget.USDToNanoUSD(4.25)); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"budget", "list", "--store", budgetPath}, &out, &errBuf); err != nil {
		t.Fatalf("budget list: %v", err)
	}
	if !strings.Contains(out.String(), "alice") || !strings.Contains(out.String(), "$4.2500") {
		t.Fatalf("unexpected budget list output:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"budget", "reset", "--store", budgetPath, "--user", "alice", "--period", "daily"}, &out, &errBuf); err != nil {
		t.Fatalf("budget reset: %v", err)
	}
	tr2, err := budget.Open(budgetPath)
	if err != nil {
		t.Fatal(err)
	}
	snap := tr2.GetSnapshot("alice", now, time.UTC, 0, 0)
	if snap.DailySpentUSD != 0 || snap.MonthlySpentUSD < 4.24 {
		t.Fatalf("expected daily reset to 0 and monthly preserved, got %+v", snap)
	}

	// 5. healthcheck (200 OK vs 503)
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	out.Reset()
	if err := run([]string{"healthcheck", "--url", okSrv.URL + "/readyz", "--timeout", "2s"}, &out, &errBuf); err != nil {
		t.Fatalf("healthcheck 200 failed: %v", err)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()
	if err := run([]string{"healthcheck", "--url", failSrv.URL + "/readyz", "--timeout", "2s"}, &out, &errBuf); err == nil {
		t.Fatal("expected healthcheck to fail on 503")
	}
}
