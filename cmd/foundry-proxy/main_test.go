package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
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
	if !strings.Contains(logBuf.String(), `"action":"foundry_auth_reload"`) || !strings.Contains(logBuf.String(), `"result":"success"`) {
		t.Fatalf("expected successful foundry_auth_reload log, got:\n%s", logBuf.String())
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
