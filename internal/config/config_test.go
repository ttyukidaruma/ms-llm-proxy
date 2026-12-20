package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndValidateValid(t *testing.T) {
	raw := `{
		"server": {
			"listen_addr": "0.0.0.0:8443",
			"tls": {
				"enabled": true,
				"cert_file": "/etc/proxy/server.crt",
				"key_file": "/etc/proxy/server.key",
				"min_version": "1.3"
			}
		},
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com/",
			"default_api_style": "openai_v1",
			"default_api_version": "2025-01-01-preview",
			"auth": {
				"mode": "api_key",
				"api_key_env": "FOUNDRY_API_KEY"
			},
			"model_mappings": {
				"gpt-5": {
					"deployment": "foundry-gpt5"
				},
				"gpt-4o": {
					"deployment": "foundry-gpt4o-jp",
					"endpoint": "https://jp.openai.azure.com",
					"api_style": "azure_openai_legacy"
				}
			}
		},
		"audit": {
			"enable_payload_capture": true,
			"payload_spool_dir": "/var/spool/foundry-proxy/payloads"
		},
		"users": [
			{
				"user_id": "alice",
				"rpm_limit": 60,
				"max_concurrent_requests": 4,
				"allowed_models": ["gpt-5", "gpt-4o"],
				"keys": [
					{
						"key_id": "k_12345678",
						"api_key_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
						"expires_at": "2028-01-01T00:00:00Z",
						"revoked": false
					}
				]
			}
		]
	}`

	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if cfg.Audit.FailureMode != FailureModeGracefulFailClosed {
		t.Fatalf("expected default failure_mode=%q, got %q", FailureModeGracefulFailClosed, cfg.Audit.FailureMode)
	}
	if cfg.Server.MaxRequestBytes != 32*1024*1024 {
		t.Fatalf("unexpected default max_request_bytes: %d", cfg.Server.MaxRequestBytes)
	}
	if cfg.Server.MaxResponseCaptureBytes != 64*1024*1024 {
		t.Fatalf("unexpected default max_response_capture_bytes: %d", cfg.Server.MaxResponseCaptureBytes)
	}
	if cfg.Server.UpstreamResponseHeaderTimeoutSec != 300 || cfg.Server.StreamIdleTimeoutSec != 300 {
		t.Fatalf("unexpected default upstream/stream timeouts: header=%d stream=%d", cfg.Server.UpstreamResponseHeaderTimeoutSec, cfg.Server.StreamIdleTimeoutSec)
	}
	if cfg.Server.AuthFailureRPM != 60 {
		t.Fatalf("unexpected default auth_failure_rpm: %d", cfg.Server.AuthFailureRPM)
	}
	if cfg.OIDC.SessionIdleTimeoutMin != 60 || cfg.OIDC.SessionMaxLifetimeMin != 1440 {
		t.Fatalf("unexpected default OIDC session timeouts: idle=%d max=%d", cfg.OIDC.SessionIdleTimeoutMin, cfg.OIDC.SessionMaxLifetimeMin)
	}
	if cfg.OIDC.PATMaxTTLDays != 365 || cfg.OIDC.DefaultRPMLimit != 180 || cfg.OIDC.DefaultMaxConcurrentRequests != 16 {
		t.Fatalf("unexpected default OIDC limits: pat_ttl=%d rpm=%d conc=%d", cfg.OIDC.PATMaxTTLDays, cfg.OIDC.DefaultRPMLimit, cfg.OIDC.DefaultMaxConcurrentRequests)
	}

	r1, ok := cfg.ResolveModel("gpt-5")
	if !ok {
		t.Fatal("expected gpt-5 to resolve")
	}
	if r1.Endpoint != "https://example.openai.azure.com" || r1.APIStyle != APIStyleOpenAIV1 || r1.Deployment != "foundry-gpt5" {
		t.Fatalf("unexpected route for gpt-5: %+v", r1)
	}

	r2, ok := cfg.ResolveModel("gpt-4o")
	if !ok {
		t.Fatal("expected gpt-4o to resolve")
	}
	if r2.Endpoint != "https://jp.openai.azure.com" || r2.APIStyle != APIStyleAzureOpenAILegacy || r2.APIVersion != "2025-01-01-preview" {
		t.Fatalf("unexpected route for gpt-4o: %+v", r2)
	}
}

func TestParseValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		wantSub string
	}{
		{
			name:    "unknown field rejected",
			json:    `{"unknown_field": true}`,
			wantSub: "unknown field",
		},
		{
			name: "legacy missing api_version",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"default_api_style": "azure_openai_legacy",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				}
			}`,
			wantSub: "api_version is required",
		},
		{
			name: "invalid tls min_version",
			json: `{
				"server": {"tls": {"min_version": "1.1"}},
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				}
			}`,
			wantSub: "min_version",
		},
		{
			name: "invalid failure_mode",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				},
				"audit": {"failure_mode": "invalid"}
			}`,
			wantSub: "failure_mode",
		},
		{
			name: "non-loopback http foundry endpoint rejected",
			json: `{
				"foundry": {
					"default_endpoint": "http://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				}
			}`,
			wantSub: "must use https scheme",
		},
		{
			name: "session idle timeout exceeds max lifetime",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				},
				"oidc": {
					"session_idle_timeout_min": 120,
					"session_max_lifetime_min": 60
				}
			}`,
			wantSub: "session_idle_timeout_min",
		},
		{
			name: "duplicate key_id",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				},
				"users": [
					{"user_id": "a", "keys": [{"key_id": "k1", "api_key_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "expires_at": "2028-01-01T00:00:00Z"}]},
					{"user_id": "b", "keys": [{"key_id": "k1", "api_key_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "expires_at": "2028-01-01T00:00:00Z"}]}
				]
			}`,
			wantSub: "duplicate key_id",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.json))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestConfigExampleFileIsValid(t *testing.T) {
	cfg, err := Load("../../config.example.json")
	if err != nil {
		t.Fatalf("config.example.json failed validation: %v", err)
	}
	if !cfg.Server.TLS.Enabled || cfg.Audit.FailureMode != FailureModeGracefulFailClosed {
		t.Fatalf("unexpected defaults in config.example.json: tls=%v mode=%s", cfg.Server.TLS.Enabled, cfg.Audit.FailureMode)
	}
}

func TestLoadSecretFromCredentialsDirectory(t *testing.T) {
	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, "foundry_api_key"), []byte("cred-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	t.Setenv("FOUNDRY_API_KEY", "env-fallback-value")

	got, err := LoadSecret("FOUNDRY_API_KEY")
	if err != nil {
		t.Fatalf("LoadSecret failed: %v", err)
	}
	if got != "cred-secret-value" {
		t.Fatalf("expected systemd credential precedence, got %q", got)
	}
}


