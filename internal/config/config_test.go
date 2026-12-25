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

func TestBudgetConfigValidationAndResolution(t *testing.T) {
	raw := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "KEY"},
			"model_mappings": {
				"gpt-5": {
					"deployment": "d1",
					"input_cost_per_1m_tokens": 1.25,
					"cached_input_cost_per_1m_tokens": 0.125,
					"output_cost_per_1m_tokens": 10.0
				}
			}
		},
		"budget": {
			"store_path": "/var/lib/foundry-proxy/budget.json",
			"timezone": "Asia/Tokyo",
			"default_monthly_limit_usd": 50.0,
			"default_daily_limit_usd": 10.0
		},
		"oidc": {
			"enabled": false,
			"default_monthly_budget_usd": 30.0,
			"default_daily_budget_usd": 5.0
		},
		"users": [
			{
				"user_id": "alice",
				"monthly_budget_usd": 100.0,
				"daily_budget_usd": 0
			},
			{
				"user_id": "bob"
			}
		]
	}`

	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	route, ok := cfg.ResolveModel("gpt-5")
	if !ok || route.InputCostPer1MTokens != 1.25 || route.CachedInputCostPer1M == nil || *route.CachedInputCostPer1M != 0.125 || route.OutputCostPer1MTokens != 10.0 {
		t.Fatalf("unexpected model pricing on route: %+v", route)
	}

	if loc := cfg.BudgetLocation(); loc.String() != "Asia/Tokyo" {
		t.Fatalf("expected Asia/Tokyo location, got %s", loc)
	}

	// alice has explicit monthly=100, daily=0 (unlimited override)
	if m, d := cfg.ResolveUserBudget("alice", false); m != 100.0 || d != 0 {
		t.Fatalf("alice static budget mismatch: m=%v d=%v", m, d)
	}
	// alice override also wins when authenticating via OIDC
	if m, d := cfg.ResolveUserBudget("alice", true); m != 100.0 || d != 0 {
		t.Fatalf("alice OIDC override budget mismatch: m=%v d=%v", m, d)
	}
	// bob has no user-level override -> inherits global default for static, OIDC default for OIDC
	if m, d := cfg.ResolveUserBudget("bob", false); m != 50.0 || d != 10.0 {
		t.Fatalf("bob static budget mismatch: m=%v d=%v", m, d)
	}
	if m, d := cfg.ResolveUserBudget("bob", true); m != 30.0 || d != 5.0 {
		t.Fatalf("bob OIDC budget mismatch: m=%v d=%v", m, d)
	}

	// Validation errors
	badCases := []struct {
		name    string
		json    string
		wantSub string
	}{
		{
			name: "invalid budget timezone",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				},
				"budget": {"timezone": "Invalid/Timezone"}
			}`,
			wantSub: "budget.timezone invalid",
		},
		{
			name: "negative model input cost",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1", "input_cost_per_1m_tokens": -1}}
				}
			}`,
			wantSub: "input_cost_per_1m_tokens",
		},
		{
			name: "negative user monthly budget",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				},
				"users": [{"user_id": "alice", "monthly_budget_usd": -5}]
			}`,
			wantSub: "monthly_budget_usd",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.json))
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestLiteLLMInspiredConfigValidationAndResolution(t *testing.T) {
	raw := `{
		"server": {"max_tokens_cap": 16384},
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "KEY"},
			"model_mappings": {
				"gpt-5": {
					"targets": [
						{"id": "jp", "deployment": "d-jp", "endpoint": "https://jp.openai.azure.com", "priority": 1, "weight": 2},
						{"id": "us", "deployment": "d-us", "endpoint": "https://us.openai.azure.com", "priority": 2, "weight": 1}
					],
					"fallback_models": ["gpt-4o"],
					"aliases": ["gpt-5-latest", "default"],
					"drop_params": ["temperature", "top_p"],
					"default_params": {"reasoning_effort": "medium"},
					"max_tokens_cap": 8192
				},
				"gpt-4o": {
					"deployment": "d-4o"
				}
			}
		},
		"router": {
			"strategy": "weighted",
			"num_retries": 2,
			"retry_backoff_ms": 100,
			"max_retry_backoff_ms": 1000,
			"allowed_fails": 3,
			"cooldown_sec": 45
		},
		"guardrails": {
			"enabled": true,
			"action": "redact",
			"redact_in_audit": true,
			"builtin_rules": ["private_key", "aws_access_key", "credit_card"],
			"custom_rules": [{"name": "internal_id", "pattern": "CORP-[0-9]{6}"}]
		},
		"metrics": {
			"enabled": true,
			"listen_addr": "127.0.0.1:9090"
		},
		"audit": {"enable_payload_capture": false},
		"users": [
			{"user_id": "alice", "rpm_limit": 60, "tpm_limit": 100000, "allowed_models": ["gpt-5"]}
		]
	}`

	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse valid extended config failed: %v", err)
	}

	canon, ok := cfg.CanonicalModelName("gpt-5-latest")
	if !ok || canon != "gpt-5" {
		t.Fatalf("expected alias gpt-5-latest -> gpt-5, got %q ok=%v", canon, ok)
	}
	targets, canon2, ok := cfg.ResolveModelTargets("default")
	if !ok || canon2 != "gpt-5" || len(targets) != 2 {
		t.Fatalf("expected 2 targets via alias default, got len=%d canon=%q", len(targets), canon2)
	}
	if targets[0].TargetID != "jp" || targets[0].MaxTokensCap != 8192 || len(targets[0].DropParams) != 2 {
		t.Fatalf("unexpected target[0]: %+v", targets[0])
	}
	// gpt-4o inherits global server.max_tokens_cap
	r4o, ok := cfg.ResolveModel("gpt-4o")
	if !ok || r4o.MaxTokensCap != 16384 {
		t.Fatalf("expected gpt-4o to inherit server.max_tokens_cap=16384, got %+v", r4o)
	}

	badCases := []struct {
		name    string
		json    string
		wantSub string
	}{
		{
			name: "trailing JSON rejected (ASVS V2.1)",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				}
			} {"extra": true}`,
			wantSub: "trailing data",
		},
		{
			name: "both deployment and targets rejected",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1", "targets": [{"deployment": "d2"}]}}
				}
			}`,
			wantSub: "not both",
		},
		{
			name: "non-https target endpoint rejected (ASVS V12)",
			json: `{
				"foundry": {
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"targets": [{"deployment": "d1", "endpoint": "http://remote.openai.azure.com"}]}}
				}
			}`,
			wantSub: "must use https scheme",
		},
		{
			name: "self fallback rejected",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1", "fallback_models": ["m1"]}}
				}
			}`,
			wantSub: "cannot reference itself",
		},
		{
			name: "alias collides with primary model",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {
						"m1": {"deployment": "d1", "aliases": ["m2"]},
						"m2": {"deployment": "d2"}
					}
				}
			}`,
			wantSub: "collides with a primary model",
		},
		{
			name: "protected param cannot be dropped",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1", "drop_params": ["stream_options"]}}
				}
			}`,
			wantSub: "protected parameter",
		},
		{
			name: "metrics on main listener without auth_token_env rejected (ASVS V8/V14)",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				},
				"metrics": {"enabled": true}
			}`,
			wantSub: "metrics.auth_token_env is required",
		},
		{
			name: "metrics on non-loopback listener without auth_token_env rejected (ASVS V8/V14)",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				},
				"metrics": {"enabled": true, "listen_addr": "0.0.0.0:9090"}
			}`,
			wantSub: "non-loopback",
		},
		{
			name: "invalid custom guardrail regex rejected",
			json: `{
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				},
				"guardrails": {"enabled": true, "custom_rules": [{"name": "bad", "pattern": "[unclosed"}]}
			}`,
			wantSub: "invalid regex",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.json))
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestTrustedProxiesValidationAndPrefixParsing(t *testing.T) {
	validJSON := `{
		"server": {
			"trusted_proxies": [
				"10.0.0.0/8",
				"192.168.1.5",
				"fe80::/10",
				"fe80::1%eth0",
				"::ffff:10.10.0.0/112",
				"::ffff:192.168.1.10"
			]
		},
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "KEY"},
			"model_mappings": {"m1": {"deployment": "d1"}}
		}
	}`
	if _, err := Parse([]byte(validJSON)); err != nil {
		t.Fatalf("expected valid trusted_proxies config, got error: %v", err)
	}

	pfx, err := ParseTrustedProxyPrefix("::ffff:10.10.0.0/112")
	if err != nil {
		t.Fatalf("ParseTrustedProxyPrefix(::ffff:10.10.0.0/112): %v", err)
	}
	if !pfx.IsValid() || pfx.String() != "10.10.0.0/16" {
		t.Fatalf("expected 10.10.0.0/16, got %q (valid=%v)", pfx.String(), pfx.IsValid())
	}

	zonedPfx, err := ParseTrustedProxyPrefix("fe80::1%eth0")
	if err != nil {
		t.Fatalf("ParseTrustedProxyPrefix(fe80::1%%eth0): %v", err)
	}
	if !zonedPfx.IsValid() || zonedPfx.String() != "fe80::1/128" {
		t.Fatalf("expected fe80::1/128, got %q (valid=%v)", zonedPfx.String(), zonedPfx.IsValid())
	}

	badCases := []struct {
		name    string
		entry   string
		wantSub string
	}{
		{
			name:    "IPv4-mapped IPv6 CIDR with prefix length < 96 rejected",
			entry:   "::ffff:10.10.0.0/80",
			wantSub: "prefix length must be >= 96",
		},
		{
			name:    "empty entry rejected",
			entry:   "   ",
			wantSub: "must not be empty",
		},
		{
			name:    "invalid CIDR rejected",
			entry:   "10.0.0.0/99",
			wantSub: "invalid CIDR",
		},
		{
			name:    "invalid IP rejected",
			entry:   "not-an-ip",
			wantSub: "invalid IP",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{
				"server": {"trusted_proxies": ["` + tc.entry + `"]},
				"foundry": {
					"default_endpoint": "https://example.openai.azure.com",
					"auth": {"mode": "api_key", "api_key_env": "KEY"},
					"model_mappings": {"m1": {"deployment": "d1"}}
				}
			}`
			_, err := Parse([]byte(raw))
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q for %q, got %v", tc.wantSub, tc.entry, err)
			}
		})
	}
}

func TestAllAPIKeyEnvsCollectsOnlyActiveRouteNames(t *testing.T) {
	raw := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "DEFAULT_KEY"},
			"model_mappings": {
				"shadowed-mapping": {
					"api_key_env": "UNUSED_MAPPING_KEY",
					"targets": [
						{"id": "t1", "deployment": "d1", "api_key_env": "TARGET_KEY_1"},
						{"id": "t2", "deployment": "d2", "api_key_env": "TARGET_KEY_2"}
					]
				},
				"partially-overridden": {
					"api_key_env": "PARTIAL_MAPPING_KEY",
					"targets": [
						{"id": "p1", "deployment": "d3", "api_key_env": "TARGET_KEY_3"},
						{"id": "p2", "deployment": "d4"}
					]
				},
				"single-model": {
					"deployment": "d5",
					"api_key_env": "SINGLE_MAPPING_KEY"
				}
			}
		},
		"audit": {"enable_payload_capture": false}
	}`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	got := cfg.AllAPIKeyEnvs()
	want := []string{
		"DEFAULT_KEY",
		"PARTIAL_MAPPING_KEY",
		"SINGLE_MAPPING_KEY",
		"TARGET_KEY_1",
		"TARGET_KEY_2",
		"TARGET_KEY_3",
	}
	if len(got) != len(want) {
		t.Fatalf("AllAPIKeyEnvs() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("AllAPIKeyEnvs()[%d] = %q, want %q (all=%v)", i, got[i], want[i], got)
		}
	}
}
