package guardrail

import (
	"slices"
	"strings"
	"testing"

	"ms-llm-proxy/internal/config"
)

func makeGuardrailConfig(t *testing.T, action string, builtins []string, custom []config.CustomGuardrailRule) *config.Config {
	t.Helper()
	return &config.Config{
		Guardrails: config.GuardrailsConfig{
			Enabled:      true,
			Action:       action,
			BuiltinRules: builtins,
			CustomRules:  custom,
		},
	}
}

func TestGuardrailBlockSecrets(t *testing.T) {
	eng := NewEngine()
	cfg := makeGuardrailConfig(t, config.GuardrailActionBlock, nil, nil)

	cases := []struct {
		name     string
		text     string
		wantRule string
	}{
		{"private key", "here is my key:\n-----BEGIN RSA PRIVATE KEY-----\nabc", "private_key"},
		{"proxy PAT", "token is fpk_k_0123456789ab_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", "proxy_pat"},
		{"AWS access key", "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "aws_access_key"},
		{"GitHub PAT", "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD", "github_token"},
		{"Azure connection string", "DefaultEndpointsProtocol=https;AccountName=foo;AccountKey=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=", "azure_connection_string"},
		{"OpenAI key", "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD", "openai_api_key"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := map[string]any{
				"model": "gpt-5",
				"messages": []any{
					map[string]any{"role": "user", "content": tc.text},
				},
			}
			res, mutated := eng.InspectRequest(cfg, body)
			if !res.Triggered || !res.Blocked || mutated {
				t.Fatalf("expected triggered+blocked without mutation, got %+v mutated=%v", res, mutated)
			}
			if !slices.Contains(res.MatchedRules, tc.wantRule) {
				t.Fatalf("expected rule %q in %v", tc.wantRule, res.MatchedRules)
			}
			// Never leak the matched secret inside MatchedRules.
			for _, r := range res.MatchedRules {
				if strings.Contains(r, "AKIA") || strings.Contains(r, "fpk_") || strings.Contains(r, "BEGIN") {
					t.Fatalf("secret leaked into MatchedRules: %q", r)
				}
			}
		})
	}
}

func TestGuardrailRedactPreservesStructureAndValidatesLuhn(t *testing.T) {
	eng := NewEngine()
	cfg := makeGuardrailConfig(
		t,
		config.GuardrailActionRedact,
		[]string{"aws_access_key", "email", "credit_card"},
		[]config.CustomGuardrailRule{
			{Name: "corp_ticket", Pattern: `SECRET-\d{4}`},
		},
	)

	// Valid Luhn test card (4111-1111-1111-1111) vs invalid Luhn (4111-1111-1111-1112) vs all-zeros.
	body := map[string]any{
		"model": "gpt-5",
		"messages": []any{
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{
						"type": "text",
						"text": "Email alice@example.com card 4111-1111-1111-1111 invalid 4111-1111-1111-1112 zeros 0000000000000000 ticket SECRET-9876 key AKIAIOSFODNN7EXAMPLE",
					},
				},
			},
		},
	}

	res, mutated := eng.InspectRequest(cfg, body)
	if !res.Triggered || res.Blocked || !res.Redacted || !mutated {
		t.Fatalf("expected redacted result, got %+v mutated=%v", res, mutated)
	}
	wantRules := []string{"aws_access_key", "credit_card", "custom:corp_ticket", "email"}
	if !slices.Equal(res.MatchedRules, wantRules) {
		t.Fatalf("expected rules %v, got %v", wantRules, res.MatchedRules)
	}

	msg := body["messages"].([]any)[0].(map[string]any)
	if msg["role"] != "user" {
		t.Fatalf("structural field role must not be modified, got %v", msg["role"])
	}
	part := msg["content"].([]any)[0].(map[string]any)
	if part["type"] != "text" {
		t.Fatalf("structural field type must not be modified, got %v", part["type"])
	}
	gotText := part["text"].(string)
	for _, leaked := range []string{"alice@example.com", "4111-1111-1111-1111", "SECRET-9876", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(gotText, leaked) {
			t.Fatalf("sensitive value %q was not redacted: %q", leaked, gotText)
		}
	}
	// Non-Luhn and all-zero numbers must NOT be falsely redacted.
	if !strings.Contains(gotText, "4111-1111-1111-1112") || !strings.Contains(gotText, "0000000000000000") {
		t.Fatalf("non-Luhn numbers should not be falsely redacted: %q", gotText)
	}
	for _, marker := range []string{"[REDACTED:email]", "[REDACTED:credit_card]", "[REDACTED:custom:corp_ticket]", "[REDACTED:aws_access_key]"} {
		if !strings.Contains(gotText, marker) {
			t.Fatalf("expected redaction marker %q in %q", marker, gotText)
		}
	}
}

func TestGuardrailAuditOnlyAndHotReload(t *testing.T) {
	eng := NewEngine()
	cfg1 := makeGuardrailConfig(t, config.GuardrailActionAuditOnly, []string{"aws_access_key"}, nil)

	body := map[string]any{
		"model": "gpt-5",
		"input": "key AKIAIOSFODNN7EXAMPLE",
	}
	res1, mutated := eng.InspectRequest(cfg1, body)
	if !res1.Triggered || res1.Blocked || res1.Redacted || mutated {
		t.Fatalf("expected audit_only match without block/redaction, got %+v mutated=%v", res1, mutated)
	}
	if body["input"] != "key AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("audit_only must not mutate request body")
	}

	// Simulate SIGHUP reload with new *config.Config switching to block.
	cfg2 := makeGuardrailConfig(t, config.GuardrailActionBlock, []string{"aws_access_key"}, nil)
	res2, _ := eng.InspectRequest(cfg2, body)
	if !res2.Blocked {
		t.Fatalf("expected hot-reloaded config to switch action to block, got %+v", res2)
	}
}
