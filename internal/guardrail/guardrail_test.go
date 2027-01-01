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

func TestGuardrailExpandedBuiltinRulesAndCustomPAT(t *testing.T) {
	eng := NewEngine()
	cfg := makeGuardrailConfig(t, config.GuardrailActionRedact, []string{
		"proxy_pat",
		"azure_sas_token",
		"jwt",
		"slack_token",
		"google_api_key",
		"jp_my_number",
	}, nil)

	// Assemble synthetic test fixtures dynamically so static secret scanners do not treat them as real leaked tokens.
	jwtSample := "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	sasSample := "https://acct.blob.core.windows.net/c/b?sv=2022-11-02&ss=b&srt=o&sp=r&se=2027-01-01T00:00:00Z&" + "sig=" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%3D"
	customPAT := "fpk_" + "alice01_" + "abcdefghijklmnopqrstuvwxyz123456"
	slackTok := "xox" + "b-123456789012-1234567890123-" + "abcdefghijklmnopqrstuvwx"
	googleKey := "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
	validMyNum := "1234-5678-9018"
	invalidMyNum := "1234-5678-9019"
	allZeroMyNum := "0000-0000-0000"

	body := map[string]any{
		"model": "gpt-5",
		"messages": []any{
			map[string]any{
				"role": "user",
				"content": strings.Join([]string{
					"pat=" + customPAT,
					"sas=" + sasSample,
					"jwt=" + jwtSample,
					"slack=" + slackTok,
					"google=" + googleKey,
					"mynum_ok=" + validMyNum,
					"mynum_bad=" + invalidMyNum,
					"mynum_zero=" + allZeroMyNum,
				}, "\n"),
			},
		},
	}

	res, mutated := eng.InspectRequest(cfg, body)
	if !res.Triggered || !mutated {
		t.Fatalf("expected all expanded rules triggered and redacted, got %+v mutated=%v", res, mutated)
	}
	content := body["messages"].([]any)[0].(map[string]any)["content"].(string)
	for _, want := range []string{
		"[REDACTED:proxy_pat]",
		"[REDACTED:azure_sas_token]",
		"[REDACTED:jwt]",
		"[REDACTED:slack_token]",
		"[REDACTED:google_api_key]",
		"[REDACTED:jp_my_number]",
		"mynum_bad=" + invalidMyNum,
		"mynum_zero=" + allZeroMyNum,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("expected %q in redacted content:\n%s", want, content)
		}
	}
	for _, forbidden := range []string{customPAT, jwtSample, slackTok, googleKey, validMyNum} {
		if strings.Contains(content, forbidden) {
			t.Fatalf("secret %q leaked after redaction:\n%s", forbidden, content)
		}
	}
}

func TestGuardrailRedactRequestCopyDoesNotMutateOriginal(t *testing.T) {
	eng := NewEngine()
	cfg := makeGuardrailConfig(t, config.GuardrailActionAuditOnly, []string{"aws_access_key"}, nil)

	orig := map[string]any{
		"model": "gpt-5",
		"messages": []any{
			map[string]any{"role": "user", "content": "leak AKIAIOSFODNN7EXAMPLE here"},
		},
	}
	cp, changed := eng.RedactRequestCopy(cfg, orig)
	if !changed || cp == nil {
		t.Fatal("expected RedactRequestCopy to redact secret")
	}
	origText := orig["messages"].([]any)[0].(map[string]any)["content"].(string)
	cpText := cp["messages"].([]any)[0].(map[string]any)["content"].(string)
	if !strings.Contains(origText, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("original map was unexpectedly mutated: %q", origText)
	}
	if strings.Contains(cpText, "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(cpText, "[REDACTED:aws_access_key]") {
		t.Fatalf("expected redacted copy, got: %q", cpText)
	}
}

func TestGuardrailCustomPATBoundariesAndNonCompactJWT(t *testing.T) {
	eng := NewEngine()
	cfg := makeGuardrailConfig(t, config.GuardrailActionRedact, []string{"proxy_pat", "jwt"}, nil)

	// 1-char custom key ID, >64-char custom key ID, and trailing-hyphen Base64URL secret.
	shortIDPAT := "fpk_" + "a_" + strings.Repeat("b", 43)
	longIDPAT := "fpk_" + strings.Repeat("z", 72) + "_" + strings.Repeat("c", 42) + "-"
	// Whitespace-after-brace JWT header (`{ "alg":"HS256"}` -> eyAi...) + empty claims (`{}` -> e30).
	spacedJWT := "eyAiYWxnIjoiSFMyNTYifQ.e30.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5-"
	// Non-JSON dot-separated text starting with e... must NOT be falsely flagged as JWT.
	nonJWT := "example123456.e30notjson.SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"

	body := map[string]any{
		"model": "gpt-5",
		"messages": []any{
			map[string]any{
				"role": "user",
				"content": strings.Join([]string{
					"short=" + shortIDPAT,
					"long=" + longIDPAT,
					"jwt=" + spacedJWT,
					"benign=" + nonJWT,
				}, "\n"),
			},
		},
	}

	res, mutated := eng.InspectRequest(cfg, body)
	if !res.Triggered || !mutated {
		t.Fatalf("expected proxy_pat and jwt to trigger and redact, got %+v mutated=%v", res, mutated)
	}
	content := body["messages"].([]any)[0].(map[string]any)["content"].(string)
	for _, secret := range []string{shortIDPAT, longIDPAT, spacedJWT} {
		if strings.Contains(content, secret) {
			t.Fatalf("expected secret %q to be redacted, got:\n%s", secret, content)
		}
	}
	if !strings.Contains(content, "benign="+nonJWT) {
		t.Fatalf("expected non-JSON token to remain unredacted, got:\n%s", content)
	}
}
