package guardrail

import (
	"slices"
	"testing"

	"ms-llm-proxy/internal/config"
)

func FuzzInspectRequestAndLuhn(f *testing.F) {
	allBuiltins := []string{
		"private_key",
		"proxy_pat",
		"aws_access_key",
		"github_token",
		"azure_connection_string",
		"azure_sas_token",
		"openai_api_key",
		"jwt",
		"slack_token",
		"google_api_key",
		"email",
		"credit_card",
		"jp_my_number",
	}
	cfg := &config.Config{
		Guardrails: config.GuardrailsConfig{
			Enabled:       true,
			Action:        config.GuardrailActionRedact,
			RedactInAudit: true,
			BuiltinRules:  allBuiltins,
		},
	}
	eng := NewEngine()

	f.Add("hello world")
	f.Add("email user@example.com card 4111-1111-1111-1111")
	f.Add("-----BEGIN PRIVATE KEY-----\nabc")
	f.Add("0000000000000000")
	f.Add("AKIA" + "IOSFODNN7EXAMPLE")

	f.Fuzz(func(t *testing.T, prompt string) {
		if len(prompt) > 64*1024 {
			return
		}
		body := map[string]any{
			"model": "gpt-5",
			"messages": []any{
				map[string]any{"role": "user", "content": prompt},
			},
		}
		res, _ := eng.InspectRequest(cfg, body)
		for _, r := range res.MatchedRules {
			if !slices.Contains(allBuiltins, r) {
				t.Fatalf("unexpected matched rule name %q (must never leak raw input)", r)
			}
		}
		if isValidLuhnCard(prompt) {
			digits := 0
			for _, ch := range prompt {
				if ch >= '0' && ch <= '9' {
					digits++
				}
			}
			if digits < 13 || digits > 19 {
				t.Fatalf("isValidLuhnCard(%q) accepted invalid digit length %d", prompt, digits)
			}
		}
	})
}
