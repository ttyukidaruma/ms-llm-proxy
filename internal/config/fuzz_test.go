package config

import "testing"

func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"foundry":{"default_endpoint":"https://example.openai.azure.com","auth":{"mode":"api_key","api_key_env":"K"},"model_mappings":{"gpt-5":{"deployment":"d1"}}},"audit":{"enable_payload_capture":false}}`))
	f.Add([]byte(`{"unknown":1}`))
	f.Add([]byte(`{"foundry":{}}{"extra":1}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			return
		}
		if cfg == nil {
			t.Fatal("Parse returned nil config without error")
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Parse succeeded but subsequent Validate failed: %v", err)
		}
	})
}
