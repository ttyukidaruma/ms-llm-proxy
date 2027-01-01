package proxy

import "testing"

func FuzzExtractUsageDetails(f *testing.F) {
	f.Add("application/json", []byte(`{"usage":{"prompt_tokens":10,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":3}}}`))
	f.Add("text/event-stream", []byte("data: {\"choices\":[]}\n\ndata: {\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":8}}\n\ndata: [DONE]\n"))
	f.Add("text/event-stream", []byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":50,\"output_tokens\":10}}}\n\n"))
	f.Add("", []byte(""))
	f.Add("text/plain", []byte("not json at all"))

	f.Fuzz(func(t *testing.T, ct string, body []byte) {
		if len(body) > 1<<20 {
			return
		}
		u := ExtractUsageDetails(ct, body)
		if u.PromptTokens > 0 && u.CachedTokens > u.PromptTokens {
			t.Fatalf("cached tokens (%d) exceeded prompt tokens (%d)", u.CachedTokens, u.PromptTokens)
		}
	})
}

func FuzzDecodeStrictJSONObject(f *testing.F) {
	f.Add([]byte(`{"model":"gpt-5","stream":true}`))
	f.Add([]byte(`{"a":1}{"b":2}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var dst map[string]any
		if err := decodeStrictJSONObject(data, &dst); err == nil && dst == nil {
			t.Fatalf("decodeStrictJSONObject(%q) returned nil map without error", string(data))
		}
	})
}

func FuzzIsJSONContentType(f *testing.F) {
	f.Add("application/json")
	f.Add("application/json; charset=utf-8")
	f.Add("APPLICATION/JSON")
	f.Add("text/plain")
	f.Add("multipart/form-data; boundary=abc")
	f.Add("")

	f.Fuzz(func(_ *testing.T, ct string) {
		_ = isJSONContentType(ct)
	})
}
