package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
)

// Usage holds token counts extracted from an LLM response or SSE stream.
type Usage struct {
	PromptTokens     int64
	CachedTokens     int64
	CompletionTokens int64
}

type tokenDetails struct {
	CachedTokens int64 `json:"cached_tokens"`
}

type usagePayload struct {
	PromptTokens        int64         `json:"prompt_tokens"`
	CompletionTokens    int64         `json:"completion_tokens"`
	InputTokens         int64         `json:"input_tokens"`
	OutputTokens        int64         `json:"output_tokens"`
	PromptTokensDetails *tokenDetails `json:"prompt_tokens_details"`
	InputTokensDetails  *tokenDetails `json:"input_tokens_details"`
}

func (u usagePayload) toUsage() (Usage, bool) {
	prompt := u.PromptTokens
	if prompt == 0 {
		prompt = u.InputTokens
	}
	completion := u.CompletionTokens
	if completion == 0 {
		completion = u.OutputTokens
	}
	var cached int64
	if u.PromptTokensDetails != nil && u.PromptTokensDetails.CachedTokens > 0 {
		cached = u.PromptTokensDetails.CachedTokens
	} else if u.InputTokensDetails != nil && u.InputTokensDetails.CachedTokens > 0 {
		cached = u.InputTokensDetails.CachedTokens
	}
	if cached > prompt && prompt > 0 {
		cached = prompt
	}
	return Usage{
		PromptTokens:     prompt,
		CachedTokens:     cached,
		CompletionTokens: completion,
	}, prompt > 0 || completion > 0
}

type usageEnvelope struct {
	Type     string        `json:"type"`
	Usage    *usagePayload `json:"usage"`
	Response *struct {
		Usage *usagePayload `json:"usage"`
	} `json:"response"`
}

// ExtractUsage extracts prompt/input and completion/output token counts from either
// JSON responses or SSE streams for both /v1/chat/completions and /v1/responses.
func ExtractUsage(contentType string, body []byte) (promptTokens, completionTokens int64) {
	u := ExtractUsageDetails(contentType, body)
	return u.PromptTokens, u.CompletionTokens
}

// ExtractUsageDetails extracts prompt/input, cached input, and completion/output token counts
// from either JSON responses or SSE streams for /v1/chat/completions, /v1/responses, and /v1/embeddings.
func ExtractUsageDetails(contentType string, body []byte) Usage {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return Usage{}
	}

	isSSE := strings.Contains(strings.ToLower(contentType), "text/event-stream") ||
		bytes.HasPrefix(trimmed, []byte("data:")) ||
		bytes.HasPrefix(trimmed, []byte("event:"))

	if !isSSE {
		u, _ := extractUsageFromJSON(trimmed)
		return u
	}

	var result Usage
	scanner := bufio.NewScanner(bytes.NewReader(body))
	// Allow large SSE data lines (up to 4MB).
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		if u, ok := extractUsageFromJSON([]byte(payload)); ok {
			result = u
		}
	}
	return result
}

func extractUsageFromJSON(data []byte) (Usage, bool) {
	var env usageEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return Usage{}, false
	}
	if env.Usage != nil {
		if u, found := env.Usage.toUsage(); found {
			return u, true
		}
	}
	if env.Response != nil && env.Response.Usage != nil {
		if u, found := env.Response.Usage.toUsage(); found {
			return u, true
		}
	}
	return Usage{}, false
}
