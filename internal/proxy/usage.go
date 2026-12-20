package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
)

type usagePayload struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	InputTokens      int64 `json:"input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
}

func (u usagePayload) pair() (prompt, completion int64, ok bool) {
	prompt = u.PromptTokens
	if prompt == 0 {
		prompt = u.InputTokens
	}
	completion = u.CompletionTokens
	if completion == 0 {
		completion = u.OutputTokens
	}
	return prompt, completion, prompt > 0 || completion > 0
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
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return 0, 0
	}

	isSSE := strings.Contains(strings.ToLower(contentType), "text/event-stream") ||
		bytes.HasPrefix(trimmed, []byte("data:")) ||
		bytes.HasPrefix(trimmed, []byte("event:"))

	if !isSSE {
		p, c, _ := extractUsageFromJSON(trimmed)
		return p, c
	}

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
		if p, c, ok := extractUsageFromJSON([]byte(payload)); ok {
			promptTokens = p
			completionTokens = c
		}
	}
	return promptTokens, completionTokens
}

func extractUsageFromJSON(data []byte) (prompt, completion int64, ok bool) {
	var env usageEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return 0, 0, false
	}
	if env.Usage != nil {
		if p, c, found := env.Usage.pair(); found {
			return p, c, true
		}
	}
	if env.Response != nil && env.Response.Usage != nil {
		if p, c, found := env.Response.Usage.pair(); found {
			return p, c, true
		}
	}
	return 0, 0, false
}
