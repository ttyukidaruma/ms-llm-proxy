package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
)

const maxSSELineBytes = 4 * 1024 * 1024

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

// StreamUsageParser incrementally parses SSE chunks to extract token usage without
// requiring the entire response body to remain buffered in memory. Oversized SSE lines
// (> maxSSELineBytes) are safely skipped so subsequent final usage events are still parsed.
type StreamUsageParser struct {
	mode             sseDetectMode
	lineBuf          []byte
	skippingLongLine bool
	usage            Usage
	found            bool
}

type sseDetectMode uint8

const (
	sseModeUnknown sseDetectMode = iota
	sseModeSSE
	sseModeNotSSE
)

// NewStreamUsageParser creates a streaming parser hinted by response Content-Type.
func NewStreamUsageParser(contentType string) *StreamUsageParser {
	p := &StreamUsageParser{}
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		p.mode = sseModeSSE
	}
	return p
}

// IsSSE reports whether the stream has been identified as Server-Sent Events.
func (p *StreamUsageParser) IsSSE() bool {
	return p != nil && p.mode == sseModeSSE
}

// Feed processes the next chunk of response bytes.
func (p *StreamUsageParser) Feed(chunk []byte) {
	if p == nil || len(chunk) == 0 || p.mode == sseModeNotSSE {
		return
	}

	if p.mode == sseModeUnknown {
		p.detectMode(chunk)
		return
	}

	p.consumeSSEBytes(chunk)
}

// Finish flushes any trailing line without a terminating newline.
func (p *StreamUsageParser) Finish() {
	if p == nil || p.mode != sseModeSSE {
		return
	}
	if !p.skippingLongLine && len(p.lineBuf) > 0 {
		p.processSSELine(p.lineBuf)
	}
	p.lineBuf = nil
	p.skippingLongLine = false
}

// Usage returns the last extracted token usage and whether any usage event was observed.
func (p *StreamUsageParser) Usage() (Usage, bool) {
	if p == nil {
		return Usage{}, false
	}
	return p.usage, p.found
}

func (p *StreamUsageParser) detectMode(chunk []byte) {
	// Skip leading whitespace before accumulating probe bytes so whitespace
	// never exhausts the bounded probe budget when Content-Type lacks an SSE hint.
	if len(p.lineBuf) == 0 {
		chunk = bytes.TrimLeft(chunk, " \t\r\n")
		if len(chunk) == 0 {
			return
		}
	}

	// Accumulate leading non-whitespace bytes (bounded) until we can distinguish
	// SSE ("data:" / "event:" / ":") from non-SSE JSON responses (starting with '{' or '[').
	const probeLimit = 64
	consumed := len(chunk)
	if len(p.lineBuf)+consumed > probeLimit {
		consumed = probeLimit - len(p.lineBuf)
		if consumed < 0 {
			consumed = 0
		}
	}
	if consumed > 0 {
		p.lineBuf = append(p.lineBuf, chunk[:consumed]...)
	}

	switch {
	case bytes.HasPrefix(p.lineBuf, []byte("data:")),
		bytes.HasPrefix(p.lineBuf, []byte("event:")),
		p.lineBuf[0] == ':':
		p.mode = sseModeSSE
		buffered := p.lineBuf
		p.lineBuf = nil
		p.consumeSSEBytes(buffered)
		if consumed < len(chunk) {
			p.consumeSSEBytes(chunk[consumed:])
		}
	case len(p.lineBuf) < 6 && (bytes.HasPrefix([]byte("data:"), p.lineBuf) || bytes.HasPrefix([]byte("event:"), p.lineBuf)):
		// Need more bytes before deciding.
		return
	default:
		p.mode = sseModeNotSSE
		p.lineBuf = nil
	}
}

func (p *StreamUsageParser) consumeSSEBytes(data []byte) {
	for len(data) > 0 {
		nl := bytes.IndexByte(data, '\n')
		if nl < 0 {
			if p.skippingLongLine {
				return
			}
			if len(p.lineBuf)+len(data) > maxSSELineBytes {
				p.lineBuf = nil
				p.skippingLongLine = true
				return
			}
			p.lineBuf = append(p.lineBuf, data...)
			return
		}

		seg := data[:nl]
		data = data[nl+1:]

		if p.skippingLongLine {
			p.skippingLongLine = false
			continue
		}
		if len(p.lineBuf)+len(seg) > maxSSELineBytes {
			p.lineBuf = nil
			continue
		}
		if len(p.lineBuf) == 0 {
			p.processSSELine(seg)
		} else {
			p.lineBuf = append(p.lineBuf, seg...)
			p.processSSELine(p.lineBuf)
			p.lineBuf = p.lineBuf[:0]
		}
	}
}

func (p *StreamUsageParser) processSSELine(rawLine []byte) {
	line := bytes.TrimSpace(rawLine)
	if !bytes.HasPrefix(line, []byte("data:")) {
		return
	}
	payload := bytes.TrimSpace(line[len("data:"):])
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return
	}
	if u, ok := extractUsageFromJSON(payload); ok {
		p.usage = u
		p.found = true
	}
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
		bytes.HasPrefix(trimmed, []byte("event:")) ||
		trimmed[0] == ':'

	if !isSSE {
		u, _ := extractUsageFromJSON(trimmed)
		return u
	}

	p := NewStreamUsageParser("text/event-stream")
	p.Feed(body)
	p.Finish()
	u, _ := p.Usage()
	return u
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
