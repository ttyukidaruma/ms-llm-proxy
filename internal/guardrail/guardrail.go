package guardrail

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"ms-llm-proxy/internal/config"
)

// Result describes the outcome of pre-call guardrail inspection.
// MatchedRules contains ONLY rule identifiers; matched secret/PII values are never stored or returned.
type Result struct {
	Triggered    bool
	Blocked      bool
	Redacted     bool
	Action       string
	MatchedRules []string
}

type rule struct {
	name      string
	re        *regexp.Regexp
	validator func(match string) bool
}

var defaultBuiltinSecretRules = []string{
	"private_key",
	"proxy_pat",
	"aws_access_key",
	"github_token",
	"azure_connection_string",
	"openai_api_key",
}

var builtinCatalog = map[string]rule{
	"private_key": {
		name: "private_key",
		re:   regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
	},
	"proxy_pat": {
		name: "proxy_pat",
		re:   regexp.MustCompile(`\bfpk_k_[0-9a-fA-F]{8,}_[A-Za-z0-9_-]{20,}\b`),
	},
	"aws_access_key": {
		name: "aws_access_key",
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	"github_token": {
		name: "github_token",
		re:   regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,}_[A-Za-z0-9_]{59})\b`),
	},
	"azure_connection_string": {
		name: "azure_connection_string",
		re:   regexp.MustCompile(`(?i)\bAccountKey=[A-Za-z0-9+/=]{32,}`),
	},
	"openai_api_key": {
		name: "openai_api_key",
		re:   regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b`),
	},
	"email": {
		name: "email",
		re:   regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
	},
	"credit_card": {
		name:      "credit_card",
		re:        regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`),
		validator: isValidLuhnCard,
	},
}

// Engine evaluates configured RE2-safe secret/PII guardrails against LLM request payloads.
// Compiled rule sets are cached per Config snapshot pointer for zero per-request regex overhead
// while hot-reloading automatically on SIGHUP.
type Engine struct {
	mu      sync.RWMutex
	lastCfg *config.Config
	rules   []rule
	action  string
	enabled bool
}

// NewEngine creates a reusable guardrail Engine.
func NewEngine() *Engine {
	return &Engine{}
}

// InspectRequest inspects (and, when action=="redact", redacts in place) prompt/message/input fields
// of bodyMap according to cfg.Guardrails.
// Returns (result, mutatedBody) where mutatedBody is true if bodyMap was modified by redaction.
func (e *Engine) InspectRequest(cfg *config.Config, bodyMap map[string]any) (Result, bool) {
	if e == nil || cfg == nil || !cfg.Guardrails.Enabled || bodyMap == nil {
		return Result{}, false
	}

	rules, action := e.compiledFor(cfg)
	if len(rules) == 0 {
		return Result{}, false
	}

	matchedSet := make(map[string]struct{})
	doRedact := action == config.GuardrailActionRedact
	mutated := false

	// Inspect only prompt-bearing fields so structural protocol fields (model, role, type, etc.)
	// are never corrupted by redaction.
	inspectKeys := []string{"messages", "input", "prompt", "instructions"}
	for _, key := range inspectKeys {
		val, exists := bodyMap[key]
		if !exists {
			continue
		}
		newVal, changed := inspectValue(key, val, rules, doRedact, matchedSet)
		if changed && doRedact {
			bodyMap[key] = newVal
			mutated = true
		}
	}

	if len(matchedSet) == 0 {
		return Result{Action: action}, false
	}

	matched := make([]string, 0, len(matchedSet))
	for name := range matchedSet {
		matched = append(matched, name)
	}
	slices.Sort(matched)

	return Result{
		Triggered:    true,
		Blocked:      action == config.GuardrailActionBlock,
		Redacted:     doRedact && mutated,
		Action:       action,
		MatchedRules: matched,
	}, mutated
}

func (e *Engine) compiledFor(cfg *config.Config) ([]rule, string) {
	e.mu.RLock()
	if e.lastCfg == cfg {
		rules := e.rules
		action := e.action
		e.mu.RUnlock()
		return rules, action
	}
	e.mu.RUnlock()

	names := cfg.Guardrails.BuiltinRules
	if len(names) == 0 && len(cfg.Guardrails.CustomRules) == 0 {
		names = defaultBuiltinSecretRules
	}

	compiled := make([]rule, 0, len(names)+len(cfg.Guardrails.CustomRules))
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if _, dup := seen[name]; dup {
			continue
		}
		if r, ok := builtinCatalog[name]; ok {
			compiled = append(compiled, r)
			seen[name] = struct{}{}
		}
	}
	for _, cr := range cfg.Guardrails.CustomRules {
		re, err := regexp.Compile(cr.Pattern)
		if err != nil {
			continue
		}
		compiled = append(compiled, rule{
			name: "custom:" + cr.Name,
			re:   re,
		})
	}

	action := cfg.Guardrails.Action
	if action == "" {
		action = config.GuardrailActionBlock
	}

	e.mu.Lock()
	e.lastCfg = cfg
	e.rules = compiled
	e.action = action
	e.enabled = cfg.Guardrails.Enabled
	e.mu.Unlock()

	return compiled, action
}

var skipStructKeys = map[string]struct{}{
	"role":         {},
	"type":         {},
	"id":           {},
	"call_id":      {},
	"tool_call_id": {},
	"name":         {},
	"status":       {},
	"model":        {},
}

func inspectValue(parentKey string, v any, rules []rule, doRedact bool, matched map[string]struct{}) (any, bool) {
	switch tv := v.(type) {
	case string:
		if _, skip := skipStructKeys[strings.ToLower(parentKey)]; skip {
			return tv, false
		}
		return inspectString(tv, rules, doRedact, matched)

	case []any:
		changedAny := false
		for i, item := range tv {
			newItem, changed := inspectValue("", item, rules, doRedact, matched)
			if changed && doRedact {
				tv[i] = newItem
				changedAny = true
			}
		}
		return tv, changedAny

	case map[string]any:
		changedAny := false
		for k, item := range tv {
			if _, skip := skipStructKeys[strings.ToLower(k)]; skip {
				continue
			}
			newItem, changed := inspectValue(k, item, rules, doRedact, matched)
			if changed && doRedact {
				tv[k] = newItem
				changedAny = true
			}
		}
		return tv, changedAny

	default:
		return v, false
	}
}

func inspectString(s string, rules []rule, doRedact bool, matched map[string]struct{}) (string, bool) {
	if s == "" {
		return s, false
	}
	out := s
	changed := false
	for _, r := range rules {
		if r.validator == nil {
			if !r.re.MatchString(out) {
				continue
			}
			matched[r.name] = struct{}{}
			if doRedact {
				placeholder := fmt.Sprintf("[REDACTED:%s]", r.name)
				replaced := r.re.ReplaceAllString(out, placeholder)
				if replaced != out {
					out = replaced
					changed = true
				}
			}
			continue
		}

		// Validated matcher (e.g. Luhn-checked credit card numbers).
		locs := r.re.FindAllStringIndex(out, -1)
		if len(locs) == 0 {
			continue
		}
		var b strings.Builder
		lastIdx := 0
		ruleMatched := false
		placeholder := fmt.Sprintf("[REDACTED:%s]", r.name)
		for _, loc := range locs {
			cand := out[loc[0]:loc[1]]
			if !r.validator(cand) {
				continue
			}
			ruleMatched = true
			if doRedact {
				b.WriteString(out[lastIdx:loc[0]])
				b.WriteString(placeholder)
				lastIdx = loc[1]
			}
		}
		if ruleMatched {
			matched[r.name] = struct{}{}
			if doRedact {
				b.WriteString(out[lastIdx:])
				out = b.String()
				changed = true
			}
		}
	}
	return out, changed
}

func isValidLuhnCard(raw string) bool {
	digits := make([]int, 0, 19)
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		} else if r != ' ' && r != '-' {
			return false
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	// Reject trivial all-identical digit sequences like 0000000000000000.
	allSame := true
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
