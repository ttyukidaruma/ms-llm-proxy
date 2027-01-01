package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	APIStyleOpenAIV1          = "openai_v1"
	APIStyleAzureOpenAILegacy = "azure_openai_legacy"

	FoundryAuthModeAPIKey          = "api_key"
	FoundryAuthModeManagedIdentity = "managed_identity"

	FailureModeGracefulFailClosed = "graceful_fail_closed"
	FailureModeStrictFailClosed   = "strict_fail_closed"
	FailureModeFailOpen           = "fail_open"

	RoutingStrategyPriority   = "priority"
	RoutingStrategyRoundRobin = "round_robin"
	RoutingStrategyWeighted   = "weighted"
	RoutingStrategyLeastBusy  = "least_busy"

	GuardrailActionBlock     = "block"
	GuardrailActionRedact    = "redact"
	GuardrailActionAuditOnly = "audit_only"
)

// Config represents the top-level proxy configuration.
type Config struct {
	Server     ServerConfig     `json:"server"`
	Foundry    FoundryConfig    `json:"foundry"`
	Router     RouterConfig     `json:"router,omitempty"`
	Guardrails GuardrailsConfig `json:"guardrails,omitempty"`
	Metrics    MetricsConfig    `json:"metrics,omitempty"`
	Audit      AuditConfig      `json:"audit"`
	Budget     BudgetConfig     `json:"budget,omitempty"`
	OIDC       OIDCConfig       `json:"oidc"`
	Users      []UserConfig     `json:"users"`
}

// RouterConfig configures multi-deployment load balancing, retries, and cooldown circuit-breaking.
type RouterConfig struct {
	Strategy          string `json:"strategy,omitempty"`
	NumRetries        int    `json:"num_retries,omitempty"`
	RetryBackoffMS    int    `json:"retry_backoff_ms,omitempty"`
	MaxRetryBackoffMS int    `json:"max_retry_backoff_ms,omitempty"`
	AllowedFails      int    `json:"allowed_fails,omitempty"`
	CooldownSec       int    `json:"cooldown_sec,omitempty"`
}

// CustomGuardrailRule defines an administrator-supplied RE2 regex rule for pre-call inspection.
type CustomGuardrailRule struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
}

// GuardrailsConfig configures pre-call secret and PII leak prevention (DLP).
type GuardrailsConfig struct {
	Enabled       bool                  `json:"enabled"`
	Action        string                `json:"action,omitempty"`
	RedactInAudit bool                  `json:"redact_in_audit,omitempty"`
	BuiltinRules  []string              `json:"builtin_rules,omitempty"`
	CustomRules   []CustomGuardrailRule `json:"custom_rules,omitempty"`
}

// MetricsConfig configures optional Prometheus /metrics exposition with access control.
type MetricsConfig struct {
	Enabled      bool   `json:"enabled"`
	ListenAddr   string `json:"listen_addr,omitempty"`
	AuthTokenEnv string `json:"auth_token_env,omitempty"`
}

// BudgetConfig controls per-user cost tracking, reset timezone, and default spending limits.
type BudgetConfig struct {
	StorePath              string  `json:"store_path,omitempty"`
	Timezone               string  `json:"timezone,omitempty"`
	DefaultMonthlyLimitUSD float64 `json:"default_monthly_limit_usd,omitempty"`
	DefaultDailyLimitUSD   float64 `json:"default_daily_limit_usd,omitempty"`
}

// ServerConfig controls listener, TLS, payload limits, and timeouts.
type ServerConfig struct {
	ListenAddr                       string    `json:"listen_addr"`
	TLS                              TLSConfig `json:"tls"`
	MaxRequestBytes                  int64     `json:"max_request_bytes"`
	MaxResponseCaptureBytes          int64     `json:"max_response_capture_bytes"`
	ReadHeaderTimeoutSec             int       `json:"read_header_timeout_sec"`
	IdleTimeoutSec                   int       `json:"idle_timeout_sec"`
	UpstreamResponseHeaderTimeoutSec int       `json:"upstream_response_header_timeout_sec"`
	StreamIdleTimeoutSec             int       `json:"stream_idle_timeout_sec"`
	AuthFailureRPM                   int       `json:"auth_failure_rpm,omitempty"`
	MaxTokensCap                     int       `json:"max_tokens_cap,omitempty"`
	TrustedProxies                   []string  `json:"trusted_proxies,omitempty"`
}

// TLSConfig configures server-side TLS and optional mTLS.
type TLSConfig struct {
	Enabled      bool   `json:"enabled"`
	CertFile     string `json:"cert_file"`
	KeyFile      string `json:"key_file"`
	MinVersion   string `json:"min_version"`
	ClientCAFile string `json:"client_ca_file"`
}

// FoundryConfig defines upstream Microsoft Foundry endpoints, auth, and model routing.
type FoundryConfig struct {
	DefaultEndpoint   string                  `json:"default_endpoint"`
	DefaultAPIStyle   string                  `json:"default_api_style"`
	DefaultAPIVersion string                  `json:"default_api_version"`
	Auth              FoundryAuthConfig       `json:"auth"`
	RootCAFile        string                  `json:"root_ca_file"`
	ProxyURL          string                  `json:"proxy_url"`
	ModelMappings     map[string]ModelMapping `json:"model_mappings"`
}

// FoundryAuthConfig selects static API key or Azure Managed Identity authentication.
type FoundryAuthConfig struct {
	Mode                    string `json:"mode"`
	APIKeyEnv               string `json:"api_key_env"`
	ManagedIdentityClientID string `json:"managed_identity_client_id"`
	ManagedIdentityResource string `json:"managed_identity_resource"`
	IMDSEndpoint            string `json:"imds_endpoint,omitempty"`
}

// ModelTarget defines one concrete Foundry deployment endpoint for multi-region load balancing.
type ModelTarget struct {
	ID                      string `json:"id,omitempty"`
	Deployment              string `json:"deployment"`
	Endpoint                string `json:"endpoint,omitempty"`
	APIStyle                string `json:"api_style,omitempty"`
	APIVersion              string `json:"api_version,omitempty"`
	APIKeyEnv               string `json:"api_key_env,omitempty"`
	ManagedIdentityResource string `json:"managed_identity_resource,omitempty"`
	Weight                  int    `json:"weight,omitempty"`
	Priority                int    `json:"priority,omitempty"`
}

// ModelMapping maps a client model name to one or more Foundry deployments and routing/governance options.
type ModelMapping struct {
	Deployment              string         `json:"deployment,omitempty"`
	Endpoint                string         `json:"endpoint,omitempty"`
	APIStyle                string         `json:"api_style,omitempty"`
	APIVersion              string         `json:"api_version,omitempty"`
	APIKeyEnv               string         `json:"api_key_env,omitempty"`
	ManagedIdentityResource string         `json:"managed_identity_resource,omitempty"`
	Targets                 []ModelTarget  `json:"targets,omitempty"`
	FallbackModels          []string       `json:"fallback_models,omitempty"`
	Aliases                 []string       `json:"aliases,omitempty"`
	DropParams              []string       `json:"drop_params,omitempty"`
	DefaultParams           map[string]any `json:"default_params,omitempty"`
	MaxTokensCap            int            `json:"max_tokens_cap,omitempty"`
	InputCostPer1MTokens    float64        `json:"input_cost_per_1m_tokens,omitempty"`
	CachedInputCostPer1M    *float64       `json:"cached_input_cost_per_1m_tokens,omitempty"`
	OutputCostPer1MTokens   float64        `json:"output_cost_per_1m_tokens,omitempty"`
}

// ResolvedModelRoute is the fully-resolved target for a requested model.
type ResolvedModelRoute struct {
	TargetID                string
	RequestedModel          string
	CanonicalModel          string
	Deployment              string
	Endpoint                string
	APIStyle                string
	APIVersion              string
	ExplicitAPIVersion      string
	APIKeyEnv               string
	ManagedIdentityResource string
	Weight                  int
	Priority                int
	DropParams              []string
	DefaultParams           map[string]any
	MaxTokensCap            int
	InputCostPer1MTokens    float64
	CachedInputCostPer1M    *float64
	OutputCostPer1MTokens   float64
}

// AuditConfig configures 2-tier audit logging and failure policies.
type AuditConfig struct {
	EnablePayloadCapture bool   `json:"enable_payload_capture"`
	PayloadSpoolDir      string `json:"payload_spool_dir"`
	AsyncQueueSize       int    `json:"async_queue_size"`
	WorkerCount          int    `json:"worker_count"`
	FailureMode          string `json:"failure_mode"`
	QueueWaitTimeoutSec  int    `json:"queue_wait_timeout_sec"`
	MinFreeBytes         uint64 `json:"min_free_bytes"`
	MaxConsecutiveErrors int    `json:"max_consecutive_errors"`
	EnableHashChain      bool   `json:"enable_hash_chain,omitempty"`
	ChainHMACKeyEnv      string `json:"chain_hmac_key_env,omitempty"`
	RetentionDays        int    `json:"retention_days,omitempty"`
}

// MaxAuditRetentionDays caps audit.retention_days so calendar arithmetic cannot overflow
// and produce a future cutoff timestamp.
const MaxAuditRetentionDays = 36500

// OIDCConfig configures Entra ID OIDC login and self-service PAT management.
type OIDCConfig struct {
	Enabled                      bool     `json:"enabled"`
	IssuerURL                    string   `json:"issuer_url"`
	ClientID                     string   `json:"client_id"`
	ClientSecretEnv              string   `json:"client_secret_env"`
	RedirectURL                  string   `json:"redirect_url"`
	SessionKeyEnv                string   `json:"session_key_env"`
	SessionIdleTimeoutMin        int      `json:"session_idle_timeout_min,omitempty"`
	SessionMaxLifetimeMin        int      `json:"session_max_lifetime_min,omitempty"`
	PATStorePath                 string   `json:"pat_store_path"`
	PATMaxTTLDays                int      `json:"pat_max_ttl_days"`
	MaxPATsPerUser               *int     `json:"max_pats_per_user,omitempty"`
	DefaultRPMLimit              int      `json:"default_rpm_limit"`
	DefaultTPMLimit              int      `json:"default_tpm_limit,omitempty"`
	DefaultMaxConcurrentRequests int      `json:"default_max_concurrent_requests"`
	DefaultAllowedModels         []string `json:"default_allowed_models"`
	DefaultMonthlyBudgetUSD      *float64 `json:"default_monthly_budget_usd,omitempty"`
	DefaultDailyBudgetUSD        *float64 `json:"default_daily_budget_usd,omitempty"`
	AllowedTenantIDs             []string `json:"allowed_tenant_ids,omitempty"`
	RequiredAMR                  []string `json:"required_amr,omitempty"`
	RequiredACR                  []string `json:"required_acr,omitempty"`
}

// UserConfig defines a statically configured user and their keys/quotas.
type UserConfig struct {
	UserID                string      `json:"user_id"`
	RPMLimit              int         `json:"rpm_limit"`
	TPMLimit              int         `json:"tpm_limit,omitempty"`
	MaxConcurrentRequests int         `json:"max_concurrent_requests"`
	AllowedModels         []string    `json:"allowed_models"`
	MonthlyBudgetUSD      *float64    `json:"monthly_budget_usd,omitempty"`
	DailyBudgetUSD        *float64    `json:"daily_budget_usd,omitempty"`
	Keys                  []KeyConfig `json:"keys"`
}

// KeyConfig defines an individual API key entry for a user.
type KeyConfig struct {
	KeyID        string `json:"key_id"`
	APIKeySHA256 string `json:"api_key_sha256"`
	ExpiresAt    string `json:"expires_at"`
	Revoked      bool   `json:"revoked"`

	ParsedExpiresAt time.Time `json:"-"`
}

// Load reads, parses, applies defaults, and validates a JSON configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes raw JSON bytes, applies defaults, and validates the Config.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("parse config JSON: unexpected trailing data after top-level object")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApplyDefaults populates sensible defaults for omitted optional settings.
func (c *Config) ApplyDefaults() {
	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = "127.0.0.1:8443"
	}
	if c.Server.TLS.MinVersion == "" {
		c.Server.TLS.MinVersion = "1.3"
	}
	if c.Server.MaxRequestBytes <= 0 {
		c.Server.MaxRequestBytes = 32 * 1024 * 1024 // 32MB
	}
	if c.Server.MaxResponseCaptureBytes <= 0 {
		c.Server.MaxResponseCaptureBytes = 64 * 1024 * 1024 // 64MB
	}
	if c.Server.ReadHeaderTimeoutSec <= 0 {
		c.Server.ReadHeaderTimeoutSec = 10
	}
	if c.Server.IdleTimeoutSec <= 0 {
		c.Server.IdleTimeoutSec = 120
	}
	if c.Server.UpstreamResponseHeaderTimeoutSec <= 0 {
		c.Server.UpstreamResponseHeaderTimeoutSec = 300
	}
	if c.Server.StreamIdleTimeoutSec <= 0 {
		c.Server.StreamIdleTimeoutSec = 300
	}
	if c.Server.AuthFailureRPM <= 0 {
		c.Server.AuthFailureRPM = 60
	}

	if c.Foundry.DefaultAPIStyle == "" {
		c.Foundry.DefaultAPIStyle = APIStyleOpenAIV1
	}
	if c.Foundry.Auth.Mode == "" {
		c.Foundry.Auth.Mode = FoundryAuthModeAPIKey
	}
	if c.Foundry.Auth.ManagedIdentityResource == "" {
		c.Foundry.Auth.ManagedIdentityResource = "https://cognitiveservices.azure.com/"
	}

	if strings.TrimSpace(c.Router.Strategy) == "" {
		c.Router.Strategy = RoutingStrategyPriority
	}
	if c.Router.RetryBackoffMS <= 0 {
		c.Router.RetryBackoffMS = 250
	}
	if c.Router.MaxRetryBackoffMS <= 0 {
		c.Router.MaxRetryBackoffMS = 5000
	}
	if c.Router.AllowedFails <= 0 {
		c.Router.AllowedFails = 2
	}
	if c.Router.CooldownSec <= 0 {
		c.Router.CooldownSec = 60
	}

	if strings.TrimSpace(c.Guardrails.Action) == "" {
		c.Guardrails.Action = GuardrailActionBlock
	}

	if c.Audit.AsyncQueueSize <= 0 {
		c.Audit.AsyncQueueSize = 256
	}
	if c.Audit.WorkerCount <= 0 {
		c.Audit.WorkerCount = 4
	}
	if c.Audit.FailureMode == "" {
		c.Audit.FailureMode = FailureModeGracefulFailClosed
	}
	if c.Audit.QueueWaitTimeoutSec <= 0 {
		c.Audit.QueueWaitTimeoutSec = 5
	}
	if c.Audit.MaxConsecutiveErrors <= 0 {
		c.Audit.MaxConsecutiveErrors = 3
	}

	if strings.TrimSpace(c.Budget.Timezone) == "" {
		c.Budget.Timezone = "UTC"
	}

	if c.OIDC.SessionIdleTimeoutMin <= 0 {
		c.OIDC.SessionIdleTimeoutMin = 60 // NIST SP 800-63B-4 AAL2 upper bound (ASVS v5.0 V7.1.1/V7.3.1)
	}
	if c.OIDC.SessionMaxLifetimeMin <= 0 {
		c.OIDC.SessionMaxLifetimeMin = 1440 // 24h: NIST SP 800-63B-4 AAL2 upper bound (ASVS v5.0 V7.1.1/V7.3.2)
	}
	if c.OIDC.PATMaxTTLDays <= 0 {
		c.OIDC.PATMaxTTLDays = 365
	}
	if c.OIDC.DefaultRPMLimit <= 0 {
		c.OIDC.DefaultRPMLimit = 180
	}
	if c.OIDC.DefaultMaxConcurrentRequests <= 0 {
		c.OIDC.DefaultMaxConcurrentRequests = 16
	}
}

// Validate enforces structural, security, and consistency invariants.
func (c *Config) Validate() error {
	var errs []error

	if strings.TrimSpace(c.Server.ListenAddr) == "" {
		errs = append(errs, errors.New("server.listen_addr must not be empty"))
	}
	if c.Server.MaxTokensCap < 0 {
		errs = append(errs, errors.New("server.max_tokens_cap must be >= 0"))
	}
	for i, raw := range c.Server.TrustedProxies {
		if err := validateIPOrCIDR(raw); err != nil {
			errs = append(errs, fmt.Errorf("server.trusted_proxies[%d]: %w", i, err))
		}
	}
	if c.Server.TLS.MinVersion != "1.2" && c.Server.TLS.MinVersion != "1.3" {
		errs = append(errs, fmt.Errorf("server.tls.min_version must be '1.2' or '1.3', got %q", c.Server.TLS.MinVersion))
	}
	if c.Server.TLS.Enabled {
		if c.Server.TLS.CertFile == "" {
			errs = append(errs, errors.New("server.tls.cert_file is required when tls.enabled is true"))
		}
		if c.Server.TLS.KeyFile == "" {
			errs = append(errs, errors.New("server.tls.key_file is required when tls.enabled is true"))
		}
	}

	if c.Foundry.DefaultEndpoint != "" {
		if err := validateSecureEndpointURL(c.Foundry.DefaultEndpoint); err != nil {
			errs = append(errs, fmt.Errorf("foundry.default_endpoint: %w", err))
		}
	}
	if !isValidAPIStyle(c.Foundry.DefaultAPIStyle) {
		errs = append(errs, fmt.Errorf("foundry.default_api_style invalid: %q", c.Foundry.DefaultAPIStyle))
	}
	switch c.Foundry.Auth.Mode {
	case FoundryAuthModeAPIKey:
		if strings.TrimSpace(c.Foundry.Auth.APIKeyEnv) == "" {
			errs = append(errs, errors.New("foundry.auth.api_key_env is required when auth.mode is 'api_key'"))
		}
	case FoundryAuthModeManagedIdentity:
		if strings.TrimSpace(c.Foundry.Auth.ManagedIdentityResource) == "" {
			errs = append(errs, errors.New("foundry.auth.managed_identity_resource is required for managed_identity"))
		}
	default:
		errs = append(errs, fmt.Errorf("foundry.auth.mode invalid: %q", c.Foundry.Auth.Mode))
	}
	if c.Foundry.ProxyURL != "" {
		if err := validateHTTPURL(c.Foundry.ProxyURL); err != nil {
			errs = append(errs, fmt.Errorf("foundry.proxy_url: %w", err))
		}
	}
	if len(c.Foundry.ModelMappings) == 0 {
		errs = append(errs, errors.New("foundry.model_mappings must contain at least one model"))
	}
	seenAliases := make(map[string]string)
	for model, mapping := range c.Foundry.ModelMappings {
		if strings.TrimSpace(model) == "" {
			errs = append(errs, errors.New("foundry.model_mappings contains an empty model key"))
			continue
		}
		hasSingle := strings.TrimSpace(mapping.Deployment) != ""
		hasTargets := len(mapping.Targets) > 0
		if !hasSingle && !hasTargets {
			errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].deployment or targets is required", model))
		} else if hasSingle && hasTargets {
			errs = append(errs, fmt.Errorf("foundry.model_mappings[%q]: specify either deployment or targets, not both", model))
		}

		if hasSingle {
			errs = append(errs, c.validateTargetFields(
				fmt.Sprintf("foundry.model_mappings[%q]", model),
				mapping.Deployment,
				mapping.Endpoint,
				mapping.APIStyle,
				mapping.APIVersion,
			)...)
		}
		if hasTargets {
			seenTargetIDs := make(map[string]struct{}, len(mapping.Targets))
			for idx, tgt := range mapping.Targets {
				prefix := fmt.Sprintf("foundry.model_mappings[%q].targets[%d]", model, idx)
				if strings.TrimSpace(tgt.Deployment) == "" {
					errs = append(errs, fmt.Errorf("%s.deployment is required", prefix))
				}
				if tgt.Weight < 0 {
					errs = append(errs, fmt.Errorf("%s.weight must be >= 0", prefix))
				}
				if tgt.Priority < 0 {
					errs = append(errs, fmt.Errorf("%s.priority must be >= 0", prefix))
				}
				if id := strings.TrimSpace(tgt.ID); id != "" {
					if _, dup := seenTargetIDs[id]; dup {
						errs = append(errs, fmt.Errorf("%s.id duplicate %q", prefix, id))
					}
					seenTargetIDs[id] = struct{}{}
				}
				ep := tgt.Endpoint
				if ep == "" {
					ep = mapping.Endpoint
				}
				style := tgt.APIStyle
				if style == "" {
					style = mapping.APIStyle
				}
				ver := tgt.APIVersion
				if ver == "" {
					ver = mapping.APIVersion
				}
				errs = append(errs, c.validateTargetFields(prefix, tgt.Deployment, ep, style, ver)...)
			}
		}

		for _, fb := range mapping.FallbackModels {
			fb = strings.TrimSpace(fb)
			if fb == "" {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].fallback_models contains empty model name", model))
				continue
			}
			if fb == model {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].fallback_models cannot reference itself", model))
				continue
			}
			if _, exists := c.Foundry.ModelMappings[fb]; !exists {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].fallback_models references unknown model %q", model, fb))
			}
		}

		for _, alias := range mapping.Aliases {
			alias = strings.TrimSpace(alias)
			if alias == "" {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].aliases contains empty alias", model))
				continue
			}
			if _, collidesPrimary := c.Foundry.ModelMappings[alias]; collidesPrimary {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].aliases[%q] collides with a primary model name", model, alias))
				continue
			}
			if prev, dup := seenAliases[alias]; dup {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].aliases[%q] duplicates alias on %q", model, alias, prev))
				continue
			}
			seenAliases[alias] = model
		}

		for _, dp := range mapping.DropParams {
			dp = strings.TrimSpace(dp)
			if dp == "" {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].drop_params contains empty parameter", model))
				continue
			}
			if isProtectedRequestParam(dp) {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].drop_params cannot drop protected parameter %q", model, dp))
			}
		}
		for k := range mapping.DefaultParams {
			if strings.TrimSpace(k) == "" || isProtectedRequestParam(k) {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].default_params cannot set protected parameter %q", model, k))
			}
		}
		if mapping.MaxTokensCap < 0 {
			errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].max_tokens_cap must be >= 0", model))
		}
		if err := validateNonNegativeAmount(mapping.InputCostPer1MTokens); err != nil {
			errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].input_cost_per_1m_tokens %w", model, err))
		}
		if mapping.CachedInputCostPer1M != nil {
			if err := validateNonNegativeAmount(*mapping.CachedInputCostPer1M); err != nil {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].cached_input_cost_per_1m_tokens %w", model, err))
			}
		}
		if err := validateNonNegativeAmount(mapping.OutputCostPer1MTokens); err != nil {
			errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].output_cost_per_1m_tokens %w", model, err))
		}
	}

	switch c.Router.Strategy {
	case RoutingStrategyPriority, RoutingStrategyRoundRobin, RoutingStrategyWeighted, RoutingStrategyLeastBusy:
	default:
		errs = append(errs, fmt.Errorf("router.strategy invalid: %q", c.Router.Strategy))
	}
	if c.Router.NumRetries < 0 || c.Router.NumRetries > 10 {
		errs = append(errs, fmt.Errorf("router.num_retries must be between 0 and 10, got %d", c.Router.NumRetries))
	}
	if c.Router.RetryBackoffMS < 0 {
		errs = append(errs, errors.New("router.retry_backoff_ms must be >= 0"))
	}
	if c.Router.MaxRetryBackoffMS < c.Router.RetryBackoffMS {
		errs = append(errs, errors.New("router.max_retry_backoff_ms must be >= router.retry_backoff_ms"))
	}
	if c.Router.AllowedFails < 1 {
		errs = append(errs, errors.New("router.allowed_fails must be >= 1"))
	}
	if c.Router.CooldownSec < 1 {
		errs = append(errs, errors.New("router.cooldown_sec must be >= 1"))
	}

	switch c.Guardrails.Action {
	case GuardrailActionBlock, GuardrailActionRedact, GuardrailActionAuditOnly:
	default:
		errs = append(errs, fmt.Errorf("guardrails.action invalid: %q", c.Guardrails.Action))
	}
	for _, rName := range c.Guardrails.BuiltinRules {
		if !isValidBuiltinGuardrail(rName) {
			errs = append(errs, fmt.Errorf("guardrails.builtin_rules contains unknown rule %q", rName))
		}
	}
	if len(c.Guardrails.CustomRules) > 32 {
		errs = append(errs, fmt.Errorf("guardrails.custom_rules exceeds maximum of 32 rules"))
	}
	seenCustom := make(map[string]struct{}, len(c.Guardrails.CustomRules))
	for i, cr := range c.Guardrails.CustomRules {
		if !isValidGuardrailRuleName(cr.Name) {
			errs = append(errs, fmt.Errorf("guardrails.custom_rules[%d].name invalid: %q", i, cr.Name))
		} else {
			if _, dup := seenCustom[cr.Name]; dup {
				errs = append(errs, fmt.Errorf("guardrails.custom_rules duplicate name %q", cr.Name))
			}
			seenCustom[cr.Name] = struct{}{}
		}
		if strings.TrimSpace(cr.Pattern) == "" || len(cr.Pattern) > 512 {
			errs = append(errs, fmt.Errorf("guardrails.custom_rules[%q].pattern must be 1..512 bytes", cr.Name))
		} else if _, err := regexp.Compile(cr.Pattern); err != nil {
			errs = append(errs, fmt.Errorf("guardrails.custom_rules[%q].pattern invalid regex: %w", cr.Name, err))
		}
	}

	if c.Metrics.Enabled {
		// ASVS v5.0 V8 / V14: Prevent unauthenticated /metrics exposure on the main listener or non-loopback addresses.
		if strings.TrimSpace(c.Metrics.ListenAddr) == "" {
			if strings.TrimSpace(c.Metrics.AuthTokenEnv) == "" {
				errs = append(errs, errors.New("metrics.auth_token_env is required when metrics.enabled is true without a dedicated loopback listen_addr"))
			}
		} else {
			host, _, err := net.SplitHostPort(c.Metrics.ListenAddr)
			if err != nil {
				errs = append(errs, fmt.Errorf("metrics.listen_addr invalid %q: %w", c.Metrics.ListenAddr, err))
			} else if !isLoopbackHost(host) && strings.TrimSpace(c.Metrics.AuthTokenEnv) == "" {
				errs = append(errs, fmt.Errorf("metrics.auth_token_env is required when metrics.listen_addr %q is non-loopback", c.Metrics.ListenAddr))
			}
		}
	}

	switch c.Audit.FailureMode {
	case FailureModeGracefulFailClosed, FailureModeStrictFailClosed, FailureModeFailOpen:
	default:
		errs = append(errs, fmt.Errorf("audit.failure_mode invalid: %q", c.Audit.FailureMode))
	}
	if c.Audit.EnablePayloadCapture && strings.TrimSpace(c.Audit.PayloadSpoolDir) == "" {
		errs = append(errs, errors.New("audit.payload_spool_dir is required when audit.enable_payload_capture is true"))
	}
	if c.Audit.RetentionDays < 0 || c.Audit.RetentionDays > MaxAuditRetentionDays {
		errs = append(errs, fmt.Errorf("audit.retention_days must be between 0 and %d", MaxAuditRetentionDays))
	}

	if _, err := time.LoadLocation(c.Budget.Timezone); err != nil {
		errs = append(errs, fmt.Errorf("budget.timezone invalid %q: %w", c.Budget.Timezone, err))
	}
	if err := validateNonNegativeAmount(c.Budget.DefaultMonthlyLimitUSD); err != nil {
		errs = append(errs, fmt.Errorf("budget.default_monthly_limit_usd %w", err))
	}
	if err := validateNonNegativeAmount(c.Budget.DefaultDailyLimitUSD); err != nil {
		errs = append(errs, fmt.Errorf("budget.default_daily_limit_usd %w", err))
	}

	if c.OIDC.SessionIdleTimeoutMin > c.OIDC.SessionMaxLifetimeMin {
		errs = append(errs, fmt.Errorf("oidc.session_idle_timeout_min (%d) must be <= oidc.session_max_lifetime_min (%d)", c.OIDC.SessionIdleTimeoutMin, c.OIDC.SessionMaxLifetimeMin))
	}
	if c.OIDC.MaxPATsPerUser != nil && *c.OIDC.MaxPATsPerUser < 0 {
		errs = append(errs, errors.New("oidc.max_pats_per_user must be >= 0"))
	}

	if c.OIDC.DefaultTPMLimit < 0 {
		errs = append(errs, errors.New("oidc.default_tpm_limit must be >= 0"))
	}
	if c.OIDC.DefaultMonthlyBudgetUSD != nil {
		if err := validateNonNegativeAmount(*c.OIDC.DefaultMonthlyBudgetUSD); err != nil {
			errs = append(errs, fmt.Errorf("oidc.default_monthly_budget_usd %w", err))
		}
	}
	if c.OIDC.DefaultDailyBudgetUSD != nil {
		if err := validateNonNegativeAmount(*c.OIDC.DefaultDailyBudgetUSD); err != nil {
			errs = append(errs, fmt.Errorf("oidc.default_daily_budget_usd %w", err))
		}
	}
	for i, tid := range c.OIDC.AllowedTenantIDs {
		if strings.TrimSpace(tid) == "" {
			errs = append(errs, fmt.Errorf("oidc.allowed_tenant_ids[%d] must not be empty", i))
		}
	}
	for i, amr := range c.OIDC.RequiredAMR {
		if strings.TrimSpace(amr) == "" {
			errs = append(errs, fmt.Errorf("oidc.required_amr[%d] must not be empty", i))
		}
	}
	for i, acr := range c.OIDC.RequiredACR {
		if strings.TrimSpace(acr) == "" {
			errs = append(errs, fmt.Errorf("oidc.required_acr[%d] must not be empty", i))
		}
	}

	if c.OIDC.Enabled {
		if err := validateSecureEndpointURL(c.OIDC.IssuerURL); err != nil {
			errs = append(errs, fmt.Errorf("oidc.issuer_url: %w", err))
		}
		if strings.TrimSpace(c.OIDC.ClientID) == "" {
			errs = append(errs, errors.New("oidc.client_id is required when oidc.enabled is true"))
		}
		if strings.TrimSpace(c.OIDC.ClientSecretEnv) == "" {
			errs = append(errs, errors.New("oidc.client_secret_env is required when oidc.enabled is true"))
		}
		if err := validateSecureEndpointURL(c.OIDC.RedirectURL); err != nil {
			errs = append(errs, fmt.Errorf("oidc.redirect_url: %w", err))
		}
		if strings.TrimSpace(c.OIDC.SessionKeyEnv) == "" {
			errs = append(errs, errors.New("oidc.session_key_env is required when oidc.enabled is true"))
		}
		if strings.TrimSpace(c.OIDC.PATStorePath) == "" {
			errs = append(errs, errors.New("oidc.pat_store_path is required when oidc.enabled is true"))
		}
	}

	seenUsers := make(map[string]struct{}, len(c.Users))
	seenKeys := make(map[string]struct{})
	for i := range c.Users {
		u := &c.Users[i]
		if strings.TrimSpace(u.UserID) == "" {
			errs = append(errs, fmt.Errorf("users[%d].user_id is required", i))
			continue
		}
		if _, dup := seenUsers[u.UserID]; dup {
			errs = append(errs, fmt.Errorf("duplicate user_id %q", u.UserID))
		}
		seenUsers[u.UserID] = struct{}{}
		if u.RPMLimit < 0 {
			errs = append(errs, fmt.Errorf("users[%q].rpm_limit must be >= 0", u.UserID))
		}
		if u.TPMLimit < 0 {
			errs = append(errs, fmt.Errorf("users[%q].tpm_limit must be >= 0", u.UserID))
		}
		if u.MaxConcurrentRequests < 0 {
			errs = append(errs, fmt.Errorf("users[%q].max_concurrent_requests must be >= 0", u.UserID))
		}
		if u.MonthlyBudgetUSD != nil {
			if err := validateNonNegativeAmount(*u.MonthlyBudgetUSD); err != nil {
				errs = append(errs, fmt.Errorf("users[%q].monthly_budget_usd %w", u.UserID, err))
			}
		}
		if u.DailyBudgetUSD != nil {
			if err := validateNonNegativeAmount(*u.DailyBudgetUSD); err != nil {
				errs = append(errs, fmt.Errorf("users[%q].daily_budget_usd %w", u.UserID, err))
			}
		}
		for j := range u.Keys {
			k := &u.Keys[j]
			if strings.TrimSpace(k.KeyID) == "" {
				errs = append(errs, fmt.Errorf("users[%q].keys[%d].key_id is required", u.UserID, j))
			} else {
				if _, dup := seenKeys[k.KeyID]; dup {
					errs = append(errs, fmt.Errorf("duplicate key_id %q", k.KeyID))
				}
				seenKeys[k.KeyID] = struct{}{}
			}
			if !isValidSHA256Hex(k.APIKeySHA256) {
				errs = append(errs, fmt.Errorf("users[%q].keys[%q].api_key_sha256 must be 64-char hex", u.UserID, k.KeyID))
			}
			if strings.TrimSpace(k.ExpiresAt) == "" {
				errs = append(errs, fmt.Errorf("users[%q].keys[%q].expires_at is required", u.UserID, k.KeyID))
			} else {
				parsed, err := time.Parse(time.RFC3339, k.ExpiresAt)
				if err != nil {
					errs = append(errs, fmt.Errorf("users[%q].keys[%q].expires_at invalid RFC3339: %w", u.UserID, k.KeyID, err))
				} else {
					k.ParsedExpiresAt = parsed
				}
			}
		}
	}

	return errors.Join(errs...)
}

// CanonicalModelName resolves a requested model name or configured alias to its canonical model key.
func (c *Config) CanonicalModelName(requested string) (string, bool) {
	if c == nil {
		return "", false
	}
	if _, ok := c.Foundry.ModelMappings[requested]; ok {
		return requested, true
	}
	for primary, m := range c.Foundry.ModelMappings {
		for _, alias := range m.Aliases {
			if strings.TrimSpace(alias) == requested {
				return primary, true
			}
		}
	}
	return "", false
}

// ResolveModel returns the primary routing target for a requested model name (or alias).
func (c *Config) ResolveModel(model string) (ResolvedModelRoute, bool) {
	targets, _, ok := c.ResolveModelTargets(model)
	if !ok || len(targets) == 0 {
		return ResolvedModelRoute{}, false
	}
	return targets[0], true
}

// ResolveModelTargets returns all configured Foundry deployment targets for model (resolving aliases),
// along with the canonical model name.
func (c *Config) ResolveModelTargets(model string) ([]ResolvedModelRoute, string, bool) {
	canonical, ok := c.CanonicalModelName(model)
	if !ok {
		return nil, "", false
	}
	m := c.Foundry.ModelMappings[canonical]

	var cachedCost *float64
	if m.CachedInputCostPer1M != nil {
		v := *m.CachedInputCostPer1M
		cachedCost = &v
	}

	maxTokensCap := m.MaxTokensCap
	if maxTokensCap <= 0 && c.Server.MaxTokensCap > 0 {
		maxTokensCap = c.Server.MaxTokensCap
	}

	buildRoute := func(idx int, tgt ModelTarget) ResolvedModelRoute {
		endpoint := tgt.Endpoint
		if endpoint == "" {
			endpoint = m.Endpoint
		}
		if endpoint == "" {
			endpoint = c.Foundry.DefaultEndpoint
		}
		style := tgt.APIStyle
		if style == "" {
			style = m.APIStyle
		}
		if style == "" {
			style = c.Foundry.DefaultAPIStyle
		}
		explicitVer := strings.TrimSpace(tgt.APIVersion)
		if explicitVer == "" {
			explicitVer = strings.TrimSpace(m.APIVersion)
		}
		ver := explicitVer
		if ver == "" {
			ver = c.Foundry.DefaultAPIVersion
		}
		miRes := strings.TrimSpace(tgt.ManagedIdentityResource)
		if miRes == "" {
			miRes = strings.TrimSpace(m.ManagedIdentityResource)
		}
		if miRes == "" {
			miRes = c.Foundry.Auth.ManagedIdentityResource
		}
		apiKeyEnv := strings.TrimSpace(tgt.APIKeyEnv)
		if apiKeyEnv == "" {
			apiKeyEnv = strings.TrimSpace(m.APIKeyEnv)
		}
		if apiKeyEnv == "" {
			apiKeyEnv = strings.TrimSpace(c.Foundry.Auth.APIKeyEnv)
		}
		weight := tgt.Weight
		if weight <= 0 {
			weight = 1
		}
		targetID := strings.TrimSpace(tgt.ID)
		if targetID == "" {
			targetID = fmt.Sprintf("%s#%d:%s", canonical, idx, tgt.Deployment)
		}
		var cc *float64
		if cachedCost != nil {
			v := *cachedCost
			cc = &v
		}
		return ResolvedModelRoute{
			TargetID:                targetID,
			RequestedModel:          model,
			CanonicalModel:          canonical,
			Deployment:              tgt.Deployment,
			Endpoint:                strings.TrimRight(endpoint, "/"),
			APIStyle:                style,
			APIVersion:              ver,
			ExplicitAPIVersion:      explicitVer,
			APIKeyEnv:               apiKeyEnv,
			ManagedIdentityResource: miRes,
			Weight:                  weight,
			Priority:                tgt.Priority,
			DropParams:              slices.Clone(m.DropParams),
			DefaultParams:           cloneShallowMap(m.DefaultParams),
			MaxTokensCap:            maxTokensCap,
			InputCostPer1MTokens:    m.InputCostPer1MTokens,
			CachedInputCostPer1M:    cc,
			OutputCostPer1MTokens:   m.OutputCostPer1MTokens,
		}
	}

	if len(m.Targets) > 0 {
		out := make([]ResolvedModelRoute, 0, len(m.Targets))
		for i, tgt := range m.Targets {
			out = append(out, buildRoute(i, tgt))
		}
		return out, canonical, true
	}

	single := ModelTarget{
		Deployment:              m.Deployment,
		Endpoint:                m.Endpoint,
		APIStyle:                m.APIStyle,
		APIVersion:              m.APIVersion,
		APIKeyEnv:               m.APIKeyEnv,
		ManagedIdentityResource: m.ManagedIdentityResource,
		Weight:                  1,
		Priority:                0,
	}
	return []ResolvedModelRoute{buildRoute(0, single)}, canonical, true
}

// AllAPIKeyEnvs returns the sorted, deduplicated list of secret env/credential names
// actively referenced by foundry.auth.api_key_env and resolved model routes.
func (c *Config) AllAPIKeyEnvs() []string {
	if c == nil {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" {
			seen[v] = struct{}{}
		}
	}
	add(c.Foundry.Auth.APIKeyEnv)
	for _, m := range c.Foundry.ModelMappings {
		if len(m.Targets) == 0 {
			add(m.APIKeyEnv)
			continue
		}
		for _, tgt := range m.Targets {
			if strings.TrimSpace(tgt.APIKeyEnv) != "" {
				add(tgt.APIKeyEnv)
			} else {
				add(m.APIKeyEnv)
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// FallbackModelsFor returns the ordered list of configured fallback models for canonicalModel.
func (c *Config) FallbackModelsFor(canonicalModel string) []string {
	if c == nil {
		return nil
	}
	m, ok := c.Foundry.ModelMappings[canonicalModel]
	if !ok || len(m.FallbackModels) == 0 {
		return nil
	}
	out := make([]string, 0, len(m.FallbackModels))
	for _, fb := range m.FallbackModels {
		if trimmed := strings.TrimSpace(fb); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (c *Config) validateTargetFields(prefix, _, endpoint, style, apiVer string) []error {
	var errs []error
	if endpoint == "" {
		endpoint = c.Foundry.DefaultEndpoint
	}
	if endpoint == "" {
		errs = append(errs, fmt.Errorf("%s: endpoint or default_endpoint is required", prefix))
	} else if err := validateSecureEndpointURL(endpoint); err != nil {
		errs = append(errs, fmt.Errorf("%s.endpoint: %w", prefix, err))
	}
	if style == "" {
		style = c.Foundry.DefaultAPIStyle
	}
	if !isValidAPIStyle(style) {
		errs = append(errs, fmt.Errorf("%s.api_style invalid: %q", prefix, style))
	}
	if style == APIStyleAzureOpenAILegacy {
		ver := apiVer
		if ver == "" {
			ver = c.Foundry.DefaultAPIVersion
		}
		if strings.TrimSpace(ver) == "" {
			errs = append(errs, fmt.Errorf("%s: api_version is required for azure_openai_legacy", prefix))
		}
	}
	return errs
}

func isProtectedRequestParam(p string) bool {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "model", "messages", "input", "stream", "stream_options":
		return true
	default:
		return false
	}
}

func isValidBuiltinGuardrail(name string) bool {
	switch name {
	case "private_key", "proxy_pat", "aws_access_key", "github_token",
		"azure_connection_string", "azure_sas_token", "openai_api_key",
		"jwt", "slack_token", "google_api_key",
		"email", "credit_card", "jp_my_number":
		return true
	default:
		return false
	}
}

var guardrailRuleNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func isValidGuardrailRuleName(name string) bool {
	return guardrailRuleNameRe.MatchString(name)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func cloneShallowMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	cp := make(map[string]any, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

// ResolveUserBudget resolves effective monthly and daily USD spending limits for userID.
// A returned limit of 0 means unlimited for that period.
// Precedence:
//  1. Explicit per-user override in config.Users (non-nil monthly_budget_usd / daily_budget_usd)
//  2. OIDC default budget (when isOIDC is true and oidc.default_*_budget_usd is non-nil)
//  3. Global budget.default_*_limit_usd
func (c *Config) ResolveUserBudget(userID string, isOIDC bool) (monthlyUSD, dailyUSD float64) {
	if c == nil {
		return 0, 0
	}
	monthlyUSD = c.Budget.DefaultMonthlyLimitUSD
	dailyUSD = c.Budget.DefaultDailyLimitUSD

	if isOIDC {
		if c.OIDC.DefaultMonthlyBudgetUSD != nil {
			monthlyUSD = *c.OIDC.DefaultMonthlyBudgetUSD
		}
		if c.OIDC.DefaultDailyBudgetUSD != nil {
			dailyUSD = *c.OIDC.DefaultDailyBudgetUSD
		}
	}

	for i := range c.Users {
		u := &c.Users[i]
		if u.UserID != userID {
			continue
		}
		if u.MonthlyBudgetUSD != nil {
			monthlyUSD = *u.MonthlyBudgetUSD
		}
		if u.DailyBudgetUSD != nil {
			dailyUSD = *u.DailyBudgetUSD
		}
		break
	}
	return monthlyUSD, dailyUSD
}

// EffectiveMaxPATsPerUser returns the maximum number of active PATs allowed per user.
// Defaults to 20 when omitted; explicit 0 means unlimited.
func (o *OIDCConfig) EffectiveMaxPATsPerUser() int {
	if o == nil || o.MaxPATsPerUser == nil {
		return 20
	}
	return *o.MaxPATsPerUser
}

// BudgetLocation returns the configured timezone location for budget period resets (default UTC).
func (c *Config) BudgetLocation() *time.Location {
	if c == nil || strings.TrimSpace(c.Budget.Timezone) == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(c.Budget.Timezone)
	if err != nil {
		return time.UTC
	}
	return loc
}

func validateNonNegativeAmount(v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return errors.New("must be a finite number")
	}
	if v < 0 {
		return errors.New("must be >= 0")
	}
	return nil
}

func isValidAPIStyle(s string) bool {
	return s == APIStyleOpenAIV1 || s == APIStyleAzureOpenAILegacy
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// ParseTrustedProxyPrefix parses a single IP address or CIDR entry for server.trusted_proxies
// into a canonical, valid netip.Prefix. IPv4-mapped IPv6 addresses and CIDRs (with prefix >= 96)
// are unmapped to IPv4; IPv4-mapped IPv6 CIDRs with prefix length < 96 are rejected so validation
// and runtime normalization never diverge or produce invalid prefixes.
func ParseTrustedProxyPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, errors.New("must not be empty")
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		addr := pfx.Addr()
		bits := pfx.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				return netip.Prefix{}, fmt.Errorf("invalid IPv4-mapped IPv6 CIDR %q: prefix length must be >= 96", raw)
			}
			addr = addr.Unmap()
			bits -= 96
		} else {
			addr = addr.WithZone("")
		}
		norm := netip.PrefixFrom(addr, bits).Masked()
		if !norm.IsValid() {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", raw)
		}
		return norm, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q: %w", raw, err)
	}
	addr = addr.WithZone("").Unmap()
	norm := netip.PrefixFrom(addr, addr.BitLen())
	if !norm.IsValid() {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q", raw)
	}
	return norm, nil
}

func validateIPOrCIDR(raw string) error {
	_, err := ParseTrustedProxyPrefix(raw)
	return err
}

func validateHTTPURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("must be a valid http or https URL: %q", raw)
	}
	return nil
}

// validateSecureEndpointURL enforces https:// for all non-loopback hosts (ASVS v5.0 V12.1/V12.2).
// Loopback hosts (localhost, 127.0.0.1, ::1) remain permitted over http:// for local testing.
func validateSecureEndpointURL(raw string) error {
	if err := validateHTTPURL(raw); err != nil {
		return err
	}
	u, _ := url.Parse(raw)
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("must use https scheme for non-loopback host: %q", raw)
}

// Holder provides lock-free hot-reloading of Config snapshots.
type Holder struct {
	ptr atomic.Pointer[Config]
}

// NewHolder creates a Holder initialized with cfg.
func NewHolder(cfg *Config) *Holder {
	h := &Holder{}
	h.ptr.Store(cfg)
	return h
}

// Get returns the active immutable Config snapshot.
func (h *Holder) Get() *Config {
	return h.ptr.Load()
}

// Store atomically replaces the active Config snapshot.
func (h *Holder) Store(cfg *Config) {
	h.ptr.Store(cfg)
}
