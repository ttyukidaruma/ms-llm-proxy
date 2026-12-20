package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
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
)

// Config represents the top-level proxy configuration.
type Config struct {
	Server  ServerConfig  `json:"server"`
	Foundry FoundryConfig `json:"foundry"`
	Audit   AuditConfig   `json:"audit"`
	OIDC    OIDCConfig    `json:"oidc"`
	Users   []UserConfig  `json:"users"`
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

// ModelMapping maps a client model name to a Foundry deployment and optional endpoint override.
type ModelMapping struct {
	Deployment              string `json:"deployment"`
	Endpoint                string `json:"endpoint,omitempty"`
	APIStyle                string `json:"api_style,omitempty"`
	APIVersion              string `json:"api_version,omitempty"`
	ManagedIdentityResource string `json:"managed_identity_resource,omitempty"`
}

// ResolvedModelRoute is the fully-resolved target for a requested model.
type ResolvedModelRoute struct {
	RequestedModel          string
	Deployment              string
	Endpoint                string
	APIStyle                string
	APIVersion              string
	ExplicitAPIVersion      string
	ManagedIdentityResource string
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
}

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
	DefaultRPMLimit              int      `json:"default_rpm_limit"`
	DefaultMaxConcurrentRequests int      `json:"default_max_concurrent_requests"`
	DefaultAllowedModels         []string `json:"default_allowed_models"`
}

// UserConfig defines a statically configured user and their keys/quotas.
type UserConfig struct {
	UserID                string      `json:"user_id"`
	RPMLimit              int         `json:"rpm_limit"`
	MaxConcurrentRequests int         `json:"max_concurrent_requests"`
	AllowedModels         []string    `json:"allowed_models"`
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
	for model, mapping := range c.Foundry.ModelMappings {
		if strings.TrimSpace(model) == "" {
			errs = append(errs, errors.New("foundry.model_mappings contains an empty model key"))
			continue
		}
		if strings.TrimSpace(mapping.Deployment) == "" {
			errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].deployment is required", model))
		}
		endpoint := mapping.Endpoint
		if endpoint == "" {
			endpoint = c.Foundry.DefaultEndpoint
		}
		if endpoint == "" {
			errs = append(errs, fmt.Errorf("foundry.model_mappings[%q]: endpoint or default_endpoint is required", model))
		} else if err := validateSecureEndpointURL(endpoint); err != nil {
			errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].endpoint: %w", model, err))
		}
		style := mapping.APIStyle
		if style == "" {
			style = c.Foundry.DefaultAPIStyle
		}
		if !isValidAPIStyle(style) {
			errs = append(errs, fmt.Errorf("foundry.model_mappings[%q].api_style invalid: %q", model, style))
		}
		if style == APIStyleAzureOpenAILegacy {
			ver := mapping.APIVersion
			if ver == "" {
				ver = c.Foundry.DefaultAPIVersion
			}
			if strings.TrimSpace(ver) == "" {
				errs = append(errs, fmt.Errorf("foundry.model_mappings[%q]: api_version is required for azure_openai_legacy", model))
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

	if c.OIDC.SessionIdleTimeoutMin > c.OIDC.SessionMaxLifetimeMin {
		errs = append(errs, fmt.Errorf("oidc.session_idle_timeout_min (%d) must be <= oidc.session_max_lifetime_min (%d)", c.OIDC.SessionIdleTimeoutMin, c.OIDC.SessionMaxLifetimeMin))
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
		if u.MaxConcurrentRequests < 0 {
			errs = append(errs, fmt.Errorf("users[%q].max_concurrent_requests must be >= 0", u.UserID))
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

// ResolveModel returns the full routing target for a requested model name.
func (c *Config) ResolveModel(model string) (ResolvedModelRoute, bool) {
	m, ok := c.Foundry.ModelMappings[model]
	if !ok {
		return ResolvedModelRoute{}, false
	}
	endpoint := m.Endpoint
	if endpoint == "" {
		endpoint = c.Foundry.DefaultEndpoint
	}
	style := m.APIStyle
	if style == "" {
		style = c.Foundry.DefaultAPIStyle
	}
	explicitVer := strings.TrimSpace(m.APIVersion)
	ver := explicitVer
	if ver == "" {
		ver = c.Foundry.DefaultAPIVersion
	}
	miRes := strings.TrimSpace(m.ManagedIdentityResource)
	if miRes == "" {
		miRes = c.Foundry.Auth.ManagedIdentityResource
	}
	return ResolvedModelRoute{
		RequestedModel:          model,
		Deployment:              m.Deployment,
		Endpoint:                strings.TrimRight(endpoint, "/"),
		APIStyle:                style,
		APIVersion:              ver,
		ExplicitAPIVersion:      explicitVer,
		ManagedIdentityResource: miRes,
	}, true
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
