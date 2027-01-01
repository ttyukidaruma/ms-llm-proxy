package foundry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"ms-llm-proxy/internal/config"
)

const (
	defaultIMDSEndpoint = "http://169.254.169.254/metadata/identity/oauth2/token"
	imdsAPIVersion      = "2018-02-01"
	refreshMargin       = 5 * time.Minute
)

// AuthProvider injects upstream Microsoft Foundry credentials without exposing them to callers.
// resourceOverride allows per-model/per-endpoint Managed Identity audience overrides
// (e.g. "https://ai.azure.com/" for Foundry project endpoints vs "https://cognitiveservices.azure.com/").
type AuthProvider interface {
	ApplyAuth(ctx context.Context, req *http.Request, resourceOverride string) error
	CheckReady(ctx context.Context) error
}

// TargetAuthProvider is an optional extension of AuthProvider supporting per-target
// API key overrides (for multi-region / multi-resource Azure Foundry deployments in api_key mode).
type TargetAuthProvider interface {
	AuthProvider
	ApplyAuthForTarget(ctx context.Context, req *http.Request, resourceOverride, apiKeyEnvOverride string) error
}

// KeyReloader is an optional interface implemented by secret-backed AuthProviders
// to support zero-downtime key rotation on SIGHUP.
type KeyReloader interface {
	Reload(defaultEnv string, envNames []string) error
}

// StagedKeyReloader is an optional extension of KeyReloader that preloads and validates
// replacement credentials before new routes are published, while preserving access to the
// previous credential generation until the transition is committed.
type StagedKeyReloader interface {
	KeyReloader
	StageReload(defaultEnv string, envNames []string) (commit func(), err error)
}

// SnapshotProvider is an optional extension of AuthProvider that returns a request-scoped
// AuthProvider pinned to the current credential generation so in-flight retries and
// failovers retain access to credentials from their original routing plan across reloads.
type SnapshotProvider interface {
	Snapshot() AuthProvider
}

// NewAuthProvider creates the configured Foundry AuthProvider (api_key or managed_identity).
func NewAuthProvider(cfg config.FoundryAuthConfig) (AuthProvider, error) {
	switch cfg.Mode {
	case config.FoundryAuthModeAPIKey:
		return NewStaticAPIKeyProvider(cfg.APIKeyEnv)
	case config.FoundryAuthModeManagedIdentity:
		return NewManagedIdentityProvider(cfg)
	default:
		return nil, fmt.Errorf("unsupported foundry auth mode: %q", cfg.Mode)
	}
}

// keySnapshot holds an immutable credential generation.
type keySnapshot struct {
	gen        uint64
	defaultEnv string
	keys       map[string]string
}

// StaticAPIKeyProvider reads Foundry API keys from systemd CREDENTIALS_DIRECTORY or environment variables,
// supporting per-target api_key_env overrides and zero-downtime SIGHUP key reload.
type StaticAPIKeyProvider struct {
	loadSecret func(string) (string, error)

	mu     sync.RWMutex
	gen    uint64
	active *keySnapshot
}

// NewStaticAPIKeyProvider loads the default API key from systemd CREDENTIALS_DIRECTORY or envName at startup.
func NewStaticAPIKeyProvider(envName string) (*StaticAPIKeyProvider, error) {
	envName = strings.TrimSpace(envName)
	val, err := config.LoadSecret(envName)
	if err != nil {
		return nil, fmt.Errorf("foundry API key (%s): %w", envName, err)
	}
	return &StaticAPIKeyProvider{
		loadSecret: config.LoadSecret,
		gen:        1,
		active: &keySnapshot{
			gen:        1,
			defaultEnv: envName,
			keys: map[string]string{
				envName: val,
			},
		},
	}, nil
}

func (p *StaticAPIKeyProvider) readSecret(envName string) (string, error) {
	if p.loadSecret != nil {
		return p.loadSecret(envName)
	}
	return config.LoadSecret(envName)
}

func (p *StaticAPIKeyProvider) currentSnapshot() *keySnapshot {
	p.mu.RLock()
	snap := p.active
	p.mu.RUnlock()
	return snap
}

func (p *StaticAPIKeyProvider) loadGeneration(defaultEnv string, envNames []string) (string, map[string]string, error) {
	defaultEnv = strings.TrimSpace(defaultEnv)
	targets := make(map[string]struct{}, len(envNames)+1)
	if defaultEnv != "" {
		targets[defaultEnv] = struct{}{}
	}
	for _, name := range envNames {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			targets[trimmed] = struct{}{}
		}
	}
	if len(targets) == 0 {
		return "", nil, errors.New("reload foundry API keys: no secret names specified")
	}

	next := make(map[string]string, len(targets))
	for envName := range targets {
		val, err := p.readSecret(envName)
		if err != nil {
			return "", nil, fmt.Errorf("reload foundry API key (%s): %w", envName, err)
		}
		next[envName] = val
	}

	nextDefault := defaultEnv
	if nextDefault == "" {
		cur := p.currentSnapshot()
		if cur != nil {
			if _, ok := next[cur.defaultEnv]; ok {
				nextDefault = cur.defaultEnv
			}
		}
	}
	return nextDefault, next, nil
}

// Reload reloads the active default API key and all specified per-target envNames from CREDENTIALS_DIRECTORY / env.
// It derives targets solely from defaultEnv and envNames (never forcing a retired startup default).
// If any secret fails to load, previously cached keys remain active without interruption.
func (p *StaticAPIKeyProvider) Reload(defaultEnv string, envNames []string) error {
	nextDefault, next, err := p.loadGeneration(defaultEnv, envNames)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.gen++
	p.active = &keySnapshot{
		gen:        p.gen,
		defaultEnv: nextDefault,
		keys:       next,
	}
	p.mu.Unlock()
	return nil
}

// StageReload preloads and validates the replacement credential set before new routes are published.
// While staged, both previous-generation and replacement-generation keys are served (with replacement
// values taking precedence on shared names) so in-flight and newly arriving requests overlap cleanly.
// Calling the returned commit function drops retired keys from the active generation.
func (p *StaticAPIKeyProvider) StageReload(defaultEnv string, envNames []string) (func(), error) {
	nextDefault, next, err := p.loadGeneration(defaultEnv, envNames)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	oldSnap := p.active
	oldLen := 0
	if oldSnap != nil {
		oldLen = len(oldSnap.keys)
	}
	merged := make(map[string]string, len(next)+oldLen)
	if oldSnap != nil {
		for k, v := range oldSnap.keys {
			merged[k] = v
		}
	}
	for k, v := range next {
		merged[k] = v
	}
	p.gen++
	stagedGen := p.gen
	p.active = &keySnapshot{
		gen:        stagedGen,
		defaultEnv: nextDefault,
		keys:       merged,
	}
	p.mu.Unlock()

	var once sync.Once
	commit := func() {
		once.Do(func() {
			p.mu.Lock()
			if p.gen == stagedGen {
				p.gen++
				p.active = &keySnapshot{
					gen:        p.gen,
					defaultEnv: nextDefault,
					keys:       next,
				}
			}
			p.mu.Unlock()
		})
	}
	return commit, nil
}

// Snapshot returns a request-scoped AuthProvider pinned to the current credential generation.
func (p *StaticAPIKeyProvider) Snapshot() AuthProvider {
	return &staticAPIKeySnapshot{
		parent: p,
		pinned: p.currentSnapshot(),
	}
}

// ApplyAuth attaches the default Foundry api-key header and strips any Authorization header.
func (p *StaticAPIKeyProvider) ApplyAuth(ctx context.Context, req *http.Request, resourceOverride string) error {
	return p.ApplyAuthForTarget(ctx, req, resourceOverride, "")
}

// ApplyAuthForTarget attaches the Foundry api-key header for apiKeyEnvOverride (falling back to the active default)
// and strips any Authorization header.
func (p *StaticAPIKeyProvider) ApplyAuthForTarget(_ context.Context, req *http.Request, _, apiKeyEnvOverride string) error {
	envName := strings.TrimSpace(apiKeyEnvOverride)
	if envName == "" {
		if snap := p.currentSnapshot(); snap != nil {
			envName = snap.defaultEnv
		}
	}

	key, err := p.resolveKey(envName)
	if err != nil {
		return err
	}
	req.Header.Del("Authorization")
	req.Header.Set("api-key", key)
	return nil
}

func (p *StaticAPIKeyProvider) resolveKey(envName string) (string, error) {
	snap := p.currentSnapshot()
	if snap != nil {
		if val, ok := snap.keys[envName]; ok && val != "" {
			return val, nil
		}
	}

	loaded, err := p.readSecret(envName)
	if err != nil {
		return "", fmt.Errorf("foundry API key (%s): %w", envName, err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active != nil {
		if existing, ok := p.active.keys[envName]; ok && existing != "" {
			return existing, nil
		}
		// If a Reload/StageReload advanced the generation while this cache-miss load was in flight,
		// do not publish the potentially stale value into the newer generation.
		if snap == nil || p.active.gen != snap.gen {
			return loaded, nil
		}
		updated := make(map[string]string, len(p.active.keys)+1)
		for k, v := range p.active.keys {
			updated[k] = v
		}
		updated[envName] = loaded
		p.active = &keySnapshot{
			gen:        p.active.gen,
			defaultEnv: p.active.defaultEnv,
			keys:       updated,
		}
	}
	return loaded, nil
}

// CheckReady verifies the active default static key is loaded.
func (p *StaticAPIKeyProvider) CheckReady(_ context.Context) error {
	snap := p.currentSnapshot()
	if snap == nil || snap.defaultEnv == "" || snap.keys[snap.defaultEnv] == "" {
		return errors.New("foundry static api key not loaded")
	}
	return nil
}

type staticAPIKeySnapshot struct {
	parent *StaticAPIKeyProvider
	pinned *keySnapshot
}

func (s *staticAPIKeySnapshot) ApplyAuth(ctx context.Context, req *http.Request, resourceOverride string) error {
	return s.ApplyAuthForTarget(ctx, req, resourceOverride, "")
}

func (s *staticAPIKeySnapshot) ApplyAuthForTarget(_ context.Context, req *http.Request, _, apiKeyEnvOverride string) error {
	envName := strings.TrimSpace(apiKeyEnvOverride)
	if envName == "" {
		if s.pinned != nil && s.pinned.defaultEnv != "" {
			envName = s.pinned.defaultEnv
		} else if cur := s.parent.currentSnapshot(); cur != nil {
			envName = cur.defaultEnv
		}
	}

	var key string
	if cur := s.parent.currentSnapshot(); cur != nil {
		if val, ok := cur.keys[envName]; ok && val != "" {
			key = val
		}
	}
	if key == "" && s.pinned != nil {
		if val, ok := s.pinned.keys[envName]; ok && val != "" {
			key = val
		}
	}
	if key == "" {
		var err error
		key, err = s.parent.resolveKey(envName)
		if err != nil {
			return err
		}
	}

	req.Header.Del("Authorization")
	req.Header.Set("api-key", key)
	return nil
}

func (s *staticAPIKeySnapshot) CheckReady(ctx context.Context) error {
	return s.parent.CheckReady(ctx)
}

type refreshCall struct {
	done  chan struct{}
	token string
	err   error
}

type resourceCache struct {
	token     string
	expiresAt time.Time
	inflight  *refreshCall
}

// ManagedIdentityProvider fetches, caches, and proactively refreshes Azure IMDS tokens per resource.
// Its dedicated HTTP transport explicitly sets Proxy: nil so corporate HTTP_PROXY variables
// never intercept link-local IMDS requests.
type ManagedIdentityProvider struct {
	endpoint        string
	defaultResource string
	clientID        string
	client          *http.Client
	nowFn           func() time.Time

	mu    sync.Mutex
	cache map[string]*resourceCache
}

// NewManagedIdentityProvider constructs an Azure IMDS token provider.
func NewManagedIdentityProvider(cfg config.FoundryAuthConfig) (*ManagedIdentityProvider, error) {
	endpoint := strings.TrimSpace(cfg.IMDSEndpoint)
	if endpoint == "" {
		endpoint = defaultIMDSEndpoint
	}
	resource := strings.TrimSpace(cfg.ManagedIdentityResource)
	if resource == "" {
		resource = "https://cognitiveservices.azure.com/"
	}

	// CRITICAL: Proxy MUST be nil so link-local 169.254.169.254 traffic never routes via HTTP_PROXY.
	imdsTransport := &http.Transport{
		Proxy:               nil,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}

	return &ManagedIdentityProvider{
		endpoint:        endpoint,
		defaultResource: resource,
		clientID:        strings.TrimSpace(cfg.ManagedIdentityClientID),
		client: &http.Client{
			Transport: imdsTransport,
			Timeout:   10 * time.Second,
		},
		nowFn: time.Now,
		cache: make(map[string]*resourceCache),
	}, nil
}

// Transport returns the underlying *http.Transport (useful for verifying Proxy == nil in tests).
func (p *ManagedIdentityProvider) Transport() *http.Transport {
	t, _ := p.client.Transport.(*http.Transport)
	return t
}

// ApplyAuth attaches a valid Bearer token from IMDS for resourceOverride (or defaultResource)
// and strips any api-key header.
func (p *ManagedIdentityProvider) ApplyAuth(ctx context.Context, req *http.Request, resourceOverride string) error {
	res := strings.TrimSpace(resourceOverride)
	if res == "" {
		res = p.defaultResource
	}
	tok, err := p.TokenForResource(ctx, res)
	if err != nil {
		return err
	}
	req.Header.Del("api-key")
	req.Header.Set("Authorization", "Bearer "+tok)
	return nil
}

// CheckReady ensures a valid Managed Identity token can be obtained for the default resource.
func (p *ManagedIdentityProvider) CheckReady(ctx context.Context) error {
	_, err := p.Token(ctx)
	return err
}

// Token returns a cached or freshly acquired token for the default Managed Identity resource.
func (p *ManagedIdentityProvider) Token(ctx context.Context) (string, error) {
	return p.TokenForResource(ctx, p.defaultResource)
}

// TokenForResource returns a cached token or performs a single-flight IMDS refresh for resource.
func (p *ManagedIdentityProvider) TokenForResource(ctx context.Context, resource string) (string, error) {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		resource = p.defaultResource
	}
	now := p.nowFn()

	p.mu.Lock()
	entry, ok := p.cache[resource]
	if !ok {
		entry = &resourceCache{}
		p.cache[resource] = entry
	}
	if entry.token != "" && now.Add(refreshMargin).Before(entry.expiresAt) {
		tok := entry.token
		p.mu.Unlock()
		return tok, nil
	}
	if entry.inflight != nil {
		call := entry.inflight
		p.mu.Unlock()
		select {
		case <-call.done:
			return call.token, call.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	call := &refreshCall{done: make(chan struct{})}
	entry.inflight = call
	p.mu.Unlock()

	tok, exp, err := p.fetchWithRetry(ctx, resource)

	p.mu.Lock()
	if err == nil {
		entry.token = tok
		entry.expiresAt = exp
	}
	call.token = tok
	call.err = err
	entry.inflight = nil
	close(call.done)
	p.mu.Unlock()

	return tok, err
}

func (p *ManagedIdentityProvider) fetchWithRetry(ctx context.Context, resource string) (string, time.Time, error) {
	backoff := 100 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		tok, exp, retryable, err := p.fetchOnce(ctx, resource)
		if err == nil {
			return tok, exp, nil
		}
		lastErr = err
		if !retryable || attempt == 2 {
			break
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", time.Time{}, ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
	}
	return "", time.Time{}, fmt.Errorf("imds token acquisition failed: %w", lastErr)
}

type imdsTokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresOn   string `json:"expires_on"`
	ExpiresIn   string `json:"expires_in"`
}

func (p *ManagedIdentityProvider) fetchOnce(ctx context.Context, resource string) (token string, expiresAt time.Time, retryable bool, err error) {
	u, err := url.Parse(p.endpoint)
	if err != nil {
		return "", time.Time{}, false, fmt.Errorf("parse imds endpoint: %w", err)
	}
	q := u.Query()
	q.Set("api-version", imdsAPIVersion)
	q.Set("resource", resource)
	if p.clientID != "" {
		q.Set("client_id", p.clientID)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", time.Time{}, false, err
	}
	req.Header.Set("Metadata", "true")

	resp, err := p.client.Do(req)
	if err != nil {
		return "", time.Time{}, true, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", time.Time{}, true, err
	}

	if resp.StatusCode != http.StatusOK {
		retryable = resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusNotFound ||
			resp.StatusCode == http.StatusGone ||
			resp.StatusCode >= 500
		return "", time.Time{}, retryable, fmt.Errorf("imds HTTP %d", resp.StatusCode)
	}

	var parsed imdsTokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", time.Time{}, false, fmt.Errorf("decode imds response: %w", err)
	}
	if parsed.AccessToken == "" {
		return "", time.Time{}, false, errors.New("imds response missing access_token")
	}

	now := p.nowFn()
	if parsed.ExpiresOn != "" {
		if sec, err := strconv.ParseInt(parsed.ExpiresOn, 10, 64); err == nil {
			expiresAt = time.Unix(sec, 0).UTC()
		}
	}
	if expiresAt.IsZero() && parsed.ExpiresIn != "" {
		if sec, err := strconv.ParseInt(parsed.ExpiresIn, 10, 64); err == nil {
			expiresAt = now.Add(time.Duration(sec) * time.Second)
		}
	}
	if expiresAt.IsZero() {
		expiresAt = now.Add(15 * time.Minute)
	}

	return parsed.AccessToken, expiresAt, false, nil
}
