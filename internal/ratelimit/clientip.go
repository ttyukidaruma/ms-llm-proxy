package ratelimit

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"ms-llm-proxy/internal/config"
)

// ParseTrustedProxies parses IP addresses and CIDR prefixes into canonical netip.Prefix entries.
func ParseTrustedProxies(entries []string) ([]netip.Prefix, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		pfx, err := config.ParseTrustedProxyPrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy entry %q: %w", raw, err)
		}
		out = append(out, pfx)
	}
	return out, nil
}

// ResolveClientAddr returns the client's address for audit logging and IP rate limiting.
// When trusted is empty or the direct peer IP is not within trusted, X-Forwarded-For is
// strictly ignored and r.RemoteAddr is returned unchanged to prevent IP spoofing.
// When the direct peer is a trusted proxy, X-Forwarded-For is walked right-to-left to select
// the rightmost untrusted hop IP (falling back safely on malformed headers).
func ResolveClientAddr(r *http.Request, trusted []netip.Prefix) string {
	if r == nil {
		return ""
	}
	if len(trusted) == 0 {
		return r.RemoteAddr
	}
	peerIP, ok := parseAddrFromRemote(r.RemoteAddr)
	if !ok || !isTrustedIP(peerIP, trusted) {
		return r.RemoteAddr
	}

	xffVals := r.Header.Values("X-Forwarded-For")
	if len(xffVals) == 0 {
		return r.RemoteAddr
	}

	var hops []string
	for _, hdr := range xffVals {
		for _, part := range strings.Split(hdr, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				hops = append(hops, trimmed)
			}
		}
	}
	if len(hops) == 0 {
		return r.RemoteAddr
	}

	var lastValidTrusted netip.Addr
	hasValidTrusted := false
	for i := len(hops) - 1; i >= 0; i-- {
		hopIP, err := netip.ParseAddr(hops[i])
		if err != nil {
			// Fall back to direct peer on malformed hop to prevent header injection spoofing.
			return r.RemoteAddr
		}
		hopIP = hopIP.WithZone("").Unmap()
		if !isTrustedIP(hopIP, trusted) {
			return hopIP.String()
		}
		lastValidTrusted = hopIP
		hasValidTrusted = true
	}

	if hasValidTrusted {
		return lastValidTrusted.String()
	}
	return r.RemoteAddr
}

func parseAddrFromRemote(remoteAddr string) (netip.Addr, bool) {
	host := strings.TrimSpace(remoteAddr)
	if host == "" {
		return netip.Addr{}, false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

func isTrustedIP(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, pfx := range trusted {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIPResolver caches parsed server.trusted_proxies prefixes per *config.Config snapshot
// for zero per-request CIDR parsing overhead while supporting SIGHUP hot-reload.
type ClientIPResolver struct {
	mu       sync.RWMutex
	lastCfg  *config.Config
	prefixes []netip.Prefix
}

// NewClientIPResolver creates a hot-reloadable ClientIPResolver.
func NewClientIPResolver() *ClientIPResolver {
	return &ClientIPResolver{}
}

// Resolve resolves the effective client address for r according to cfg.Server.TrustedProxies.
func (c *ClientIPResolver) Resolve(cfg *config.Config, r *http.Request) string {
	if c == nil || cfg == nil {
		if r == nil {
			return ""
		}
		return r.RemoteAddr
	}
	return ResolveClientAddr(r, c.prefixesFor(cfg))
}

func (c *ClientIPResolver) prefixesFor(cfg *config.Config) []netip.Prefix {
	c.mu.RLock()
	if c.lastCfg == cfg {
		pfxs := c.prefixes
		c.mu.RUnlock()
		return pfxs
	}
	c.mu.RUnlock()

	parsed, err := ParseTrustedProxies(cfg.Server.TrustedProxies)
	if err != nil {
		parsed = nil
	}
	c.mu.Lock()
	c.lastCfg = cfg
	c.prefixes = parsed
	c.mu.Unlock()
	return parsed
}
