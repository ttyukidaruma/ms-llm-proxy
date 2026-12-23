package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"ms-llm-proxy/internal/config"
)

func TestResolveClientAddrAntiSpoofingAndChainedProxies(t *testing.T) {
	trusted, err := ParseTrustedProxies([]string{"10.0.0.0/8", "192.168.1.5", "fd00::/8"})
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}

	// 1. Empty trusted list strictly ignores X-Forwarded-For.
	r1 := httptest.NewRequest(http.MethodGet, "/", nil)
	r1.RemoteAddr = "10.0.0.5:1234"
	r1.Header.Set("X-Forwarded-For", "203.0.113.10")
	if got := ResolveClientAddr(r1, nil); got != "10.0.0.5:1234" {
		t.Fatalf("empty trusted list must ignore XFF, got %q", got)
	}

	// 2. Untrusted direct peer cannot spoof X-Forwarded-For.
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.RemoteAddr = "203.0.113.99:5555"
	r2.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := ResolveClientAddr(r2, trusted); got != "203.0.113.99:5555" {
		t.Fatalf("untrusted peer must not spoof XFF, got %q", got)
	}

	// 3. Single trusted proxy with attacker-prepended spoofed IP -> picks rightmost untrusted IP.
	r3 := httptest.NewRequest(http.MethodGet, "/", nil)
	r3.RemoteAddr = "10.0.0.5:1234"
	r3.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.42")
	if got := ResolveClientAddr(r3, trusted); got != "203.0.113.42" {
		t.Fatalf("expected rightmost untrusted IP 203.0.113.42, got %q", got)
	}

	// 4. Multi-hop trusted proxies (AppGW -> NGINX -> proxy) across multiple XFF headers.
	r4 := httptest.NewRequest(http.MethodGet, "/", nil)
	r4.RemoteAddr = "192.168.1.5:4321"
	r4.Header.Add("X-Forwarded-For", "198.51.100.77, 10.1.2.3")
	r4.Header.Add("X-Forwarded-For", "fd00::1")
	if got := ResolveClientAddr(r4, trusted); got != "198.51.100.77" {
		t.Fatalf("expected 198.51.100.77 across chained trusted proxies, got %q", got)
	}

	// 5. Malformed rightmost XFF hop falls back safely to direct peer.
	r5 := httptest.NewRequest(http.MethodGet, "/", nil)
	r5.RemoteAddr = "10.0.0.5:1234"
	r5.Header.Set("X-Forwarded-For", "203.0.113.42, not-an-ip")
	if got := ResolveClientAddr(r5, trusted); got != "10.0.0.5:1234" {
		t.Fatalf("expected fallback on malformed rightmost hop, got %q", got)
	}

	// 6. Hot-reload via ClientIPResolver across distinct *config.Config pointers.
	res := NewClientIPResolver()
	cfgNoTrust := &config.Config{}
	if got := res.Resolve(cfgNoTrust, r3); got != "10.0.0.5:1234" {
		t.Fatalf("expected no trust initially, got %q", got)
	}
	cfgWithTrust := &config.Config{Server: config.ServerConfig{TrustedProxies: []string{"10.0.0.0/8"}}}
	if got := res.Resolve(cfgWithTrust, r3); got != "203.0.113.42" {
		t.Fatalf("expected 203.0.113.42 after config reload, got %q", got)
	}
}
