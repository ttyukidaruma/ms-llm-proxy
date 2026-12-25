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

func TestResolveClientAddrIPv6ZonesMalformedFallbackAndMappedCIDR(t *testing.T) {
	// 1. Zoned IPv6 peer and zoned IPv6 hops must match unzoned trusted prefixes.
	trustedLinkLocal, err := ParseTrustedProxies([]string{"fe80::/10", "10.0.0.0/8"})
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}

	rZonedPeer := httptest.NewRequest(http.MethodGet, "/", nil)
	rZonedPeer.RemoteAddr = "[fe80::1%eth0]:443"
	rZonedPeer.Header.Set("X-Forwarded-For", "203.0.113.55, fe80::2%eth1")
	if got := ResolveClientAddr(rZonedPeer, trustedLinkLocal); got != "203.0.113.55" {
		t.Fatalf("expected 203.0.113.55 for zoned IPv6 peer and hop, got %q", got)
	}

	rZonedClient := httptest.NewRequest(http.MethodGet, "/", nil)
	rZonedClient.RemoteAddr = "[fe80::1%eth0]:443"
	rZonedClient.Header.Set("X-Forwarded-For", "2001:db8::9%eth0")
	if got := ResolveClientAddr(rZonedClient, trustedLinkLocal); got != "2001:db8::9" {
		t.Fatalf("expected unzoned 2001:db8::9, got %q", got)
	}

	// 2. Malformed hop before a trusted suffix must fall back to direct peer (r.RemoteAddr),
	// NOT to the intermediate trusted hop.
	rMalformedAfterTrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	rMalformedAfterTrusted.RemoteAddr = "10.0.0.5:1234"
	rMalformedAfterTrusted.Header.Set("X-Forwarded-For", "garbage, 10.0.0.2")
	if got := ResolveClientAddr(rMalformedAfterTrusted, trustedLinkLocal); got != "10.0.0.5:1234" {
		t.Fatalf("expected direct peer fallback 10.0.0.5:1234, got %q", got)
	}

	// 3. IPv4-mapped IPv6 CIDRs: /112 maps cleanly to IPv4 /16; < /96 is rejected cleanly.
	mappedValid, err := ParseTrustedProxies([]string{"::ffff:10.10.0.0/112"})
	if err != nil {
		t.Fatalf("expected valid ::ffff:10.10.0.0/112, got err: %v", err)
	}
	if len(mappedValid) != 1 || !mappedValid[0].IsValid() || mappedValid[0].String() != "10.10.0.0/16" {
		t.Fatalf("unexpected normalized prefix: %+v", mappedValid)
	}
	rMapped := httptest.NewRequest(http.MethodGet, "/", nil)
	rMapped.RemoteAddr = "10.10.5.9:8443"
	rMapped.Header.Set("X-Forwarded-For", "198.51.100.25")
	if got := ResolveClientAddr(rMapped, mappedValid); got != "198.51.100.25" {
		t.Fatalf("expected 198.51.100.25 via mapped CIDR, got %q", got)
	}

	if _, err := ParseTrustedProxies([]string{"::ffff:10.10.0.0/80"}); err == nil {
		t.Fatalf("expected error for IPv4-mapped IPv6 CIDR with prefix length < 96")
	}
}
