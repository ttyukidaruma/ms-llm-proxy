package auth

import (
	"strings"
	"testing"
)

func FuzzParseToken(f *testing.F) {
	f.Add("fpk_k_0123456789ab_secret_with_underscores_12345")
	f.Add("fpk_alice_secretvalue")
	f.Add("fpk_k_")
	f.Add("fpk_")
	f.Add("fpk__secret")
	f.Add("fpk_k__secret")
	f.Add("Bearer fpk_k_1234_abc")
	f.Add("")

	f.Fuzz(func(t *testing.T, token string) {
		keyID, secret, ok := ParseToken(token)
		if !ok {
			return
		}
		if keyID == "" || secret == "" {
			t.Fatalf("ParseToken(%q) returned ok=true with empty keyID=%q or secret=%q", token, keyID, secret)
		}
		if got := TokenPrefix + keyID + "_" + secret; got != token {
			t.Fatalf("ParseToken(%q) round-trip mismatch: %q", token, got)
		}
	})
}

func FuzzExtractBearer(f *testing.F) {
	f.Add("Bearer fpk_k_1234_secret")
	f.Add("bearer   token-value  ")
	f.Add("Basic dXNlcjpwYXNz")
	f.Add("Bearer ")
	f.Add("")

	f.Fuzz(func(t *testing.T, header string) {
		tok, err := ExtractBearer(header)
		if err != nil {
			return
		}
		if tok == "" || strings.TrimSpace(tok) != tok {
			t.Fatalf("ExtractBearer(%q) returned untrimmed or empty token %q", header, tok)
		}
	})
}
