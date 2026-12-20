package auth

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
)

func TestGenerateParseAndAuthenticate(t *testing.T) {
	token, keyID, shaHex, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if !strings.HasPrefix(token, "fpk_k_") {
		t.Fatalf("unexpected token prefix: %q", token)
	}
	parsedID, secret, ok := ParseToken(token)
	if !ok || parsedID != keyID || secret == "" {
		t.Fatalf("ParseToken failed: ok=%v parsedID=%q secretLen=%d", ok, parsedID, len(secret))
	}

	// Ensure ParseToken handles '_' inside Base64URL secret.
	parsedID2, secret2, ok2 := ParseToken("fpk_k_0123456789ab_abc_def_ghi")
	if !ok2 || parsedID2 != "k_0123456789ab" || secret2 != "abc_def_ghi" {
		t.Fatalf("ParseToken with underscore in secret failed: ok=%v id=%q secret=%q", ok2, parsedID2, secret2)
	}

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	expiredToken, expiredID, expiredSHA, _ := GenerateKey()
	revokedToken, revokedID, revokedSHA, _ := GenerateKey()
	patToken, patID, patSHA, _ := GenerateKey()

	cfg := &config.Config{
		Users: []config.UserConfig{
			{
				UserID:                "alice",
				RPMLimit:              60,
				MaxConcurrentRequests: 4,
				AllowedModels:         []string{"gpt-5"},
				Keys: []config.KeyConfig{
					{
						KeyID:           keyID,
						APIKeySHA256:    shaHex,
						ParsedExpiresAt: now.Add(time.Hour),
						Revoked:         false,
					},
					{
						KeyID:           expiredID,
						APIKeySHA256:    expiredSHA,
						ParsedExpiresAt: now.Add(-time.Minute),
						Revoked:         false,
					},
					{
						KeyID:           revokedID,
						APIKeySHA256:    revokedSHA,
						ParsedExpiresAt: now.Add(time.Hour),
						Revoked:         true,
					},
				},
			},
		},
	}

	store, err := patstore.Open(filepath.Join(t.TempDir(), "pats.json"))
	if err != nil {
		t.Fatalf("open patstore: %v", err)
	}
	if err := store.Create(patstore.Record{
		KeyID:         patID,
		UserID:        "bob",
		APIKeySHA256:  patSHA,
		CreatedAt:     now,
		ExpiresAt:     now.Add(24 * time.Hour),
		RPMLimit:      30,
		MaxConcurrent: 2,
		AllowedModels: []string{"gpt-4o"},
	}); err != nil {
		t.Fatalf("create pat: %v", err)
	}

	a := NewAuthenticator(config.NewHolder(cfg), store)

	// Valid static key
	p, gotID, err := a.Authenticate(token, now)
	if err != nil || gotID != keyID || p.UserID != "alice" || !p.AllowsModel("gpt-5") || p.AllowsModel("gpt-4o") {
		t.Fatalf("expected valid static auth, got p=%+v id=%q err=%v", p, gotID, err)
	}

	// Wrong secret
	if _, _, err := a.Authenticate("fpk_"+keyID+"_wrongsecret", now); err != ErrInvalidToken {
		t.Fatalf("expected ErrInvalidToken, got %v", err)
	}

	// Expired key
	if _, _, err := a.Authenticate(expiredToken, now); err != ErrKeyExpired {
		t.Fatalf("expected ErrKeyExpired, got %v", err)
	}

	// Revoked key
	if _, _, err := a.Authenticate(revokedToken, now); err != ErrKeyRevoked {
		t.Fatalf("expected ErrKeyRevoked, got %v", err)
	}

	// Valid dynamic PAT
	p2, gotID2, err := a.Authenticate(patToken, now)
	if err != nil || gotID2 != patID || p2.UserID != "bob" || !p2.AllowsModel("gpt-4o") {
		t.Fatalf("expected valid PAT auth, got p=%+v id=%q err=%v", p2, gotID2, err)
	}

	// Revoke dynamic PAT and verify immediate rejection
	if _, err := store.Revoke("bob", patID, now); err != nil {
		t.Fatalf("revoke pat: %v", err)
	}
	if _, _, err := a.Authenticate(patToken, now); err != ErrKeyRevoked {
		t.Fatalf("expected ErrKeyRevoked after pat revocation, got %v", err)
	}
}
