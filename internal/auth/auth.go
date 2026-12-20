package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
)

const TokenPrefix = "fpk_"

var (
	ErrMissingToken = errors.New("missing bearer token")
	ErrInvalidToken = errors.New("invalid api key")
	ErrKeyRevoked   = errors.New("api key revoked")
	ErrKeyExpired   = errors.New("api key expired")
)

// Principal describes an authenticated user and their effective authorization policy.
type Principal struct {
	UserID        string
	KeyID         string
	RPMLimit      int
	TPMLimit      int
	MaxConcurrent int
	AllowedModels []string
	FromOIDC      bool
}

// AllowsModel reports whether the principal is authorized to call model.
func (p *Principal) AllowsModel(model string) bool {
	if p == nil {
		return false
	}
	return slices.Contains(p.AllowedModels, model) || slices.Contains(p.AllowedModels, "*")
}

// GenerateKey creates a new prefixed personal API key: fpk_<key_id>_<base64url-256bit-secret>.
// It returns the full bearer token (to display once), key_id, and the hex SHA-256 of the secret part.
func GenerateKey() (fullToken, keyID, secretSHA256Hex string, err error) {
	var idBytes [6]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", "", "", fmt.Errorf("generate key_id: %w", err)
	}
	keyID = "k_" + hex.EncodeToString(idBytes[:])

	var secretBytes [32]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return "", "", "", fmt.Errorf("generate secret: %w", err)
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes[:])
	sum := sha256.Sum256([]byte(secret))
	secretSHA256Hex = hex.EncodeToString(sum[:])
	fullToken = TokenPrefix + keyID + "_" + secret
	return fullToken, keyID, secretSHA256Hex, nil
}

// ParseToken splits "fpk_<key_id>_<secret>" safely even when Base64URL secret contains '_'.
func ParseToken(token string) (keyID, secret string, ok bool) {
	if !strings.HasPrefix(token, TokenPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(token, TokenPrefix)
	if rest == "" {
		return "", "", false
	}

	var sep int
	if strings.HasPrefix(rest, "k_") {
		// key_id has the standard "k_<hex>" prefix; locate the separator after the hex segment.
		idx := strings.IndexByte(rest[2:], '_')
		if idx <= 0 {
			return "", "", false
		}
		sep = 2 + idx
	} else {
		idx := strings.IndexByte(rest, '_')
		if idx <= 0 {
			return "", "", false
		}
		sep = idx
	}

	keyID = rest[:sep]
	secret = rest[sep+1:]
	if keyID == "" || secret == "" {
		return "", "", false
	}
	return keyID, secret, true
}

// ExtractBearer extracts the token from an HTTP Authorization header value.
func ExtractBearer(authHeader string) (string, error) {
	if strings.TrimSpace(authHeader) == "" {
		return "", ErrMissingToken
	}
	parts := strings.SplitN(strings.TrimSpace(authHeader), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", ErrInvalidToken
	}
	return strings.TrimSpace(parts[1]), nil
}

// Authenticator validates personal API keys against static config and optional local PAT store.
type Authenticator struct {
	cfgHolder *config.Holder
	patStore  *patstore.Store
}

// NewAuthenticator creates an Authenticator backed by a hot-reloadable config holder and optional PAT store.
func NewAuthenticator(cfgHolder *config.Holder, store *patstore.Store) *Authenticator {
	return &Authenticator{
		cfgHolder: cfgHolder,
		patStore:  store,
	}
}

// Authenticate validates a raw bearer token at timestamp now.
// Returns (principal, keyID, err). keyID may be non-empty even on error for audit correlation.
func (a *Authenticator) Authenticate(token string, now time.Time) (*Principal, string, error) {
	keyID, secret, ok := ParseToken(token)
	if !ok {
		return nil, "", ErrInvalidToken
	}

	computed := sha256.Sum256([]byte(secret))

	// 1. Check statically configured users (hot-reloadable via cfgHolder).
	if cfg := a.cfgHolder.Get(); cfg != nil {
		for i := range cfg.Users {
			u := &cfg.Users[i]
			for j := range u.Keys {
				k := &u.Keys[j]
				if k.KeyID != keyID {
					continue
				}
				if err := verifyKeyMaterial(computed[:], k.APIKeySHA256, k.Revoked, k.ParsedExpiresAt, now); err != nil {
					return nil, keyID, err
				}
				return &Principal{
					UserID:        u.UserID,
					KeyID:         k.KeyID,
					RPMLimit:      u.RPMLimit,
					TPMLimit:      u.TPMLimit,
					MaxConcurrent: u.MaxConcurrentRequests,
					AllowedModels: slices.Clone(u.AllowedModels),
				}, keyID, nil
			}
		}
	}

	// 2. Check dynamic local PAT store (if OIDC self-service is enabled).
	if a.patStore != nil {
		if rec, found := a.patStore.LookupByKeyID(keyID); found {
			if err := verifyKeyMaterial(computed[:], rec.APIKeySHA256, rec.Revoked, rec.ExpiresAt, now); err != nil {
				return nil, keyID, err
			}
			return &Principal{
				UserID:        rec.UserID,
				KeyID:         rec.KeyID,
				RPMLimit:      rec.RPMLimit,
				TPMLimit:      rec.TPMLimit,
				MaxConcurrent: rec.MaxConcurrent,
				AllowedModels: slices.Clone(rec.AllowedModels),
				FromOIDC:      true,
			}, keyID, nil
		}
	}

	return nil, keyID, ErrInvalidToken
}

func verifyKeyMaterial(computedSHA256 []byte, expectedHex string, revoked bool, expiresAt, now time.Time) error {
	expectedBytes, err := hex.DecodeString(expectedHex)
	if err != nil || len(expectedBytes) != sha256.Size {
		return ErrInvalidToken
	}
	if subtle.ConstantTimeCompare(computedSHA256, expectedBytes) != 1 {
		return ErrInvalidToken
	}
	if revoked {
		return ErrKeyRevoked
	}
	if !expiresAt.IsZero() && !now.Before(expiresAt) {
		return ErrKeyExpired
	}
	return nil
}
