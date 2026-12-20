package patstore

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreLifecycleAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "pats.json")

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	rec := Record{
		KeyID:         "k_abcd1234",
		UserID:        "alice",
		APIKeySHA256:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		Label:         "laptop",
		CreatedAt:     now,
		ExpiresAt:     now.Add(24 * time.Hour),
		RPMLimit:      60,
		MaxConcurrent: 4,
		AllowedModels: []string{"gpt-5"},
	}

	if err := s.Create(rec); err != nil {
		t.Fatalf("Create: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat patstore file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected file mode 0600, got %o", perm)
	}

	// Re-open from disk to verify persistence.
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("re-open: %v", err)
	}
	got, ok := s2.LookupByKeyID("k_abcd1234")
	if !ok {
		t.Fatal("expected key to exist after reopen")
	}
	if got.UserID != "alice" || got.Revoked {
		t.Fatalf("unexpected record: %+v", got)
	}

	// Other user cannot revoke alice's key.
	revoked, err := s2.Revoke("bob", "k_abcd1234", now.Add(time.Minute))
	if err != nil || revoked {
		t.Fatalf("bob should not revoke alice's key: revoked=%v err=%v", revoked, err)
	}

	// Alice revokes her own key.
	revoked, err = s2.Revoke("alice", "k_abcd1234", now.Add(2*time.Minute))
	if err != nil || !revoked {
		t.Fatalf("alice revoke failed: revoked=%v err=%v", revoked, err)
	}

	// Verify revocation persists across reopen.
	s3, err := Open(path)
	if err != nil {
		t.Fatalf("re-open 3: %v", err)
	}
	got3, ok := s3.LookupByKeyID("k_abcd1234")
	if !ok || !got3.Revoked || got3.RevokedAt == nil {
		t.Fatalf("expected revoked record after reopen, got %+v", got3)
	}
}
