package patstore

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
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

func TestCrossInstanceWriteCoordinationAndAuditHook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pats.json")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	proxyStore, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var hookMu sync.Mutex
	var auditedRevokes []string
	proxyStore.SetExternalRevokeHook(func(rec Record) {
		hookMu.Lock()
		auditedRevokes = append(auditedRevokes, rec.KeyID)
		hookMu.Unlock()
	})

	if err := proxyStore.Create(Record{
		KeyID:        "k_alice1",
		UserID:       "alice",
		APIKeySHA256: sha,
		CreatedAt:    now,
		ExpiresAt:    now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate an external CLI process opening the same file and revoking Alice's PAT.
	cliStore, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	revokedRec, found, err := cliStore.RevokeByKeyID("k_alice1", now.Add(time.Minute))
	if err != nil || !found || !revokedRec.Revoked || revokedRec.UserID != "alice" {
		t.Fatalf("CLI RevokeByKeyID failed: found=%v err=%v rec=%+v", found, err, revokedRec)
	}

	// Before SIGHUP, another user creates a PAT through the running proxy UI.
	// Proxy must reread disk under lock so Alice's revocation is NOT overwritten.
	if err := proxyStore.Create(Record{
		KeyID:        "k_bob1",
		UserID:       "bob",
		APIKeySHA256: sha,
		CreatedAt:    now.Add(2 * time.Minute),
		ExpiresAt:    now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Verify both in-memory proxyStore and on-disk file retain Alice's revocation AND Bob's new PAT.
	gotAlice, ok := proxyStore.LookupByKeyID("k_alice1")
	if !ok || !gotAlice.Revoked {
		t.Fatalf("expected k_alice1 to remain revoked in proxyStore, got ok=%v rec=%+v", ok, gotAlice)
	}
	if _, ok := proxyStore.LookupByKeyID("k_bob1"); !ok {
		t.Fatal("expected k_bob1 to exist in proxyStore")
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := reopened.LookupByKeyID("k_alice1"); !ok || !r.Revoked {
		t.Fatalf("expected k_alice1 revoked on disk, got ok=%v rec=%+v", ok, r)
	}
	if _, ok := reopened.LookupByKeyID("k_bob1"); !ok {
		t.Fatal("expected k_bob1 persisted on disk")
	}

	// Subsequent SIGHUP reload should not duplicate the external-revoke hook notification.
	if err := proxyStore.Reload(); err != nil {
		t.Fatal(err)
	}
	hookMu.Lock()
	defer hookMu.Unlock()
	if len(auditedRevokes) != 1 || auditedRevokes[0] != "k_alice1" {
		t.Fatalf("expected external revoke hook called once for k_alice1, got %v", auditedRevokes)
	}
}

func TestReloadSerializedWithConcurrentMutations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pats.json")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	const totalKeys = 20
	for i := 0; i < totalKeys; i++ {
		if err := store.Create(Record{
			KeyID:        fmt.Sprintf("k_%02d", i),
			UserID:       "alice",
			APIKeySHA256: sha,
			CreatedAt:    now,
			ExpiresAt:    now.Add(24 * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	stopReload := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopReload:
				return
			default:
				if err := store.Reload(); err != nil {
					t.Errorf("Reload: %v", err)
				}
			}
		}
	}()

	// Revoke all keys and create new keys concurrently while Reload spins.
	for i := 0; i < totalKeys; i++ {
		ok, err := store.Revoke("alice", fmt.Sprintf("k_%02d", i), now.Add(time.Minute))
		if err != nil || !ok {
			t.Fatalf("Revoke k_%02d: ok=%v err=%v", i, ok, err)
		}
		if err := store.Create(Record{
			KeyID:        fmt.Sprintf("k_new_%02d", i),
			UserID:       "bob",
			APIKeySHA256: sha,
			CreatedAt:    now.Add(2 * time.Minute),
			ExpiresAt:    now.Add(24 * time.Hour),
		}); err != nil {
			t.Fatalf("Create k_new_%02d: %v", i, err)
		}
	}

	close(stopReload)
	wg.Wait()

	// Every revoked key MUST stay revoked and every created key MUST exist.
	for i := 0; i < totalKeys; i++ {
		rec, ok := store.LookupByKeyID(fmt.Sprintf("k_%02d", i))
		if !ok || !rec.Revoked {
			t.Fatalf("k_%02d was resurrected or lost: ok=%v rec=%+v", i, ok, rec)
		}
		if _, ok := store.LookupByKeyID(fmt.Sprintf("k_new_%02d", i)); !ok {
			t.Fatalf("k_new_%02d was lost", i)
		}
	}
}

func TestStoreRevokeAllByUserAndCountActive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pats.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	for _, rec := range []Record{
		{KeyID: "k_a1", UserID: "alice", APIKeySHA256: sha, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{KeyID: "k_a2", UserID: "alice", APIKeySHA256: sha, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{KeyID: "k_a_exp", UserID: "alice", APIKeySHA256: sha, CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)},
		{KeyID: "k_b1", UserID: "bob", APIKeySHA256: sha, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := s.Create(rec); err != nil {
			t.Fatal(err)
		}
	}

	if got := s.CountActiveByUser("alice", now); got != 2 {
		t.Fatalf("expected 2 active PATs for alice, got %d", got)
	}

	revokedCount, err := s.RevokeAllByUser("alice", now)
	if err != nil {
		t.Fatalf("RevokeAllByUser: %v", err)
	}
	if revokedCount != 2 {
		t.Fatalf("expected 2 revoked PATs for alice, got %d", revokedCount)
	}
	if got := s.CountActiveByUser("alice", now); got != 0 {
		t.Fatalf("expected 0 active PATs for alice after revoke-all, got %d", got)
	}
	if got := s.CountActiveByUser("bob", now); got != 1 {
		t.Fatalf("expected bob's PAT untouched, got %d active", got)
	}

	// Re-open to verify persistence.
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.CountActiveByUser("alice", now); got != 0 {
		t.Fatalf("expected 0 active PATs for alice after reopen, got %d", got)
	}
}
