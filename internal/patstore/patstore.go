package patstore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// Record represents a dynamically issued Personal Access Token persisted locally.
type Record struct {
	KeyID         string     `json:"key_id"`
	UserID        string     `json:"user_id"`
	DisplayName   string     `json:"display_name,omitempty"`
	APIKeySHA256  string     `json:"api_key_sha256"`
	Label         string     `json:"label,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	Revoked       bool       `json:"revoked"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RPMLimit      int        `json:"rpm_limit"`
	TPMLimit      int        `json:"tpm_limit,omitempty"`
	MaxConcurrent int        `json:"max_concurrent_requests"`
	AllowedModels []string   `json:"allowed_models"`
}

type diskFormat struct {
	Version int      `json:"version"`
	Records []Record `json:"records"`
}

// Store persists user-issued PATs in a local JSON file with atomic writes and 0600 permissions.
// Designed for single-instance / Active-Standby deployments.
type Store struct {
	path string

	mu      sync.RWMutex
	byKeyID map[string]Record
}

// Open initializes or loads an existing PAT store at path.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("patstore path must not be empty")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create patstore dir %q: %w", dir, err)
	}

	s := &Store{
		path:    path,
		byKeyID: make(map[string]Record),
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read patstore %q: %w", path, err)
	}

	if len(data) > 0 {
		var df diskFormat
		if err := json.Unmarshal(data, &df); err != nil {
			return nil, fmt.Errorf("parse patstore %q: %w", path, err)
		}
		for _, rec := range df.Records {
			s.byKeyID[rec.KeyID] = cloneRecord(rec)
		}
	}

	return s, nil
}

// ErrPATLimitExceeded is returned by CreateWithLimit when a user has already reached
// the configured maximum number of active (non-revoked, non-expired) PATs.
var ErrPATLimitExceeded = errors.New("patstore: active PAT limit exceeded")

// Create persists a new PAT record atomically.
func (s *Store) Create(rec Record) error {
	return s.CreateWithLimit(rec, 0, time.Time{})
}

// CreateWithLimit atomically checks the active PAT limit for rec.UserID (when maxActive > 0)
// and persists a new PAT record under the same write lock.
// If persistence fails, the record is rolled back and capacity is not consumed.
func (s *Store) CreateWithLimit(rec Record, maxActive int, now time.Time) error {
	if rec.KeyID == "" || rec.UserID == "" || rec.APIKeySHA256 == "" {
		return errors.New("patstore.Create: key_id, user_id, and api_key_sha256 are required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if maxActive > 0 {
		ts := now.UTC()
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		if s.countActiveLocked(rec.UserID, ts) >= maxActive {
			return ErrPATLimitExceeded
		}
	}

	if _, exists := s.byKeyID[rec.KeyID]; exists {
		return fmt.Errorf("patstore: duplicate key_id %q", rec.KeyID)
	}
	s.byKeyID[rec.KeyID] = cloneRecord(rec)
	if err := s.saveLocked(); err != nil {
		delete(s.byKeyID, rec.KeyID)
		return err
	}
	return nil
}

// Revoke marks a user's PAT as revoked and persists the change atomically.
// Returns (true, nil) if revoked, (false, nil) if not found or owned by another user.
func (s *Store) Revoke(userID, keyID string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.byKeyID[keyID]
	if !ok || rec.UserID != userID {
		return false, nil
	}
	if rec.Revoked {
		return true, nil
	}
	prev := rec
	ts := now.UTC()
	rec.Revoked = true
	rec.RevokedAt = &ts
	s.byKeyID[keyID] = rec
	if err := s.saveLocked(); err != nil {
		s.byKeyID[keyID] = prev
		return false, err
	}
	return true, nil
}

// RevokeAllByUser atomically revokes all active (non-revoked, non-expired) PATs owned by userID.
// Returns the number of newly revoked PATs.
func (s *Store) RevokeAllByUser(userID string, now time.Time) (int, error) {
	ids, err := s.RevokeAllByUserWithIDs(userID, now)
	return len(ids), err
}

// RevokeAllByUserWithIDs atomically revokes all active (non-revoked, non-expired) PATs owned by userID
// and returns the sorted list of newly revoked key IDs for audit reconciliation.
func (s *Store) RevokeAllByUserWithIDs(userID string, now time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := now.UTC()
	prevs := make(map[string]Record)
	for keyID, rec := range s.byKeyID {
		if rec.UserID != userID || rec.Revoked {
			continue
		}
		if !rec.ExpiresAt.IsZero() && !ts.Before(rec.ExpiresAt) {
			continue
		}
		prevs[keyID] = rec
		rec.Revoked = true
		t := ts
		rec.RevokedAt = &t
		s.byKeyID[keyID] = rec
	}
	if len(prevs) == 0 {
		return nil, nil
	}
	if err := s.saveLocked(); err != nil {
		for keyID, prev := range prevs {
			s.byKeyID[keyID] = prev
		}
		return nil, err
	}
	revokedIDs := make([]string, 0, len(prevs))
	for keyID := range prevs {
		revokedIDs = append(revokedIDs, keyID)
	}
	slices.Sort(revokedIDs)
	return revokedIDs, nil
}

// CountActiveByUser returns the number of non-revoked, non-expired PATs owned by userID at time now.
func (s *Store) CountActiveByUser(userID string, now time.Time) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.countActiveLocked(userID, now.UTC())
}

func (s *Store) countActiveLocked(userID string, ts time.Time) int {
	count := 0
	for _, rec := range s.byKeyID {
		if rec.UserID != userID || rec.Revoked {
			continue
		}
		if !rec.ExpiresAt.IsZero() && !ts.Before(rec.ExpiresAt) {
			continue
		}
		count++
	}
	return count
}

// LookupByKeyID returns the PAT record for keyID if present.
func (s *Store) LookupByKeyID(keyID string) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.byKeyID[keyID]
	if !ok {
		return Record{}, false
	}
	return cloneRecord(rec), true
}

// ListByUser returns all PAT records belonging to userID, sorted newest first.
func (s *Store) ListByUser(userID string) []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []Record
	for _, rec := range s.byKeyID {
		if rec.UserID == userID {
			out = append(out, cloneRecord(rec))
		}
	}
	slices.SortFunc(out, func(a, b Record) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		if a.KeyID < b.KeyID {
			return -1
		}
		if a.KeyID > b.KeyID {
			return 1
		}
		return 0
	})
	return out
}

func (s *Store) saveLocked() error {
	recs := make([]Record, 0, len(s.byKeyID))
	for _, rec := range s.byKeyID {
		recs = append(recs, cloneRecord(rec))
	}
	slices.SortFunc(recs, func(a, b Record) int {
		if a.KeyID < b.KeyID {
			return -1
		}
		if a.KeyID > b.KeyID {
			return 1
		}
		return 0
	})

	payload, err := json.MarshalIndent(diskFormat{
		Version: 1,
		Records: recs,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal patstore: %w", err)
	}
	payload = append(payload, '\n')

	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("generate tmp suffix: %w", err)
	}
	tmpPath := fmt.Sprintf("%s.tmp.%s", s.path, hex.EncodeToString(suffix[:]))

	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("open temp patstore: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp patstore: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync temp patstore: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp patstore: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temp patstore: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename patstore: %w", err)
	}
	return nil
}

func cloneRecord(r Record) Record {
	cp := r
	if r.AllowedModels != nil {
		cp.AllowedModels = slices.Clone(r.AllowedModels)
	}
	if r.RevokedAt != nil {
		t := *r.RevokedAt
		cp.RevokedAt = &t
	}
	return cp
}
