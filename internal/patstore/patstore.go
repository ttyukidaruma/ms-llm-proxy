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

	"ms-llm-proxy/internal/filelock"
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

// Store persists user-issued PATs in a local JSON file with atomic writes,
// cross-process advisory file locking, and 0600 permissions.
// Designed for single-instance / Active-Standby deployments.
type Store struct {
	path string

	mu               sync.RWMutex
	byKeyID          map[string]Record
	onExternalRevoke func(Record)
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

	err := filelock.WithShared(s.lockPath(), func() error {
		recs, exists, rErr := s.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if exists {
			s.byKeyID = recs
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return s, nil
}

// Path returns the configured file path of the PAT store (empty if s is nil).
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// SetExternalRevokeHook registers a callback invoked whenever reloading the store
// from disk observes a PAT that transitioned to revoked externally (e.g. via CLI).
func (s *Store) SetExternalRevokeHook(fn func(Record)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onExternalRevoke = fn
	s.mu.Unlock()
}

// ErrPATLimitExceeded is returned by CreateWithLimit when a user has already reached
// the configured maximum number of active (non-revoked, non-expired) PATs.
var ErrPATLimitExceeded = errors.New("patstore: active PAT limit exceeded")

// Create persists a new PAT record atomically while coordinating with concurrent writers.
func (s *Store) Create(rec Record) error {
	return s.CreateWithLimit(rec, 0, time.Time{})
}

// CreateWithLimit atomically checks the active PAT limit for rec.UserID (when maxActive > 0)
// and persists a new PAT record under both the in-process write lock and cross-process file lock.
// If persistence fails, capacity is not consumed.
func (s *Store) CreateWithLimit(rec Record, maxActive int, now time.Time) error {
	if rec.KeyID == "" || rec.UserID == "" || rec.APIKeySHA256 == "" {
		return errors.New("patstore.Create: key_id, user_id, and api_key_sha256 are required")
	}

	var (
		newlyRevoked []Record
		hook         func(Record)
	)

	s.mu.Lock()
	err := filelock.WithExclusive(s.lockPath(), func() error {
		next, exists, rErr := s.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if !exists {
			next = cloneRecordMap(s.byKeyID)
		}
		newlyRevoked = diffNewlyRevoked(s.byKeyID, next)
		if maxActive > 0 {
			ts := now.UTC()
			if ts.IsZero() {
				ts = time.Now().UTC()
			}
			if countActiveInMap(next, rec.UserID, ts) >= maxActive {
				s.byKeyID = next
				hook = s.onExternalRevoke
				return ErrPATLimitExceeded
			}
		}
		if _, dup := next[rec.KeyID]; dup {
			return fmt.Errorf("patstore: duplicate key_id %q", rec.KeyID)
		}
		next[rec.KeyID] = cloneRecord(rec)
		if wErr := s.writeRecordsLocked(next); wErr != nil {
			return wErr
		}
		s.byKeyID = next
		hook = s.onExternalRevoke
		return nil
	})
	s.mu.Unlock()

	if err != nil {
		if errors.Is(err, ErrPATLimitExceeded) {
			notifyExternalRevokes(hook, newlyRevoked)
		}
		return err
	}
	notifyExternalRevokes(hook, newlyRevoked)
	return nil
}

// Revoke marks a user's PAT as revoked and persists the change atomically.
// Returns (true, nil) if revoked, (false, nil) if not found or owned by another user.
func (s *Store) Revoke(userID, keyID string, now time.Time) (bool, error) {
	var (
		revoked      bool
		newlyRevoked []Record
		hook         func(Record)
	)

	s.mu.Lock()
	err := filelock.WithExclusive(s.lockPath(), func() error {
		next, exists, rErr := s.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if !exists {
			next = cloneRecordMap(s.byKeyID)
		}
		newlyRevoked = diffNewlyRevoked(s.byKeyID, next)

		rec, ok := next[keyID]
		if !ok || rec.UserID != userID {
			s.byKeyID = next
			hook = s.onExternalRevoke
			return nil
		}
		if rec.Revoked {
			s.byKeyID = next
			hook = s.onExternalRevoke
			revoked = true
			return nil
		}

		ts := now.UTC()
		rec.Revoked = true
		rec.RevokedAt = &ts
		next[keyID] = rec
		if wErr := s.writeRecordsLocked(next); wErr != nil {
			return wErr
		}
		s.byKeyID = next
		hook = s.onExternalRevoke
		revoked = true
		return nil
	})
	s.mu.Unlock()

	if err != nil {
		return false, err
	}
	notifyExternalRevokes(hook, newlyRevoked)
	return revoked, nil
}

// RevokeAllByUser atomically revokes all active (non-revoked, non-expired) PATs owned by userID.
// Returns the number of newly revoked PATs.
func (s *Store) RevokeAllByUser(userID string, now time.Time) (int, error) {
	ids, err := s.RevokeAllByUserWithIDs(userID, now)
	return len(ids), err
}

// RevokeAllByUserWithIDs atomically revokes all active (non-revoked, non-expired) PATs owned by userID
// under both the in-process write lock and cross-process file lock, returning the sorted list of
// newly revoked key IDs for audit reconciliation.
func (s *Store) RevokeAllByUserWithIDs(userID string, now time.Time) ([]string, error) {
	var (
		revokedIDs   []string
		newlyRevoked []Record
		hook         func(Record)
	)

	s.mu.Lock()
	err := filelock.WithExclusive(s.lockPath(), func() error {
		next, exists, rErr := s.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if !exists {
			next = cloneRecordMap(s.byKeyID)
		}
		newlyRevoked = diffNewlyRevoked(s.byKeyID, next)

		ts := now.UTC()
		for keyID, rec := range next {
			if rec.UserID != userID || rec.Revoked {
				continue
			}
			if !rec.ExpiresAt.IsZero() && !ts.Before(rec.ExpiresAt) {
				continue
			}
			rec.Revoked = true
			t := ts
			rec.RevokedAt = &t
			next[keyID] = rec
			revokedIDs = append(revokedIDs, keyID)
		}
		if len(revokedIDs) == 0 {
			s.byKeyID = next
			hook = s.onExternalRevoke
			return nil
		}
		if wErr := s.writeRecordsLocked(next); wErr != nil {
			return wErr
		}
		s.byKeyID = next
		hook = s.onExternalRevoke
		return nil
	})
	s.mu.Unlock()

	if err != nil {
		return nil, err
	}
	notifyExternalRevokes(hook, newlyRevoked)
	slices.Sort(revokedIDs)
	return revokedIDs, nil
}

// CountActiveByUser returns the number of non-revoked, non-expired PATs owned by userID at time now.
func (s *Store) CountActiveByUser(userID string, now time.Time) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return countActiveInMap(s.byKeyID, userID, now.UTC())
}

func countActiveInMap(records map[string]Record, userID string, ts time.Time) int {
	count := 0
	for _, rec := range records {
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

// Reload reloads the PAT store from disk while holding both the in-process write lock
// and the cross-process file lock so concurrent mutations cannot be undone by a stale read.
// If reading or parsing fails, the previous in-memory records remain intact.
func (s *Store) Reload() error {
	if s == nil || s.path == "" {
		return nil
	}

	var (
		newlyRevoked []Record
		hook         func(Record)
	)

	s.mu.Lock()
	err := filelock.WithShared(s.lockPath(), func() error {
		next, exists, rErr := s.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if !exists {
			return nil
		}
		newlyRevoked = diffNewlyRevoked(s.byKeyID, next)
		s.byKeyID = next
		hook = s.onExternalRevoke
		return nil
	})
	s.mu.Unlock()

	if err != nil {
		return err
	}
	notifyExternalRevokes(hook, newlyRevoked)
	return nil
}

// ListAll returns all persisted PAT records sorted newest first.
func (s *Store) ListAll() []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Record, 0, len(s.byKeyID))
	for _, rec := range s.byKeyID {
		out = append(out, cloneRecord(rec))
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

// RevokeByKeyID administratively revokes a PAT by keyID regardless of owner.
// Returns (record, true, nil) if found and revoked (or already revoked),
// (Record{}, false, nil) if not found.
func (s *Store) RevokeByKeyID(keyID string, now time.Time) (Record, bool, error) {
	var (
		target       Record
		found        bool
		newlyRevoked []Record
		hook         func(Record)
	)

	s.mu.Lock()
	err := filelock.WithExclusive(s.lockPath(), func() error {
		next, exists, rErr := s.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if !exists {
			next = cloneRecordMap(s.byKeyID)
		}
		newlyRevoked = diffNewlyRevoked(s.byKeyID, next)

		rec, ok := next[keyID]
		if !ok {
			s.byKeyID = next
			hook = s.onExternalRevoke
			return nil
		}
		if rec.Revoked {
			s.byKeyID = next
			hook = s.onExternalRevoke
			target = cloneRecord(rec)
			found = true
			return nil
		}

		ts := now.UTC()
		rec.Revoked = true
		rec.RevokedAt = &ts
		next[keyID] = rec
		if wErr := s.writeRecordsLocked(next); wErr != nil {
			return wErr
		}
		s.byKeyID = next
		hook = s.onExternalRevoke
		target = cloneRecord(rec)
		found = true
		return nil
	})
	s.mu.Unlock()

	if err != nil {
		return Record{}, false, err
	}
	notifyExternalRevokes(hook, newlyRevoked)
	return target, found, nil
}

// RevokeByUser administratively revokes all active (non-revoked, non-expired) PATs for userID
// and returns the revoked records sorted by KeyID.
func (s *Store) RevokeByUser(userID string, now time.Time) ([]Record, error) {
	var (
		revoked      []Record
		newlyRevoked []Record
		hook         func(Record)
	)

	s.mu.Lock()
	err := filelock.WithExclusive(s.lockPath(), func() error {
		next, exists, rErr := s.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if !exists {
			next = cloneRecordMap(s.byKeyID)
		}
		newlyRevoked = diffNewlyRevoked(s.byKeyID, next)

		ts := now.UTC()
		for keyID, rec := range next {
			if rec.UserID != userID || rec.Revoked {
				continue
			}
			if !rec.ExpiresAt.IsZero() && !ts.Before(rec.ExpiresAt) {
				continue
			}
			rec.Revoked = true
			t := ts
			rec.RevokedAt = &t
			next[keyID] = rec
			revoked = append(revoked, cloneRecord(rec))
		}
		slices.SortFunc(revoked, func(a, b Record) int {
			if a.KeyID < b.KeyID {
				return -1
			}
			if a.KeyID > b.KeyID {
				return 1
			}
			return 0
		})
		if len(revoked) == 0 {
			s.byKeyID = next
			hook = s.onExternalRevoke
			return nil
		}
		if wErr := s.writeRecordsLocked(next); wErr != nil {
			return wErr
		}
		s.byKeyID = next
		hook = s.onExternalRevoke
		return nil
	})
	s.mu.Unlock()

	if err != nil {
		return nil, err
	}
	notifyExternalRevokes(hook, newlyRevoked)
	return revoked, nil
}

// Prune removes revoked or expired PAT records whose revocation/expiration timestamp is strictly before olderThan.
func (s *Store) Prune(olderThan time.Time) (int, error) {
	var (
		removedCount int
		newlyRevoked []Record
		hook         func(Record)
	)

	s.mu.Lock()
	err := filelock.WithExclusive(s.lockPath(), func() error {
		next, exists, rErr := s.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if !exists {
			next = cloneRecordMap(s.byKeyID)
		}
		newlyRevoked = diffNewlyRevoked(s.byKeyID, next)

		cutoff := olderThan.UTC()
		for keyID, rec := range next {
			shouldPrune := false
			if rec.Revoked && rec.RevokedAt != nil && rec.RevokedAt.Before(cutoff) {
				shouldPrune = true
			} else if !rec.ExpiresAt.IsZero() && rec.ExpiresAt.Before(cutoff) {
				shouldPrune = true
			}
			if shouldPrune {
				delete(next, keyID)
				removedCount++
			}
		}
		if removedCount == 0 {
			s.byKeyID = next
			hook = s.onExternalRevoke
			return nil
		}
		if wErr := s.writeRecordsLocked(next); wErr != nil {
			return wErr
		}
		s.byKeyID = next
		hook = s.onExternalRevoke
		return nil
	})
	s.mu.Unlock()

	if err != nil {
		return 0, err
	}
	notifyExternalRevokes(hook, newlyRevoked)
	return removedCount, nil
}

func (s *Store) lockPath() string {
	return s.path + ".lock"
}

func (s *Store) readDiskLocked() (map[string]Record, bool, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read patstore %q: %w", s.path, err)
	}
	recs := make(map[string]Record)
	if len(data) > 0 {
		var df diskFormat
		if err := json.Unmarshal(data, &df); err != nil {
			return nil, false, fmt.Errorf("parse patstore %q: %w", s.path, err)
		}
		for _, rec := range df.Records {
			recs[rec.KeyID] = cloneRecord(rec)
		}
	}
	return recs, true, nil
}

func (s *Store) writeRecordsLocked(byKeyID map[string]Record) error {
	recs := make([]Record, 0, len(byKeyID))
	for _, rec := range byKeyID {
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

func diffNewlyRevoked(prev, next map[string]Record) []Record {
	var out []Record
	for keyID, rec := range next {
		if !rec.Revoked {
			continue
		}
		if prevRec, ok := prev[keyID]; !ok || !prevRec.Revoked {
			out = append(out, cloneRecord(rec))
		}
	}
	slices.SortFunc(out, func(a, b Record) int {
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

func notifyExternalRevokes(hook func(Record), recs []Record) {
	if hook == nil {
		return
	}
	for _, rec := range recs {
		hook(rec)
	}
}

func cloneRecordMap(src map[string]Record) map[string]Record {
	dst := make(map[string]Record, len(src))
	for k, v := range src {
		dst[k] = cloneRecord(v)
	}
	return dst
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
