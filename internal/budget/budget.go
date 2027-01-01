package budget

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"ms-llm-proxy/internal/filelock"
)

const nanoUSDPerUSD = 1_000_000_000

var (
	ErrMonthlyBudgetExceeded = errors.New("monthly budget limit exceeded")
	ErrDailyBudgetExceeded   = errors.New("daily budget limit exceeded")
)

// ModelUsage tracks per-model monthly token and spend totals for a user.
type ModelUsage struct {
	Model            string  `json:"model"`
	MonthlyNanoUSD   int64   `json:"monthly_nano_usd"`
	MonthlySpentUSD  float64 `json:"monthly_spent_usd,omitempty"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CachedTokens     int64   `json:"cached_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	RequestCount     int64   `json:"request_count"`
}

// UserUsage stores a user's active monthly and daily cost/token accumulators.
type UserUsage struct {
	UserID           string                `json:"user_id"`
	MonthKey         string                `json:"month_key"`
	MonthlyNanoUSD   int64                 `json:"monthly_nano_usd"`
	DayKey           string                `json:"day_key"`
	DailyNanoUSD     int64                 `json:"daily_nano_usd"`
	PromptTokens     int64                 `json:"prompt_tokens"`
	CachedTokens     int64                 `json:"cached_tokens"`
	CompletionTokens int64                 `json:"completion_tokens"`
	RequestCount     int64                 `json:"request_count"`
	ByModel          map[string]ModelUsage `json:"by_model,omitempty"`
	UpdatedAt        time.Time             `json:"updated_at"`
}

// Snapshot is an immutable view of a user's current period spend and effective limits.
type Snapshot struct {
	UserID           string
	MonthKey         string
	DayKey           string
	Timezone         string
	MonthlySpentUSD  float64
	DailySpentUSD    float64
	MonthlyLimitUSD  float64
	DailyLimitUSD    float64
	PromptTokens     int64
	CachedTokens     int64
	CompletionTokens int64
	RequestCount     int64
	ByModel          []ModelUsage
}

type diskFormat struct {
	Version int         `json:"version"`
	Users   []UserUsage `json:"users"`
}

type pendingDelta struct {
	userID           string
	model            string
	now              time.Time
	loc              *time.Location
	monthKey         string
	dayKey           string
	promptTokens     int64
	cachedTokens     int64
	completionTokens int64
	costNanoUSD      int64
}

// Tracker tracks per-user monthly and daily LLM spending with optional atomic JSON persistence
// and cross-process advisory file locking.
type Tracker struct {
	path string

	mu      sync.RWMutex
	users   map[string]*UserUsage
	pending []pendingDelta
}

// Open initializes a Tracker. If path is empty, tracking is kept in memory only.
// When path is non-empty, existing usage records are loaded and future updates are
// persisted atomically with 0600 permissions.
func Open(path string) (*Tracker, error) {
	t := &Tracker{
		path:  path,
		users: make(map[string]*UserUsage),
	}
	if path == "" {
		return t, nil
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create budget store dir %q: %w", dir, err)
	}

	err := filelock.WithShared(t.lockPath(), func() error {
		users, exists, rErr := t.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if exists {
			t.users = users
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return t, nil
}

// Path returns the configured budget store path (empty if in-memory or nil).
func (t *Tracker) Path() string {
	if t == nil {
		return ""
	}
	return t.path
}

// Reload reloads the budget ledger from disk while holding both the in-process write lock
// and the cross-process file lock. If reading or parsing fails, the previous in-memory
// usage records remain intact.
func (t *Tracker) Reload() error {
	if t == nil || t.path == "" {
		return nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	return filelock.WithShared(t.lockPath(), func() error {
		next, exists, err := t.readDiskLocked()
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		applyPendingDeltas(next, t.pending)
		t.users = next
		return nil
	})
}

// CalculateCostNanoUSD computes request cost in nano-USD (1 USD = 1e9 nano-USD).
// If cachedInputPer1M is nil, cached prompt tokens are billed at inputPer1M.
func CalculateCostNanoUSD(
	promptTokens, cachedTokens, completionTokens int64,
	inputPer1M float64,
	cachedInputPer1M *float64,
	outputPer1M float64,
) int64 {
	if promptTokens < 0 {
		promptTokens = 0
	}
	if cachedTokens < 0 {
		cachedTokens = 0
	}
	if cachedTokens > promptTokens {
		cachedTokens = promptTokens
	}
	if completionTokens < 0 {
		completionTokens = 0
	}

	uncachedPrompt := promptTokens - cachedTokens
	cachedRate := inputPer1M
	if cachedInputPer1M != nil {
		cachedRate = *cachedInputPer1M
	}

	costUSD := (float64(uncachedPrompt)*inputPer1M +
		float64(cachedTokens)*cachedRate +
		float64(completionTokens)*outputPer1M) / 1_000_000.0
	if costUSD <= 0 || math.IsNaN(costUSD) || math.IsInf(costUSD, 0) {
		return 0
	}
	return USDToNanoUSD(costUSD)
}

// NanoUSDToUSD converts nano-USD to USD.
func NanoUSDToUSD(nano int64) float64 {
	return float64(nano) / float64(nanoUSDPerUSD)
}

// USDToNanoUSD converts USD to nano-USD, clamping negative or non-finite values to 0.
func USDToNanoUSD(usd float64) int64 {
	if usd <= 0 || math.IsNaN(usd) || math.IsInf(usd, 0) {
		return 0
	}
	scaled := math.Round(usd * float64(nanoUSDPerUSD))
	if scaled >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(scaled)
}

// Check verifies whether userID is within the effective monthly and daily USD limits at time now.
// Limits <= 0 are treated as unlimited.
func (t *Tracker) Check(userID string, now time.Time, loc *time.Location, monthlyLimitUSD, dailyLimitUSD float64) error {
	if t == nil || (monthlyLimitUSD <= 0 && dailyLimitUSD <= 0) {
		return nil
	}
	if loc == nil {
		loc = time.UTC
	}
	nowLocal := now.In(loc)
	monthKey := nowLocal.Format("2006-01")
	dayKey := nowLocal.Format("2006-01-02")

	var monthlyNano, dailyNano int64
	t.mu.RLock()
	if u, ok := t.users[userID]; ok {
		if u.MonthKey == monthKey {
			monthlyNano = u.MonthlyNanoUSD
		}
		if u.DayKey == dayKey {
			dailyNano = u.DailyNanoUSD
		}
	}
	t.mu.RUnlock()

	if monthlyLimitUSD > 0 {
		limitNano := USDToNanoUSD(monthlyLimitUSD)
		if monthlyNano >= limitNano {
			return fmt.Errorf("%w: spent $%.4f / $%.2f (%s %s)",
				ErrMonthlyBudgetExceeded, NanoUSDToUSD(monthlyNano), monthlyLimitUSD, monthKey, loc.String())
		}
	}
	if dailyLimitUSD > 0 {
		limitNano := USDToNanoUSD(dailyLimitUSD)
		if dailyNano >= limitNano {
			return fmt.Errorf("%w: spent $%.4f / $%.2f (%s %s)",
				ErrDailyBudgetExceeded, NanoUSDToUSD(dailyNano), dailyLimitUSD, dayKey, loc.String())
		}
	}
	return nil
}

// Record adds a completed request's token counts and cost to userID's active period totals
// and persists the store if configured.
func (t *Tracker) Record(
	userID string,
	now time.Time,
	loc *time.Location,
	promptTokens, cachedTokens, completionTokens, costNanoUSD int64,
) (Snapshot, error) {
	return t.RecordForModel(userID, "", now, loc, promptTokens, cachedTokens, completionTokens, costNanoUSD)
}

// RecordForModel adds a completed request's token counts and cost to userID's active period totals
// and optional per-model breakdown, coordinating with concurrent disk writers when backed by disk.
func (t *Tracker) RecordForModel(
	userID, model string,
	now time.Time,
	loc *time.Location,
	promptTokens, cachedTokens, completionTokens, costNanoUSD int64,
) (Snapshot, error) {
	if t == nil || userID == "" {
		return Snapshot{}, nil
	}
	if loc == nil {
		loc = time.UTC
	}
	nowLocal := now.In(loc)
	monthKey := nowLocal.Format("2006-01")
	dayKey := nowLocal.Format("2006-01-02")

	if promptTokens < 0 {
		promptTokens = 0
	}
	if cachedTokens < 0 {
		cachedTokens = 0
	}
	if cachedTokens > promptTokens {
		cachedTokens = promptTokens
	}
	if completionTokens < 0 {
		completionTokens = 0
	}
	if costNanoUSD < 0 {
		costNanoUSD = 0
	}

	// Skip persistence churn when nothing was billed or counted.
	if costNanoUSD == 0 && promptTokens == 0 && completionTokens == 0 {
		return t.GetSnapshot(userID, now, loc, 0, 0), nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.path == "" {
		snap := applyUsageDelta(t.users, userID, model, now, loc, monthKey, dayKey, promptTokens, cachedTokens, completionTokens, costNanoUSD)
		return snap, nil
	}

	cur := pendingDelta{
		userID:           userID,
		model:            model,
		now:              now,
		loc:              loc,
		monthKey:         monthKey,
		dayKey:           dayKey,
		promptTokens:     promptTokens,
		cachedTokens:     cachedTokens,
		completionTokens: completionTokens,
		costNanoUSD:      costNanoUSD,
	}

	var snap Snapshot
	callbackRan := false
	err := filelock.WithExclusive(t.lockPath(), func() error {
		callbackRan = true
		next, exists, rErr := t.readDiskLocked()
		if rErr != nil {
			// Keep in-memory quota enforcement accurate and retain delta for disk reconciliation.
			t.pending = append(t.pending, cur)
			snap = applyUsageDelta(t.users, userID, model, now, loc, monthKey, dayKey, promptTokens, cachedTokens, completionTokens, costNanoUSD)
			return rErr
		}
		if !exists {
			if len(t.pending) == 0 {
				next = cloneUsersMap(t.users)
			} else {
				next = make(map[string]*UserUsage)
				applyPendingDeltas(next, t.pending)
			}
		} else {
			applyPendingDeltas(next, t.pending)
		}
		snap = applyUsageDelta(next, userID, model, now, loc, monthKey, dayKey, promptTokens, cachedTokens, completionTokens, costNanoUSD)
		t.users = next
		if wErr := t.writeUsersLocked(next); wErr != nil {
			t.pending = append(t.pending, cur)
			return wErr
		}
		t.pending = nil
		return nil
	})
	if err != nil {
		if !callbackRan {
			// Lock acquisition itself failed before the callback ran: still retain usage in memory
			// and queue it for reconciliation once storage/locking recovers.
			t.pending = append(t.pending, cur)
			snap = applyUsageDelta(t.users, userID, model, now, loc, monthKey, dayKey, promptTokens, cachedTokens, completionTokens, costNanoUSD)
		}
		return snap, err
	}
	return snap, nil
}

func applyPendingDeltas(users map[string]*UserUsage, deltas []pendingDelta) {
	for _, d := range deltas {
		applyUsageDelta(users, d.userID, d.model, d.now, d.loc, d.monthKey, d.dayKey, d.promptTokens, d.cachedTokens, d.completionTokens, d.costNanoUSD)
	}
}

func applyUsageDelta(
	users map[string]*UserUsage,
	userID, model string,
	now time.Time,
	loc *time.Location,
	monthKey, dayKey string,
	promptTokens, cachedTokens, completionTokens, costNanoUSD int64,
) Snapshot {
	u, ok := users[userID]
	if !ok {
		u = &UserUsage{
			UserID:   userID,
			MonthKey: monthKey,
			DayKey:   dayKey,
		}
		users[userID] = u
	}

	if u.MonthKey != monthKey {
		u.MonthKey = monthKey
		u.MonthlyNanoUSD = 0
		u.PromptTokens = 0
		u.CachedTokens = 0
		u.CompletionTokens = 0
		u.RequestCount = 0
		u.ByModel = nil
	}
	if u.DayKey != dayKey {
		u.DayKey = dayKey
		u.DailyNanoUSD = 0
	}

	u.MonthlyNanoUSD = saturatingAdd(u.MonthlyNanoUSD, costNanoUSD)
	u.DailyNanoUSD = saturatingAdd(u.DailyNanoUSD, costNanoUSD)
	u.PromptTokens += promptTokens
	u.CachedTokens += cachedTokens
	u.CompletionTokens += completionTokens
	u.RequestCount++
	u.UpdatedAt = now.UTC()

	if model != "" {
		if u.ByModel == nil {
			u.ByModel = make(map[string]ModelUsage)
		}
		mu := u.ByModel[model]
		mu.Model = model
		mu.MonthlyNanoUSD = saturatingAdd(mu.MonthlyNanoUSD, costNanoUSD)
		mu.PromptTokens += promptTokens
		mu.CachedTokens += cachedTokens
		mu.CompletionTokens += completionTokens
		mu.RequestCount++
		u.ByModel[model] = mu
	}

	return Snapshot{
		UserID:           userID,
		MonthKey:         monthKey,
		DayKey:           dayKey,
		Timezone:         loc.String(),
		MonthlySpentUSD:  NanoUSDToUSD(u.MonthlyNanoUSD),
		DailySpentUSD:    NanoUSDToUSD(u.DailyNanoUSD),
		PromptTokens:     u.PromptTokens,
		CachedTokens:     u.CachedTokens,
		CompletionTokens: u.CompletionTokens,
		RequestCount:     u.RequestCount,
		ByModel:          snapshotModelBreakdown(u.ByModel),
	}
}

// GetSnapshot returns the user's current period usage and limits without mutating state.
func (t *Tracker) GetSnapshot(userID string, now time.Time, loc *time.Location, monthlyLimitUSD, dailyLimitUSD float64) Snapshot {
	if loc == nil {
		loc = time.UTC
	}
	nowLocal := now.In(loc)
	monthKey := nowLocal.Format("2006-01")
	dayKey := nowLocal.Format("2006-01-02")

	snap := Snapshot{
		UserID:          userID,
		MonthKey:        monthKey,
		DayKey:          dayKey,
		Timezone:        loc.String(),
		MonthlyLimitUSD: monthlyLimitUSD,
		DailyLimitUSD:   dailyLimitUSD,
	}
	if t == nil || userID == "" {
		return snap
	}

	t.mu.RLock()
	if u, ok := t.users[userID]; ok {
		if u.MonthKey == monthKey {
			snap.MonthlySpentUSD = NanoUSDToUSD(u.MonthlyNanoUSD)
			snap.PromptTokens = u.PromptTokens
			snap.CachedTokens = u.CachedTokens
			snap.CompletionTokens = u.CompletionTokens
			snap.RequestCount = u.RequestCount
			snap.ByModel = snapshotModelBreakdown(u.ByModel)
		}
		if u.DayKey == dayKey {
			snap.DailySpentUSD = NanoUSDToUSD(u.DailyNanoUSD)
		}
	}
	t.mu.RUnlock()

	return snap
}

// ListAll returns current-period snapshots for all tracked users, sorted by user_id.
func (t *Tracker) ListAll(now time.Time, loc *time.Location) []Snapshot {
	if t == nil {
		return nil
	}
	if loc == nil {
		loc = time.UTC
	}
	nowLocal := now.In(loc)
	monthKey := nowLocal.Format("2006-01")
	dayKey := nowLocal.Format("2006-01-02")

	t.mu.RLock()
	out := make([]Snapshot, 0, len(t.users))
	for _, u := range t.users {
		snap := Snapshot{
			UserID:   u.UserID,
			MonthKey: monthKey,
			DayKey:   dayKey,
			Timezone: loc.String(),
		}
		if u.MonthKey == monthKey {
			snap.MonthlySpentUSD = NanoUSDToUSD(u.MonthlyNanoUSD)
			snap.PromptTokens = u.PromptTokens
			snap.CachedTokens = u.CachedTokens
			snap.CompletionTokens = u.CompletionTokens
			snap.RequestCount = u.RequestCount
			snap.ByModel = snapshotModelBreakdown(u.ByModel)
		}
		if u.DayKey == dayKey {
			snap.DailySpentUSD = NanoUSDToUSD(u.DailyNanoUSD)
		}
		out = append(out, snap)
	}
	t.mu.RUnlock()

	slices.SortFunc(out, func(a, b Snapshot) int {
		if a.UserID < b.UserID {
			return -1
		}
		if a.UserID > b.UserID {
			return 1
		}
		return 0
	})
	return out
}

// ResetUser resets a user's spend accumulator for period ("daily", "monthly", or "all")
// and persists the change atomically while preserving concurrent updates for other users.
func (t *Tracker) ResetUser(userID, period string) (bool, error) {
	if t == nil || userID == "" {
		return false, nil
	}
	switch period {
	case "daily", "monthly", "all":
	default:
		return false, fmt.Errorf("invalid reset period %q (must be daily, monthly, or all)", period)
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.path == "" {
		u, ok := t.users[userID]
		if !ok {
			return false, nil
		}
		applyUserReset(u, period)
		return true, nil
	}

	var found bool
	err := filelock.WithExclusive(t.lockPath(), func() error {
		next, exists, rErr := t.readDiskLocked()
		if rErr != nil {
			return rErr
		}
		if !exists {
			next = cloneUsersMap(t.users)
		}
		u, ok := next[userID]
		if !ok {
			t.users = next
			return nil
		}
		applyUserReset(u, period)
		if wErr := t.writeUsersLocked(next); wErr != nil {
			return wErr
		}
		t.users = next
		found = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return found, nil
}

func applyUserReset(u *UserUsage, period string) {
	switch period {
	case "daily":
		u.DailyNanoUSD = 0
	case "monthly":
		u.MonthlyNanoUSD = 0
		u.PromptTokens = 0
		u.CachedTokens = 0
		u.CompletionTokens = 0
		u.RequestCount = 0
		u.ByModel = nil
	case "all":
		u.DailyNanoUSD = 0
		u.MonthlyNanoUSD = 0
		u.PromptTokens = 0
		u.CachedTokens = 0
		u.CompletionTokens = 0
		u.RequestCount = 0
		u.ByModel = nil
	}
	u.UpdatedAt = time.Now().UTC()
}

func (t *Tracker) lockPath() string {
	return t.path + ".lock"
}

func (t *Tracker) readDiskLocked() (map[string]*UserUsage, bool, error) {
	data, err := os.ReadFile(t.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read budget store %q: %w", t.path, err)
	}
	users := make(map[string]*UserUsage)
	if len(data) > 0 {
		var df diskFormat
		if err := json.Unmarshal(data, &df); err != nil {
			return nil, false, fmt.Errorf("parse budget store %q: %w", t.path, err)
		}
		for i := range df.Users {
			u := df.Users[i]
			if u.UserID == "" {
				continue
			}
			users[u.UserID] = cloneUserUsage(&u)
		}
	}
	return users, true, nil
}

func (t *Tracker) writeUsersLocked(users map[string]*UserUsage) error {
	list := make([]UserUsage, 0, len(users))
	for _, u := range users {
		cp := *cloneUserUsage(u)
		for k, v := range cp.ByModel {
			v.MonthlySpentUSD = 0 // omit derived float on disk; stored via monthly_nano_usd
			cp.ByModel[k] = v
		}
		list = append(list, cp)
	}
	slices.SortFunc(list, func(a, b UserUsage) int {
		if a.UserID < b.UserID {
			return -1
		}
		if a.UserID > b.UserID {
			return 1
		}
		return 0
	})

	payload, err := json.MarshalIndent(diskFormat{
		Version: 1,
		Users:   list,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal budget store: %w", err)
	}
	payload = append(payload, '\n')

	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("generate tmp suffix: %w", err)
	}
	tmpPath := fmt.Sprintf("%s.tmp.%s", t.path, hex.EncodeToString(suffix[:]))

	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("open temp budget store: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp budget store: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync temp budget store: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp budget store: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temp budget store: %w", err)
	}
	if err := os.Rename(tmpPath, t.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename budget store: %w", err)
	}
	return nil
}

func cloneUsersMap(src map[string]*UserUsage) map[string]*UserUsage {
	dst := make(map[string]*UserUsage, len(src))
	for k, u := range src {
		dst[k] = cloneUserUsage(u)
	}
	return dst
}

func cloneUserUsage(u *UserUsage) *UserUsage {
	cp := *u
	if len(u.ByModel) > 0 {
		cp.ByModel = make(map[string]ModelUsage, len(u.ByModel))
		for k, v := range u.ByModel {
			cp.ByModel[k] = v
		}
	}
	return &cp
}

func snapshotModelBreakdown(byModel map[string]ModelUsage) []ModelUsage {
	if len(byModel) == 0 {
		return nil
	}
	out := make([]ModelUsage, 0, len(byModel))
	for name, mu := range byModel {
		mu.Model = name
		mu.MonthlySpentUSD = NanoUSDToUSD(mu.MonthlyNanoUSD)
		out = append(out, mu)
	}
	slices.SortFunc(out, func(a, b ModelUsage) int {
		if a.MonthlyNanoUSD > b.MonthlyNanoUSD {
			return -1
		}
		if a.MonthlyNanoUSD < b.MonthlyNanoUSD {
			return 1
		}
		if a.Model < b.Model {
			return -1
		}
		if a.Model > b.Model {
			return 1
		}
		return 0
	})
	return out
}

func saturatingAdd(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}
