package audit

import (
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ms-llm-proxy/internal/config"
)

var (
	ErrAuditUnavailable = errors.New("audit spool unavailable")
)

const crockfordBase32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewRequestID generates a time-sortable, ULID-compatible, path-safe request identifier.
func NewRequestID(now time.Time) string {
	msInt := now.UTC().UnixMilli()
	if msInt < 0 {
		msInt = 0
	}
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(msInt))
	var raw [16]byte
	copy(raw[:6], ts[2:])
	_, _ = rand.Read(raw[6:])

	var out [26]byte
	// Encode 48-bit timestamp (10 chars)
	out[0] = crockfordBase32[(raw[0]&224)>>5]
	out[1] = crockfordBase32[raw[0]&31]
	out[2] = crockfordBase32[(raw[1]&248)>>3]
	out[3] = crockfordBase32[((raw[1]&7)<<2)|((raw[2]&192)>>6)]
	out[4] = crockfordBase32[(raw[2]&62)>>1]
	out[5] = crockfordBase32[((raw[2]&1)<<4)|((raw[3]&240)>>4)]
	out[6] = crockfordBase32[((raw[3]&15)<<1)|((raw[4]&128)>>7)]
	out[7] = crockfordBase32[(raw[4]&124)>>2]
	out[8] = crockfordBase32[((raw[4]&3)<<3)|((raw[5]&224)>>5)]
	out[9] = crockfordBase32[raw[5]&31]

	// Encode 80-bit randomness (16 chars)
	out[10] = crockfordBase32[(raw[6]&248)>>3]
	out[11] = crockfordBase32[((raw[6]&7)<<2)|((raw[7]&192)>>6)]
	out[12] = crockfordBase32[(raw[7]&62)>>1]
	out[13] = crockfordBase32[((raw[7]&1)<<4)|((raw[8]&240)>>4)]
	out[14] = crockfordBase32[((raw[8]&15)<<1)|((raw[9]&128)>>7)]
	out[15] = crockfordBase32[(raw[9]&124)>>2]
	out[16] = crockfordBase32[((raw[9]&3)<<3)|((raw[10]&224)>>5)]
	out[17] = crockfordBase32[raw[10]&31]
	out[18] = crockfordBase32[(raw[11]&248)>>3]
	out[19] = crockfordBase32[((raw[11]&7)<<2)|((raw[12]&192)>>6)]
	out[20] = crockfordBase32[(raw[12]&62)>>1]
	out[21] = crockfordBase32[((raw[12]&1)<<4)|((raw[13]&240)>>4)]
	out[22] = crockfordBase32[((raw[13]&15)<<1)|((raw[14]&128)>>7)]
	out[23] = crockfordBase32[(raw[14]&124)>>2]
	out[24] = crockfordBase32[((raw[14]&3)<<3)|((raw[15]&224)>>5)]
	out[25] = crockfordBase32[raw[15]&31]

	return "req_" + string(out[:])
}

var sensitiveHeaders = map[string]struct{}{
	"authorization":             {},
	"proxy-authorization":       {},
	"cookie":                    {},
	"set-cookie":                {},
	"api-key":                   {},
	"x-api-key":                 {},
	"ocp-apim-subscription-key": {},
	"x-auth-token":              {},
}

// SanitizeHeaders removes authentication and secret-bearing headers before persisting Layer 2 payloads.
func SanitizeHeaders(h http.Header) map[string][]string {
	if h == nil {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		if _, secret := sensitiveHeaders[strings.ToLower(k)]; secret {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

// DataPlaneEntry holds Layer 1 audit metadata for an LLM request.
type DataPlaneEntry struct {
	Timestamp          time.Time
	RequestID          string
	UserID             string
	KeyID              string
	RemoteAddr         string
	EndpointPath       string
	ModelRequested     string
	ModelServed        string
	ModelDeployment    string
	APIStyle           string
	StatusCode         int
	Outcome            string
	LatencyMS          int64
	HasUpstreamTTFB    bool
	UpstreamTTFBMS     int64
	PromptTokens       int64
	CachedPromptTokens int64
	CompletionTokens   int64
	EstimatedCostUSD   float64
	MonthlySpentUSD    float64
	RequestBytes       int64
	ResponseBytes      int64
	AttemptedRetries   int
	AttemptedFallbacks int
	GuardrailAction    string
	GuardrailRules     []string
	Aborted            bool
	ResponseTruncated  bool
	AuditStatus        string
	PayloadFile        string
	PayloadSHA256      string
	ErrorDetail        string
}

// PayloadRecord holds Layer 2 prompt/response bodies persisted as gzip-compressed JSON.
type PayloadRecord struct {
	RequestID         string              `json:"request_id"`
	Timestamp         time.Time           `json:"timestamp"`
	UserID            string              `json:"user_id"`
	KeyID             string              `json:"key_id"`
	EndpointPath      string              `json:"endpoint_path"`
	ModelRequested    string              `json:"model_requested"`
	ModelServed       string              `json:"model_served,omitempty"`
	ModelDeployment   string              `json:"model_deployment"`
	RequestHeaders    map[string][]string `json:"request_headers,omitempty"`
	RequestBody       string              `json:"request_body"`
	ResponseStatus    int                 `json:"response_status"`
	ResponseBody      string              `json:"response_body"`
	Aborted           bool                `json:"aborted"`
	ResponseTruncated bool                `json:"response_truncated"`
}

type job struct {
	entry   DataPlaneEntry
	payload *PayloadRecord
}

// Logger coordinates Layer 1 slog JSON emission and Layer 2 atomic gzip spool persistence.
type Logger struct {
	cfg          config.AuditConfig
	slog         *slog.Logger
	queue        chan job
	wg           sync.WaitGroup
	queueMu      sync.RWMutex
	spoolMu      sync.RWMutex
	closed       bool
	shutdownCh   chan struct{}
	shutdownOnce sync.Once

	healthMu          sync.Mutex
	unhealthy         bool
	consecutiveErrors int
	droppedCount      atomic.Int64

	chainMu        sync.Mutex
	chainSessionID string
	chainSeq       uint64
	chainPrevHash  string
	chainHMACKey   []byte

	// Injectable for deterministic testing of disk-full conditions.
	freeBytesFn func(dir string) (uint64, error)
}

// GenesisChainHash is the initial previous-hash value for sequence 1 in a Layer 1 hash chain.
const GenesisChainHash = "0000000000000000000000000000000000000000000000000000000000000000"

// MinChainHMACKeyBytes is the minimum allowed length in bytes for an audit chain HMAC key.
const MinChainHMACKeyBytes = 16

// LoadChainHMACKey loads and validates the audit chain HMAC secret from systemd credentials or env.
func LoadChainHMACKey(envName string) ([]byte, error) {
	secret, err := config.LoadSecret(envName)
	if err != nil {
		return nil, fmt.Errorf("load audit chain HMAC key (%s): %w", envName, err)
	}
	if len(secret) < MinChainHMACKeyBytes {
		return nil, fmt.Errorf("audit chain HMAC key (%s) must be at least %d bytes", envName, MinChainHMACKeyBytes)
	}
	return []byte(secret), nil
}

// New creates and starts a 2-tier Audit Logger.
func New(cfg config.AuditConfig, logger *slog.Logger) (*Logger, error) {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stdout, nil))
	}
	var hmacKey []byte
	var chainSessionID string
	if cfg.EnableHashChain {
		var sb [16]byte
		if _, err := rand.Read(sb[:]); err != nil {
			return nil, fmt.Errorf("generate audit chain session ID: %w", err)
		}
		chainSessionID = hex.EncodeToString(sb[:])
		if strings.TrimSpace(cfg.ChainHMACKeyEnv) != "" {
			var err error
			hmacKey, err = LoadChainHMACKey(cfg.ChainHMACKeyEnv)
			if err != nil {
				return nil, err
			}
		}
	}
	if cfg.EnablePayloadCapture {
		if err := os.MkdirAll(cfg.PayloadSpoolDir, 0o700); err != nil {
			return nil, fmt.Errorf("create payload spool dir %q: %w", cfg.PayloadSpoolDir, err)
		}
		//nolint:gosec // G302: PayloadSpoolDir is a directory requiring 0700 (owner rwx)
		if err := os.Chmod(cfg.PayloadSpoolDir, 0o700); err != nil {
			return nil, fmt.Errorf("chmod payload spool dir %q: %w", cfg.PayloadSpoolDir, err)
		}
	}

	qSize := cfg.AsyncQueueSize
	if qSize <= 0 {
		qSize = 256
	}
	workers := cfg.WorkerCount
	if workers <= 0 {
		workers = 4
	}

	l := &Logger{
		cfg:            cfg,
		slog:           logger,
		queue:          make(chan job, qSize),
		shutdownCh:     make(chan struct{}),
		chainSessionID: chainSessionID,
		chainPrevHash:  GenesisChainHash,
		chainHMACKey:   hmacKey,
		freeBytesFn:    defaultFreeBytes,
	}

	if cfg.EnablePayloadCapture && cfg.FailureMode != config.FailureModeStrictFailClosed {
		for i := 0; i < workers; i++ {
			l.wg.Add(1)
			go l.worker()
		}
	}

	if cfg.EnablePayloadCapture && cfg.RetentionDays > 0 {
		l.wg.Add(1)
		go l.retentionLoop()
	}

	return l, nil
}

// Config returns the startup AuditConfig used by this Logger.
func (l *Logger) Config() config.AuditConfig {
	return l.cfg
}

// SetFreeBytesFunc overrides free-space detection (intended for tests).
func (l *Logger) SetFreeBytesFunc(fn func(dir string) (uint64, error)) {
	l.healthMu.Lock()
	l.freeBytesFn = fn
	l.healthMu.Unlock()
}

// IsHealthy reports whether the audit spool is currently healthy (used by /readyz).
func (l *Logger) IsHealthy() bool {
	if !l.cfg.EnablePayloadCapture {
		return true
	}
	if err := l.checkDiskSpace(); err != nil {
		l.setHealth(false, err.Error())
		return false
	}
	l.healthMu.Lock()
	unhealthy := l.unhealthy
	l.healthMu.Unlock()
	if unhealthy {
		if err := l.probeWritable(); err == nil {
			l.setHealth(true, "spool recovered")
			return true
		}
		return false
	}
	return true
}

// DroppedCount returns the number of dropped Layer 2 payloads since startup.
func (l *Logger) DroppedCount() int64 {
	return l.droppedCount.Load()
}

// QueueLength returns the current number of buffered Layer 2 audit jobs waiting for persistence.
func (l *Logger) QueueLength() int {
	if l == nil {
		return 0
	}
	return len(l.queue)
}

// QueueCapacity returns the configured capacity of the Layer 2 async audit queue.
func (l *Logger) QueueCapacity() int {
	if l == nil {
		return 0
	}
	return cap(l.queue)
}

// SpoolFreeBytes returns the available bytes on the Layer 2 spool filesystem when payload capture is enabled.
func (l *Logger) SpoolFreeBytes() (uint64, bool) {
	if l == nil || !l.cfg.EnablePayloadCapture || strings.TrimSpace(l.cfg.PayloadSpoolDir) == "" {
		return 0, false
	}
	l.healthMu.Lock()
	fn := l.freeBytesFn
	l.healthMu.Unlock()
	if fn == nil {
		return 0, false
	}
	free, err := fn(l.cfg.PayloadSpoolDir)
	if err != nil {
		return 0, false
	}
	return free, true
}

func (l *Logger) isShuttingDown() bool {
	if l == nil || l.shutdownCh == nil {
		return false
	}
	select {
	case <-l.shutdownCh:
		return true
	default:
		return false
	}
}

// PruneExpired removes Layer 2 spool YYYY/MM/DD date directories strictly older than
// audit.retention_days relative to now (UTC). When retention_days <= 0, no files are deleted.
func (l *Logger) PruneExpired(now time.Time) (int, error) {
	if l == nil || !l.cfg.EnablePayloadCapture || l.cfg.RetentionDays <= 0 || strings.TrimSpace(l.cfg.PayloadSpoolDir) == "" {
		return 0, nil
	}
	if l.cfg.RetentionDays > config.MaxAuditRetentionDays {
		return 0, fmt.Errorf("invalid audit retention_days %d (max %d)", l.cfg.RetentionDays, config.MaxAuditRetentionDays)
	}

	today := now.UTC().Truncate(24 * time.Hour)
	cutoff := today.AddDate(0, 0, -l.cfg.RetentionDays)
	if !cutoff.Before(today) {
		return 0, fmt.Errorf("invalid audit retention cutoff computed for retention_days=%d", l.cfg.RetentionDays)
	}

	if l.isShuttingDown() {
		return 0, nil
	}
	years, err := os.ReadDir(l.cfg.PayloadSpoolDir)
	if err != nil {
		return 0, fmt.Errorf("read spool dir: %w", err)
	}

	removedDirs := 0
	var firstErr error
	for _, yEnt := range years {
		if l.isShuttingDown() {
			break
		}
		if !yEnt.IsDir() || len(yEnt.Name()) != 4 || !isAllASCII(yEnt.Name()) {
			continue
		}
		yearPath := filepath.Join(l.cfg.PayloadSpoolDir, yEnt.Name())
		months, mErr := os.ReadDir(yearPath)
		if mErr != nil {
			if firstErr == nil {
				firstErr = mErr
			}
			continue
		}
		for _, mEnt := range months {
			if l.isShuttingDown() {
				break
			}
			if !mEnt.IsDir() || len(mEnt.Name()) != 2 || !isAllASCII(mEnt.Name()) {
				continue
			}
			monthNum, convErr := strconv.Atoi(mEnt.Name())
			if convErr != nil || monthNum < 1 || monthNum > 12 {
				continue
			}
			monthPath := filepath.Join(yearPath, mEnt.Name())
			days, dErr := os.ReadDir(monthPath)
			if dErr != nil {
				if firstErr == nil {
					firstErr = dErr
				}
				continue
			}
			for _, dEnt := range days {
				if l.isShuttingDown() {
					break
				}
				if !dEnt.IsDir() || len(dEnt.Name()) != 2 || !isAllASCII(dEnt.Name()) {
					continue
				}
				dayTime, parseErr := time.Parse("2006/01/02", yEnt.Name()+"/"+mEnt.Name()+"/"+dEnt.Name())
				if parseErr != nil {
					continue
				}
				if dayTime.Before(cutoff) {
					dayPath := filepath.Join(monthPath, dEnt.Name())
					l.spoolMu.Lock()
					var rmErr error
					if !l.isShuttingDown() {
						rmErr = os.RemoveAll(dayPath)
					}
					l.spoolMu.Unlock()
					if l.isShuttingDown() {
						break
					}
					if rmErr != nil {
						if firstErr == nil {
							firstErr = rmErr
						}
						continue
					}
					removedDirs++
				}
			}
			if l.isShuttingDown() {
				break
			}
			// Remove month dir only if completely empty, synchronized with payload writers.
			l.spoolMu.Lock()
			if !l.isShuttingDown() {
				_ = os.Remove(monthPath)
			}
			l.spoolMu.Unlock()
		}
		if l.isShuttingDown() {
			break
		}
		l.spoolMu.Lock()
		if !l.isShuttingDown() {
			_ = os.Remove(yearPath)
		}
		l.spoolMu.Unlock()
	}

	if removedDirs > 0 {
		l.LogControl(slog.LevelInfo, "audit_spool_pruned", "system", "", "success",
			fmt.Sprintf("removed_dirs=%d cutoff=%s", removedDirs, cutoff.Format("2006-01-02")))
	}
	return removedDirs, firstErr
}

func (l *Logger) retentionLoop() {
	defer l.wg.Done()
	// Run initial startup cleanup asynchronously so New() returns immediately.
	if !l.isShuttingDown() {
		if _, err := l.PruneExpired(time.Now().UTC()); err != nil {
			l.LogControl(slog.LevelWarn, "audit_spool_pruned", "system", "", "error", err.Error())
		}
	}
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-l.shutdownCh:
			return
		case now := <-ticker.C:
			if _, err := l.PruneExpired(now.UTC()); err != nil {
				l.LogControl(slog.LevelWarn, "audit_spool_pruned", "system", "", "error", err.Error())
			}
		}
	}
}

func isAllASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

// CheckAdmission validates whether a new LLM request may proceed under the configured failure_mode.
func (l *Logger) CheckAdmission(ctx context.Context) error {
	if !l.cfg.EnablePayloadCapture {
		return nil
	}

	// Verify disk space first.
	if err := l.checkDiskSpace(); err != nil {
		l.setHealth(false, err.Error())
		if l.cfg.FailureMode == config.FailureModeFailOpen {
			return nil
		}
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}

	// Check sticky unhealthy state; attempt recovery probe if disk space is okay.
	l.healthMu.Lock()
	unhealthy := l.unhealthy
	l.healthMu.Unlock()
	if unhealthy {
		if err := l.probeWritable(); err != nil {
			if l.cfg.FailureMode == config.FailureModeFailOpen {
				return nil
			}
			return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
		l.setHealth(true, "spool write probe succeeded")
	}

	switch l.cfg.FailureMode {
	case config.FailureModeStrictFailClosed:
		if err := l.probeWritable(); err != nil {
			l.setHealth(false, err.Error())
			return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
		return nil

	case config.FailureModeGracefulFailClosed:
		if cap(l.queue) > 0 && len(l.queue) >= cap(l.queue) {
			wait := time.Duration(l.cfg.QueueWaitTimeoutSec) * time.Second
			deadline := time.NewTimer(wait)
			defer deadline.Stop()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for len(l.queue) >= cap(l.queue) {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-deadline.C:
					return fmt.Errorf("%w: audit queue full after %s", ErrAuditUnavailable, wait)
				case <-ticker.C:
				}
			}
		}
		return nil

	case config.FailureModeFailOpen:
		return nil
	default:
		return nil
	}
}

// LogControl emits a Control Plane audit event to Layer 1 (slog JSON).
func (l *Logger) LogControl(level slog.Level, action, actor, targetKeyID, result, detail string) {
	attrs := []slog.Attr{
		slog.String("event_type", "control_event"),
		slog.String("action", action),
		slog.String("actor", actor),
		slog.String("target_key_id", targetKeyID),
		slog.String("result", result),
		slog.String("detail", detail),
	}
	l.emitRecord(level, "control_event", attrs)
}

// LogMetaOnly emits a Layer 1 Data Plane audit event without Layer 2 payload persistence
// (used for 401/403/429/503 rejections or when payload capture is disabled).
func (l *Logger) LogMetaOnly(entry DataPlaneEntry) {
	if entry.AuditStatus == "" {
		entry.AuditStatus = "meta_only"
	}
	l.emitDataPlane(slog.LevelInfo, entry)
}

// Record persists the Layer 2 payload (if enabled) and emits the correlated Layer 1 audit log.
// In strict_fail_closed mode, persistence happens synchronously and returns any persistence error.
func (l *Logger) Record(entry DataPlaneEntry, payload *PayloadRecord) error {
	if !l.cfg.EnablePayloadCapture || payload == nil {
		if entry.AuditStatus == "" {
			if !l.cfg.EnablePayloadCapture {
				entry.AuditStatus = "disabled"
			} else {
				entry.AuditStatus = "meta_only"
			}
		}
		l.emitDataPlane(slog.LevelInfo, entry)
		return nil
	}

	if l.cfg.FailureMode == config.FailureModeStrictFailClosed {
		return l.processJob(job{entry: entry, payload: payload})
	}

	j := job{entry: entry, payload: payload}

	l.queueMu.RLock()
	if l.closed {
		l.queueMu.RUnlock()
		// During shutdown fallback to synchronous persistence so nothing is lost.
		return l.processJob(j)
	}

	switch l.cfg.FailureMode {
	case config.FailureModeGracefulFailClosed:
		wait := time.Duration(l.cfg.QueueWaitTimeoutSec) * time.Second
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case l.queue <- j:
			l.queueMu.RUnlock()
			return nil
		case <-l.shutdownCh:
			l.queueMu.RUnlock()
			return l.processJob(j)
		case <-timer.C:
			l.queueMu.RUnlock()
			l.droppedCount.Add(1)
			l.setHealth(false, "audit queue saturated during enqueue")
			entry.AuditStatus = "dropped"
			entry.ErrorDetail = "audit queue wait timeout exceeded"
			l.emitDataPlane(slog.LevelError, entry)
			return ErrAuditUnavailable
		}

	case config.FailureModeFailOpen:
		select {
		case l.queue <- j:
			l.queueMu.RUnlock()
			return nil
		default:
			l.queueMu.RUnlock()
			l.droppedCount.Add(1)
			entry.AuditStatus = "dropped"
			entry.ErrorDetail = "audit queue full (fail_open)"
			l.emitDataPlane(slog.LevelWarn, entry)
			return nil
		}

	default:
		select {
		case l.queue <- j:
			l.queueMu.RUnlock()
			return nil
		case <-l.shutdownCh:
			l.queueMu.RUnlock()
			return l.processJob(j)
		}
	}
}

// Shutdown drains all queued payloads to disk and waits for workers to exit.
func (l *Logger) Shutdown(ctx context.Context) error {
	alreadyClosed := true
	l.shutdownOnce.Do(func() {
		alreadyClosed = false
		close(l.shutdownCh)
		l.queueMu.Lock()
		l.closed = true
		close(l.queue)
		l.queueMu.Unlock()
	})
	if alreadyClosed {
		return nil
	}

	done := make(chan struct{})
	go func() {
		l.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *Logger) worker() {
	defer l.wg.Done()
	for j := range l.queue {
		_ = l.processJob(j)
	}
}

func (l *Logger) processJob(j job) error {
	relPath, shaHex, err := l.writePayloadAtomic(j.entry.Timestamp, j.entry.RequestID, j.payload)
	if err != nil {
		l.recordWriteError(err)
		j.entry.AuditStatus = "write_failed"
		j.entry.ErrorDetail = err.Error()
		level := slog.LevelError
		if l.cfg.FailureMode == config.FailureModeFailOpen {
			level = slog.LevelWarn
		}
		l.emitDataPlane(level, j.entry)
		return err
	}

	l.recordWriteSuccess()
	j.entry.AuditStatus = "persisted"
	j.entry.PayloadFile = relPath
	j.entry.PayloadSHA256 = shaHex
	l.emitDataPlane(slog.LevelInfo, j.entry)
	return nil
}

func (l *Logger) writePayloadAtomic(ts time.Time, requestID string, payload *PayloadRecord) (relPath, sha256Hex string, err error) {
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}
	l.spoolMu.RLock()
	defer l.spoolMu.RUnlock()

	dateRel := filepath.Join(ts.Format("2006"), ts.Format("01"), ts.Format("02"))
	dirPath := filepath.Join(l.cfg.PayloadSpoolDir, dateRel)
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		return "", "", fmt.Errorf("mkdir spool date dir: %w", err)
	}

	fileName := requestID + ".json.gz"
	relPath = filepath.ToSlash(filepath.Join(dateRel, fileName))
	finalPath := filepath.Join(dirPath, fileName)

	var randSuffix [6]byte
	_, _ = rand.Read(randSuffix[:])
	tmpPath := filepath.Join(dirPath, fmt.Sprintf(".%s.%s.tmp", requestID, hex.EncodeToString(randSuffix[:])))

	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", fmt.Errorf("create tmp payload file: %w", err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}

	hasher := sha256.New()
	mw := io.MultiWriter(f, hasher)
	gz := gzip.NewWriter(mw)
	enc := json.NewEncoder(gz)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		_ = gz.Close()
		cleanup()
		return "", "", fmt.Errorf("encode gzip payload: %w", err)
	}
	if err := gz.Close(); err != nil {
		cleanup()
		return "", "", fmt.Errorf("close gzip writer: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return "", "", fmt.Errorf("fsync payload file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", fmt.Errorf("close payload file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", fmt.Errorf("chmod payload file: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", fmt.Errorf("rename payload file: %w", err)
	}

	return relPath, hex.EncodeToString(hasher.Sum(nil)), nil
}

func (l *Logger) emitDataPlane(level slog.Level, e DataPlaneEntry) {
	attrs := []slog.Attr{
		slog.String("event_type", "llm_request"),
		slog.String("request_id", e.RequestID),
		slog.String("user_id", e.UserID),
		slog.String("key_id", e.KeyID),
		slog.String("remote_addr", e.RemoteAddr),
		slog.String("endpoint_path", e.EndpointPath),
		slog.String("model_requested", e.ModelRequested),
		slog.String("model_deployment", e.ModelDeployment),
		slog.String("api_style", e.APIStyle),
		slog.Int("status_code", e.StatusCode),
		slog.String("outcome", e.Outcome),
		slog.Int64("latency_ms", e.LatencyMS),
		slog.Int64("prompt_tokens", e.PromptTokens),
		slog.Int64("cached_prompt_tokens", e.CachedPromptTokens),
		slog.Int64("completion_tokens", e.CompletionTokens),
		slog.Float64("estimated_cost_usd", e.EstimatedCostUSD),
		slog.Float64("monthly_spent_usd", e.MonthlySpentUSD),
		slog.Int64("request_bytes", e.RequestBytes),
		slog.Int64("response_bytes", e.ResponseBytes),
		slog.Bool("aborted", e.Aborted),
		slog.Bool("response_truncated", e.ResponseTruncated),
		slog.String("audit_status", e.AuditStatus),
		slog.String("payload_file", e.PayloadFile),
		slog.String("payload_sha256", e.PayloadSHA256),
	}
	if e.HasUpstreamTTFB {
		attrs = append(attrs, slog.Int64("upstream_ttfb_ms", e.UpstreamTTFBMS))
	}
	if e.ModelServed != "" && e.ModelServed != e.ModelRequested {
		attrs = append(attrs, slog.String("model_served", e.ModelServed))
	}
	if e.AttemptedRetries > 0 {
		attrs = append(attrs, slog.Int("attempted_retries", e.AttemptedRetries))
	}
	if e.AttemptedFallbacks > 0 {
		attrs = append(attrs, slog.Int("attempted_fallbacks", e.AttemptedFallbacks))
	}
	if e.GuardrailAction != "" && len(e.GuardrailRules) > 0 {
		attrs = append(attrs,
			slog.String("guardrail_action", e.GuardrailAction),
			slog.Any("guardrail_rules", e.GuardrailRules),
		)
	}
	if e.ErrorDetail != "" {
		attrs = append(attrs, slog.String("error_detail", e.ErrorDetail))
	}
	l.emitRecord(level, "llm_request", attrs)
}

func (l *Logger) emitRecord(level slog.Level, msg string, attrs []slog.Attr) {
	if !l.cfg.EnableHashChain {
		l.slog.LogAttrs(context.Background(), level, msg, attrs...)
		return
	}

	l.chainMu.Lock()
	defer l.chainMu.Unlock()

	l.chainSeq++
	seq := l.chainSeq
	prev := l.chainPrevHash
	sessionID := l.chainSessionID

	fields := make(map[string]any, len(attrs)+5)
	fields["level"] = level.String()
	fields["msg"] = msg
	fields["chain_session_id"] = sessionID
	fields["chain_seq"] = seq
	fields["chain_prev_hash"] = prev
	for _, a := range attrs {
		fields[a.Key] = a.Value.Any()
	}

	hashHex, err := ComputeChainHash(fields, l.chainHMACKey)
	if err == nil {
		l.chainPrevHash = hashHex
		attrs = append(attrs,
			slog.String("chain_session_id", sessionID),
			slog.Uint64("chain_seq", seq),
			slog.String("chain_prev_hash", prev),
			slog.String("chain_hash", hashHex),
		)
	}
	l.slog.LogAttrs(context.Background(), level, msg, attrs...)
}

// ComputeChainHash computes the deterministic SHA-256 (or HMAC-SHA256 when hmacKey is non-empty)
// digest over canonical JSON fields of a Layer 1 audit entry, excluding transport-added "time"
// and the "chain_hash" field itself.
func ComputeChainHash(fields map[string]any, hmacKey []byte) (string, error) {
	clean := make(map[string]any, len(fields))
	for k, v := range fields {
		if k == "time" || k == "chain_hash" {
			continue
		}
		clean[k] = v
	}
	canonical, err := json.Marshal(clean)
	if err != nil {
		return "", fmt.Errorf("marshal canonical chain entry: %w", err)
	}
	if len(hmacKey) > 0 {
		mac := hmac.New(sha256.New, hmacKey)
		_, _ = mac.Write(canonical)
		return hex.EncodeToString(mac.Sum(nil)), nil
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func (l *Logger) recordWriteError(err error) {
	l.healthMu.Lock()
	l.consecutiveErrors++
	threshold := l.cfg.MaxConsecutiveErrors
	if l.cfg.FailureMode == config.FailureModeStrictFailClosed {
		threshold = 1
	}
	becameUnhealthy := !l.unhealthy && l.consecutiveErrors >= threshold
	if becameUnhealthy {
		l.unhealthy = true
	}
	l.healthMu.Unlock()

	if becameUnhealthy {
		l.LogControl(slog.LevelError, "audit_health_changed", "system", "", "unhealthy", err.Error())
	}
}

func (l *Logger) recordWriteSuccess() {
	l.healthMu.Lock()
	l.consecutiveErrors = 0
	becameHealthy := l.unhealthy
	if becameHealthy {
		l.unhealthy = false
	}
	l.healthMu.Unlock()

	if becameHealthy {
		l.LogControl(slog.LevelInfo, "audit_health_changed", "system", "", "healthy", "payload write succeeded")
	}
}

func (l *Logger) setHealth(healthy bool, detail string) {
	l.healthMu.Lock()
	changed := l.unhealthy == healthy
	l.unhealthy = !healthy
	if healthy {
		l.consecutiveErrors = 0
	}
	l.healthMu.Unlock()

	if changed {
		if healthy {
			l.LogControl(slog.LevelInfo, "audit_health_changed", "system", "", "healthy", detail)
		} else {
			l.LogControl(slog.LevelError, "audit_health_changed", "system", "", "unhealthy", detail)
		}
	}
}

func (l *Logger) checkDiskSpace() error {
	if l.cfg.MinFreeBytes == 0 {
		return nil
	}
	l.healthMu.Lock()
	fn := l.freeBytesFn
	l.healthMu.Unlock()

	free, err := fn(l.cfg.PayloadSpoolDir)
	if err != nil {
		return fmt.Errorf("statfs spool dir: %w", err)
	}
	if free < l.cfg.MinFreeBytes {
		return fmt.Errorf("spool free space %d bytes below min_free_bytes %d", free, l.cfg.MinFreeBytes)
	}
	return nil
}

func (l *Logger) probeWritable() error {
	var b [6]byte
	_, _ = rand.Read(b[:])
	probePath := filepath.Join(l.cfg.PayloadSpoolDir, ".probe-"+hex.EncodeToString(b[:]))
	f, err := os.OpenFile(probePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_ = f.Close()
	_ = os.Remove(probePath)
	return nil
}

func defaultFreeBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, errors.New("invalid filesystem block size")
	}
	return st.Bavail * uint64(st.Bsize), nil
}
