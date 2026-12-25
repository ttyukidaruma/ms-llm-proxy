package audit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// VerifyOptions controls Layer 1 / Layer 2 audit verification behavior.
type VerifyOptions struct {
	SpoolDir            string
	CheckOrphans        bool
	VerifyChain         bool
	AllowSessionRestart bool
	ChainHMACKey        []byte
	// ChainHMACKeys lists candidate HMAC keys for key-rotation verification across sessions.
	// Each session pins to the first matching candidate key and must use that key consistently.
	ChainHMACKeys [][]byte
}

// VerifyIssue describes a single integrity, tamper, or corruption finding.
type VerifyIssue struct {
	Line      int    `json:"line,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	File      string `json:"file,omitempty"`
	Category  string `json:"category"`
	Message   string `json:"message"`
}

// VerifyReport summarizes the audit integrity verification result.
type VerifyReport struct {
	TotalLines           int           `json:"total_lines"`
	DataPlaneEvents      int           `json:"data_plane_events"`
	ControlEvents        int           `json:"control_events"`
	VerifiedPayloads     int           `json:"verified_payloads"`
	VerifiedChainEntries int           `json:"verified_chain_entries"`
	ChainSessions        int           `json:"chain_sessions,omitempty"`
	OrphanFiles          []string      `json:"orphan_files,omitempty"`
	Issues               []VerifyIssue `json:"issues,omitempty"`
}

// OK reports whether verification succeeded with zero issues and zero orphan spool files.
func (r *VerifyReport) OK() bool {
	return len(r.Issues) == 0 && len(r.OrphanFiles) == 0
}

type chainVerifyState struct {
	started      bool
	currentSess  string
	seenSessions map[string]struct{}
	expectedSeq  uint64
	expectedPrev string
	activeKey    []byte
	activeKeySet bool
}

func collectChainHMACKeys(opts VerifyOptions) ([][]byte, error) {
	var keys [][]byte
	if len(opts.ChainHMACKey) > 0 {
		keys = append(keys, opts.ChainHMACKey)
	}
	for i, k := range opts.ChainHMACKeys {
		if len(k) == 0 {
			return nil, fmt.Errorf("chain_hmac_keys[%d] must not be empty", i)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// Verify checks Layer 1 JSONL audit logs against Layer 2 .json.gz spool files and/or
// verifies the optional Layer 1 cryptographic hash/HMAC chain.
func Verify(logReader io.Reader, opts VerifyOptions) (*VerifyReport, error) {
	if logReader == nil {
		return nil, errors.New("log reader must not be nil")
	}

	hasSpoolDir := strings.TrimSpace(opts.SpoolDir) != ""
	if opts.CheckOrphans && !hasSpoolDir {
		return nil, errors.New("spool_dir is required when check_orphans is enabled")
	}
	hmacKeys, err := collectChainHMACKeys(opts)
	if err != nil {
		return nil, err
	}
	if !opts.VerifyChain && len(hmacKeys) > 0 {
		return nil, errors.New("verify_chain must be enabled when chain_hmac_key is provided")
	}
	if !opts.VerifyChain && opts.AllowSessionRestart {
		return nil, errors.New("verify_chain must be enabled when allow_session_restart is set")
	}

	var spoolRoot *os.Root
	if hasSpoolDir {
		spoolRoot, err = os.OpenRoot(opts.SpoolDir)
		if err != nil {
			return nil, fmt.Errorf("open spool dir %q: %w", opts.SpoolDir, err)
		}
		defer func() { _ = spoolRoot.Close() }()
	}

	report := &VerifyReport{}
	referenced := make(map[string]struct{})
	chainState := chainVerifyState{
		seenSessions: make(map[string]struct{}),
		expectedSeq:  1,
		expectedPrev: GenesisChainHash,
	}

	br := bufio.NewReaderSize(logReader, 64*1024)
	lineNum := 0
	for {
		rawLine, err := br.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read audit log line %d: %w", lineNum+1, err)
		}
		if len(rawLine) > 0 {
			lineNum++
			trimmed := bytes.TrimSpace(rawLine)
			if len(trimmed) > 0 {
				report.TotalLines++
				verifyLine(trimmed, lineNum, opts, hmacKeys, spoolRoot, report, referenced, &chainState)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}

	if opts.VerifyChain && report.TotalLines == 0 {
		report.Issues = append(report.Issues, VerifyIssue{
			Category: "empty_log",
			Message:  "verify_chain requested but audit log contains no entries",
		})
	}

	if opts.CheckOrphans {
		orphans, err := findOrphanSpoolFiles(spoolRoot, opts.SpoolDir, referenced)
		if err != nil {
			return nil, err
		}
		report.OrphanFiles = orphans
	}

	return report, nil
}

func verifyLine(
	trimmed []byte,
	lineNum int,
	opts VerifyOptions,
	hmacKeys [][]byte,
	spoolRoot *os.Root,
	report *VerifyReport,
	referenced map[string]struct{},
	chainState *chainVerifyState,
) {
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil || fields == nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:     lineNum,
			Category: "json_parse_error",
			Message:  fmt.Sprintf("invalid JSON object: %v", err),
		})
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		msg := "unexpected trailing JSON value"
		if err != nil {
			msg = fmt.Sprintf("trailing data after JSON object: %v", err)
		}
		report.Issues = append(report.Issues, VerifyIssue{
			Line:     lineNum,
			Category: "json_parse_error",
			Message:  msg,
		})
		return
	}

	eventType, _ := fields["event_type"].(string)
	reqID, _ := fields["request_id"].(string)

	switch eventType {
	case "llm_request":
		report.DataPlaneEvents++
	case "control_event":
		report.ControlEvents++
	}

	if opts.VerifyChain {
		verifyChainEntry(fields, lineNum, reqID, opts, hmacKeys, report, chainState)
	}

	if eventType != "llm_request" {
		return
	}
	auditStatus, _ := fields["audit_status"].(string)
	if auditStatus != "persisted" {
		return
	}

	payloadFile, _ := fields["payload_file"].(string)
	payloadSHA, _ := fields["payload_sha256"].(string)
	if strings.TrimSpace(payloadFile) == "" || strings.TrimSpace(payloadSHA) == "" {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			File:      payloadFile,
			Category:  "missing_metadata",
			Message:   "persisted entry missing payload_file or payload_sha256",
		})
		return
	}

	cleanRel, ok := sanitizeRelativePayloadPath(payloadFile)
	if !ok {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			File:      payloadFile,
			Category:  "invalid_payload_path",
			Message:   "payload_file is not a safe relative path",
		})
		return
	}
	referenced[cleanRel] = struct{}{}

	if spoolRoot == nil {
		return
	}
	verifyPayloadFile(spoolRoot, cleanRel, payloadSHA, reqID, lineNum, report)
}

func verifyChainEntry(
	fields map[string]any,
	lineNum int,
	reqID string,
	opts VerifyOptions,
	hmacKeys [][]byte,
	report *VerifyReport,
	state *chainVerifyState,
) {
	var sessionID string
	if rawSess, exists := fields["chain_session_id"]; exists && rawSess != nil {
		s, ok := rawSess.(string)
		if !ok {
			report.Issues = append(report.Issues, VerifyIssue{
				Line:      lineNum,
				RequestID: reqID,
				Category:  "chain_invalid_session",
				Message:   "chain_session_id must be a string",
			})
			return
		}
		sessionID = s
	}

	seqNum, hasSeq := parseUint64Field(fields["chain_seq"])
	prevHash, hasPrev := fields["chain_prev_hash"].(string)
	gotHash, hasHash := fields["chain_hash"].(string)
	if !hasSeq || !hasPrev || !hasHash || gotHash == "" {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			Category:  "chain_missing",
			Message:   "missing chain_seq, chain_prev_hash, or chain_hash",
		})
		return
	}

	sessionOK := true
	if !state.started {
		state.started = true
		state.currentSess = sessionID
		if sessionID != "" {
			state.seenSessions[sessionID] = struct{}{}
		}
		state.activeKey = nil
		state.activeKeySet = false
		report.ChainSessions = 1
	} else if sessionID != state.currentSess {
		_, reused := state.seenSessions[sessionID]
		isRestartBoundary := sessionID != "" && !reused && seqNum == 1 && subtle.ConstantTimeCompare([]byte(prevHash), []byte(GenesisChainHash)) == 1
		if opts.AllowSessionRestart && isRestartBoundary {
			state.currentSess = sessionID
			state.seenSessions[sessionID] = struct{}{}
			state.expectedSeq = 1
			state.expectedPrev = GenesisChainHash
			state.activeKey = nil
			state.activeKeySet = false
			report.ChainSessions++
		} else {
			sessionOK = false
			if reused && sessionID != "" {
				report.Issues = append(report.Issues, VerifyIssue{
					Line:      lineNum,
					RequestID: reqID,
					Category:  "chain_session_reused",
					Message:   fmt.Sprintf("chain_session_id %q was already seen in an earlier segment", sessionID),
				})
			} else {
				msg := fmt.Sprintf("expected chain_session_id=%q, got %q", state.currentSess, sessionID)
				if !opts.AllowSessionRestart && isRestartBoundary {
					msg += " (process restart boundary; pass --allow-chain-restart for multi-process logs)"
				}
				report.Issues = append(report.Issues, VerifyIssue{
					Line:      lineNum,
					RequestID: reqID,
					Category:  "chain_session_mismatch",
					Message:   msg,
				})
			}
			state.currentSess = sessionID
			if sessionID != "" {
				state.seenSessions[sessionID] = struct{}{}
			}
		}
	}

	seqOK := seqNum == state.expectedSeq
	if !seqOK {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			Category:  "chain_sequence_mismatch",
			Message:   fmt.Sprintf("expected chain_seq=%d, got %d", state.expectedSeq, seqNum),
		})
	}
	prevOK := subtle.ConstantTimeCompare([]byte(prevHash), []byte(state.expectedPrev)) == 1
	if !prevOK {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			Category:  "chain_prev_hash_mismatch",
			Message:   fmt.Sprintf("expected chain_prev_hash=%s, got %s", state.expectedPrev, prevHash),
		})
	}

	hashOK, err := verifyChainEntryHash(fields, gotHash, hmacKeys, state)
	if err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			Category:  "chain_compute_error",
			Message:   err.Error(),
		})
		return
	}
	if !hashOK {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			Category:  "chain_hash_mismatch",
			Message:   "computed chain_hash does not match logged value (tampered entry or wrong HMAC key)",
		})
	} else if sessionOK && seqOK && prevOK {
		report.VerifiedChainEntries++
	}

	state.expectedSeq = seqNum + 1
	state.expectedPrev = gotHash
}

func verifyChainEntryHash(fields map[string]any, gotHash string, hmacKeys [][]byte, state *chainVerifyState) (bool, error) {
	if len(hmacKeys) == 0 {
		wantHash, err := ComputeChainHash(fields, nil)
		if err != nil {
			return false, err
		}
		return subtle.ConstantTimeCompare([]byte(gotHash), []byte(wantHash)) == 1, nil
	}
	if len(hmacKeys) == 1 {
		wantHash, err := ComputeChainHash(fields, hmacKeys[0])
		if err != nil {
			return false, err
		}
		return subtle.ConstantTimeCompare([]byte(gotHash), []byte(wantHash)) == 1, nil
	}
	if state.activeKeySet {
		wantHash, err := ComputeChainHash(fields, state.activeKey)
		if err != nil {
			return false, err
		}
		return subtle.ConstantTimeCompare([]byte(gotHash), []byte(wantHash)) == 1, nil
	}
	for _, k := range hmacKeys {
		wantHash, err := ComputeChainHash(fields, k)
		if err != nil {
			return false, err
		}
		if subtle.ConstantTimeCompare([]byte(gotHash), []byte(wantHash)) == 1 {
			state.activeKey = k
			state.activeKeySet = true
			return true, nil
		}
	}
	return false, nil
}

func verifyPayloadFile(spoolRoot *os.Root, cleanRel, expectedSHA, expectedReqID string, lineNum int, report *VerifyReport) {
	info, err := spoolRoot.Lstat(cleanRel)
	if err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  classifyPayloadOpenError(err),
			Message:   err.Error(),
		})
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "invalid_payload_path",
			Message:   "payload path must not be a symbolic link",
		})
		return
	}
	if !info.Mode().IsRegular() {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "invalid_payload_path",
			Message:   "payload path is not a regular file",
		})
		return
	}

	f, err := spoolRoot.Open(cleanRel)
	if err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  classifyPayloadOpenError(err),
			Message:   err.Error(),
		})
		return
	}
	defer func() { _ = f.Close() }()

	fInfo, err := f.Stat()
	if err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "payload_read_error",
			Message:   err.Error(),
		})
		return
	}
	if !fInfo.Mode().IsRegular() {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "invalid_payload_path",
			Message:   "payload file is not a regular file",
		})
		return
	}

	raw, err := io.ReadAll(f)
	if err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "payload_read_error",
			Message:   err.Error(),
		})
		return
	}

	sum := sha256.Sum256(raw)
	actualSHA := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(strings.ToLower(expectedSHA))) != 1 {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "payload_sha256_mismatch",
			Message:   fmt.Sprintf("expected sha256=%s, actual=%s", expectedSHA, actualSHA),
		})
		return
	}

	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "payload_corrupt_gzip",
			Message:   err.Error(),
		})
		return
	}
	defer func() { _ = gz.Close() }()

	var pr PayloadRecord
	dec := json.NewDecoder(gz)
	if err := dec.Decode(&pr); err != nil {
		cat := "payload_corrupt_json"
		if isGzipStreamError(err) {
			cat = "payload_corrupt_gzip"
		}
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  cat,
			Message:   err.Error(),
		})
		return
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		cat := "payload_corrupt_json"
		msg := "unexpected trailing JSON value in payload"
		if err != nil {
			if isGzipStreamError(err) {
				cat = "payload_corrupt_gzip"
				msg = err.Error()
			} else {
				msg = fmt.Sprintf("trailing data after payload JSON: %v", err)
			}
		}
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  cat,
			Message:   msg,
		})
		return
	}

	var extra [1]byte
	if n, err := gz.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		msg := "unexpected trailing data in gzip payload stream"
		if err != nil && !errors.Is(err, io.EOF) {
			msg = err.Error()
		}
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "payload_corrupt_gzip",
			Message:   msg,
		})
		return
	}
	if err := gz.Close(); err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "payload_corrupt_gzip",
			Message:   err.Error(),
		})
		return
	}

	if expectedReqID != "" && pr.RequestID != expectedReqID {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "payload_request_id_mismatch",
			Message:   fmt.Sprintf("layer2 request_id=%q != layer1 request_id=%q", pr.RequestID, expectedReqID),
		})
		return
	}

	report.VerifiedPayloads++
}

func classifyPayloadOpenError(err error) string {
	if errors.Is(err, os.ErrNotExist) {
		return "payload_missing"
	}
	if errors.Is(err, fs.ErrInvalid) || strings.Contains(err.Error(), "escapes from parent") {
		return "invalid_payload_path"
	}
	return "payload_read_error"
}

func isGzipStreamError(err error) bool {
	return errors.Is(err, gzip.ErrChecksum) || errors.Is(err, gzip.ErrHeader) || errors.Is(err, io.ErrUnexpectedEOF)
}

func findOrphanSpoolFiles(spoolRoot *os.Root, spoolDir string, referenced map[string]struct{}) ([]string, error) {
	var orphans []string
	err := fs.WalkDir(spoolRoot.FS(), ".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json.gz") {
			return nil
		}
		relSlash := filepath.ToSlash(path)
		if _, ok := referenced[relSlash]; !ok {
			orphans = append(orphans, relSlash)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk spool dir %q: %w", spoolDir, err)
	}
	slices.Sort(orphans)
	return orphans, nil
}

func sanitizeRelativePayloadPath(p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return "", false
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(p)))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", false
	}
	return clean, true
}

func parseUint64Field(v any) (uint64, bool) {
	switch tv := v.(type) {
	case json.Number:
		u, err := strconv.ParseUint(tv.String(), 10, 64)
		return u, err == nil
	case float64:
		if tv < 0 {
			return 0, false
		}
		return uint64(tv), true
	case int64:
		if tv < 0 {
			return 0, false
		}
		return uint64(tv), true
	case uint64:
		return tv, true
	default:
		return 0, false
	}
}
