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
	SpoolDir     string
	CheckOrphans bool
	VerifyChain  bool
	ChainHMACKey []byte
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
	OrphanFiles          []string      `json:"orphan_files,omitempty"`
	Issues               []VerifyIssue `json:"issues,omitempty"`
}

// OK reports whether verification succeeded with zero issues and zero orphan spool files.
func (r *VerifyReport) OK() bool {
	return len(r.Issues) == 0 && len(r.OrphanFiles) == 0
}

// Verify checks Layer 1 JSONL audit logs against Layer 2 .json.gz spool files and/or
// verifies the optional Layer 1 cryptographic hash/HMAC chain.
func Verify(logReader io.Reader, opts VerifyOptions) (*VerifyReport, error) {
	if logReader == nil {
		return nil, errors.New("log reader must not be nil")
	}

	report := &VerifyReport{}
	referenced := make(map[string]struct{})
	var expectedSeq uint64 = 1
	expectedPrev := GenesisChainHash

	br := bufio.NewReaderSize(logReader, 64*1024)
	lineNum := 0
	for {
		rawLine, err := br.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read audit log line %d: %w", lineNum+1, err)
		}
		trimmed := bytes.TrimSpace(rawLine)
		if len(trimmed) > 0 {
			lineNum++
			report.TotalLines++
			verifyLine(trimmed, lineNum, opts, report, referenced, &expectedSeq, &expectedPrev)
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}

	if opts.CheckOrphans && strings.TrimSpace(opts.SpoolDir) != "" {
		orphans, err := findOrphanSpoolFiles(opts.SpoolDir, referenced)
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
	report *VerifyReport,
	referenced map[string]struct{},
	expectedSeq *uint64,
	expectedPrev *string,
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

	eventType, _ := fields["event_type"].(string)
	reqID, _ := fields["request_id"].(string)

	switch eventType {
	case "llm_request":
		report.DataPlaneEvents++
	case "control_event":
		report.ControlEvents++
	}

	if opts.VerifyChain {
		verifyChainEntry(fields, lineNum, reqID, opts.ChainHMACKey, report, expectedSeq, expectedPrev)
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

	if strings.TrimSpace(opts.SpoolDir) == "" {
		return
	}
	verifyPayloadFile(opts.SpoolDir, cleanRel, payloadSHA, reqID, lineNum, report)
}

func verifyChainEntry(
	fields map[string]any,
	lineNum int,
	reqID string,
	hmacKey []byte,
	report *VerifyReport,
	expectedSeq *uint64,
	expectedPrev *string,
) {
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

	if seqNum != *expectedSeq {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			Category:  "chain_sequence_mismatch",
			Message:   fmt.Sprintf("expected chain_seq=%d, got %d", *expectedSeq, seqNum),
		})
	}
	if subtle.ConstantTimeCompare([]byte(prevHash), []byte(*expectedPrev)) != 1 {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			Category:  "chain_prev_hash_mismatch",
			Message:   fmt.Sprintf("expected chain_prev_hash=%s, got %s", *expectedPrev, prevHash),
		})
	}

	wantHash, err := ComputeChainHash(fields, hmacKey)
	if err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			Category:  "chain_compute_error",
			Message:   err.Error(),
		})
		return
	}
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(wantHash)) != 1 {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: reqID,
			Category:  "chain_hash_mismatch",
			Message:   "computed chain_hash does not match logged value (tampered entry or wrong HMAC key)",
		})
	} else if seqNum == *expectedSeq && subtle.ConstantTimeCompare([]byte(prevHash), []byte(*expectedPrev)) == 1 {
		report.VerifiedChainEntries++
	}

	*expectedSeq = seqNum + 1
	*expectedPrev = gotHash
}

func verifyPayloadFile(spoolDir, cleanRel, expectedSHA, expectedReqID string, lineNum int, report *VerifyReport) {
	baseAbs, err := filepath.Abs(spoolDir)
	if err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "spool_error",
			Message:   err.Error(),
		})
		return
	}
	fullPath := filepath.Join(baseAbs, filepath.FromSlash(cleanRel))
	if !strings.HasPrefix(fullPath, baseAbs+string(filepath.Separator)) {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "invalid_payload_path",
			Message:   "resolved path escapes spool directory",
		})
		return
	}

	//nolint:gosec // G304: cleanRel is validated as relative and fullPath is verified under baseAbs
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		cat := "payload_read_error"
		if errors.Is(err, os.ErrNotExist) {
			cat = "payload_missing"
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
	if err := json.NewDecoder(gz).Decode(&pr); err != nil {
		report.Issues = append(report.Issues, VerifyIssue{
			Line:      lineNum,
			RequestID: expectedReqID,
			File:      cleanRel,
			Category:  "payload_corrupt_json",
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

func findOrphanSpoolFiles(spoolDir string, referenced map[string]struct{}) ([]string, error) {
	var orphans []string
	err := filepath.WalkDir(spoolDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json.gz") {
			return nil
		}
		rel, err := filepath.Rel(spoolDir, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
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
