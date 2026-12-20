package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/auth"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/foundry"
	"ms-llm-proxy/internal/ratelimit"
	"ms-llm-proxy/internal/tlsutil"
)

// reassembleChatSSEContent parses an OpenAI Chat Completions SSE stream body
// and concatenates all choices[].delta.content chunks.
func reassembleChatSSEContent(sseBody string) (string, int, error) {
	var b strings.Builder
	var chunks int
	for _, line := range strings.Split(sseBody, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var evt struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(payload), &evt); err != nil {
			return "", chunks, fmt.Errorf("decode SSE data line %q: %w", payload, err)
		}
		for _, ch := range evt.Choices {
			if ch.Delta.Content != "" {
				b.WriteString(ch.Delta.Content)
				chunks++
			}
		}
	}
	return b.String(), chunks, nil
}

func generateSelfSignedLocalhostCert(t *testing.T, dir string) (certPath, keyPath string, caPool *x509.CertPool) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed cert: %v", err)
	}

	certPath = filepath.Join(dir, "server.crt")
	keyPath = filepath.Join(dir, "server.key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	caPool = x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to append test cert to CA pool")
	}
	return certPath, keyPath, caPool
}

func assertASVSL2SecurityHeaders(t *testing.T, hdr http.Header, expectHSTS bool) {
	t.Helper()
	if got := hdr.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := hdr.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
	if got := hdr.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if expectHSTS {
		if got := hdr.Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=31536000") || !strings.Contains(got, "includeSubDomains") {
			t.Errorf("Strict-Transport-Security = %q, want max-age=31536000; includeSubDomains", got)
		}
	}
}

func TestOpenCodeV2_TLS13_Headers_MultiChunkSSE_AndLayer2Integrity(t *testing.T) {
	const masterKey = "foundry-opencode-tls13-master-secret"
	t.Setenv("TEST_OPENCODE_TLS13_KEY", masterKey)

	var upstreamMu sync.Mutex
	var sawHeaders http.Header
	var sawBody map[string]any

	sseChunks := []string{"OP", "EN", "CODE", "_", "PRO", "XY", "_E2E", "_OK"}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("api-key") != masterKey {
			http.Error(w, "missing or bad api-key", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			http.Error(w, "caller credentials leaked upstream", http.StatusBadRequest)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		_ = json.Unmarshal(raw, &parsed)

		upstreamMu.Lock()
		sawHeaders = r.Header.Clone()
		sawBody = parsed
		upstreamMu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		for _, piece := range sseChunks {
			fmt.Fprintf(w, "data: {\"id\":\"chatcmpl-oc1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", piece)
			flusher.Flush()
		}
		fmt.Fprint(w, "data: {\"id\":\"chatcmpl-oc1\",\"choices\":[],\"usage\":{\"prompt_tokens\":250,\"completion_tokens\":11}}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	certDir := t.TempDir()
	certPath, keyPath, caPool := generateSelfSignedLocalhostCert(t, certDir)
	spoolDir := filepath.Join(t.TempDir(), "spool")

	patToken, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr: "127.0.0.1:0",
			TLS: config.TLSConfig{
				Enabled:    true,
				CertFile:   certPath,
				KeyFile:    keyPath,
				MinVersion: "1.3",
			},
			MaxRequestBytes:                  10 * 1024 * 1024,
			MaxResponseCaptureBytes:          20 * 1024 * 1024,
			UpstreamResponseHeaderTimeoutSec: 10,
			StreamIdleTimeoutSec:             10,
			AuthFailureRPM:                   30,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_OPENCODE_TLS13_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5.4-mini": {
					Deployment: "gpt-5.4-mini",
					APIStyle:   config.APIStyleOpenAIV1,
				},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			AsyncQueueSize:       32,
			WorkerCount:          2,
			FailureMode:          config.FailureModeGracefulFailClosed,
			QueueWaitTimeoutSec:  5,
			MaxConsecutiveErrors: 3,
		},
		Users: []config.UserConfig{
			{
				UserID:                "acceptance-tester",
				RPMLimit:              30,
				MaxConcurrentRequests: 4,
				AllowedModels:         []string{"gpt-5.4-mini"},
				Keys: []config.KeyConfig{
					{
						KeyID:           keyID,
						APIKeySHA256:    shaHex,
						ParsedExpiresAt: time.Now().Add(24 * time.Hour),
					},
				},
			},
		},
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatalf("NewAuthProvider: %v", err)
	}
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), ratelimit.New(), al, fAuth)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	serverTLS, _, err := tlsutil.NewServerTLSConfig(cfg.Server.TLS)
	if err != nil {
		t.Fatalf("NewServerTLSConfig: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	httpSrv := &http.Server{
		Handler:   SecurityMiddleware(mux, true, al),
		TLSConfig: serverTLS,
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = httpSrv.Serve(ln)
	}()
	baseURL := "https://" + ln.Addr().String()

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool,
				MinVersion: tls.VersionTLS12,
			},
		},
		Timeout: 10 * time.Second,
	}

	// 1. /readyz over TLS 1.3 + ASVS L2 security headers
	rdyResp, err := httpsClient.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz over TLS 1.3: %v", err)
	}
	rdyResp.Body.Close()
	if rdyResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /readyz, got %d", rdyResp.StatusCode)
	}
	if rdyResp.TLS == nil || rdyResp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected negotiated TLS 1.3, got %v", rdyResp.TLS)
	}
	assertASVSL2SecurityHeaders(t, rdyResp.Header, true)

	// 2. GET /v1/models with PAT
	modelsReq, _ := http.NewRequest(http.MethodGet, baseURL+"/v1/models", nil)
	modelsReq.Header.Set("Authorization", "Bearer "+patToken)
	modelsResp, err := httpsClient.Do(modelsReq)
	if err != nil {
		t.Fatalf("GET /v1/models: %v", err)
	}
	modelsBody, _ := io.ReadAll(modelsResp.Body)
	modelsResp.Body.Close()
	if modelsResp.StatusCode != http.StatusOK || !strings.Contains(string(modelsBody), `"gpt-5.4-mini"`) {
		t.Fatalf("unexpected /v1/models response: status=%d body=%s", modelsResp.StatusCode, string(modelsBody))
	}
	assertASVSL2SecurityHeaders(t, modelsResp.Header, true)

	// 3. POST /v1/chat/completions mimicking OpenCode v2.6.5 headers + SSE streaming
	chatReq, _ := http.NewRequest(http.MethodPost, baseURL+"/v1/chat/completions", strings.NewReader(`{
		"model": "gpt-5.4-mini",
		"stream": true,
		"messages": [{"role": "user", "content": "Reply with exactly: OPENCODE_PROXY_E2E_OK"}]
	}`))
	chatReq.Header.Set("Authorization", "Bearer "+patToken)
	chatReq.Header.Set("Cookie", "session=must-not-leak")
	chatReq.Header.Set("Content-Type", "application/json")
	chatReq.Header.Set("User-Agent", "opencode/2.6.5")
	chatReq.Header.Set("X-Opencode-Client", "cli")
	chatReq.Header.Set("X-Opencode-Project", "proj-acceptance")
	chatReq.Header.Set("X-Opencode-Session", "ses-123")
	chatReq.Header.Set("X-Opencode-Session-Id", "ses-123")
	chatReq.Header.Set("X-Session-Affinity", "aff-123")
	chatReq.Header.Set("X-Session-Id", "ses-123")
	chatReq.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	chatReq.Header.Set("B3", "4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1")

	chatResp, err := httpsClient.Do(chatReq)
	if err != nil {
		t.Fatalf("POST /v1/chat/completions: %v", err)
	}
	sseBytes, _ := io.ReadAll(chatResp.Body)
	chatResp.Body.Close()
	if chatResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on SSE chat, got %d: %s", chatResp.StatusCode, string(sseBytes))
	}
	assertASVSL2SecurityHeaders(t, chatResp.Header, true)

	gotText, chunkCount, err := reassembleChatSSEContent(string(sseBytes))
	if err != nil {
		t.Fatalf("reassemble client SSE: %v", err)
	}
	if gotText != "OPENCODE_PROXY_E2E_OK" || chunkCount != len(sseChunks) {
		t.Fatalf("client SSE mismatch: got %q (%d chunks), want OPENCODE_PROXY_E2E_OK (%d chunks)", gotText, chunkCount, len(sseChunks))
	}

	// Verify upstream received OpenCode headers and injected stream_options.include_usage=true.
	upstreamMu.Lock()
	if sawHeaders.Get("X-Opencode-Session") != "ses-123" || sawHeaders.Get("Traceparent") == "" {
		t.Fatalf("expected OpenCode tracing headers forwarded upstream, got %+v", sawHeaders)
	}
	so, ok := sawBody["stream_options"].(map[string]any)
	if !ok || so["include_usage"] != true {
		t.Fatalf("expected stream_options.include_usage=true injected, got %+v", sawBody["stream_options"])
	}
	upstreamMu.Unlock()

	httpsClient.CloseIdleConnections()
	_ = httpSrv.Shutdown(context.Background())
	<-serveDone
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatalf("audit Shutdown: %v", err)
	}

	// 4. Verify Layer 1 logs, Layer 2 gzip SHA-256, permissions (0700/0600), SSE chunk reassembly, and zero leaks.
	logMu.Lock()
	rawL1 := logBuf.String()
	logMu.Unlock()

	if strings.Contains(rawL1, masterKey) || strings.Contains(rawL1, patToken) {
		t.Fatal("CRITICAL: secret leaked into Layer 1 logs")
	}

	spoolInfo, err := os.Stat(spoolDir)
	if err != nil {
		t.Fatalf("stat spool dir: %v", err)
	}
	if perm := spoolInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("spool dir perm = %o, want 0700", perm)
	}

	var foundReq bool
	for _, line := range strings.Split(strings.TrimSpace(rawL1), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid Layer 1 JSON: %v", err)
		}
		if rec["event_type"] != "llm_request" {
			continue
		}
		foundReq = true
		if int(rec["status_code"].(float64)) != http.StatusOK || rec["outcome"] != "ok" {
			t.Fatalf("unexpected Layer 1 status/outcome: %+v", rec)
		}
		if int64(rec["prompt_tokens"].(float64)) != 250 || int64(rec["completion_tokens"].(float64)) != 11 {
			t.Fatalf("unexpected token counts: prompt=%v completion=%v", rec["prompt_tokens"], rec["completion_tokens"])
		}

		relFile, _ := rec["payload_file"].(string)
		wantSHA, _ := rec["payload_sha256"].(string)
		fullPath := filepath.Join(spoolDir, filepath.FromSlash(relFile))

		pInfo, err := os.Stat(fullPath)
		if err != nil {
			t.Fatalf("stat payload file: %v", err)
		}
		if perm := pInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("payload file perm = %o, want 0600", perm)
		}

		gzBytes, err := os.ReadFile(fullPath)
		if err != nil {
			t.Fatalf("read payload file: %v", err)
		}
		sum := sha256.Sum256(gzBytes)
		if hex.EncodeToString(sum[:]) != wantSHA {
			t.Fatalf("Layer 2 SHA-256 mismatch: disk=%s layer1=%s", hex.EncodeToString(sum[:]), wantSHA)
		}

		gzr, err := gzip.NewReader(bytes.NewReader(gzBytes))
		if err != nil {
			t.Fatalf("gzip reader: %v", err)
		}
		plainBytes, _ := io.ReadAll(gzr)
		_ = gzr.Close()
		plain := string(plainBytes)

		if strings.Contains(plain, masterKey) || strings.Contains(plain, patToken) || strings.Contains(plain, "must-not-leak") {
			t.Fatal("CRITICAL: secret leaked into Layer 2 payload")
		}

		var payload audit.PayloadRecord
		if err := json.Unmarshal(plainBytes, &payload); err != nil {
			t.Fatalf("unmarshal Layer 2 payload: %v", err)
		}
		for k := range payload.RequestHeaders {
			switch strings.ToLower(k) {
			case "authorization", "api-key", "cookie":
				t.Fatalf("sensitive header %q must not appear in Layer 2 request_headers", k)
			}
		}
		if vals := payload.RequestHeaders["X-Opencode-Session"]; len(vals) != 1 || vals[0] != "ses-123" {
			t.Fatalf("expected X-Opencode-Session preserved in Layer 2, got %+v", payload.RequestHeaders)
		}

		l2Text, l2Chunks, err := reassembleChatSSEContent(payload.ResponseBody)
		if err != nil {
			t.Fatalf("reassemble Layer 2 SSE: %v", err)
		}
		if l2Text != "OPENCODE_PROXY_E2E_OK" || l2Chunks != len(sseChunks) {
			t.Fatalf("Layer 2 SSE reassembly mismatch: got %q (%d chunks)", l2Text, l2Chunks)
		}
	}
	if !foundReq {
		t.Fatalf("expected llm_request record in Layer 1 logs:\n%s", rawL1)
	}
}

func TestOpenCodeV2_ParallelBuildAndTitle_Upstream429RetryAndSlotRelease(t *testing.T) {
	const masterKey = "foundry-opencode-retry-master-secret"
	t.Setenv("TEST_OPENCODE_RETRY_KEY", masterKey)

	var buildAttempts atomic.Int32
	titleEntered := make(chan struct{})
	releaseTitle := make(chan struct{})
	var releaseOnce sync.Once
	unlockTitle := func() {
		releaseOnce.Do(func() { close(releaseTitle) })
	}
	defer unlockTitle()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(raw, &req)

		// Distinguish the large OpenCode `build` agent prompt (~27KB with tools)
		// from the concurrent lightweight title-generation request (~2KB).
		if _, hasTools := req["tools"]; hasTools {
			attempt := buildAttempts.Add(1)
			if attempt == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "1")
				w.Header().Set("api-key", masterKey) // decoy header that proxy MUST strip
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"code":"429","message":"Your requests to gpt-5.4-mini for gpt-5.4-mini in japaneast have exceeded token rate limit."}}`))
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			for _, p := range []string{"OPENCODE_", "RETRY_", "OK"} {
				fmt.Fprintf(w, "data: {\"id\":\"build-2\",\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", p)
				flusher.Flush()
			}
			fmt.Fprint(w, "data: {\"id\":\"build-2\",\"choices\":[],\"usage\":{\"prompt_tokens\":6820,\"completion_tokens\":42}}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
			flusher.Flush()
			return
		}

		// Lightweight concurrent title generation request
		close(titleEntered)
		<-releaseTitle
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		for _, p := range []string{"E2E ", "Title"} {
			fmt.Fprintf(w, "data: {\"id\":\"title-1\",\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", p)
			flusher.Flush()
		}
		fmt.Fprint(w, "data: {\"id\":\"title-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":448,\"completion_tokens\":11}}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	patToken, keyID, shaHex, err := auth.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := t.TempDir()
	cfg := &config.Config{
		Server: config.ServerConfig{
			ListenAddr:                       "127.0.0.1:0",
			MaxRequestBytes:                  10 * 1024 * 1024,
			MaxResponseCaptureBytes:          20 * 1024 * 1024,
			UpstreamResponseHeaderTimeoutSec: 10,
			StreamIdleTimeoutSec:             10,
			AuthFailureRPM:                   30,
		},
		Foundry: config.FoundryConfig{
			DefaultEndpoint: upstream.URL,
			DefaultAPIStyle: config.APIStyleOpenAIV1,
			Auth: config.FoundryAuthConfig{
				Mode:      config.FoundryAuthModeAPIKey,
				APIKeyEnv: "TEST_OPENCODE_RETRY_KEY",
			},
			ModelMappings: map[string]config.ModelMapping{
				"gpt-5.4-mini": {Deployment: "gpt-5.4-mini", APIStyle: config.APIStyleOpenAIV1},
			},
		},
		Audit: config.AuditConfig{
			EnablePayloadCapture: true,
			PayloadSpoolDir:      spoolDir,
			AsyncQueueSize:       32,
			WorkerCount:          2,
			FailureMode:          config.FailureModeGracefulFailClosed,
			QueueWaitTimeoutSec:  5,
			MaxConsecutiveErrors: 3,
		},
		Users: []config.UserConfig{
			{
				UserID:                "opencode-dev",
				RPMLimit:              30,
				MaxConcurrentRequests: 2, // Enough for parallel title + build; any leak would block retry.
				AllowedModels:         []string{"gpt-5.4-mini"},
				Keys: []config.KeyConfig{
					{
						KeyID:           keyID,
						APIKeySHA256:    shaHex,
						ParsedExpiresAt: time.Now().Add(time.Hour),
					},
				},
			},
		},
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&syncWriter{mu: &logMu, w: &logBuf}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	fAuth, err := foundry.NewAuthProvider(cfg.Foundry.Auth)
	if err != nil {
		t.Fatal(err)
	}
	lim := ratelimit.New()
	holder := config.NewHolder(cfg)
	h, err := NewHandler(holder, auth.NewAuthenticator(holder, nil), lim, al, fAuth)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	srv := httptest.NewServer(SecurityMiddleware(mux, false, al))
	client := srv.Client()

	// Build a ~27KB realistic OpenCode `build` agent payload with tool schemas.
	tools := make([]map[string]any, 0, 24)
	descPad := strings.Repeat("Tool schema documentation for OpenCode build agent. ", 18)
	for i := 0; i < 24; i++ {
		tools = append(tools, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        fmt.Sprintf("tool_%02d", i),
				"description": descPad,
				"parameters":  map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}},
			},
		})
	}
	buildBodyBytes, _ := json.Marshal(map[string]any{
		"model":    "gpt-5.4-mini",
		"stream":   true,
		"tools":    tools,
		"messages": []map[string]string{{"role": "user", "content": "Reply with OPENCODE_RETRY_OK"}},
	})
	if len(buildBodyBytes) < 20000 {
		t.Fatalf("expected realistic large build payload (>20KB), got %d bytes", len(buildBodyBytes))
	}

	titleBody := `{"model":"gpt-5.4-mini","stream":true,"messages":[{"role":"user","content":"Generate short title"}]}`

	// 1. Start concurrent title request and wait until it is in-flight at upstream.
	var titleErr error
	var titleText string
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(titleBody))
		req.Header.Set("Authorization", "Bearer "+patToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Opencode-Session", "ses-parallel")
		resp, err := client.Do(req)
		if err != nil {
			titleErr = err
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			titleErr = fmt.Errorf("title status=%d body=%s", resp.StatusCode, string(b))
			return
		}
		titleText, _, titleErr = reassembleChatSSEContent(string(b))
	}()

	<-titleEntered

	// 2. While title request is in-flight, send large `build` agent request (attempt 1 -> upstream 429).
	req429, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", bytes.NewReader(buildBodyBytes))
	req429.Header.Set("Authorization", "Bearer "+patToken)
	req429.Header.Set("Content-Type", "application/json")
	req429.Header.Set("X-Opencode-Session", "ses-parallel")
	resp429, err := client.Do(req429)
	if err != nil {
		t.Fatalf("build attempt 1 error: %v", err)
	}
	body429, _ := io.ReadAll(resp429.Body)
	resp429.Body.Close()

	if resp429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on build attempt 1, got %d: %s", resp429.StatusCode, string(body429))
	}
	if resp429.Header.Get("Retry-After") != "1" {
		t.Fatalf("expected Retry-After=1 passed through, got %q", resp429.Header.Get("Retry-After"))
	}
	if resp429.Header.Get("api-key") != "" {
		t.Fatalf("expected decoy upstream api-key header stripped, got %q", resp429.Header.Get("api-key"))
	}
	if !strings.Contains(string(body429), "exceeded token rate limit") {
		t.Fatalf("expected Foundry 429 error body preserved, got: %s", string(body429))
	}

	// Concurrency slot for the 429 attempt must be released promptly (only the in-flight title request remains).
	deadline := time.Now().Add(2 * time.Second)
	for lim.ActiveCount("opencode-dev") != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if active := lim.ActiveCount("opencode-dev"); active != 1 {
		t.Fatalf("expected active=1 (title only) after 429 release, got %d", active)
	}

	// 3. Retry `build` agent request while title is still finishing -> succeeds with 200 OK + SSE.
	unlockTitle()
	reqRetry, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", bytes.NewReader(buildBodyBytes))
	reqRetry.Header.Set("Authorization", "Bearer "+patToken)
	reqRetry.Header.Set("Content-Type", "application/json")
	reqRetry.Header.Set("X-Opencode-Session", "ses-parallel")
	respRetry, err := client.Do(reqRetry)
	if err != nil {
		t.Fatalf("build retry error: %v", err)
	}
	retryBytes, _ := io.ReadAll(respRetry.Body)
	respRetry.Body.Close()
	if respRetry.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on build retry, got %d: %s", respRetry.StatusCode, string(retryBytes))
	}
	retryText, _, err := reassembleChatSSEContent(string(retryBytes))
	if err != nil || retryText != "OPENCODE_RETRY_OK" {
		t.Fatalf("unexpected retry SSE text: %q err=%v", retryText, err)
	}

	wg.Wait()
	if titleErr != nil || titleText != "E2E Title" {
		t.Fatalf("concurrent title request failed: text=%q err=%v", titleText, titleErr)
	}
	zeroDeadline := time.Now().Add(2 * time.Second)
	for lim.ActiveCount("opencode-dev") != 0 && time.Now().Before(zeroDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if active := lim.ActiveCount("opencode-dev"); active != 0 {
		t.Fatalf("expected active=0 after all requests completed, got %d", active)
	}

	srv.Close()
	if err := al.Shutdown(context.Background()); err != nil {
		t.Fatalf("audit Shutdown: %v", err)
	}

	// 4. Verify all 3 requests (1x 429 + 2x 200) were persisted with exact Layer 2 SHA-256 and zero cross-talk.
	logMu.Lock()
	rawL1 := logBuf.String()
	logMu.Unlock()

	if strings.Contains(rawL1, masterKey) || strings.Contains(rawL1, patToken) {
		t.Fatal("CRITICAL: secret leaked into Layer 1 logs")
	}

	var count429, count200 int
	seenReqIDs := make(map[string]struct{})
	seenTexts := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(rawL1), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid Layer 1 JSON: %v", err)
		}
		if rec["event_type"] != "llm_request" {
			continue
		}
		reqID, _ := rec["request_id"].(string)
		if _, dup := seenReqIDs[reqID]; dup {
			t.Fatalf("duplicate request_id %q", reqID)
		}
		seenReqIDs[reqID] = struct{}{}

		if rec["audit_status"] != "persisted" {
			t.Fatalf("expected audit_status=persisted, got %+v", rec)
		}

		relFile, _ := rec["payload_file"].(string)
		wantSHA, _ := rec["payload_sha256"].(string)
		gzBytes, err := os.ReadFile(filepath.Join(spoolDir, filepath.FromSlash(relFile)))
		if err != nil {
			t.Fatalf("read Layer 2 file %s: %v", relFile, err)
		}
		sum := sha256.Sum256(gzBytes)
		if hex.EncodeToString(sum[:]) != wantSHA {
			t.Fatalf("SHA-256 mismatch on %s", relFile)
		}

		gzr, _ := gzip.NewReader(bytes.NewReader(gzBytes))
		plainBytes, _ := io.ReadAll(gzr)
		_ = gzr.Close()
		if strings.Contains(string(plainBytes), masterKey) || strings.Contains(string(plainBytes), patToken) {
			t.Fatalf("CRITICAL: secret leaked into Layer 2 payload %s", relFile)
		}

		var payload audit.PayloadRecord
		if err := json.Unmarshal(plainBytes, &payload); err != nil {
			t.Fatalf("unmarshal Layer 2 payload %s: %v", relFile, err)
		}

		switch int(rec["status_code"].(float64)) {
		case http.StatusTooManyRequests:
			count429++
			if rec["outcome"] != "upstream_error" {
				t.Fatalf("expected outcome=upstream_error for 429, got %v", rec["outcome"])
			}
			if int64(rec["request_bytes"].(float64)) < 20000 {
				t.Fatalf("expected large request_bytes for 429 build payload, got %v", rec["request_bytes"])
			}
			if !strings.Contains(payload.ResponseBody, "exceeded token rate limit") {
				t.Fatalf("expected 429 error body in Layer 2, got: %s", payload.ResponseBody)
			}
		case http.StatusOK:
			count200++
			txt, _, err := reassembleChatSSEContent(payload.ResponseBody)
			if err != nil {
				t.Fatalf("reassemble Layer 2 SSE for %s: %v", relFile, err)
			}
			seenTexts[txt] = true
		default:
			t.Fatalf("unexpected status_code in Layer 1: %+v", rec)
		}
	}

	if count429 != 1 || count200 != 2 {
		t.Fatalf("expected count429=1 count200=2, got 429=%d 200=%d\nlogs:\n%s", count429, count200, rawL1)
	}
	if !seenTexts["E2E Title"] || !seenTexts["OPENCODE_RETRY_OK"] {
		t.Fatalf("missing expected reassembled Layer 2 SSE texts: %+v", seenTexts)
	}
}
