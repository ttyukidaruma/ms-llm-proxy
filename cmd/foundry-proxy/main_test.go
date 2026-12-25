package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ms-llm-proxy/internal/audit"
	"ms-llm-proxy/internal/budget"
	"ms-llm-proxy/internal/config"
	"ms-llm-proxy/internal/patstore"
)

func TestKeygenCLI(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run([]string{"keygen", "--user", "alice", "--days", "30"}, &out, &errBuf); err != nil {
		t.Fatalf("keygen failed: %v (stderr=%s)", err, errBuf.String())
	}
	text := out.String()
	for _, want := range []string{"fpk_k_", "Key ID:", "SHA-256:", `"user_id": "alice"`, `"api_key_sha256":`} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected keygen output to contain %q, got:\n%s", want, text)
		}
	}
}

func TestReloadAllKeepsPreviousConfigOnFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	valid1 := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "FOUNDRY_API_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(valid1), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg1, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("initial Load: %v", err)
	}
	holder := config.NewHolder(cfg1)

	var logBuf bytes.Buffer
	al, err := audit.New(cfg1.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	// Write invalid config and trigger reload: must keep d1 and log failure.
	if err := os.WriteFile(cfgPath, []byte(`{"invalid": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadAll(cfgPath, holder, nil, nil, nil, al)
	if r, ok := holder.Get().ResolveModel("gpt-5"); !ok || r.Deployment != "d1" {
		t.Fatalf("expected old config to remain active after invalid reload, got %+v", r)
	}
	if !strings.Contains(logBuf.String(), `"result":"failed"`) {
		t.Fatalf("expected failed config_reload control event, got:\n%s", logBuf.String())
	}

	// Write updated valid config and trigger reload: must switch to d2.
	valid2 := `{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "FOUNDRY_API_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d2"}}
		},
		"audit": {"enable_payload_capture": false}
	}`
	if err := os.WriteFile(cfgPath, []byte(valid2), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadAll(cfgPath, holder, nil, nil, nil, al)
	if r, ok := holder.Get().ResolveModel("gpt-5"); !ok || r.Deployment != "d2" {
		t.Fatalf("expected new deployment d2 after reload, got %+v", r)
	}
}

func TestReloadAllReportsStorePathChangesAsFailed(t *testing.T) {
	dir := t.TempDir()
	patPathA := filepath.Join(dir, "pats-a.json")
	patPathB := filepath.Join(dir, "pats-b.json")
	budgetPathA := filepath.Join(dir, "budget-a.json")
	budgetPathB := filepath.Join(dir, "budget-b.json")
	cfgPath := filepath.Join(dir, "config.json")

	writeCfg := func(pPath, bPath string) {
		raw := fmt.Sprintf(`{
			"foundry": {
				"default_endpoint": "https://example.openai.azure.com",
				"auth": {"mode": "api_key", "api_key_env": "FOUNDRY_API_KEY"},
				"model_mappings": {"gpt-5": {"deployment": "d1"}}
			},
			"oidc": {"pat_store_path": %q},
			"budget": {"store_path": %q},
			"audit": {"enable_payload_capture": false}
		}`, pPath, bPath)
		if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeCfg(patPathA, budgetPathA)
	cfg1, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	storeA, err := patstore.Open(patPathA)
	if err != nil {
		t.Fatal(err)
	}
	trackerA, err := budget.Open(budgetPathA)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	al, err := audit.New(cfg1.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())

	// Change both store paths in config and trigger reloadAll.
	writeCfg(patPathB, budgetPathB)
	reloadAll(cfgPath, config.NewHolder(cfg1), storeA, trackerA, nil, al)

	logs := logBuf.String()
	if !strings.Contains(logs, `"action":"patstore_reload"`) || !strings.Contains(logs, `"result":"failed"`) || !strings.Contains(logs, "restart required") {
		t.Fatalf("expected failed patstore_reload with restart required, got:\n%s", logs)
	}
	if !strings.Contains(logs, `"action":"budget_reload"`) {
		t.Fatalf("expected failed budget_reload on store_path change, got:\n%s", logs)
	}
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if (strings.Contains(line, `"action":"patstore_reload"`) || strings.Contains(line, `"action":"budget_reload"`)) &&
			strings.Contains(line, `"result":"success"`) {
			t.Fatalf("store reload must not report success when path changed:\n%s", line)
		}
	}
}

func TestValidateCLI(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run([]string{"validate", "--config", "../../config.example.json"}, &out, &errBuf); err != nil {
		t.Fatalf("validate config.example.json failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "config valid:") {
		t.Fatalf("unexpected validate output: %s", out.String())
	}

	badPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"unknown":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"validate", "--config", badPath}, &out, &errBuf); err == nil {
		t.Fatal("expected validate to fail on invalid config")
	}
}

func TestOpsCLISubcommandsAndSIGHUPReloads(t *testing.T) {
	// 1. version
	var out, errBuf bytes.Buffer
	if err := run([]string{"version"}, &out, &errBuf); err != nil {
		t.Fatalf("version: %v", err)
	}
	if !strings.Contains(out.String(), "foundry-proxy version=") {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	// 2. validate --check-runtime (missing secret fails, set secret passes)
	dir := t.TempDir()
	patPath := filepath.Join(dir, "pats.json")
	budgetPath := filepath.Join(dir, "budget.json")
	cfgPath := filepath.Join(dir, "cfg.json")
	cfgJSON := fmt.Sprintf(`{
		"foundry": {
			"default_endpoint": "https://example.openai.azure.com",
			"auth": {"mode": "api_key", "api_key_env": "TEST_RUNTIME_CHECK_KEY"},
			"model_mappings": {"gpt-5": {"deployment": "d1"}}
		},
		"oidc": {"pat_store_path": %q},
		"budget": {"store_path": %q},
		"audit": {"enable_payload_capture": false}
	}`, patPath, budgetPath)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"validate", "--config", cfgPath, "--check-runtime"}, &out, &errBuf); err == nil {
		t.Fatal("expected validate --check-runtime to fail when secret is unset")
	}
	t.Setenv("TEST_RUNTIME_CHECK_KEY", "ok-secret")
	if err := run([]string{"validate", "--config", cfgPath, "--check-runtime"}, &out, &errBuf); err != nil {
		t.Fatalf("expected validate --check-runtime to pass, got %v", err)
	}

	// 3. pat list / revoke / revoke-user / prune + SIGHUP reloadAll + Layer-1 audit events
	runningStore, err := patstore.Open(patPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for _, rec := range []patstore.Record{
		{KeyID: "k_a1", UserID: "alice", APIKeySHA256: sha, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)},
		{KeyID: "k_a2", UserID: "alice", APIKeySHA256: sha, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)},
		{KeyID: "k_active_bob", UserID: "bob", APIKeySHA256: sha, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)},
		{KeyID: "k_old", UserID: "bob", APIKeySHA256: sha, CreatedAt: now.Add(-60 * 24 * time.Hour), ExpiresAt: now.Add(-45 * 24 * time.Hour)},
	} {
		if err := runningStore.Create(rec); err != nil {
			t.Fatal(err)
		}
	}

	out.Reset()
	errBuf.Reset()
	if err := run([]string{"pat", "list", "--store", patPath}, &out, &errBuf); err != nil {
		t.Fatalf("pat list: %v", err)
	}
	if !strings.Contains(out.String(), "k_a1") || !strings.Contains(out.String(), "k_old") {
		t.Fatalf("unexpected pat list output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if err := run([]string{"pat", "revoke-user", "--store", patPath, "--user", "alice"}, &out, &errBuf); err != nil {
		t.Fatalf("pat revoke-user: %v", err)
	}
	if !strings.Contains(out.String(), "revoked 2 active key(s)") || !strings.Contains(out.String(), "k_a1,k_a2") {
		t.Fatalf("unexpected revoke-user output: %s", out.String())
	}
	// CLI stderr must emit Layer-1 control_event audit records identifying each revoked key.
	if !strings.Contains(errBuf.String(), `"action":"pat_revoked"`) ||
		!strings.Contains(errBuf.String(), `"target_key_id":"k_a1"`) ||
		!strings.Contains(errBuf.String(), `"target_key_id":"k_a2"`) {
		t.Fatalf("expected CLI control_event audit logs for k_a1 and k_a2, got:\n%s", errBuf.String())
	}

	// Simulate SIGHUP reloadAll: runningStore must pick up CLI revocations AND emit Layer-1 audit events!
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	al, err := audit.New(cfg.Audit, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Shutdown(context.Background())
	attachPATStoreAuditHook(runningStore, al)

	// 4. budget list / reset + SIGHUP reloadAll
	runningTracker, err := budget.Open(budgetPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runningTracker.Record("alice", now, time.UTC, 1000, 0, 500, budget.USDToNanoUSD(4.25)); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"budget", "list", "--store", budgetPath}, &out, &errBuf); err != nil {
		t.Fatalf("budget list: %v", err)
	}
	if !strings.Contains(out.String(), "alice") || !strings.Contains(out.String(), "$4.2500") {
		t.Fatalf("unexpected budget list output:\n%s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"budget", "reset", "--store", budgetPath, "--user", "alice", "--period", "daily"}, &out, &errBuf); err != nil {
		t.Fatalf("budget reset: %v", err)
	}
	if !strings.Contains(out.String(), "send SIGHUP") {
		t.Fatalf("expected SIGHUP guidance in budget reset output: %s", out.String())
	}

	reloadAll(cfgPath, config.NewHolder(cfg), runningStore, runningTracker, nil, al)
	if rec, ok := runningStore.LookupByKeyID("k_a1"); !ok || !rec.Revoked {
		t.Fatalf("expected runningStore to reflect CLI revocation after SIGHUP reload, got ok=%v rec=%+v", ok, rec)
	}
	if !strings.Contains(logBuf.String(), `"action":"pat_revoked"`) ||
		!strings.Contains(logBuf.String(), `"target_key_id":"k_a1"`) ||
		!strings.Contains(logBuf.String(), `"target_key_id":"k_a2"`) {
		t.Fatalf("expected proxy Layer-1 audit events for reloaded revocations, got:\n%s", logBuf.String())
	}
	snap := runningTracker.GetSnapshot("alice", now, time.UTC, 0, 0)
	if snap.DailySpentUSD != 0 || snap.MonthlySpentUSD < 4.24 {
		t.Fatalf("expected runningTracker daily reset to 0 after SIGHUP reload and monthly preserved, got %+v", snap)
	}

	// Overflowing --older-than-days must be rejected and must NOT delete active PATs.
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"pat", "prune", "--store", patPath, "--older-than-days", "106752"}, &out, &errBuf); err == nil {
		t.Fatal("expected pat prune to reject overflowing --older-than-days=106752")
	}
	if err := runningStore.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, ok := runningStore.LookupByKeyID("k_active_bob"); !ok {
		t.Fatal("active PAT k_active_bob must not be deleted on overflowing prune input")
	}

	out.Reset()
	errBuf.Reset()
	if err := run([]string{"pat", "prune", "--store", patPath, "--older-than-days", "30"}, &out, &errBuf); err != nil {
		t.Fatalf("pat prune: %v", err)
	}
	if !strings.Contains(out.String(), "pruned 1") {
		t.Fatalf("expected pruned 1 old record, got: %s", out.String())
	}

	// 5. healthcheck (200 OK, large body > 4096 bytes, 503, and stalled 200 body timeout)
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	}))
	defer okSrv.Close()
	out.Reset()
	if err := run([]string{"healthcheck", "--url", okSrv.URL + "/readyz", "--timeout", "2s"}, &out, &errBuf); err != nil {
		t.Fatalf("healthcheck 200 failed: %v", err)
	}

	largeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), 8192))
	}))
	defer largeSrv.Close()
	out.Reset()
	if err := run([]string{"healthcheck", "--url", largeSrv.URL + "/readyz", "--timeout", "2s"}, &out, &errBuf); err != nil {
		t.Fatalf("healthcheck >4096 body failed: %v", err)
	}

	stallDone := make(chan struct{})
	stallSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("part"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-stallDone:
		}
	}))
	defer func() {
		close(stallDone)
		stallSrv.Close()
	}()
	out.Reset()
	if err := run([]string{"healthcheck", "--url", stallSrv.URL + "/readyz", "--timeout", "200ms"}, &out, &errBuf); err == nil {
		t.Fatal("expected healthcheck to fail when HTTP 200 body stalls past timeout")
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()
	if err := run([]string{"healthcheck", "--url", failSrv.URL + "/readyz", "--timeout", "2s"}, &out, &errBuf); err == nil {
		t.Fatal("expected healthcheck to fail on 503")
	}
}

func TestHealthcheckTLSServerNameAndMTLSWithEnv(t *testing.T) {
	dir := t.TempDir()

	// Create a private CA, a server cert valid ONLY for DNS "proxy.internal.test" (NOT 127.0.0.1),
	// and a client cert signed by the same CA for mTLS.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Private CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	writeSignedKeyPair := func(prefix string, dnsNames []string, extUsage x509.ExtKeyUsage) (certPath, keyPath string, pair tls.Certificate) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: prefix},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
			DNSNames:     dnsNames,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		certPath = filepath.Join(dir, prefix+".crt")
		keyPath = filepath.Join(dir, prefix+".key")
		if err := os.WriteFile(certPath, cPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, kPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		pair, err = tls.X509KeyPair(cPEM, kPEM)
		if err != nil {
			t.Fatal(err)
		}
		return certPath, keyPath, pair
	}

	_, _, srvPair := writeSignedKeyPair("server", []string{"proxy.internal.test"}, x509.ExtKeyUsageServerAuth)
	clientCertFile, clientKeyFile, _ := writeSignedKeyPair("client", nil, x509.ExtKeyUsageClientAuth)

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	probeURL := "https://127.0.0.1:" + port + "/readyz"

	var out, errBuf bytes.Buffer
	// 1. Without client cert, mTLS handshake must fail.
	if err := run([]string{
		"healthcheck",
		"--url", probeURL,
		"--ca-file", caFile,
		"--server-name", "proxy.internal.test",
	}, &out, &errBuf); err == nil {
		t.Fatal("expected mTLS healthcheck without client cert to fail")
	}

	// 2. Without --server-name, cert verification against 127.0.0.1 must fail.
	if err := run([]string{
		"healthcheck",
		"--url", probeURL,
		"--ca-file", caFile,
		"--client-cert", clientCertFile,
		"--client-key", clientKeyFile,
	}, &out, &errBuf); err == nil {
		t.Fatal("expected healthcheck without matching --server-name to fail")
	}

	// 3. With env vars (as used by distroless Dockerfile HEALTHCHECK CMD), probe succeeds.
	t.Setenv(envHealthcheckURL, probeURL)
	t.Setenv(envHealthcheckCAFile, caFile)
	t.Setenv(envHealthcheckServerName, "proxy.internal.test")
	t.Setenv(envHealthcheckClientCert, clientCertFile)
	t.Setenv(envHealthcheckClientKey, clientKeyFile)
	t.Setenv(envHealthcheckTimeout, "3s")

	out.Reset()
	errBuf.Reset()
	if err := run([]string{"healthcheck"}, &out, &errBuf); err != nil {
		t.Fatalf("expected env-configured mTLS healthcheck to succeed, got %v", err)
	}
	if !strings.Contains(out.String(), "ok (200)") {
		t.Fatalf("unexpected healthcheck output: %s", out.String())
	}
}
