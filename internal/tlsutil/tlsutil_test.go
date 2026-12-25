package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ms-llm-proxy/internal/config"
)

func generateCertPair(t *testing.T, cn string, isCA bool, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) (certPEM, keyPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	return generateCertPairWithTTL(t, cn, isCA, 24*time.Hour, caCert, caKey)
}

func generateCertPairWithTTL(t *testing.T, cn string, isCA bool, ttl time.Duration, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) (certPEM, keyPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}

	parent := tmpl
	signer := priv
	if caCert != nil && caKey != nil {
		parent = caCert
		signer = caKey
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &priv.PublicKey, signer)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		parsed, priv
}

func TestCertReloadAndMTLS(t *testing.T) {
	dir := t.TempDir()
	caPEM, _, caCert, caKey := generateCertPair(t, "test-ca", true, nil, nil)
	srv1PEM, srv1KeyPEM, srv1Cert, _ := generateCertPairWithTTL(t, "server-v1", false, 24*time.Hour, caCert, caKey)
	srv2PEM, srv2KeyPEM, srv2Cert, _ := generateCertPairWithTTL(t, "server-v2", false, 48*time.Hour, caCert, caKey)
	if srv1Cert.NotAfter.Equal(srv2Cert.NotAfter) {
		t.Fatal("expected distinct NotAfter timestamps for srv1 and srv2")
	}
	cliPEM, cliKeyPEM, _, _ := generateCertPair(t, "opencode-client", false, caCert, caKey)

	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")

	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, srv1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, srv1KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srvTLS, reloader, err := NewServerTLSConfig(config.TLSConfig{
		Enabled:      true,
		CertFile:     certFile,
		KeyFile:      keyFile,
		MinVersion:   "1.3",
		ClientCAFile: caFile,
	})
	if err != nil {
		t.Fatalf("NewServerTLSConfig: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// Client without client cert must fail mTLS handshake.
	clientNoCertTLS, err := NewClientTLSConfig(caFile)
	if err != nil {
		t.Fatalf("NewClientTLSConfig: %v", err)
	}
	noCertClient := &http.Client{Transport: &http.Transport{TLSClientConfig: clientNoCertTLS}}
	if _, err := noCertClient.Get("https://" + ln.Addr().String()); err == nil {
		t.Fatal("expected mTLS handshake failure without client cert")
	}

	// Client with valid client cert succeeds and sees server-v1.
	cliKeyPair, err := tls.X509KeyPair(cliPEM, cliKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	clientWithCertTLS, err := NewClientTLSConfig(caFile)
	if err != nil {
		t.Fatal(err)
	}
	clientWithCertTLS.Certificates = []tls.Certificate{cliKeyPair}
	mtlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: clientWithCertTLS}}

	resp, err := mtlsClient.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("mTLS request v1 failed: %v", err)
	}
	resp.Body.Close()
	if got := resp.TLS.PeerCertificates[0].Subject.CommonName; got != "server-v1" {
		t.Fatalf("expected peer CN server-v1, got %q", got)
	}
	if got, want := reloader.CertNotAfter(), srv1Cert.NotAfter.UTC(); !got.Equal(want) {
		t.Fatalf("expected initial CertNotAfter %v, got %v", want, got)
	}

	// Replace cert on disk and trigger zero-downtime reload.
	if err := os.WriteFile(certFile, srv2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, srv2KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloader.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	// Use fresh transport so a new TLS handshake occurs.
	mtlsClient2 := &http.Client{Transport: &http.Transport{TLSClientConfig: clientWithCertTLS.Clone()}}
	resp2, err := mtlsClient2.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("mTLS request v2 failed: %v", err)
	}
	resp2.Body.Close()
	if got := resp2.TLS.PeerCertificates[0].Subject.CommonName; got != "server-v2" {
		t.Fatalf("expected peer CN server-v2 after reload, got %q", got)
	}
	if got, want := reloader.CertNotAfter(), srv2Cert.NotAfter.UTC(); !got.Equal(want) {
		t.Fatalf("expected CertNotAfter %v after reload, got %v", want, got)
	}

	// Zero-downtime mTLS Client CA rotation: switch client CA from CA1 to CA2.
	ca2PEM, _, ca2Cert, ca2Key := generateCertPair(t, "test-ca-v2", true, nil, nil)
	cli2PEM, cli2KeyPEM, _, _ := generateCertPair(t, "opencode-client-v2", false, ca2Cert, ca2Key)

	if err := os.WriteFile(caFile, ca2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloader.Reload(); err != nil {
		t.Fatalf("Reload with new client CA failed: %v", err)
	}

	// Old client cert (signed by CA1) must now be rejected.
	mtlsOldClient := &http.Client{Transport: &http.Transport{TLSClientConfig: clientWithCertTLS.Clone()}}
	if _, err := mtlsOldClient.Get("https://" + ln.Addr().String()); err == nil {
		t.Fatal("expected old CA1 client cert to be rejected after mTLS CA reload")
	}

	// New client cert (signed by CA2) must now be accepted (server cert is still signed by CA1).
	cli2KeyPair, err := tls.X509KeyPair(cli2PEM, cli2KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	client2TLS := clientWithCertTLS.Clone()
	client2TLS.Certificates = []tls.Certificate{cli2KeyPair}
	mtlsNewClient := &http.Client{Transport: &http.Transport{TLSClientConfig: client2TLS}}
	resp3, err := mtlsNewClient.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("expected new CA2 client cert to succeed after mTLS CA reload: %v", err)
	}
	resp3.Body.Close()

	// Corrupted client CA file on reload must fail and keep both server-v2 and CA2 active,
	// even when a different valid server keypair (srv1) is staged on disk.
	if err := os.WriteFile(certFile, srv1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, srv1KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caFile, []byte("not-a-valid-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloader.Reload(); err == nil {
		t.Fatal("expected Reload failure on corrupt client CA file")
	}
	mtlsAfterFailedReload := &http.Client{Transport: &http.Transport{TLSClientConfig: client2TLS.Clone()}}
	resp4, err := mtlsAfterFailedReload.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("expected CA2 to remain active after failed reload: %v", err)
	}
	resp4.Body.Close()
	if got := resp4.TLS.PeerCertificates[0].Subject.CommonName; got != "server-v2" {
		t.Fatalf("expected peer CN server-v2 to remain active after failed CA reload, got %q", got)
	}
	if got, want := reloader.CertNotAfter(), srv2Cert.NotAfter.UTC(); !got.Equal(want) {
		t.Fatalf("expected CertNotAfter %v to remain active after failed CA reload, got %v", want, got)
	}
}

func TestMTLSHandshakeUsesSingleReloadSnapshot(t *testing.T) {
	dir := t.TempDir()
	ca1PEM, _, ca1Cert, ca1Key := generateCertPair(t, "test-ca-v1", true, nil, nil)
	srv1PEM, srv1KeyPEM, _, _ := generateCertPair(t, "server-v1", false, ca1Cert, ca1Key)
	_, _, cli1Cert, _ := generateCertPair(t, "client-v1", false, ca1Cert, ca1Key)

	ca2PEM, _, ca2Cert, ca2Key := generateCertPair(t, "test-ca-v2", true, nil, nil)
	srv2PEM, srv2KeyPEM, _, _ := generateCertPair(t, "server-v2", false, ca2Cert, ca2Key)
	_, _, cli2Cert, _ := generateCertPair(t, "client-v2", false, ca2Cert, ca2Key)

	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")

	for _, f := range []struct {
		path string
		data []byte
	}{
		{caFile, ca1PEM},
		{certFile, srv1PEM},
		{keyFile, srv1KeyPEM},
	} {
		if err := os.WriteFile(f.path, f.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	srvTLS, reloader, err := NewServerTLSConfig(config.TLSConfig{
		Enabled:      true,
		CertFile:     certFile,
		KeyFile:      keyFile,
		MinVersion:   "1.3",
		ClientCAFile: caFile,
	})
	if err != nil {
		t.Fatalf("NewServerTLSConfig: %v", err)
	}

	// Capture handshake config before reload (generation 1).
	cfgV1, err := srvTLS.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetConfigForClient v1: %v", err)
	}

	// Rotate both server keypair and client CA (generation 2).
	for _, f := range []struct {
		path string
		data []byte
	}{
		{caFile, ca2PEM},
		{certFile, srv2PEM},
		{keyFile, srv2KeyPEM},
	} {
		if err := os.WriteFile(f.path, f.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := reloader.Reload(); err != nil {
		t.Fatalf("Reload to v2 failed: %v", err)
	}

	// Generation 1 config must still serve server-v1 matching its CA1 trust pool.
	certV1, err := cfgV1.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("cfgV1.GetCertificate: %v", err)
	}
	if got := certV1.Leaf.Subject.CommonName; got != "server-v1" {
		t.Fatalf("expected generation-1 config to serve server-v1, got %q", got)
	}
	if _, err := cli1Cert.Verify(x509.VerifyOptions{Roots: cfgV1.ClientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("expected generation-1 ClientCAs to verify client-v1: %v", err)
	}
	if _, err := cli2Cert.Verify(x509.VerifyOptions{Roots: cfgV1.ClientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("expected generation-1 ClientCAs to reject client-v2")
	}

	// A new handshake config after reload must serve server-v2 and trust only CA2.
	cfgV2, err := srvTLS.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetConfigForClient v2: %v", err)
	}
	certV2, err := cfgV2.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("cfgV2.GetCertificate: %v", err)
	}
	if got := certV2.Leaf.Subject.CommonName; got != "server-v2" {
		t.Fatalf("expected generation-2 config to serve server-v2, got %q", got)
	}
	if _, err := cli2Cert.Verify(x509.VerifyOptions{Roots: cfgV2.ClientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("expected generation-2 ClientCAs to verify client-v2: %v", err)
	}
	if _, err := cli1Cert.Verify(x509.VerifyOptions{Roots: cfgV2.ClientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("expected generation-2 ClientCAs to reject client-v1")
	}
}

func TestReloadRejectsPartiallyMalformedClientCABundle(t *testing.T) {
	dir := t.TempDir()
	ca1PEM, _, ca1Cert, ca1Key := generateCertPair(t, "test-ca-v1", true, nil, nil)
	srv1PEM, srv1KeyPEM, _, _ := generateCertPair(t, "server-v1", false, ca1Cert, ca1Key)
	_, _, cli1Cert, _ := generateCertPair(t, "client-v1", false, ca1Cert, ca1Key)

	ca2PEM, ca2KeyPEM, ca2Cert, ca2Key := generateCertPair(t, "test-ca-v2", true, nil, nil)
	srv2PEM, srv2KeyPEM, _, _ := generateCertPair(t, "server-v2", false, ca2Cert, ca2Key)
	_, _, cli2Cert, _ := generateCertPair(t, "client-v2", false, ca2Cert, ca2Key)

	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")

	if err := os.WriteFile(caFile, ca1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, srv1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, srv1KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	reloader, err := NewCertReloaderWithClientCA(certFile, keyFile, caFile)
	if err != nil {
		t.Fatalf("NewCertReloaderWithClientCA: %v", err)
	}

	// Stage srv2 on disk so we also confirm failed partial-CA reloads never commit srv2.
	if err := os.WriteFile(certFile, srv2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, srv2KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	badDERBlock := []byte("-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n")
	badBase64Block := []byte("-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n")
	truncatedBlock := []byte("-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n")
	headerBlock := pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   ca2Cert.Raw,
	})

	malformedCases := []struct {
		name string
		data []byte
	}{
		{"valid_then_bad_der", append(append([]byte(nil), ca2PEM...), badDERBlock...)},
		{"bad_der_then_valid", append(append([]byte(nil), badDERBlock...), ca2PEM...)},
		{"valid_then_bad_base64", append(append([]byte(nil), ca2PEM...), badBase64Block...)},
		{"bad_base64_then_valid", append(append([]byte(nil), badBase64Block...), ca2PEM...)},
		{"valid_then_truncated", append(append([]byte(nil), ca2PEM...), truncatedBlock...)},
		{"truncated_then_valid", append(append([]byte(nil), truncatedBlock...), ca2PEM...)},
		{"valid_then_non_cert_block", append(append([]byte(nil), ca2PEM...), ca2KeyPEM...)},
		{"valid_then_pem_headers", append(append([]byte(nil), ca2PEM...), headerBlock...)},
		{"valid_then_trailing_garbage", append(append([]byte(nil), ca2PEM...), []byte("\nnot-a-pem-line\n")...)},
		{"comments_only", []byte("# comment line\n\n# another comment\n")},
	}

	for _, tc := range malformedCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(caFile, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := reloader.Reload(); err == nil {
				t.Fatalf("expected Reload to reject partially malformed bundle %q", tc.name)
			}
			cert, err := reloader.GetCertificate(&tls.ClientHelloInfo{})
			if err != nil {
				t.Fatalf("GetCertificate: %v", err)
			}
			if got := cert.Leaf.Subject.CommonName; got != "server-v1" {
				t.Fatalf("expected server-v1 to remain active, got %q", got)
			}
			if _, err := cli1Cert.Verify(x509.VerifyOptions{Roots: reloader.ClientCAs(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
				t.Fatalf("expected CA1 to remain active: %v", err)
			}
			if _, err := cli2Cert.Verify(x509.VerifyOptions{Roots: reloader.ClientCAs(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
				t.Fatal("expected CA2 not to be installed after failed reload")
			}
		})
	}

	// A complete multi-CA bundle with comments and CRLF line endings must succeed and trust both CAs.
	validBundle := append([]byte("# Primary CA\r\n"), ca1PEM...)
	validBundle = append(validBundle, []byte("\r\n# Secondary CA\r\n")...)
	validBundle = append(validBundle, ca2PEM...)
	if err := os.WriteFile(caFile, validBundle, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloader.Reload(); err != nil {
		t.Fatalf("expected valid multi-CA bundle with comments to succeed: %v", err)
	}
	for name, c := range map[string]*x509.Certificate{"client-v1": cli1Cert, "client-v2": cli2Cert} {
		if _, err := c.Verify(x509.VerifyOptions{Roots: reloader.ClientCAs(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Fatalf("expected multi-CA bundle to verify %s: %v", name, err)
		}
	}
}
