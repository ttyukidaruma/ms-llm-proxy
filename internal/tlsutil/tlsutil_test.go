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
		NotAfter:     time.Now().Add(24 * time.Hour),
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
	srv1PEM, srv1KeyPEM, _, _ := generateCertPair(t, "server-v1", false, caCert, caKey)
	srv2PEM, srv2KeyPEM, _, _ := generateCertPair(t, "server-v2", false, caCert, caKey)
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
	if reloader.CertNotAfter().IsZero() {
		t.Fatal("expected non-zero CertNotAfter on active server certificate")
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

	// Corrupted client CA file on reload must fail and keep CA2 active.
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
}
