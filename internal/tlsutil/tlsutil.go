package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"
	"time"

	"ms-llm-proxy/internal/config"
)

// CertReloader holds a server TLS keypair and optional mTLS Client CA pool, supporting
// lock-protected zero-downtime reload via SIGHUP.
type CertReloader struct {
	certFile     string
	keyFile      string
	clientCAFile string

	mu        sync.RWMutex
	cert      *tls.Certificate
	notAfter  time.Time
	clientCAs *x509.CertPool
}

// NewCertReloader loads the initial server certificate/key pair from disk.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	return NewCertReloaderWithClientCA(certFile, keyFile, "")
}

// NewCertReloaderWithClientCA loads the initial server certificate/key pair and optional
// mTLS Client CA pool from disk.
func NewCertReloaderWithClientCA(certFile, keyFile, clientCAFile string) (*CertReloader, error) {
	r := &CertReloader{
		certFile:     certFile,
		keyFile:      keyFile,
		clientCAFile: clientCAFile,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload reads the latest server certificate/key and optional mTLS Client CA bundle from disk.
// On failure, both the previously loaded certificate and Client CA pool remain active.
func (r *CertReloader) Reload() error {
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("load TLS keypair (%s, %s): %w", r.certFile, r.keyFile, err)
	}
	var notAfter time.Time
	if len(cert.Certificate) > 0 {
		if leaf, parseErr := x509.ParseCertificate(cert.Certificate[0]); parseErr == nil {
			cert.Leaf = leaf
			notAfter = leaf.NotAfter.UTC()
		}
	}

	var nextClientCAs *x509.CertPool
	if r.clientCAFile != "" {
		pemData, err := os.ReadFile(r.clientCAFile)
		if err != nil {
			return fmt.Errorf("read client CA file %q: %w", r.clientCAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return fmt.Errorf("no valid PEM certificates found in client CA file %q", r.clientCAFile)
		}
		nextClientCAs = pool
	}

	r.mu.Lock()
	r.cert = &cert
	r.notAfter = notAfter
	r.clientCAs = nextClientCAs
	r.mu.Unlock()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, fmt.Errorf("no TLS certificate loaded")
	}
	return r.cert, nil
}

// CertNotAfter returns the UTC expiration timestamp of the currently active server leaf certificate.
func (r *CertReloader) CertNotAfter() time.Time {
	if r == nil {
		return time.Time{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.notAfter
}

// ClientCAs returns the currently active mTLS client CA certificate pool (nil if mTLS is disabled).
func (r *CertReloader) ClientCAs() *x509.CertPool {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.clientCAs
}

// NewServerTLSConfig builds a hardened server tls.Config (TLS 1.2 AEAD-only or TLS 1.3)
// with optional hot-reloadable mTLS client certificate verification and server cert.
func NewServerTLSConfig(cfg config.TLSConfig) (*tls.Config, *CertReloader, error) {
	reloader, err := NewCertReloaderWithClientCA(cfg.CertFile, cfg.KeyFile, cfg.ClientCAFile)
	if err != nil {
		return nil, nil, err
	}

	minVer := uint16(tls.VersionTLS13)
	if cfg.MinVersion == "1.2" {
		minVer = tls.VersionTLS12
	}

	tlsCfg := &tls.Config{
		MinVersion:     minVer,
		GetCertificate: reloader.GetCertificate,
		// Restricted to modern AEAD cipher suites when TLS 1.2 is explicitly enabled.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}

	if cfg.ClientCAFile != "" {
		tlsCfg.ClientCAs = reloader.ClientCAs()
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		baseTemplate := tlsCfg.Clone()
		// Dynamically supply the latest mTLS ClientCAs pool and server certificate on every handshake.
		tlsCfg.GetConfigForClient = func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
			cfgCopy := baseTemplate.Clone()
			cfgCopy.ClientCAs = reloader.ClientCAs()
			cfgCopy.GetCertificate = reloader.GetCertificate
			return cfgCopy, nil
		}
	}

	return tlsCfg, reloader, nil
}

// NewClientTLSConfig builds an upstream TLS config with optional custom corporate Root CA.
func NewClientTLSConfig(rootCAFile string) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if rootCAFile == "" {
		return tlsCfg, nil
	}

	pemData, err := os.ReadFile(rootCAFile)
	if err != nil {
		return nil, fmt.Errorf("read root CA file %q: %w", rootCAFile, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("no valid PEM certificates found in root CA file %q", rootCAFile)
	}
	tlsCfg.RootCAs = pool
	return tlsCfg, nil
}
