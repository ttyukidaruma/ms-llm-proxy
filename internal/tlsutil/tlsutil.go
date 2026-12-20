package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"

	"ms-llm-proxy/internal/config"
)

// CertReloader holds a TLS keypair and supports lock-protected zero-downtime reload via SIGHUP.
type CertReloader struct {
	certFile string
	keyFile  string

	mu   sync.RWMutex
	cert *tls.Certificate
}

// NewCertReloader loads the initial certificate/key pair from disk.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	r := &CertReloader{
		certFile: certFile,
		keyFile:  keyFile,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload reads the latest certificate and private key from disk.
// On failure, the previously loaded certificate remains active.
func (r *CertReloader) Reload() error {
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("load TLS keypair (%s, %s): %w", r.certFile, r.keyFile, err)
	}
	r.mu.Lock()
	r.cert = &cert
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

// NewServerTLSConfig builds a hardened server tls.Config (TLS 1.2 AEAD-only or TLS 1.3)
// with optional mTLS client certificate verification and hot-reloadable server cert.
func NewServerTLSConfig(cfg config.TLSConfig) (*tls.Config, *CertReloader, error) {
	reloader, err := NewCertReloader(cfg.CertFile, cfg.KeyFile)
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
		pemData, err := os.ReadFile(cfg.ClientCAFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read client CA file %q: %w", cfg.ClientCAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, nil, fmt.Errorf("no valid PEM certificates found in client CA file %q", cfg.ClientCAFile)
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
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
