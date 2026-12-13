package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/pkilar/cerberus/keypolicy"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/api"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/auth"
)

// newHTTPSServer is the server main runs with ListenAndServeTLS on the
// configured listen address.
//
// It speaks HTTP/1.1 only. HTTP/2 over TLS 1.2 requires the
// TLS_ECDHE_*_WITH_AES_128_GCM_SHA256 suites (RFC 9113, section 9.2.2), which
// serverTLSConfig leaves out because CNSA 1.0 requires AES-256, and net/http
// refuses to start an HTTP/2 server whose TLS 1.2 suite list lacks them:
// ServeTLS fails with "http2: TLSConfig.CipherSuites is missing an
// HTTP/2-required AES_128_GCM_SHA256 cipher". Offering HTTP/2 only over TLS 1.3
// would need per-connection TLS configs to get past that check; this API serves
// a few small requests per user, which HTTP/1.1 carries as well.
func newHTTPSServer(addr string, h http.Handler) *http.Server {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// WriteTimeout must exceed the per-/sign budget (api.SignTimeout) so a
		// legitimately slow signing round trip is not truncated mid-response:
		// the handler's own context deadline (SignTimeout) governs and aborts
		// observably, while this connection-level write deadline stays a
		// backstop above it. ReadHeaderTimeout/ReadTimeout cover slow-loris on
		// the request side.
		WriteTimeout: api.SignTimeout + 10*time.Second,
		IdleTimeout:  60 * time.Second,
		TLSConfig:    serverTLSConfig(),
		Protocols:    &protocols,
	}
}

// serverTLSConfig is the TLS policy of the HTTPS listener, set explicitly
// rather than left to Go's defaults. It follows NSA's December 2026 advisory
// "Immediate Actions to Push Toward Post-Quantum": TLS 1.3 with a hybrid
// post-quantum key exchange (RFC 10024), the weaker elliptic curves removed,
// and TLS 1.2 kept only on CNSA 1.0 terms for clients that cannot do 1.3.
//
//   - Key exchange: SecP384r1MLKEM1024 (ML-KEM-1024 with P-384, the CNSA 2.0
//     KEM) or plain P-384. X25519, P-256 and the ML-KEM-768 hybrids are not
//     offered; in TLS 1.2 this leaves ECDHE over P-384.
//   - TLS 1.2 cipher suites: AES-256-GCM with SHA-384 only. TLS 1.3 suites are
//     not configurable in Go, so a 1.3 client may still choose AES-128-GCM or
//     ChaCha20; key exchange is what this setting can pin.
//
// The certificate is the operator's; checkTLSCertKey warns at startup when its
// key is outside CNSA 1.0. A server using this config cannot offer HTTP/2; see
// newHTTPSServer.
func serverTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
	}
}

// checkTLSCertKey reports whether the first certificate in the PEM file at
// path has a key keypolicy approves. A *keypolicy.NotApprovedError is a policy
// verdict; any other error means the file could not be read or parsed, which
// ListenAndServeTLS reports on its own.
func checkTLSCertKey(path string) error {
	// #nosec G304 -- path is the operator's tls_cert setting, not untrusted input.
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return errors.New("no CERTIFICATE block found")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("parse certificate: %w", err)
		}
		return keypolicy.Check(cert.PublicKey)
	}
}

// checkTLSKeyPerms refuses to start with a TLS private key that anyone but the
// owner can read: a local user holding it can impersonate the API to every
// client. It applies the same rule as the keytab and the LDAP bind-password
// file, and fails with the path and the accepted modes so the operator knows
// what to change.
func checkTLSKeyPerms(path string) error {
	if err := auth.CheckSecretFilePerms(path, "tls_key"); err != nil {
		return fmt.Errorf("%w (the TLS private key must be mode 0600 or 0400, owned by the service user)", err)
	}
	return nil
}
