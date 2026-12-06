package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/pkilar/cerberus/keypolicy"
)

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
// key is outside CNSA 1.0.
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
