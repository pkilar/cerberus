// Package keypolicy is the one place Cerberus decides which public keys are
// strong enough to certify or to trust: the CNSA 1.0 signature set of CNSS
// Policy 15, which NSA's December 2026 advisory "Immediate Actions to Push
// Toward Post-Quantum" (PP-26-4956) asks to be the floor while systems move to
// CNSA 2.0. That is ECDSA on P-384 or P-521, or RSA with a modulus of at least
// 3072 bits. EdDSA (Ed25519), every other curve (P-256 included) and smaller
// RSA moduli are refused.
//
// The API and the enclave both call ParseUserKey on the same request string,
// so what the host checks is exactly what the enclave checks; the enclave's
// verdict is the one that counts. The CA key and the API's TLS certificate go
// through Check, where a miss is only a startup warning (see the callers).
package keypolicy

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// MinRSABits is the smallest RSA modulus CNSA 1.0 approves.
const MinRSABits = 3072

// NotApprovedError reports a key outside the approved set. Key names it the
// way a user would recognise it: "RSA-2048", "ECDSA P-256", "Ed25519", or an
// SSH key type such as "ssh-ed25519".
type NotApprovedError struct {
	Key string
}

func (e *NotApprovedError) Error() string {
	return fmt.Sprintf("%s is not an approved key: CNSA 1.0 allows ECDSA P-384, ECDSA P-521 or RSA of at least %d bits",
		e.Key, MinRSABits)
}

// Check reports whether pub is an approved signature key.
func Check(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if bits := k.N.BitLen(); bits < MinRSABits {
			return &NotApprovedError{Key: fmt.Sprintf("RSA-%d", bits)}
		}
		return nil
	case *ecdsa.PublicKey:
		// Compared by identity, not by name: a hand-built curve that borrows
		// the name "P-384" must not pass.
		switch k.Curve {
		case elliptic.P384(), elliptic.P521():
			return nil
		}
		return &NotApprovedError{Key: "ECDSA " + k.Curve.Params().Name}
	case ed25519.PublicKey:
		return &NotApprovedError{Key: "Ed25519"}
	case nil:
		return &NotApprovedError{Key: "<nil>"}
	default:
		return &NotApprovedError{Key: fmt.Sprintf("%T", pub)}
	}
}

// approvedSSHTypes are the only SSH key types a user certificate may be issued
// for. Listing wire types, not just checking the key underneath, keeps out
// whatever x/crypto learns to parse next: FIDO security keys (sk-*, P-256 or
// Ed25519 today), certificates fed back in as keys, and ML-DSA keys under a
// name OpenSSH does not use.
var approvedSSHTypes = map[string]bool{
	ssh.KeyAlgoECDSA384: true,
	ssh.KeyAlgoECDSA521: true,
	ssh.KeyAlgoRSA:      true,
}

// ParseUserKey parses the public key a client asked to have certified. The
// input must be exactly one authorized_keys line (an optional comment and
// trailing newline aside): options and further data are refused rather than
// dropped, so what is certified is what was sent. A key of an unapproved type
// or size returns a *NotApprovedError; any other error means the input is
// malformed.
func ParseUserKey(s string) (ssh.PublicKey, error) {
	pub, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	if len(options) > 0 {
		return nil, errors.New("public key must not carry SSH options")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("public key must not carry trailing data")
	}
	if !approvedSSHTypes[pub.Type()] {
		return nil, &NotApprovedError{Key: pub.Type()}
	}
	cpk, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return nil, &NotApprovedError{Key: pub.Type()}
	}
	if err := Check(cpk.CryptoPublicKey()); err != nil {
		return nil, err
	}
	return pub, nil
}
