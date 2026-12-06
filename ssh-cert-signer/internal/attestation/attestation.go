// Package attestation provides Nitro Enclave attestation for KMS Decrypt calls.
// When running inside a Nitro Enclave, it generates NSM attestation documents
// and decrypts the CMS envelopes returned by KMS. Outside an enclave, it
// gracefully degrades to a no-op so the signer can run without attestation
// during development.
package attestation

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"sync"

	"github.com/pkilar/nitro-enclaves-sdk-go/crypto/cms"
	"github.com/pkilar/nitro-enclaves-sdk-go/nsm"
	"github.com/pkilar/nitro-enclaves-sdk-go/nsm/request"
)

// maxCMSEnvelopeBytes caps the input size accepted by DecryptCMSEnvelope.
// KMS responses for our CA key are a few KB in practice; rejecting inputs
// orders of magnitude larger defends against a compromised host injecting
// arbitrary bytes in place of a legitimate KMS response.
const maxCMSEnvelopeBytes = 64 * 1024

// attestationKeyBits is the RSA modulus size of the attestation key. KMS's
// RecipientInfo uses RSAES_OAEP_SHA_256 with a 2048-bit key.
//
// This is below the CNSA 1.0 floor (RSA-3072) that keypolicy applies to every
// other key, and it stays there on purpose: RSAES_OAEP_SHA_256 is the only
// recipient algorithm KMS offers, AWS does not document which modulus sizes
// it accepts, and a size KMS refused would stop the CA key from ever loading.
// Raise it only after a key load against live KMS succeeds with the new size.
// docs/THREAT-MODEL.md records the harvest-now-decrypt-later risk this leaves.
const attestationKeyBits = 2048

// Provider wraps NSM attestation document generation and CMS envelope decryption.
// If the NSM device is not available (outside an enclave), all operations
// gracefully return nil/false so callers can fall back to standard KMS Decrypt.
//
// The attestation RSA key is single-use. KMS encrypts the CA key under AES-256-CBC
// with no MAC, so any caller who can submit envelopes for a reusable RSA key and
// tell "bad padding" from "good padding" can decrypt the content key's payload
// one byte at a time (a CBC padding oracle). Every DecryptCMSEnvelope call
// therefore consumes the key and replaces it with a freshly generated one, so a
// forged envelope is only ever tried once against any key.
type Provider struct {
	session *nsm.Session

	mu     sync.Mutex                      // guards rsaKey; held across a decrypt so rotation is atomic with it
	rsaKey *rsa.PrivateKey                 // nil once a rotation failed: the provider then fails closed
	newKey func() (*rsa.PrivateKey, error) // nil means a fresh RSA-2048 key; tests inject cheaper sources
}

// NewProvider creates an attestation Provider. It attempts to open the NSM
// device at /dev/nsm and generate an RSA-2048 keypair. If NSM is unavailable
// (not running inside an enclave), the provider is returned in a degraded state
// where IsAvailable() returns false.
func NewProvider() *Provider {
	sess, err := nsm.Open()
	if err != nil {
		log.Printf("NSM device not available: %v (attestation disabled)", err)
		return &Provider{}
	}

	key, err := generateAttestationKey()
	if err != nil {
		_ = sess.Close()
		log.Printf("Failed to generate RSA keypair for attestation: %v", err)
		return &Provider{}
	}

	return &Provider{session: sess, rsaKey: key}
}

func generateAttestationKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, attestationKeyBits)
}

// currentKey returns the key the next decrypt will use, or nil.
func (p *Provider) currentKey() *rsa.PrivateKey {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rsaKey
}

// rotateLocked drops the current key and installs a fresh one. The caller holds
// p.mu. If a replacement cannot be generated the provider is left without a key,
// so the nil-key checks in GenerateAttestationDoc and DecryptCMSEnvelope make
// every later Begin/Complete fail closed instead of reusing a consumed key. Go
// cannot reliably zeroize the old key; dropping the reference is all we do.
func (p *Provider) rotateLocked() {
	p.rsaKey = nil
	gen := p.newKey
	if gen == nil {
		gen = generateAttestationKey
	}
	key, err := gen()
	if err == nil && key == nil {
		err = errors.New("key generator returned no key")
	}
	if err != nil {
		slog.Error("attestation.key.rotate_failed",
			"error", err,
			"detail", "attestation key unavailable; the provider fails closed until the enclave restarts")
		return
	}
	p.rsaKey = key
}

// IsAvailable returns true if the provider has an active NSM session and
// can generate attestation documents.
func (p *Provider) IsAvailable() bool {
	return p != nil && p.session != nil && p.currentKey() != nil
}

// errNoAttestationDocument reports an NSM reply without an attestation document.
var errNoAttestationDocument = errors.New("NSM did not return an attestation document")

// GenerateAttestationDoc requests an attestation document from the NSM device.
// The document includes the provider's current RSA public key so that KMS can
// encrypt the response plaintext under it. That key serves exactly one
// DecryptCMSEnvelope call.
func (p *Provider) GenerateAttestationDoc() ([]byte, error) {
	if p == nil || p.session == nil {
		return nil, errors.New("attestation not available")
	}
	key := p.currentKey()
	if key == nil {
		return nil, errors.New("attestation not available")
	}

	pubKeyDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal RSA public key: %w", err)
	}

	res, err := p.session.Send(&request.Attestation{
		PublicKey: pubKeyDER,
	})
	if err != nil {
		// A refusal by the NSM arrives here too, as an *nsm.Error.
		return nil, fmt.Errorf("NSM attestation request failed: %w", err)
	}

	if res.Attestation == nil || len(res.Attestation.Document) == 0 {
		return nil, errNoAttestationDocument
	}

	return res.Attestation.Document, nil
}

// DecryptCMSEnvelope decrypts a CMS EnvelopedData structure (RFC 5652) as
// returned by KMS in the CiphertextForRecipient field. The envelope uses
// RSA-OAEP-SHA256 key transport and AES-256-CBC content encryption.
//
// KMS emits BER (with indefinite-length wrappers and occasionally a
// constructed encrypted-content OCTET STRING), which Go's encoding/asn1
// rejects. We delegate to the github.com/pkilar/nitro-enclaves-sdk-go cms
// package (our hard fork of edgebit's SDK, carrying a ber2der data-race fix
// and, since v1.2.2, refusing bytes after the envelope), which performs a
// BER→DER pass and concatenates constructed OCTET STRINGs before
// unmarshaling — the same path AWS's reference implementations take.
//
// Every call that finds a key consumes it: before returning, whatever the
// outcome (success, error, the size-limit rejection or a recovered panic), the
// key is replaced with a freshly generated one. The envelope is AES-CBC with no
// MAC, so a reusable key would turn the padding check into an oracle; with a
// single-use key a forged envelope gets exactly one try and the caller learns
// nothing it can build on. The size check sits behind the key check on purpose:
// an oversized input burns the key too, so it is not a free probe.
//
// The gate is narrower than IsAvailable on purpose: decryption needs only
// the RSA key, not the NSM session. Callers that require end-to-end
// attestation (i.e. attestation doc generation) check IsAvailable separately.
func (p *Provider) DecryptCMSEnvelope(data []byte) (plaintext []byte, err error) {
	if p == nil {
		return nil, errNoRSAKey
	}
	// p.mu is held for the whole call, so the rotation below is atomic with the
	// decrypt: a concurrent caller sees the consumed key or its replacement,
	// never the consumed key after this call returned.
	p.mu.Lock()
	defer p.mu.Unlock()
	key := p.rsaKey
	if key == nil {
		return nil, errNoRSAKey
	}
	defer p.rotateLocked() // runs after the recover below, so a panic rotates too

	if len(data) > maxCMSEnvelopeBytes {
		return nil, fmt.Errorf("CMS envelope too large: %d bytes (max %d)", len(data), maxCMSEnvelopeBytes)
	}

	// Trust-boundary defense: the upstream BER parser has at least one
	// known panic on adversarial input (off-by-one bound check in
	// readObject's multi-byte-tag loop). Since the input here is the KMS
	// CiphertextForRecipient relayed by the host via CompleteKeyLoad, a
	// compromised host could inject crafted bytes. Convert any panic into
	// an error so the enclave fails closed instead of crashing — and log
	// it, because a panic here is a strong signal of a hostile host and
	// operators need to see it (the raw bytes are intentionally not
	// logged; input_len is the signal-to-noise floor).
	defer func() {
		if r := recover(); r != nil {
			slog.Error("attestation.cms.parser_panic",
				"panic", fmt.Sprintf("%v", r),
				"input_len", len(data))
			plaintext, err = nil, fmt.Errorf("CMS envelope parser panicked on input: %v", r)
		}
	}()

	plaintext, err = cms.DecryptEnvelopedKey(key, data)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt CMS envelope: %w", err)
	}
	return plaintext, nil
}

var errNoRSAKey = errors.New("attestation RSA key not available")

// Close releases the NSM session.
func (p *Provider) Close() {
	if p != nil && p.session != nil {
		_ = p.session.Close()
	}
}
