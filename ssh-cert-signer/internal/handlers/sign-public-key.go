package handlers

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"strings"
	"time"

	"github.com/pkilar/cerberus/keypolicy"
	"github.com/pkilar/cerberus/messages"

	"golang.org/x/crypto/ssh"
)

const (
	// Clock skew allowance in seconds
	clockSkewSeconds = 300 // 5 minutes
	// Nonce size in bytes
	nonceSize = 32
)

// SignPublicKey contains the core logic for signing the SSH key.
func SignPublicKey(ctx context.Context, caSigner ssh.Signer, req messages.EnclaveSigningRequest) (*messages.SigningResponse, error) {
	// Check for context cancellation
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("operation cancelled: %w", ctx.Err())
	default:
	}

	// Validate inputs; this also parses the validity duration (once).
	validityDuration, err := validateSigningRequest(req)
	if err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	if caSigner == nil {
		return nil, fmt.Errorf("CA signer is not initialized; the CA key has not been loaded yet")
	}

	// keypolicy.ParseUserKey is the same call the API makes on the same string,
	// so the host's 400 and this refusal cannot drift apart; this one is the
	// verdict that counts. It refuses SSH options and trailing data rather than
	// dropping them, and any key outside CNSA 1.0 (Ed25519, P-256, RSA below
	// 3072 bits, FIDO sk-* keys, certificates).
	publicKey, err := keypolicy.ParseUserKey(req.SSHKey)
	if err != nil {
		return nil, fmt.Errorf("rejected public key: %w", err)
	}

	// Reject zero/negative durations: a 0 or negative duration produces a cert
	// with ValidBefore <= ValidAfter (after the clock-skew back-date), which
	// sshd rejects. Fail loudly here instead of issuing a useless cert.
	if validityDuration <= 0 {
		return nil, fmt.Errorf("validity duration must be positive (got %v)", validityDuration)
	}

	// Security check: limit validity duration
	if validityDuration > messages.MaxValidity {
		return nil, fmt.Errorf("validity duration %v exceeds maximum allowed %v", validityDuration, messages.MaxValidity)
	}

	// Generate cryptographically secure nonce
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate secure nonce: %w", err)
	}

	// Generate cryptographically secure serial number
	serialMax := new(big.Int).Lsh(big.NewInt(1), 64) // 2^64
	serial, err := rand.Int(rand.Reader, serialMax)
	if err != nil {
		return nil, fmt.Errorf("failed to generate secure serial number: %w", err)
	}

	// Cert permissions. Extensions hold SSH-protocol permissions (permit-pty,
	// permit-port-forwarding, ...) and any audit/custom attributes — the SSH
	// cert format keeps them in the same map. CriticalOptions are separate
	// and carry stronger enforcement semantics. validateSigningRequest has
	// already rejected any key collision between Permissions and
	// CustomAttributes, so the merge below is unambiguous.
	permissions := ssh.Permissions{
		Extensions:      make(map[string]string),
		CriticalOptions: make(map[string]string),
	}
	maps.Copy(permissions.Extensions, req.Permissions)
	maps.Copy(permissions.Extensions, req.CustomAttributes)
	maps.Copy(permissions.CriticalOptions, req.CriticalOptions)

	now := time.Now()
	cert := &ssh.Certificate{
		Nonce:           nonce,
		Key:             publicKey,
		Serial:          serial.Uint64(),
		CertType:        ssh.UserCert,
		KeyId:           req.KeyID,
		ValidPrincipals: req.Principals,
		// Unix() is monotonically positive since the epoch; the uint64 cast
		// cannot overflow until year 2262, and ssh.Certificate requires uint64.
		ValidAfter:  uint64(now.Unix()) - clockSkewSeconds,    //#nosec G115
		ValidBefore: uint64(now.Add(validityDuration).Unix()), //#nosec G115
		Permissions: permissions,
	}

	// Check for context cancellation before signing
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("operation cancelled before signing: %w", ctx.Err())
	default:
	}

	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		return nil, fmt.Errorf("cryptographic signing failed: %w", err)
	}

	slog.Info("sign.cert_issued",
		"key_id", req.KeyID,
		"serial", cert.Serial,
		"valid_after", cert.ValidAfter,
		"valid_before", cert.ValidBefore,
		"principals", req.Principals,
	)

	signedKeyBytes := ssh.MarshalAuthorizedKey(cert)

	return &messages.SigningResponse{
		SignedKey: strings.TrimSpace(string(signedKeyBytes)),
	}, nil
}

// validateSigningRequest performs comprehensive input validation and returns
// the parsed validity duration so the caller does not re-parse it. The
// positive/maximum bounds on the duration are enforced by the caller against
// the returned value.
func validateSigningRequest(req messages.EnclaveSigningRequest) (time.Duration, error) {
	if strings.TrimSpace(req.SSHKey) == "" {
		return 0, fmt.Errorf("SSH key cannot be empty")
	}

	if strings.TrimSpace(req.KeyID) == "" {
		return 0, fmt.Errorf("KeyID cannot be empty")
	}

	if strings.TrimSpace(req.Validity) == "" {
		return 0, fmt.Errorf("validity duration cannot be empty")
	}

	// Parse the validity duration once, here; the caller uses the returned
	// value rather than parsing the string a second time.
	validity, err := time.ParseDuration(req.Validity)
	if err != nil {
		return 0, fmt.Errorf("invalid validity duration format: %w", err)
	}

	// Refuse an empty principals slice. The host API rejects this too; this
	// is the enclave-side belt-and-braces for any future host that forgets.
	if len(req.Principals) == 0 {
		return 0, fmt.Errorf("principals cannot be empty")
	}

	// Limit number of principals for security
	if len(req.Principals) > messages.MaxPrincipals {
		return 0, fmt.Errorf("too many principals: %d (maximum: %d)", len(req.Principals), messages.MaxPrincipals)
	}

	// Validate principals are not empty strings, and reject a literal "*".
	// "*" is only meaningful as a wildcard in the host's allowed_principals
	// policy; as a certificate principal it is matched literally by sshd and so
	// is useless. The host rejects it too — this is the enclave-side
	// belt-and-braces against a compromised or buggy host forwarding it.
	for i, principal := range req.Principals {
		if strings.TrimSpace(principal) == "" {
			return 0, fmt.Errorf("principal at index %d cannot be empty", i)
		}
		if strings.TrimSpace(principal) == "*" {
			return 0, fmt.Errorf("principal at index %d cannot be the wildcard %q", i, "*")
		}
	}

	// Reject overlapping keys between Permissions and CustomAttributes. Both
	// merge into the cert's Extensions map, so a collision would silently
	// override one with the other depending on iteration order — refuse the
	// request rather than letting that ambiguity reach the signed cert.
	for k := range req.CustomAttributes {
		if _, exists := req.Permissions[k]; exists {
			return 0, fmt.Errorf("key %q present in both permissions and custom_attributes", k)
		}
	}

	return validity, nil
}
