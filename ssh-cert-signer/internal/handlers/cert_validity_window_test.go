package handlers

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pkilar/cerberus/messages"

	"golang.org/x/crypto/ssh"
)

// The certificate's window is the requested validity plus a five-minute
// back-date for clock skew, and nothing more.
func TestSignPublicKey_ValidityWindow(t *testing.T) {
	t.Parallel()
	const backdate = 300 // seconds

	before := time.Now().Unix()
	resp, err := SignPublicKey(t.Context(), createTestSigner(t), messages.EnclaveSigningRequest{
		SSHKey: createTestPublicKey(t), KeyID: "window", Principals: []string{"alice"}, Validity: "1h",
	})
	after := time.Now().Unix()
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(resp.SignedKey))
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("got %T, want a certificate", pub)
	}

	if got, lo, hi := int64(cert.ValidAfter), before-backdate-2, after-backdate+2; got < lo || got > hi {
		t.Errorf("ValidAfter = %d, want between %d and %d", got, lo, hi)
	}
	if got, want := cert.ValidBefore-cert.ValidAfter, uint64(3600+backdate); got != want {
		t.Errorf("window = %ds, want %ds", got, want)
	}
}

// The enclave is the last word on certificate lifetime: 24 hours and no longer.
func TestSignPublicKey_MaxValidityBoundary(t *testing.T) {
	t.Parallel()
	signer := createTestSigner(t)
	req := messages.EnclaveSigningRequest{
		SSHKey: createTestPublicKey(t), KeyID: "max-validity", Principals: []string{"alice"}, Validity: "24h",
	}
	if _, err := SignPublicKey(t.Context(), signer, req); err != nil {
		t.Fatalf("24h must be accepted: %v", err)
	}

	req.Validity = "24h1s"
	resp, err := SignPublicKey(t.Context(), signer, req)
	if resp != nil || err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed") {
		t.Fatalf("24h1s: got response %v, error %v; want the too-long refusal", resp, err)
	}
}

// One certificate may carry at most 100 principals.
func TestSignPublicKey_MaxPrincipalsBoundary(t *testing.T) {
	t.Parallel()
	signer := createTestSigner(t)
	principals := make([]string, 101)
	for i := range principals {
		principals[i] = fmt.Sprintf("p%d", i)
	}
	req := messages.EnclaveSigningRequest{
		SSHKey: createTestPublicKey(t), KeyID: "max-principals", Principals: principals[:100], Validity: "1h",
	}
	if _, err := SignPublicKey(t.Context(), signer, req); err != nil {
		t.Fatalf("100 principals must be accepted: %v", err)
	}

	req.Principals = principals
	resp, err := SignPublicKey(t.Context(), signer, req)
	if resp != nil || err == nil || !strings.Contains(err.Error(), "too many principals") {
		t.Fatalf("101 principals: got response %v, error %v; want the too-many refusal", resp, err)
	}
}
