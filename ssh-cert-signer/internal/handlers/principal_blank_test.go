package handlers

import (
	"strings"
	"testing"

	"github.com/pkilar/cerberus/messages"
)

// The enclave does not trust the host to have filtered principals: an empty or
// whitespace-only name must never be signed into a certificate.
func TestSignPublicKey_RefusesBlankPrincipal(t *testing.T) {
	t.Parallel()
	signer := createTestSigner(t)
	req := messages.EnclaveSigningRequest{
		SSHKey: createTestPublicKey(t), KeyID: "blank", Principals: []string{"alice"}, Validity: "1h",
	}
	if _, err := SignPublicKey(t.Context(), signer, req); err != nil {
		t.Fatalf("the base request must be accepted: %v", err)
	}

	for _, principals := range [][]string{{""}, {"\t"}, {"alice", ""}, {"alice", "  "}} {
		bad := req
		bad.Principals = principals
		resp, err := SignPublicKey(t.Context(), signer, bad)
		if resp != nil || err == nil || !strings.Contains(err.Error(), "cannot be empty") {
			t.Errorf("principals %q: got response %v, error %v; want a blank-principal refusal", principals, resp, err)
		}
	}
}
