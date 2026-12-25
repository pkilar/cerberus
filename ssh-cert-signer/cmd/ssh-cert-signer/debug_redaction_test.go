package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/pkilar/cerberus/messages"
)

const envelopeMarker = "envelope-marker-that-must-not-be-logged"

// Debug logging of a CompleteKeyLoad request must not persist the CA key
// envelope. The logger reads DEBUG once at start-up, so the request is processed
// in a child copy of the test binary.
func TestProcessRequest_DebugLogOmitsKeyEnvelope(t *testing.T) {
	if os.Getenv("CERBERUS_TEST_DEBUG_CHILD") == "1" {
		body, err := json.Marshal(messages.Request{CompleteKeyLoad: &messages.CompleteKeyLoadRequest{
			CiphertextForRecipient: []byte(envelopeMarker),
		}})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		processRequest(t.Context(), body)
		return
	}

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProcessRequest_DebugLogOmitsKeyEnvelope$")
	cmd.Env = append(os.Environ(), "DEBUG=true", "CERBERUS_TEST_DEBUG_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	logged := string(out)

	if !strings.Contains(logged, "recv: ") || !strings.Contains(logged, "completeKeyLoad") {
		t.Fatalf("the request was not debug-logged, so redaction was not exercised:\n%s", logged)
	}
	for _, secret := range []string{envelopeMarker, base64.StdEncoding.EncodeToString([]byte(envelopeMarker))} {
		if strings.Contains(logged, secret) {
			t.Errorf("debug log carries the key envelope (%q):\n%s", secret, logged)
		}
	}
}
