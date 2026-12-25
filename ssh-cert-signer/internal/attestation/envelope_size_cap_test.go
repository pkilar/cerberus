package attestation

import (
	"strings"
	"testing"
)

// The host chooses the envelope bytes, so anything over the cap is refused
// before the BER parser sees it.
func TestDecryptCMSEnvelope_SizeCap(t *testing.T) {
	key := newTestKey(t)
	for _, tt := range []struct {
		name    string
		size    int
		tooBig  bool
		wantErr string
	}{
		{"at the cap", maxCMSEnvelopeBytes, false, "failed to decrypt CMS envelope"},
		{"one byte over", maxCMSEnvelopeBytes + 1, true, "CMS envelope too large"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plaintext, err := fixedKeyProvider(key).DecryptCMSEnvelope(make([]byte, tt.size))
			if plaintext != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("got error %v, want %q", err, tt.wantErr)
			}
			if got := strings.Contains(err.Error(), "too large"); got != tt.tooBig {
				t.Errorf("size refusal = %v, want %v (%v)", got, tt.tooBig, err)
			}
		})
	}
}
