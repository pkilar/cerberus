package handlers

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"testing"
)

// retainingDecrypter returns its own slice, so the test can see what becomes of
// the decrypted key afterwards.
type retainingDecrypter struct{ pt []byte }

func (d retainingDecrypter) DecryptCMSEnvelope([]byte) ([]byte, error) { return d.pt, nil }

// The decrypted CA key must not linger in enclave memory once it has been
// parsed, or once parsing has failed.
func TestCompleteKeyLoad_ZeroesPlaintext(t *testing.T) {
	t.Setenv("CA_PUBLIC_KEY_PATH", "") // restored after the test
	if err := os.Unsetenv("CA_PUBLIC_KEY_PATH"); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name    string
		pt      []byte
		wantErr error
	}{
		{"loaded", pemEncodeRSA(t, mustGenRSA(2048)), nil},
		{"not a key", []byte("decrypted, but not a private key"), errEnvelopeRejected},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pt := slices.Clone(tt.pt)
			_, err := completeKeyLoad(t.Context(), retainingDecrypter{pt: pt}, nil)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("got error %v, want %v", err, tt.wantErr)
			}
			if !bytes.Equal(pt, make([]byte, len(tt.pt))) {
				t.Error("the decrypted key was not zeroed")
			}
		})
	}
}
