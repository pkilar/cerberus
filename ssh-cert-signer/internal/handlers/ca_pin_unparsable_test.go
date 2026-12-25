package handlers

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A pin file that holds no public key must refuse the CA key; loading anyway
// would silently drop the check the image was built to enforce.
func TestParseCASigner_UnparsablePinRefuses(t *testing.T) {
	keyPEM := pemEncodeRSA(t, mustGenRSA(2048))
	signer, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pin := ssh.MarshalAuthorizedKey(signer.PublicKey())

	t.Setenv("CA_PUBLIC_KEY_PATH", writeTempFile(t, pin))
	if _, err := parseCASigner(t.Context(), keyPEM); err != nil {
		t.Fatalf("the matching pin should load: %v", err)
	}

	for name, contents := range map[string][]byte{
		"empty":     {},
		"garbage":   []byte("not a public key\n"),
		"truncated": pin[:len(pin)/2],
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("CA_PUBLIC_KEY_PATH", writeTempFile(t, contents))
			got, err := parseCASigner(t.Context(), keyPEM)
			if got != nil || err == nil || !strings.Contains(err.Error(), "failed to parse pinned CA public key") {
				t.Fatalf("got signer %v, error %v; want the unparsable-pin refusal", got, err)
			}
		})
	}
}
