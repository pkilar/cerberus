package keypolicy

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
)

// Anything that is not a recognised signature key is not approved.
func TestCheck_RefusesUnsupportedKeyTypes(t *testing.T) {
	t.Parallel()
	exchangeKey, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]crypto.PublicKey{
		"ecdh":   exchangeKey.PublicKey(),
		"string": "ssh-rsa",
		"int":    4096,
	} {
		var notApproved *NotApprovedError
		if err := Check(pub); !errors.As(err, &notApproved) {
			t.Errorf("%s: got %v, want *NotApprovedError", name, err)
		}
	}
}

// Curves are recognised by identity: borrowing the name "P-384" is not enough.
func TestCheck_RefusesCurveThatOnlyBorrowsAnApprovedName(t *testing.T) {
	t.Parallel()
	if err := Check(&ecdsa.PublicKey{Curve: elliptic.P384()}); err != nil {
		t.Fatalf("P-384 must be approved: %v", err)
	}

	params := *elliptic.P384().Params()
	var notApproved *NotApprovedError
	if err := Check(&ecdsa.PublicKey{Curve: &params}); !errors.As(err, &notApproved) {
		t.Fatalf("got %v, want *NotApprovedError", err)
	}
}
