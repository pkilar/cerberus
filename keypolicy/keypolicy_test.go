package keypolicy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func rsaKey(t *testing.T, bits int) *rsa.PublicKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(%d): %v", bits, err)
	}
	return &k.PublicKey
}

func ecdsaKey(t *testing.T, curve elliptic.Curve) *ecdsa.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	return &k.PublicKey
}

func ed25519Key(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return pub
}

func authorizedKey(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return string(ssh.MarshalAuthorizedKey(sshPub))
}

// skECDSAKey builds an sk-ecdsa-sha2-nistp256@openssh.com key (a FIDO
// security key) in authorized_keys form. x/crypto can parse these but has no
// constructor, so the wire blob is assembled by hand.
func skECDSAKey(t *testing.T) string {
	t.Helper()
	point, err := ecdsaKey(t, elliptic.P256()).Bytes()
	if err != nil {
		t.Fatalf("ecdsa.PublicKey.Bytes: %v", err)
	}
	blob := ssh.Marshal(struct {
		Name, Curve string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKECDSA256, "nistp256", point, "ssh:"})
	return parsedAuthorizedKey(t, blob)
}

func skEd25519Key(t *testing.T) string {
	t.Helper()
	blob := ssh.Marshal(struct {
		Name        string
		Key         []byte
		Application string
	}{ssh.KeyAlgoSKED25519, ed25519Key(t), "ssh:"})
	return parsedAuthorizedKey(t, blob)
}

func parsedAuthorizedKey(t *testing.T, blob []byte) string {
	t.Helper()
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("ssh.ParsePublicKey: %v", err)
	}
	return string(ssh.MarshalAuthorizedKey(pub))
}

// TestCheck pins the CNSA 1.0 signature set (CNSS Policy 15, as restated in
// NSA's December 2026 advisory "Immediate Actions to Push Toward
// Post-Quantum"): ECDSA on P-384 or P-521, RSA with a modulus of at least 3072
// bits. Everything else — EdDSA, other curves, smaller RSA — is refused.
func TestCheck(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		key     crypto.PublicKey
		refused string // the key description the refusal names; empty == approved
	}{
		{"rsa-2048", rsaKey(t, 2048), "RSA-2048"},
		{"rsa-3071", rsaKey(t, 3071), "RSA-3071"},
		{"rsa-3072", rsaKey(t, 3072), ""},
		{"rsa-4096", rsaKey(t, 4096), ""},
		{"ecdsa-p256", ecdsaKey(t, elliptic.P256()), "ECDSA P-256"},
		{"ecdsa-p384", ecdsaKey(t, elliptic.P384()), ""},
		{"ecdsa-p521", ecdsaKey(t, elliptic.P521()), ""},
		{"ed25519", ed25519Key(t), "Ed25519"},
		{"nil", nil, "<nil>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := Check(tt.key)
			if tt.refused == "" {
				if err != nil {
					t.Fatalf("Check = %v, want approved", err)
				}
				return
			}
			nae, ok := errors.AsType[*NotApprovedError](err)
			if !ok {
				t.Fatalf("Check = %v, want *NotApprovedError", err)
			}
			if nae.Key != tt.refused {
				t.Errorf("NotApprovedError.Key = %q, want %q", nae.Key, tt.refused)
			}
		})
	}
}

// TestNotApprovedError_NamesApprovedSet: the refusal is shown to users (a 400
// from /sign), so it must say what would have been accepted.
func TestNotApprovedError_NamesApprovedSet(t *testing.T) {
	t.Parallel()
	msg := (&NotApprovedError{Key: "Ed25519"}).Error()
	for _, want := range []string{"Ed25519", "ECDSA P-384", "ECDSA P-521", "RSA", "3072"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not mention %q", msg, want)
		}
	}
}

func TestParseUserKey(t *testing.T) {
	t.Parallel()
	p384 := authorizedKey(t, ecdsaKey(t, elliptic.P384()))
	tests := []struct {
		name    string
		in      string
		refused string // NotApprovedError.Key; empty with wantErr == "" means accepted
		wantErr string // a non-policy error containing this text
	}{
		{name: "ecdsa-p384", in: p384},
		{name: "ecdsa-p521", in: authorizedKey(t, ecdsaKey(t, elliptic.P521()))},
		{name: "rsa-3072", in: authorizedKey(t, rsaKey(t, 3072))},
		{name: "no trailing newline", in: strings.TrimSpace(p384)},
		{name: "ed25519", in: authorizedKey(t, ed25519Key(t)), refused: ssh.KeyAlgoED25519},
		{name: "ecdsa-p256", in: authorizedKey(t, ecdsaKey(t, elliptic.P256())), refused: ssh.KeyAlgoECDSA256},
		{name: "rsa-2048", in: authorizedKey(t, rsaKey(t, 2048)), refused: "RSA-2048"},
		{name: "sk-ecdsa (FIDO P-256)", in: skECDSAKey(t), refused: ssh.KeyAlgoSKECDSA256},
		{name: "sk-ed25519 (FIDO)", in: skEd25519Key(t), refused: ssh.KeyAlgoSKED25519},
		{name: "garbage", in: "not a key", wantErr: "failed to parse public key"},
		{name: "options prefix", in: "no-pty " + p384, wantErr: "must not carry SSH options"},
		{name: "trailing data", in: strings.TrimSpace(p384) + " comment\nssh-rsa AAAA", wantErr: "exactly one line"},
		{name: "with comment and newline", in: strings.TrimSpace(p384) + " user@host\n"},
		{name: "with comment, no newline", in: strings.TrimSpace(p384) + " user@host"},
		{name: "crlf terminated", in: strings.TrimSpace(p384) + " user@host\r\n"},
		{name: "junk line before key", in: "garbage line\n" + p384, wantErr: "exactly one line"},
		{name: "comment line before key", in: "# comment\n" + p384, wantErr: "exactly one line"},
		{name: "second key after key", in: p384 + p384, wantErr: "exactly one line"},
		{name: "blank line before key", in: "\n" + p384, wantErr: "exactly one line"},
		{name: "bare CR inside", in: "x\r" + p384, wantErr: "exactly one line"},
		{name: "options with quotes", in: `command="x" ` + p384, wantErr: "must not carry SSH options"},
		{name: "leading space", in: " " + p384, wantErr: "whitespace"},
		{name: "leading tab", in: "\t" + p384, wantErr: "whitespace"},
		{name: "trailing space", in: strings.TrimSpace(p384) + " c \n", wantErr: "whitespace"},
		{name: "two trailing newlines", in: p384 + "\n", wantErr: "exactly one line"},
		{name: "trailing CR only", in: strings.TrimSpace(p384) + "\r", wantErr: "exactly one line"},
		{name: "trailing LF CR", in: p384 + "\r", wantErr: "exactly one line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			pub, err := ParseUserKey(tt.in)
			switch {
			case tt.refused != "":
				nae, ok := errors.AsType[*NotApprovedError](err)
				if !ok {
					t.Fatalf("ParseUserKey = %v, want *NotApprovedError", err)
				}
				if nae.Key != tt.refused {
					t.Errorf("NotApprovedError.Key = %q, want %q", nae.Key, tt.refused)
				}
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ParseUserKey = %v, want error containing %q", err, tt.wantErr)
				}
				if _, ok := errors.AsType[*NotApprovedError](err); ok {
					t.Errorf("malformed input reported as a policy refusal: %v", err)
				}
			default:
				if err != nil {
					t.Fatalf("ParseUserKey = %v, want accepted", err)
				}
				if pub == nil {
					t.Fatal("ParseUserKey returned a nil key with no error")
				}
			}
			if err != nil && pub != nil {
				t.Error("ParseUserKey returned a key along with an error")
			}
		})
	}
}

// TestParseUserKey_RefusesCertificate: a previously issued certificate fed
// back in as the key must not be re-certified, whatever key it wraps.
func TestParseUserKey_RefusesCertificate(t *testing.T) {
	t.Parallel()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	userPub, err := ssh.NewPublicKey(ecdsaKey(t, elliptic.P384()))
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key: userPub, CertType: ssh.UserCert, ValidPrincipals: []string{"u1"}, ValidBefore: ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	_, err = ParseUserKey(string(ssh.MarshalAuthorizedKey(cert)))
	nae, ok := errors.AsType[*NotApprovedError](err)
	if !ok || nae.Key != ssh.CertAlgoECDSA384v01 {
		t.Fatalf("ParseUserKey(certificate) = %v, want NotApprovedError{Key: %q}", err, ssh.CertAlgoECDSA384v01)
	}
}
