package handlers

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/pkilar/nitro-enclaves-sdk-go/crypto/cms"
	"golang.org/x/crypto/ssh"
)

// --- minimal CMS EnvelopedData builder (same shape KMS emits) ---

func der(tag byte, content []byte) []byte {
	n := len(content)
	var l []byte
	switch {
	case n < 0x80:
		l = []byte{byte(n)}
	case n < 0x100:
		l = []byte{0x81, byte(n)}
	default:
		l = []byte{0x82, byte(n >> 8), byte(n)}
	}
	return bytes.Join([][]byte{{tag}, l, content}, nil)
}

func oid(t *testing.T, o asn1.ObjectIdentifier) []byte {
	t.Helper()
	b, err := asn1.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testEnvelope encrypts the already PKCS#7-padded data under a random AES-256
// CBC key, wraps that key to pub with RSA-OAEP-SHA256 and returns the CMS
// EnvelopedData. Passing padded bytes lets a test choose valid or invalid
// padding, which is exactly the property a padding oracle distinguishes.
func testEnvelope(t *testing.T, pub *rsa.PublicKey, padded []byte) []byte {
	t.Helper()
	if len(padded)%aes.BlockSize != 0 {
		t.Fatalf("padded input is %d bytes, not a block multiple", len(padded))
	}
	cek := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(cek); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, padded)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, cek, nil)
	if err != nil {
		t.Fatal(err)
	}

	aesAlg := der(0x30, bytes.Join([][]byte{
		oid(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}), der(0x04, iv)}, nil))
	eci := der(0x30, bytes.Join([][]byte{
		oid(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}), aesAlg, der(0x80, ct)}, nil))
	keyAlg := der(0x30, oid(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}))
	ver := der(0x02, []byte{2})
	ktri := der(0x30, bytes.Join([][]byte{ver, der(0x80, []byte{1, 2, 3, 4}), keyAlg, der(0x04, wrapped)}, nil))
	ed := der(0x30, bytes.Join([][]byte{ver, der(0x31, ktri), eci}, nil))
	return der(0x30, bytes.Join([][]byte{oid(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}), der(0xa0, ed)}, nil))
}

// pkcs7 pads msg to a block multiple.
func pkcs7(msg []byte) []byte {
	n := aes.BlockSize - len(msg)%aes.BlockSize
	return append(bytes.Clone(msg), bytes.Repeat([]byte{byte(n)}, n)...)
}

// cmsDecrypter runs the real CMS decrypt with a fixed key and wraps its errors
// the way attestation.Provider.DecryptCMSEnvelope does.
type cmsDecrypter struct{ key *rsa.PrivateKey }

func (d cmsDecrypter) DecryptCMSEnvelope(data []byte) ([]byte, error) {
	pt, err := cms.DecryptEnvelopedKey(d.key, data)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt CMS envelope: %w", err)
	}
	return pt, nil
}

type fixedDecrypter struct {
	pt  []byte
	err error
}

// DecryptCMSEnvelope hands out a copy: completeKeyLoad zeroes the plaintext it receives.
func (d fixedDecrypter) DecryptCMSEnvelope([]byte) ([]byte, error) { return bytes.Clone(d.pt), d.err }

// captureLogs routes the default slog logger into a buffer for the test.
// Callers must not run in parallel.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// TestCompleteKeyLoad_EnvelopeFailuresAreIndistinguishable: every way the
// relayed envelope can fail to become a CA key yields the same host-visible
// error. Before this, "invalid padding" and "failed to parse decrypted private
// key" were distinguishable, which is the oracle of a CBC padding attack.
//
// It fails if completeKeyLoad (or parseCASigner's caller) returns any error
// other than errEnvelopeRejected for a decrypt or key-parse failure.
func TestCompleteKeyLoad_EnvelopeFailuresAreIndistinguishable(t *testing.T) {
	logs := captureLogs(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dec := cmsDecrypter{key}

	// Last byte 0x00 is never valid PKCS#7 padding.
	badPadding := bytes.Repeat([]byte{'A'}, 31)
	badPadding = append(badPadding, 0x00)

	tests := []struct {
		name string
		d    envelopeDecrypter
		in   []byte
		// cause must appear in the enclave log, never in the host-visible error.
		cause string
	}{
		{"bad padding", dec, testEnvelope(t, &key.PublicKey, badPadding), "invalid padding"},
		{"valid padding, garbage plaintext", dec, testEnvelope(t, &key.PublicKey, pkcs7([]byte("not a private key at all"))),
			"failed to parse decrypted private key"},
		{"valid padding, PEM-shaped garbage", dec,
			testEnvelope(t, &key.PublicKey, pkcs7([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"))),
			"failed to parse decrypted private key"},
		{"wrapped for another key", dec, testEnvelope(t, &other.PublicKey, pkcs7([]byte("x"))), "failed to decrypt CMS envelope"},
		{"not CMS at all", dec, []byte{0x30, 0x80}, "failed to decrypt CMS envelope"},
		{"parser panic", fixedDecrypter{err: errors.New("CMS envelope parser panicked on input: boom")}, nil, "parser panicked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs.Reset()
			signer, err := completeKeyLoad(context.Background(), tt.d, tt.in)
			if signer != nil {
				t.Fatal("a rejected envelope must not yield a signer")
			}
			if !errors.Is(err, errEnvelopeRejected) {
				t.Fatalf("got %v, want errEnvelopeRejected", err)
			}
			if err.Error() != errEnvelopeRejected.Error() {
				t.Errorf("host-visible error carries extra detail: %q", err)
			}
			for _, leak := range []string{"padding", "parse", "OAEP", "panic", "CMS"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("host-visible error leaks %q: %q", leak, err)
				}
			}
			out := logs.String()
			if !strings.Contains(out, "loadkey.complete.envelope_rejected") || !strings.Contains(out, "level=WARN") {
				t.Errorf("missing warn-level loadkey.complete.envelope_rejected event in log:\n%s", out)
			}
			if !strings.Contains(out, tt.cause) {
				t.Errorf("the enclave log must carry the real cause %q:\n%s", tt.cause, out)
			}
		})
	}
}

// TestCompleteKeyLoad_PinErrorsStayDistinct: errors that can only occur after a
// successful decrypt and parse are not part of the oracle and must stay
// verbatim so operators can diagnose a wrong CA key.
func TestCompleteKeyLoad_PinErrorsStayDistinct(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.ParsePrivateKey(pemEncodeRSA(t, other))
	if err != nil {
		t.Fatal(err)
	}
	d := fixedDecrypter{pt: pemEncodeRSA(t, key)}

	t.Run("pin mismatch", func(t *testing.T) {
		t.Setenv("CA_PUBLIC_KEY_PATH", writeTempFile(t, ssh.MarshalAuthorizedKey(otherSigner.PublicKey())))
		_, err := completeKeyLoad(t.Context(), d, nil)
		if err == nil || errors.Is(err, errEnvelopeRejected) || !strings.Contains(err.Error(), "does not match pinned CA public key") {
			t.Fatalf("want the pin-mismatch error, got %v", err)
		}
	})
	t.Run("unreadable pin file", func(t *testing.T) {
		t.Setenv("CA_PUBLIC_KEY_PATH", t.TempDir()+"/missing.pub")
		_, err := completeKeyLoad(t.Context(), d, nil)
		if err == nil || errors.Is(err, errEnvelopeRejected) || !strings.Contains(err.Error(), "failed to read pinned CA public key") {
			t.Fatalf("want the unreadable-pin error, got %v", err)
		}
	})
	t.Run("pin matches", func(t *testing.T) {
		signer, err := ssh.ParsePrivateKey(pemEncodeRSA(t, key))
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("CA_PUBLIC_KEY_PATH", writeTempFile(t, ssh.MarshalAuthorizedKey(signer.PublicKey())))
		got, err := completeKeyLoad(t.Context(), d, nil)
		if err != nil || got == nil {
			t.Fatalf("matching pin should load, got %v", err)
		}
	})
}
