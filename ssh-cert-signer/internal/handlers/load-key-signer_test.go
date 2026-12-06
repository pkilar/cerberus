package handlers

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAttestationRequired(t *testing.T) {
	tests := []struct {
		envValue string
		want     bool
	}{
		{"true", true},
		{"1", true},
		{"yes", true},
		{"TRUE", true},
		{" true ", true},
		{"false", false},
		{"0", false},
		{"no", false},
	}

	for _, tt := range tests {
		t.Run("REQUIRE_ATTESTATION="+tt.envValue, func(t *testing.T) {
			t.Setenv("REQUIRE_ATTESTATION", tt.envValue)
			got, err := attestationRequired()
			if err != nil {
				t.Fatalf("attestationRequired() unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("attestationRequired() = %v, want %v", got, tt.want)
			}
		})
	}

	// An unrecognized value must fail closed rather than silently auto-detect:
	// a typo on a host without /dev/nsm would otherwise disable attestation.
	t.Run("REQUIRE_ATTESTATION=garbage fails closed", func(t *testing.T) {
		t.Setenv("REQUIRE_ATTESTATION", "garbage")
		if _, err := attestationRequired(); err == nil {
			t.Error("expected error for unrecognized REQUIRE_ATTESTATION value, got nil")
		}
	})

	// An explicitly empty value is treated as a misconfiguration, not unset.
	t.Run("REQUIRE_ATTESTATION=empty fails closed", func(t *testing.T) {
		t.Setenv("REQUIRE_ATTESTATION", "")
		if _, err := attestationRequired(); err == nil {
			t.Error("expected error for empty REQUIRE_ATTESTATION value, got nil")
		}
	})

	// When unset entirely, fall through to /dev/nsm detection.
	t.Run("REQUIRE_ATTESTATION unset auto-detects", func(t *testing.T) {
		os.Unsetenv("REQUIRE_ATTESTATION")
		_, nsmErr := os.Stat("/dev/nsm")
		wantAuto := nsmErr == nil
		got, err := attestationRequired()
		if err != nil {
			t.Fatalf("attestationRequired() unexpected error: %v", err)
		}
		if got != wantAuto {
			t.Errorf("attestationRequired() = %v, want %v (auto-detect)", got, wantAuto)
		}
	})
}

func TestBeginKeyLoad_MissingFile_DevPath(t *testing.T) {
	// No NSM provider + attestation not required => dev path, which reads the
	// CA key file first and fails there before any KMS call.
	t.Setenv("REQUIRE_ATTESTATION", "false")
	t.Setenv("CA_KEY_FILE_PATH", "/nonexistent/path/to/key.enc")

	_, err := BeginKeyLoad(t.Context(), nil)
	if err == nil {
		t.Fatal("expected error when CA key file is missing")
	}
	if !strings.Contains(err.Error(), "failed to read encrypted key file") {
		t.Errorf("expected file read error, got: %v", err)
	}
}

func TestBeginKeyLoad_AttestationRequiredButUnavailable(t *testing.T) {
	t.Setenv("REQUIRE_ATTESTATION", "true")

	_, err := BeginKeyLoad(t.Context(), nil)
	if err == nil {
		t.Fatal("expected error when attestation is required but provider is nil")
	}
	if !strings.Contains(err.Error(), "attestation is required") {
		t.Errorf("expected attestation-required error, got: %v", err)
	}
}

func TestBeginKeyLoad_DevPath_FailsAtKMS(t *testing.T) {
	t.Setenv("REQUIRE_ATTESTATION", "false")

	// Create a temporary file with some content (not a real encrypted key)
	tmpFile, err := os.CreateTemp(t.TempDir(), "test_key_*.enc")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	if _, err := tmpFile.WriteString("fake encrypted content"); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	if err := tmpFile.Close(); err != nil {
		t.Fatalf("close temp file: %v", err)
	}
	t.Setenv("CA_KEY_FILE_PATH", tmpFile.Name())

	_, err = BeginKeyLoad(t.Context(), nil)
	if err == nil {
		t.Fatal("expected error due to AWS/KMS failure in dev path")
	}
	if !strings.Contains(err.Error(), "failed to decrypt key with KMS") &&
		!strings.Contains(err.Error(), "failed to load AWS default config") {
		t.Errorf("expected AWS/KMS related error, got: %v", err)
	}
}

func TestCompleteKeyLoad_NoProvider(t *testing.T) {
	_, err := CompleteKeyLoad(t.Context(), nil, []byte("envelope"))
	if err == nil {
		t.Fatal("expected error when attestation provider is unavailable")
	}
	if !strings.Contains(err.Error(), "without an available attestation provider") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestParseCASigner_PinMatch(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	pemBytes := pemEncodeRSA(t, key)
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		t.Fatalf("parse signer: %v", err)
	}
	pinPath := writeTempFile(t, ssh.MarshalAuthorizedKey(signer.PublicKey()))
	t.Setenv("CA_PUBLIC_KEY_PATH", pinPath)

	if _, err := parseCASigner(t.Context(), pemBytes); err != nil {
		t.Fatalf("expected pin to match, got: %v", err)
	}
}

func TestParseCASigner_PinMismatch(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	otherSigner, err := ssh.ParsePrivateKey(pemEncodeRSA(t, other))
	if err != nil {
		t.Fatalf("parse other: %v", err)
	}
	pinPath := writeTempFile(t, ssh.MarshalAuthorizedKey(otherSigner.PublicKey()))
	t.Setenv("CA_PUBLIC_KEY_PATH", pinPath)

	if _, err := parseCASigner(t.Context(), pemEncodeRSA(t, key)); err == nil {
		t.Fatal("expected mismatch error, got nil")
	}
}

func TestParseCASigner_Unpinned(t *testing.T) {
	// Unset pin warns and proceeds (the pin is opt-in). t.Setenv first so the
	// test restores the caller's value; then actually unset it.
	t.Setenv("CA_PUBLIC_KEY_PATH", "")
	if err := os.Unsetenv("CA_PUBLIC_KEY_PATH"); err != nil {
		t.Fatalf("unsetenv: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	if _, err := parseCASigner(t.Context(), pemEncodeRSA(t, key)); err != nil {
		t.Fatalf("unpinned should warn and proceed, got: %v", err)
	}
}

// TestParseCASigner_PinSetButEmptyRefuses guards the difference between an
// unset pin (opt-out: warn and proceed) and one that is set but blank. A blank
// value is a broken configuration, such as an ENV line whose path variable
// expanded to nothing; treating it as "unset" would silently drop the
// integrity check the image was built to enforce.
func TestParseCASigner_PinSetButEmptyRefuses(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	for _, value := range []string{"", "   ", "\t"} {
		t.Setenv("CA_PUBLIC_KEY_PATH", value)
		_, err := parseCASigner(t.Context(), pemEncodeRSA(t, key))
		if err == nil {
			t.Fatalf("CA_PUBLIC_KEY_PATH=%q: loaded an unverified CA key, want a refusal", value)
		}
		if !strings.Contains(err.Error(), "CA_PUBLIC_KEY_PATH is set but empty") {
			t.Errorf("CA_PUBLIC_KEY_PATH=%q: got %v, want the set-but-empty refusal", value, err)
		}
	}
}

// pemEncodeRSA returns the PKCS#1 PEM encoding of key.
func pemEncodeRSA(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
}

func writeTempFile(t *testing.T, data []byte) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "ca_pub_*")
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	if _, err := f.Write(data); err != nil {
		t.Fatalf("write temp: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close temp: %v", err)
	}
	return f.Name()
}

// TestParseCASigner_WarnsOnUnapprovedCAKey: a CA key outside CNSA 1.0 (as
// generated by make encrypt-ca-key before 0.18.0: Ed25519) still loads — a
// refusal would take every existing deployment down on upgrade, and refusing
// it in the enclave would not stop sshd from trusting it anyway — but the
// enclave says so at every load, naming the key, until the CA is rotated
// (docs/RUNBOOK.md). An approved key loads silently.
func TestParseCASigner_WarnsOnUnapprovedCAKey(t *testing.T) {
	t.Setenv("CA_PUBLIC_KEY_PATH", "")
	if err := os.Unsetenv("CA_PUBLIC_KEY_PATH"); err != nil {
		t.Fatalf("unsetenv: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		key  crypto.PrivateKey
		warn string // NotApprovedError.Key expected in the warning; empty == no warning
	}{
		{"ed25519", edKey, "Ed25519"},
		{"ecdsa-p256", p256, "ECDSA P-256"},
		{"rsa-2048", rsa2048, "RSA-2048"},
		{"ecdsa-p384", p384, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block, err := ssh.MarshalPrivateKey(tt.key, "")
			if err != nil {
				t.Fatalf("ssh.MarshalPrivateKey: %v", err)
			}
			logs := captureLogs(t)
			if _, err := parseCASigner(t.Context(), pem.EncodeToMemory(block)); err != nil {
				t.Fatalf("parseCASigner = %v, want the key loaded", err)
			}
			got := logs.String()
			if tt.warn == "" {
				if strings.Contains(got, "loadkey.ca_key.not_approved") {
					t.Errorf("approved CA key logged a warning:\n%s", got)
				}
				return
			}
			if !strings.Contains(got, "loadkey.ca_key.not_approved") || !strings.Contains(got, tt.warn) {
				t.Errorf("want a loadkey.ca_key.not_approved warning naming %q, got:\n%s", tt.warn, got)
			}
		})
	}
}
