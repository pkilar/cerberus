package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pkilar/cerberus/messages"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/auth"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/authz"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"

	"golang.org/x/crypto/ssh"
)

func authorizedKeyOf(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// signWithKey posts an otherwise valid /sign request carrying key to a server
// whose authorizer would allow it, so the key is the only thing that can make
// the request fail.
func signWithKey(t *testing.T, key string) (*httptest.ResponseRecorder, *fakeSigner) {
	t.Helper()
	authN := &fakeAuthenticator{user: &auth.AuthenticatedUser{Username: "alice", Realm: "EXAMPLE.COM"}}
	rules := &config.CertificateRules{Validity: "1h", AllowedPrincipals: config.PlainPrincipals("root")}
	authZ := &fakeAuthorizer{result: &authz.AuthorizationResult{Allowed: true, GroupName: "ops", CertificateRules: rules}}
	signer := &fakeSigner{signed: "ok"}
	s := newServerForTest(t, authN, authZ, signer)
	body, err := json.Marshal(map[string]any{"ssh_key": key, "principals": []string{"root"}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Negotiate x")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Router().ServeHTTP(w, r)
	return w, signer
}

func signError(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var resp messages.SigningResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body %q: %v", w.Body.String(), err)
	}
	return resp.Error
}

// TestHandleSignRequest_RefusesUnapprovedKey: a key outside CNSA 1.0 is
// refused on the host with a 400 that says why and what to do, before the
// enclave is asked. The enclave refuses it too (it runs the same
// keypolicy.ParseUserKey), but its refusal reaches the user only as a
// generic 500.
func TestHandleSignRequest_RefusesUnapprovedKey(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, key, names string
	}{
		{"ed25519", authorizedKeyOf(t, edPub), ssh.KeyAlgoED25519},
		{"ecdsa-p256", authorizedKeyOf(t, &p256.PublicKey), ssh.KeyAlgoECDSA256},
		{"rsa-2048", authorizedKeyOf(t, &rsa2048.PublicKey), "RSA-2048"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, signer := signWithKey(t, tt.key)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", w.Code, w.Body.String())
			}
			msg := signError(t, w)
			for _, want := range []string{"SSH key not accepted", tt.names, "ECDSA P-384", "ssh-keygen -t ecdsa -b 384"} {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q does not mention %q", msg, want)
				}
			}
			if signer.got != nil {
				t.Error("the enclave was asked to sign an unapproved key")
			}
		})
	}
}

// TestHandleSignRequest_RefusesMalformedKey: input keypolicy cannot take as a
// single bare key is a 400 on the host, not an enclave round trip that comes
// back as a 500.
func TestHandleSignRequest_RefusesMalformedKey(t *testing.T) {
	tests := []struct{ name, key string }{
		{"not a key", "k"},
		{"options prefix", "no-pty " + testSSHKey},
		{"second key", testSSHKey + "\n" + testSSHKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, signer := signWithKey(t, tt.key)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", w.Code, w.Body.String())
			}
			if msg := signError(t, w); msg != "Invalid SSH key" {
				t.Errorf("error = %q, want %q", msg, "Invalid SSH key")
			}
			if signer.got != nil {
				t.Error("the enclave was asked to sign a malformed key")
			}
		})
	}
}

// TestHandleSignRequest_AcceptsApprovedKeys guards the other side: the check
// must not refuse what CNSA 1.0 allows.
func TestHandleSignRequest_AcceptsApprovedKeys(t *testing.T) {
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]string{
		"ecdsa-p384": testSSHKey,
		"ecdsa-p521": authorizedKeyOf(t, &p521.PublicKey),
		"rsa-3072":   authorizedKeyOf(t, &rsa3072.PublicKey),
	} {
		t.Run(name, func(t *testing.T) {
			w, signer := signWithKey(t, key)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
			}
			if signer.got == nil || signer.got.SSHKey != key {
				t.Error("the enclave did not receive the key exactly as sent")
			}
		})
	}
}
