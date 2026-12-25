package auth

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// The Kerberos library slices a ciphertext by its checksum length before it
// looks at how long the ciphertext is. The ticket's ciphertext is read before
// anything is authenticated, so these tests pin that a short one is refused
// here and that a panic inside the library can never leave AuthenticateRequest.

// authenticate calls AuthenticateRequest and reports a panic as a value, so a
// test fails with a message where it would otherwise crash the test binary.
func authenticate(k *KerberosAuthenticator, r *http.Request) (user *AuthenticatedUser, panicked any, err error) {
	defer func() { panicked = recover() }()
	user, err = k.AuthenticateRequest(r)
	return user, nil, err
}

// authenticatorForEtype writes a keytab holding spnTestConfigured with a key of
// the given encryption type and returns an authenticator over it.
func authenticatorForEtype(t *testing.T, etype int32, servicePrincipal string) *KerberosAuthenticator {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(spnTestConfigured, spnTestRealm, spnTestSharedPass, time.Now(), 1, etype); err != nil {
		t.Fatalf("AddEntry(etype %d): %v", etype, err)
	}
	b, err := kt.Marshal()
	if err != nil {
		t.Fatalf("keytab Marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), "service.keytab")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := NewKerberosAuthenticator(path, servicePrincipal)
	if err != nil {
		t.Fatalf("NewKerberosAuthenticator: %v", err)
	}
	return k
}

// unauthenticatedAPReq is what a client with no key at all can send: the
// service name and realm are public, and the ticket is n bytes it made up.
func unauthenticatedAPReq(t *testing.T, etype int32, n int) *http.Request {
	t.Helper()
	apReq := messages.APReq{
		PVNO:      5,
		MsgType:   14, // KRB_AP_REQ
		APOptions: types.NewKrbFlags(),
		Ticket: messages.Ticket{
			TktVNO:  5,
			Realm:   spnTestRealm,
			SName:   types.NewPrincipalName(nametype.KRB_NT_SRV_INST, spnTestConfigured),
			EncPart: types.EncryptedData{EType: etype, KVNO: 1, Cipher: make([]byte, n)},
		},
		// Long enough to pass any length check, so only the ticket is short.
		EncryptedAuthenticator: types.EncryptedData{EType: etype, Cipher: make([]byte, 64)},
	}
	raw, err := apReq.Marshal()
	if err != nil {
		t.Fatalf("marshal AP-REQ: %v", err)
	}
	return negotiateWith(spnegoWrap(t, raw))
}

var allEtypes = []struct {
	name string
	id   int32
}{
	{"aes128-sha1", etypeID.AES128_CTS_HMAC_SHA1_96},
	{"aes256-sha1", etypeID.AES256_CTS_HMAC_SHA1_96},
	{"aes128-sha2", etypeID.AES128_CTS_HMAC_SHA256_128},
	{"aes256-sha2", etypeID.AES256_CTS_HMAC_SHA384_192},
	{"des3", etypeID.DES3_CBC_SHA1_KD},
	{"rc4", etypeID.RC4_HMAC},
}

// Would fail if the ticket ciphertext reached the library without a length
// check: each length below is shorter than some encryption type's checksum.
func TestAuthenticateRequest_RefusesShortTicketCiphertext(t *testing.T) {
	for _, et := range allEtypes {
		for _, n := range []int{0, 1, 11, 12, 15, 16, 19, 23} {
			t.Run(fmt.Sprintf("%s/%d bytes", et.name, n), func(t *testing.T) {
				logs := captureLogs(t)
				k := authenticatorForEtype(t, et.id, spnTestConfigured)
				user, panicked, err := authenticate(k, unauthenticatedAPReq(t, et.id, n))
				if panicked != nil {
					t.Fatalf("AuthenticateRequest panicked: %v", panicked)
				}
				if err == nil || user != nil {
					t.Fatalf("made-up ticket accepted: user=%+v err=%v", user, err)
				}
				if !errors.Is(err, errShortCiphertext) {
					t.Fatalf("refused for another reason: %v", err)
				}
				if out := logs.String(); strings.Contains(out, "auth.kerberos.parser_panic") {
					t.Fatalf("the length check let the ciphertext through to the library:\n%s", out)
				}
			})
		}
	}

	// service_principal unset takes a different key lookup inside the library.
	t.Run("service_principal unset", func(t *testing.T) {
		k := authenticatorForEtype(t, etypeID.AES256_CTS_HMAC_SHA1_96, "")
		_, panicked, err := authenticate(k, unauthenticatedAPReq(t, etypeID.AES256_CTS_HMAC_SHA1_96, 0))
		if panicked != nil {
			t.Fatalf("AuthenticateRequest panicked: %v", panicked)
		}
		if !errors.Is(err, errShortCiphertext) {
			t.Fatalf("want the short-ciphertext refusal, got: %v", err)
		}
	})
}

// The shortest ciphertext the length check lets through must be one the
// library handles by itself, for every encryption type: a refusal, no panic.
func TestAuthenticateRequest_ShortestAdmittedCiphertextIsHandledByTheLibrary(t *testing.T) {
	for _, et := range allEtypes {
		for _, n := range []int{minCiphertextLen, minCiphertextLen + 1, 32, 40} {
			t.Run(fmt.Sprintf("%s/%d bytes", et.name, n), func(t *testing.T) {
				logs := captureLogs(t)
				k := authenticatorForEtype(t, et.id, spnTestConfigured)
				user, panicked, err := authenticate(k, unauthenticatedAPReq(t, et.id, n))
				if panicked != nil {
					t.Fatalf("AuthenticateRequest panicked: %v", panicked)
				}
				if err == nil || user != nil {
					t.Fatalf("made-up ticket accepted: user=%+v err=%v", user, err)
				}
				if errors.Is(err, errShortCiphertext) {
					t.Fatalf("%d bytes is at or above the minimum and must reach the library: %v", n, err)
				}
				if errors.Is(err, errKerberosLibraryPanic) || strings.Contains(logs.String(), "auth.kerberos.parser_panic") {
					t.Fatalf("the library panicked on a %d-byte ciphertext, so the minimum is too low: %v", n, err)
				}
			})
		}
	}
}

// Would fail if only the ticket were checked: a client that holds a valid
// ticket encrypts its own authenticator and can make that one short.
func TestAuthenticateRequest_RefusesShortAuthenticatorCiphertext(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 23} {
		t.Run(fmt.Sprintf("%d bytes", n), func(t *testing.T) {
			k := newRealmTestAuthenticator(t)
			apReq := mintAPReqRealms(t, spnTestRealm, spnTestRealm, types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spnTestClientCName))
			apReq.EncryptedAuthenticator.Cipher = make([]byte, n)
			user, panicked, err := authenticate(k, negotiateRequest(t, apReq))
			if panicked != nil {
				t.Fatalf("AuthenticateRequest panicked: %v", panicked)
			}
			if err == nil || user != nil {
				t.Fatalf("short authenticator accepted: user=%+v err=%v", user, err)
			}
			if !errors.Is(err, errShortCiphertext) {
				t.Fatalf("refused for another reason: %v", err)
			}
		})
	}
}

// Would fail if the library were called without a recover around it. The
// ticket here is one only the KDC could have issued (it is encrypted under the
// service key) and it passes every length check; its authorization data is an
// empty list, which the library indexes without looking.
func TestAuthenticateRequest_ContainsALibraryPanic(t *testing.T) {
	f := newPACFixture(t)
	logs := captureLogs(t)
	emptyList := []byte{0x30, 0x00}
	ad := types.AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: emptyList}}

	user, panicked, err := authenticate(f.authenticator(t), negotiateRequest(t, f.apReq(t, userName("alice"), ad)))
	if panicked != nil {
		t.Fatalf("a panic inside the library left AuthenticateRequest: %v", panicked)
	}
	if err == nil || user != nil {
		t.Fatalf("request accepted although the library panicked: user=%+v err=%v", user, err)
	}
	if !errors.Is(err, errKerberosLibraryPanic) {
		t.Fatalf("refused for another reason: %v", err)
	}
	out := logs.String()
	for _, want := range []string{"auth.kerberos.parser_panic", "level=WARN", "index out of range"} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q:\n%s", want, out)
		}
	}
	// One line, no stack: the request is refused, the process is not in doubt.
	if strings.Contains(out, "goroutine ") || strings.Count(out, "\n") != 1 {
		t.Errorf("want exactly one log line and no stack trace:\n%s", out)
	}
}
