package auth

import (
	"encoding/asn1"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// fuzzKerberos is a verifier plus one valid ticket for it, built once per fuzz
// process: the session key lets a fuzz target encrypt anything it likes as the
// authenticator, which is exactly what a client holding a ticket can do.
type fuzzKerberos struct {
	auth       *KerberosAuthenticator
	ticket     messages.Ticket
	sessionKey types.EncryptionKey
	cname      types.PrincipalName
}

func newFuzzKerberos(tb testing.TB) *fuzzKerberos {
	tb.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(spnTestConfigured, spnTestRealm, spnTestSharedPass, time.Now(), 1, etypeID.RC4_HMAC); err != nil {
		tb.Fatalf("AddEntry: %v", err)
	}
	b, err := kt.Marshal()
	if err != nil {
		tb.Fatalf("keytab Marshal: %v", err)
	}
	path := filepath.Join(tb.TempDir(), "service.keytab")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		tb.Fatal(err)
	}
	k, err := NewKerberosAuthenticator(path, spnTestConfigured)
	if err != nil {
		tb.Fatalf("NewKerberosAuthenticator: %v", err)
	}
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spnTestClientCName)
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, spnTestConfigured)
	now := time.Now().UTC()
	tkt, sessionKey, err := messages.NewTicket(cname, spnTestRealm, sname, spnTestRealm, types.NewKrbFlags(),
		kt, etypeID.RC4_HMAC, 1, now, now, now.Add(time.Hour), now.Add(2*time.Hour))
	if err != nil {
		tb.Fatalf("NewTicket: %v", err)
	}
	return &fuzzKerberos{auth: k, ticket: tkt, sessionKey: sessionKey, cname: cname}
}

// spnegoWrap wraps AP-REQ bytes the way a client does: GSS-API KRB5 mech token
// inside a SPNEGO NegTokenInit.
func spnegoWrap(tb testing.TB, apReq []byte) []byte {
	tb.Helper()
	krbOID := gssapi.OIDKRB5.OID()
	mech, err := asn1.Marshal(asn1.ObjectIdentifier(krbOID))
	if err != nil {
		tb.Fatalf("marshal OID: %v", err)
	}
	mech = append(mech, 0x01, 0x00) // TOK_ID_KRB_AP_REQ
	mech = append(mech, apReq...)
	var st spnego.SPNEGOToken
	st.Init = true
	st.NegTokenInit.MechTypes = append(st.NegTokenInit.MechTypes, krbOID)
	st.NegTokenInit.MechTokenBytes = asn1tools.AddASNAppTag(mech, 0)
	tok, err := st.Marshal()
	if err != nil {
		tb.Fatalf("marshal SPNEGO: %v", err)
	}
	return tok
}

func negotiateWith(token []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/sign", nil)
	r.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(token))
	return r
}

// FuzzNegotiateToken feeds arbitrary bytes to the parser an unauthenticated
// client reaches: SPNEGO, the GSS-API KRB5 wrapper, the AP-REQ and the ticket
// lookup. It runs before authentication, so a panic here is a crash any caller
// can cause. Nothing without a ticket encrypted under the service key may
// authenticate, and whatever does authenticate carries that ticket's identity.
func FuzzNegotiateToken(f *testing.F) {
	fk := newFuzzKerberos(f)
	authn, err := types.NewAuthenticator(spnTestRealm, fk.cname)
	if err != nil {
		f.Fatalf("NewAuthenticator: %v", err)
	}
	apReq, err := messages.NewAPReq(fk.ticket, fk.sessionKey, authn)
	if err != nil {
		f.Fatalf("NewAPReq: %v", err)
	}
	valid, err := apReq.Marshal()
	if err != nil {
		f.Fatalf("marshal AP-REQ: %v", err)
	}
	// A ticket shorter than its checksum: the library slices it before it
	// checks the length.
	short := apReq
	short.Ticket.EncPart.Cipher = []byte{0x01}
	shortBytes, err := short.Marshal()
	if err != nil {
		f.Fatalf("marshal short AP-REQ: %v", err)
	}
	f.Add(spnegoWrap(f, valid))
	f.Add(spnegoWrap(f, shortBytes))
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte{0x60, 0x00})
	f.Add([]byte{0xa1, 0x03, 0x30, 0x01, 0x00})

	f.Fuzz(func(t *testing.T, token []byte) {
		user, err := fk.auth.AuthenticateRequest(negotiateWith(token))
		if err != nil {
			if user != nil {
				t.Fatalf("a refused token returned a user: %+v", user)
			}
			return
		}
		// Only a ticket encrypted under the service key can get this far, and
		// the only such ticket is the seed's, issued to alice.
		if user.Username != spnTestClientCName || user.Realm != spnTestRealm {
			t.Fatalf("authenticated as %s@%s, want the seed ticket's %s@%s", user.Username, user.Realm, spnTestClientCName, spnTestRealm)
		}
	})
}

// FuzzAuthenticatorPlaintext encrypts arbitrary bytes as the AP-REQ
// authenticator under a real ticket's session key. A client builds and encrypts
// its own authenticator, so every byte of it is chosen by any user who holds a
// ticket. Whatever it contains, the request must be refused or yield the
// identity in the ticket, and must not panic.
func FuzzAuthenticatorPlaintext(f *testing.F) {
	fk := newFuzzKerberos(f)
	authn, err := types.NewAuthenticator(spnTestRealm, fk.cname)
	if err != nil {
		f.Fatalf("NewAuthenticator: %v", err)
	}
	plain, err := authn.Marshal()
	if err != nil {
		f.Fatalf("marshal authenticator: %v", err)
	}
	f.Add(plain)
	f.Add([]byte{})
	f.Add([]byte{0x62, 0x00})

	f.Fuzz(func(t *testing.T, plaintext []byte) {
		enc, err := crypto.GetEncryptedData(plaintext, fk.sessionKey, keyusage.AP_REQ_AUTHENTICATOR, 0)
		if err != nil {
			t.Skip()
		}
		apReq := messages.APReq{
			PVNO:                   5,
			MsgType:                14, // KRB_AP_REQ
			APOptions:              types.NewKrbFlags(),
			Ticket:                 fk.ticket,
			EncryptedAuthenticator: enc,
		}
		b, err := apReq.Marshal()
		if err != nil {
			t.Skip()
		}
		user, err := fk.auth.AuthenticateRequest(negotiateWith(spnegoWrap(t, b)))
		if err != nil {
			if user != nil {
				t.Fatalf("a refused request returned a user: %+v", user)
			}
			return
		}
		if user.Username != spnTestClientCName || user.Realm != spnTestRealm {
			t.Fatalf("authenticated as %s@%s, want the ticket's %s@%s", user.Username, user.Realm, spnTestClientCName, spnTestRealm)
		}
	})
}
