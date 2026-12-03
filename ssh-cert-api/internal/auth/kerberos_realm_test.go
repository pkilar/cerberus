package auth

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// A Kerberos client encrypts its own authenticator with the ticket's session
// key, so the authenticator's crealm is attacker-chosen: gokrb5 compares only
// the authenticator's cname with the ticket's, never the realm. These tests pin
// that the identity comes from the KDC-issued ticket, not from the authenticator.

// mintAPReqRealms builds a service ticket for client cname in ticketRealm and
// wraps it in an AP-REQ whose (client-built) authenticator claims authRealm.
func mintAPReqRealms(t *testing.T, ticketRealm, authRealm string, cname types.PrincipalName) messages.APReq {
	t.Helper()
	mintKT := keytab.New()
	if err := mintKT.AddEntry(spnTestConfigured, spnTestRealm, spnTestSharedPass, time.Now(), 1, etypeID.RC4_HMAC); err != nil {
		t.Fatalf("AddEntry(mint): %v", err)
	}
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, spnTestConfigured)
	now := time.Now().UTC()
	tkt, sessionKey, err := messages.NewTicket(cname, ticketRealm, sname, spnTestRealm, types.NewKrbFlags(),
		mintKT, etypeID.RC4_HMAC, 1, now, now, now.Add(time.Hour), now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("NewTicket: %v", err)
	}
	authn, err := types.NewAuthenticator(authRealm, cname)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	apReq, err := messages.NewAPReq(tkt, sessionKey, authn)
	if err != nil {
		t.Fatalf("NewAPReq: %v", err)
	}
	return apReq
}

// negotiateRequest wraps apReq in the GSS-API KRB5 mech token and SPNEGO
// NegTokenInit a real client sends, and returns a request carrying it.
func negotiateRequest(t *testing.T, apReq messages.APReq) *http.Request {
	t.Helper()
	krbOID := gssapi.OIDKRB5.OID()
	mech, err := asn1.Marshal(asn1.ObjectIdentifier(krbOID))
	if err != nil {
		t.Fatalf("marshal OID: %v", err)
	}
	apBytes, err := apReq.Marshal()
	if err != nil {
		t.Fatalf("marshal AP-REQ: %v", err)
	}
	mech = append(mech, 0x01, 0x00) // TOK_ID_KRB_AP_REQ
	mech = append(mech, apBytes...)

	var st spnego.SPNEGOToken
	st.Init = true
	st.NegTokenInit.MechTypes = append(st.NegTokenInit.MechTypes, krbOID)
	st.NegTokenInit.MechTokenBytes = asn1tools.AddASNAppTag(mech, 0)
	tok, err := st.Marshal()
	if err != nil {
		t.Fatalf("marshal SPNEGO: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/sign", nil)
	r.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(tok))
	return r
}

// captureLogs swaps the default slog logger for a text handler over a buffer.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func newRealmTestAuthenticator(t *testing.T) *KerberosAuthenticator {
	t.Helper()
	k, err := NewKerberosAuthenticator(writeKeytabWithSPN(t, spnTestConfigured), spnTestConfigured)
	if err != nil {
		t.Fatalf("NewKerberosAuthenticator: %v", err)
	}
	return k
}

// Would fail if the identity were taken from the authenticator again, or if the
// authenticator-vs-ticket realm comparison were dropped from AuthenticateRequest.
func TestAuthenticateRequest_RejectsAuthenticatorRealmDifferingFromTicket(t *testing.T) {
	logs := captureLogs(t)
	k := newRealmTestAuthenticator(t)
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spnTestClientCName)
	// Only the authenticator realm differs from the positive control below.
	apReq := mintAPReqRealms(t, "EXAMPLE.COM", "VICTIM.REALM", cname)

	user, err := k.AuthenticateRequest(negotiateRequest(t, apReq))
	if err == nil {
		t.Fatalf("forged authenticator realm accepted as %s@%s", user.Username, user.Realm)
	}
	if user != nil {
		t.Fatalf("user must be nil on rejection, got %+v", user)
	}
	if !strings.Contains(err.Error(), "realm") {
		t.Errorf("error should name the realm mismatch, got %v", err)
	}
	out := logs.String()
	for _, want := range []string{"auth.kerberos.realm_mismatch", "level=WARN", "EXAMPLE.COM", "VICTIM.REALM"} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q:\n%s", want, out)
		}
	}
}

// Would fail if the attacker-supplied authenticator realm were logged without a
// length cap (it can be hundreds of KB).
func TestAuthenticateRequest_RealmMismatchLogTruncatesAuthenticatorRealm(t *testing.T) {
	logs := captureLogs(t)
	k := newRealmTestAuthenticator(t)
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spnTestClientCName)
	huge := strings.Repeat("X", 100_000)
	apReq := mintAPReqRealms(t, "EXAMPLE.COM", huge, cname)

	if _, err := k.AuthenticateRequest(negotiateRequest(t, apReq)); err == nil {
		t.Fatal("oversized forged realm accepted")
	}
	out := logs.String()
	if !strings.Contains(out, "auth.kerberos.realm_mismatch") {
		t.Fatalf("mismatch not logged:\n%.300s", out)
	}
	if len(out) > 2048 {
		t.Errorf("log output is %d bytes; the attacker-supplied realm must be truncated to 256 bytes", len(out))
	}
}

// Positive control for the rejection test (same ticket, matching realm), and
// proof the identity is the ticket's realm, including a non-default client
// realm and a multi-component cname.
func TestAuthenticateRequest_IdentityComesFromTicket(t *testing.T) {
	cases := []struct {
		name      string
		realm     string
		cname     types.PrincipalName
		wantUser  string
		wantRealm string
	}{
		{"default", "EXAMPLE.COM", types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"), "alice", "EXAMPLE.COM"},
		{"other realm", "CORP.EXAMPLE.ORG", types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"), "alice", "CORP.EXAMPLE.ORG"},
		{"multi-component cname", "EXAMPLE.COM", types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "bob/admin"), "bob/admin", "EXAMPLE.COM"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := newRealmTestAuthenticator(t)
			apReq := mintAPReqRealms(t, tc.realm, tc.realm, tc.cname)
			user, err := k.AuthenticateRequest(negotiateRequest(t, apReq))
			if err != nil {
				t.Fatalf("AuthenticateRequest: %v", err)
			}
			if user.Username != tc.wantUser || user.Realm != tc.wantRealm || user.Method != "kerberos" {
				t.Fatalf("identity = %+v, want %s@%s via kerberos", user, tc.wantUser, tc.wantRealm)
			}
		})
	}
}

// Regression guard for the pre-existing refusal: a ticket with no realm is
// rejected rather than producing a "user@" principal.
func TestAuthenticateRequest_RejectsEmptyRealm(t *testing.T) {
	k := newRealmTestAuthenticator(t)
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spnTestClientCName)
	apReq := mintAPReqRealms(t, "", "", cname)
	if user, err := k.AuthenticateRequest(negotiateRequest(t, apReq)); err == nil {
		t.Fatalf("empty realm accepted as %+v", user)
	}
}
