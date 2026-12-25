package auth

import (
	"errors"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/types"
)

// The authenticated name is joined into one string and used as a login name, a
// directory uid and a group member. Only a one-part name of the ordinary
// principal type is a person's login, so only that is accepted.

// Would fail if the shape of the ticket's client name stopped being checked.
func TestAuthenticateRequest_RefusesClientNamesThatAreNotALogin(t *testing.T) {
	cases := []struct {
		name  string
		cname types.PrincipalName
	}{
		{"enterprise name", types.PrincipalName{NameType: nametype.KRB_NT_ENTERPRISE, NameString: []string{"alice@example.com"}}},
		{"enterprise name without a domain", types.PrincipalName{NameType: nametype.KRB_NT_ENTERPRISE, NameString: []string{"alice"}}},
		{"unknown name type", types.PrincipalName{NameType: nametype.KRB_NT_UNKNOWN, NameString: []string{"alice"}}},
		{"service instance type", types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"alice"}}},
		{"host service name", types.PrincipalName{NameType: nametype.KRB_NT_SRV_HST, NameString: []string{"host", "web1.example.com"}}},
		{"two parts", types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"alice", "admin"}}},
		{"no parts", types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL}},
		{"one empty part", types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{""}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			k := newRealmTestAuthenticator(t)
			// The ticket is valid in every other respect: only the client name
			// differs from the positive control below.
			apReq := mintAPReqRealms(t, spnTestRealm, spnTestRealm, tc.cname)
			user, err := k.AuthenticateRequest(negotiateRequest(t, apReq))
			if err == nil {
				t.Fatalf("client name %+v accepted as %s@%s", tc.cname, user.Username, user.Realm)
			}
			if user != nil {
				t.Fatalf("user must be nil on rejection, got %+v", user)
			}
			if !errors.Is(err, errClientNameRefused) {
				t.Fatalf("refused for another reason: %v", err)
			}
			out := logs.String()
			for _, want := range []string{"auth.kerberos.name_refused", "level=WARN", spnTestRealm} {
				if !strings.Contains(out, want) {
					t.Errorf("log missing %q:\n%s", want, out)
				}
			}
		})
	}
}

// Positive control: the same ticket with an ordinary one-part name is accepted,
// whatever characters the KDC put in that one part.
func TestAuthenticateRequest_AcceptsOnePartPrincipalNames(t *testing.T) {
	for _, name := range []string{"alice", "WEB1$", "alice.smith", "alice@example.org"} {
		t.Run(name, func(t *testing.T) {
			k := newRealmTestAuthenticator(t)
			apReq := mintAPReqRealms(t, spnTestRealm, spnTestRealm, types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, name))
			// NewPrincipalName splits on "/", so none of the names above has one.
			user, err := k.AuthenticateRequest(negotiateRequest(t, apReq))
			if err != nil {
				t.Fatalf("AuthenticateRequest: %v", err)
			}
			if user.Username != name || user.Realm != spnTestRealm {
				t.Fatalf("identity = %+v, want %s@%s", user, name, spnTestRealm)
			}
		})
	}
}

// A one-part name that itself contains "/" must stay one part: it is the KDC's
// name for the principal, not a service name.
func TestAuthenticateRequest_OnePartNameMayContainASlash(t *testing.T) {
	k := newRealmTestAuthenticator(t)
	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"a/b"}}
	user, err := k.AuthenticateRequest(negotiateRequest(t, mintAPReqRealms(t, spnTestRealm, spnTestRealm, cname)))
	if err != nil {
		t.Fatalf("AuthenticateRequest: %v", err)
	}
	if user.Username != "a/b" {
		t.Fatalf("Username = %q, want a/b", user.Username)
	}
}
