package auth

import (
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/types"
)

// The ticket's service name travels outside the encrypted part, so a client
// holding any valid ticket for this service can blank it. gokrb5 indexes
// SName.NameString[0] unguarded when it picks the authenticator key usage, which
// panicked the request before authentication finished.
func TestAuthenticateRequest_RejectsEmptyServiceName(t *testing.T) {
	logs := captureLogs(t)
	k := newRealmTestAuthenticator(t)
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	apReq := mintAPReqRealms(t, "EXAMPLE.COM", "EXAMPLE.COM", cname)
	apReq.Ticket.SName.NameString = nil // the only change from the valid control below

	var user *AuthenticatedUser
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("AuthenticateRequest panicked on an empty ticket service name: %v", p)
			}
		}()
		user, err = k.AuthenticateRequest(negotiateRequest(t, apReq))
	}()
	if err == nil {
		t.Fatalf("empty service name accepted as %+v", user)
	}
	if user != nil {
		t.Fatalf("user must be nil on rejection, got %+v", user)
	}
	if !strings.Contains(err.Error(), "service name") {
		t.Errorf("error should name the service name, got %v", err)
	}
	if out := logs.String(); strings.Contains(out, "panic") {
		t.Errorf("log mentions a panic:\n%s", out)
	}
}

// Positive control for the rejection above: the same ticket with its service
// name intact authenticates.
func TestAuthenticateRequest_ValidServiceNameStillAccepted(t *testing.T) {
	k := newRealmTestAuthenticator(t)
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	apReq := mintAPReqRealms(t, "EXAMPLE.COM", "EXAMPLE.COM", cname)
	if len(apReq.Ticket.SName.NameString) == 0 {
		t.Fatal("test ticket has no service name")
	}

	user, err := k.AuthenticateRequest(negotiateRequest(t, apReq))
	if err != nil {
		t.Fatalf("AuthenticateRequest: %v", err)
	}
	if user.Username != "alice" || user.Realm != "EXAMPLE.COM" {
		t.Fatalf("identity = %+v, want alice@EXAMPLE.COM", user)
	}
}
