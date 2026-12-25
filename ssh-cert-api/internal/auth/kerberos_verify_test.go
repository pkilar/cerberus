package auth

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// apReqSpec is what mintAPReqSpec varies; baselineAPReqSpec is accepted as is.
type apReqSpec struct {
	password  string        // key the ticket is encrypted under
	ticketAge time.Duration // how long ago the one-hour ticket was issued
	authAge   time.Duration // how old the authenticator's ctime is
}

func baselineAPReqSpec() apReqSpec { return apReqSpec{password: spnTestSharedPass} }

// mintAPReqSpec builds an AP-REQ for cname@EXAMPLE.COM as mintAPReqRealms does,
// with the service key and the times taken from spec.
func mintAPReqSpec(t *testing.T, cname string, spec apReqSpec) messages.APReq {
	t.Helper()
	mintKT := keytab.New()
	if err := mintKT.AddEntry(spnTestConfigured, spnTestRealm, spec.password, time.Now(), 1, etypeID.RC4_HMAC); err != nil {
		t.Fatalf("AddEntry(mint): %v", err)
	}
	client := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, cname)
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, spnTestConfigured)
	start := time.Now().UTC().Add(-spec.ticketAge)
	tkt, sessionKey, err := messages.NewTicket(client, spnTestRealm, sname, spnTestRealm, types.NewKrbFlags(),
		mintKT, etypeID.RC4_HMAC, 1, start, start, start.Add(time.Hour), start.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("NewTicket: %v", err)
	}
	authn, err := types.NewAuthenticator(spnTestRealm, client)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	authn.CTime = authn.CTime.Add(-spec.authAge)
	apReq, err := messages.NewAPReq(tkt, sessionKey, authn)
	if err != nil {
		t.Fatalf("NewAPReq: %v", err)
	}
	return apReq
}

// requireRefused presents apReq and fails unless it is refused without yielding
// a user or logging a successful authentication.
func requireRefused(t *testing.T, k *KerberosAuthenticator, apReq messages.APReq) error {
	t.Helper()
	logs := captureLogs(t)
	user, err := k.AuthenticateRequest(negotiateRequest(t, apReq))
	if err == nil {
		t.Fatalf("AP-REQ accepted as %+v", user)
	}
	if user != nil {
		t.Fatalf("user must be nil on refusal, got %+v", user)
	}
	if strings.Contains(logs.String(), "auth.success") {
		t.Fatalf("refused AP-REQ logged auth.success:\n%s", logs.String())
	}
	return err
}

func requireAccepted(t *testing.T, k *KerberosAuthenticator, apReq messages.APReq) {
	t.Helper()
	if _, err := k.AuthenticateRequest(negotiateRequest(t, apReq)); err != nil {
		t.Fatalf("baseline AP-REQ refused: %v", err)
	}
}

func requireKRBError(t *testing.T, err error, code int32) {
	t.Helper()
	krbErr, ok := errors.AsType[messages.KRBError](err)
	if !ok || krbErr.ErrorCode != code {
		t.Fatalf("err = %v, want Kerberos error code %d", err, code)
	}
}

// A captured Negotiate header must not authenticate a second time.
func TestAuthenticateRequest_RejectsReplay(t *testing.T) {
	k := newRealmTestAuthenticator(t)
	apReq := mintAPReqRealms(t, spnTestRealm, spnTestRealm,
		types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "replay-user"))
	requireAccepted(t, k, apReq)
	requireKRBError(t, requireRefused(t, k, apReq), errorcode.KRB_AP_ERR_REPEAT)
}

// An AP-REQ that decrypts but fails verification still carries a complete
// identity, so only honouring the verification result keeps it out.
func TestAuthenticateRequest_RejectsUnverifiedAPReq(t *testing.T) {
	tests := []struct {
		name   string
		cname  string
		change func(*apReqSpec)
		check  func(*testing.T, error)
	}{
		{
			name:   "expired ticket",
			cname:  "expired-user",
			change: func(s *apReqSpec) { s.ticketAge = 3 * time.Hour },
			check: func(t *testing.T, err error) {
				requireKRBError(t, err, errorcode.KRB_AP_ERR_TKT_EXPIRED)
			},
		},
		{
			name:   "authenticator outside clock skew",
			cname:  "skew-user",
			change: func(s *apReqSpec) { s.authAge = time.Hour },
			check: func(t *testing.T, err error) {
				requireKRBError(t, err, errorcode.KRB_AP_ERR_SKEW)
			},
		},
		{
			name:   "ticket under another key",
			cname:  "wrong-key-user",
			change: func(s *apReqSpec) { s.password = "not-the-service-password" },
			check: func(t *testing.T, err error) {
				if !strings.Contains(err.Error(), "error decrypting encpart of service ticket") {
					t.Fatalf("err = %v, want a ticket decryption failure", err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := newRealmTestAuthenticator(t)
			requireAccepted(t, k, mintAPReqSpec(t, tt.cname, baselineAPReqSpec()))

			spec := baselineAPReqSpec()
			tt.change(&spec)
			tt.check(t, requireRefused(t, k, mintAPReqSpec(t, tt.cname, spec)))
		})
	}
}

// A keytab other local accounts can read lets them forge service tickets, so
// startup must refuse it.
func TestNewKerberosAuthenticator_RefusesLooseKeytab(t *testing.T) {
	path := writeKeytabWithSPN(t, spnTestConfigured)
	for _, tt := range []struct {
		mode    os.FileMode
		refused bool
	}{
		{0o600, false},
		{0o400, false},
		{0o644, true},
		{0o640, true},
	} {
		if err := os.Chmod(path, tt.mode); err != nil {
			t.Fatalf("chmod %#o: %v", tt.mode, err)
		}
		k, err := NewKerberosAuthenticator(path, spnTestConfigured)
		switch {
		case !tt.refused && err != nil:
			t.Fatalf("mode %#o refused: %v", tt.mode, err)
		case tt.refused && (err == nil || !strings.Contains(err.Error(), "insecure permissions")):
			t.Fatalf("mode %#o: err = %v, want an insecure permissions refusal", tt.mode, err)
		case tt.refused && k != nil:
			t.Fatalf("mode %#o: returned an authenticator beside the error", tt.mode)
		}
	}
}
