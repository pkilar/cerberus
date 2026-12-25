package auth

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana"
	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
)

// An Active Directory KDC puts the client name the requester asked for into the
// ticket, and names the account it actually authenticated in the PAC. These
// tests pin that a ticket whose two names disagree is refused, and that a realm
// listed as PAC-issuing cannot be reached with a ticket that has no PAC.

const (
	// The service, realm and key version of the keytab in gokrb5's test data,
	// and the account its recorded PAC was issued to.
	pacTestRealm   = "TEST.GOKRB5"
	pacTestSPN     = "sysHTTP"
	pacTestKVNO    = 2
	pacTestAccount = "testuser1"
)

// pacFixture is a service keytab plus the authorization data of a ticket a KDC
// issued for that service: a PAC, signed with the service key, naming
// pacTestAccount.
type pacFixture struct {
	keytabPath string
	keytab     *keytab.Keytab
	pac        types.AuthorizationData
}

func newPACFixture(t *testing.T) *pacFixture {
	t.Helper()
	ktBytes, err := hex.DecodeString(testdata.KEYTAB_SYSHTTP_TEST_GOKRB5)
	if err != nil {
		t.Fatalf("decode keytab: %v", err)
	}
	path := filepath.Join(t.TempDir(), "service.keytab")
	if err := os.WriteFile(path, ktBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	kt := keytab.New()
	if err := kt.Unmarshal(ktBytes); err != nil {
		t.Fatalf("parse keytab: %v", err)
	}
	adBytes, err := hex.DecodeString(testdata.MarshaledPAC_AuthorizationData_GOKRB5)
	if err != nil {
		t.Fatalf("decode authorization data: %v", err)
	}
	var ad types.AuthorizationData
	if err := ad.Unmarshal(adBytes); err != nil {
		t.Fatalf("parse authorization data: %v", err)
	}
	return &pacFixture{keytabPath: path, keytab: kt, pac: ad}
}

func (f *pacFixture) authenticator(t *testing.T, opts ...KerberosOption) *KerberosAuthenticator {
	t.Helper()
	k, err := NewKerberosAuthenticator(f.keytabPath, pacTestSPN, opts...)
	if err != nil {
		t.Fatalf("NewKerberosAuthenticator: %v", err)
	}
	return k
}

// apReq builds a service ticket issued to cname in pacTestRealm, carrying ad as
// its authorization data, and wraps it in an AP-REQ from that client.
func (f *pacFixture) apReq(t *testing.T, cname types.PrincipalName, ad types.AuthorizationData) messages.APReq {
	t.Helper()
	sname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, pacTestSPN)
	serviceKey, _, err := f.keytab.GetEncryptionKey(sname, pacTestRealm, pacTestKVNO, etypeID.AES256_CTS_HMAC_SHA1_96)
	if err != nil {
		t.Fatalf("service key: %v", err)
	}
	etype, err := crypto.GetEtype(etypeID.AES256_CTS_HMAC_SHA1_96)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey, err := types.GenerateEncryptionKey(etype)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	b, err := asn1.Marshal(messages.EncTicketPart{
		Flags:             types.NewKrbFlags(),
		Key:               sessionKey,
		CRealm:            pacTestRealm,
		CName:             cname,
		Transited:         messages.TransitedEncoding{},
		AuthTime:          now,
		StartTime:         now,
		EndTime:           now.Add(time.Hour),
		RenewTill:         now.Add(2 * time.Hour),
		AuthorizationData: ad,
	})
	if err != nil {
		t.Fatalf("marshal ticket: %v", err)
	}
	b = asn1tools.AddASNAppTag(b, asnAppTag.EncTicketPart)
	encPart, err := crypto.GetEncryptedData(b, serviceKey, keyusage.KDC_REP_TICKET, pacTestKVNO)
	if err != nil {
		t.Fatalf("encrypt ticket: %v", err)
	}
	ticket := messages.Ticket{TktVNO: iana.PVNO, Realm: pacTestRealm, SName: sname, EncPart: encPart}

	authn, err := types.NewAuthenticator(pacTestRealm, cname)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	apReq, err := messages.NewAPReq(ticket, sessionKey, authn)
	if err != nil {
		t.Fatalf("NewAPReq: %v", err)
	}
	return apReq
}

func userName(name string) types.PrincipalName {
	return types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, name)
}

// Would fail if the PAC were ignored again: every refused name below is one the
// requester chose, on a ticket whose PAC names a different account.
func TestAuthenticateRequest_PACMustNameTheClient(t *testing.T) {
	f := newPACFixture(t)

	accepted := []string{
		pacTestAccount,
		"TestUser1", // the directory matches account names without regard to ASCII case
	}
	for _, cname := range accepted {
		t.Run("accepts "+cname, func(t *testing.T) {
			user, err := f.authenticator(t).AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName(cname), f.pac)))
			if err != nil {
				t.Fatalf("ticket for the PAC's own account refused: %v", err)
			}
			if user.Username != cname || user.Realm != pacTestRealm || user.Method != "kerberos" {
				t.Fatalf("identity = %+v, want %s@%s via kerberos", user, cname, pacTestRealm)
			}
		})
	}

	refused := []struct {
		name  string
		cname string
	}{
		{"another account", "root"},
		{"a prefix of the account", "testuser"},
		{"the account with a suffix", pacTestAccount + "1"},
		{"the account with a machine suffix", pacTestAccount + "$"},
		{"the account with a domain", pacTestAccount + "@test.gokrb5"},
		// U+017F folds to "s" under Unicode case folding; only ASCII case is ignored.
		{"a Unicode look-alike of the account", "te\u017ftuser1"},
		{"the account with trailing space", pacTestAccount + " "},
	}
	for _, tc := range refused {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			user, err := f.authenticator(t).AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName(tc.cname), f.pac)))
			if err == nil {
				t.Fatalf("ticket naming %q accepted as %s@%s although its PAC names %q", tc.cname, user.Username, user.Realm, pacTestAccount)
			}
			if user != nil {
				t.Fatalf("user must be nil on rejection, got %+v", user)
			}
			if !errors.Is(err, errPACNameMismatch) {
				t.Fatalf("refused for another reason: %v", err)
			}
			out := logs.String()
			for _, want := range []string{"auth.kerberos.pac_name_mismatch", "level=WARN", pacTestAccount, pacTestRealm} {
				if !strings.Contains(out, want) {
					t.Errorf("log missing %q:\n%s", want, out)
				}
			}
		})
	}
}

// Would fail if a failed PAC signature stopped being fatal: the account name in
// a PAC counts only when the service key vouches for it.
func TestAuthenticateRequest_RefusesPACWithBadSignature(t *testing.T) {
	f := newPACFixture(t)
	ifRelevant := f.pac[0]
	var inner types.AuthorizationData
	if err := inner.Unmarshal(ifRelevant.ADData); err != nil {
		t.Fatalf("parse PAC wrapper: %v", err)
	}
	if len(inner) == 0 || inner[0].ADType != adtype.ADWin2KPAC {
		t.Fatalf("test data is not a PAC: %+v", inner)
	}
	// The last byte of a PAC lies in its final buffer, which the server
	// signature covers.
	inner[0].ADData[len(inner[0].ADData)-1] ^= 0x01
	tampered, err := asn1.Marshal(inner)
	if err != nil {
		t.Fatalf("marshal PAC wrapper: %v", err)
	}
	ad := types.AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: tampered}}

	user, err := f.authenticator(t).AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName(pacTestAccount), ad)))
	if err == nil {
		t.Fatalf("ticket with a tampered PAC accepted as %+v", user)
	}
	if errors.Is(err, errPACNameMismatch) || errors.Is(err, errPACMissing) || errors.Is(err, errKerberosLibraryPanic) {
		t.Fatalf("want the PAC verification failure, got: %v", err)
	}
}

// Would fail if a realm listed in require_pac_realms could still be reached with
// a ticket that carries no PAC, which is how a requester sheds the name check.
func TestAuthenticateRequest_RequirePAC(t *testing.T) {
	f := newPACFixture(t)
	noPAC := types.AuthorizationData(nil)

	t.Run("a realm that is not listed accepts a ticket without a PAC", func(t *testing.T) {
		k := f.authenticator(t, RequirePAC([]string{"OTHER.EXAMPLE.COM"}))
		user, err := k.AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName("alice"), noPAC)))
		if err != nil {
			t.Fatalf("PAC-less ticket from an unlisted realm refused: %v", err)
		}
		if user.Username != "alice" || user.Realm != pacTestRealm {
			t.Fatalf("identity = %+v, want alice@%s", user, pacTestRealm)
		}
	})

	for _, listed := range []string{pacTestRealm, strings.ToLower(pacTestRealm)} {
		t.Run("listed as "+listed+" refuses a ticket without a PAC", func(t *testing.T) {
			logs := captureLogs(t)
			k := f.authenticator(t, RequirePAC([]string{"OTHER.EXAMPLE.COM", listed}))
			user, err := k.AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName("alice"), noPAC)))
			if err == nil {
				t.Fatalf("PAC-less ticket accepted as %+v from a realm that must present one", user)
			}
			if !errors.Is(err, errPACMissing) {
				t.Fatalf("refused for another reason: %v", err)
			}
			out := logs.String()
			for _, want := range []string{"auth.kerberos.pac_missing", "level=WARN", pacTestRealm} {
				if !strings.Contains(out, want) {
					t.Errorf("log missing %q:\n%s", want, out)
				}
			}
		})
	}

	t.Run("a listed realm accepts a ticket whose PAC names the client", func(t *testing.T) {
		k := f.authenticator(t, RequirePAC([]string{pacTestRealm}))
		user, err := k.AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName(pacTestAccount), f.pac)))
		if err != nil {
			t.Fatalf("ticket with a matching PAC refused: %v", err)
		}
		if user.Username != pacTestAccount || user.Realm != pacTestRealm {
			t.Fatalf("identity = %+v, want %s@%s", user, pacTestAccount, pacTestRealm)
		}
	})

	t.Run("a listed realm still refuses a PAC that names another account", func(t *testing.T) {
		k := f.authenticator(t, RequirePAC([]string{pacTestRealm}))
		_, err := k.AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName("root"), f.pac)))
		if !errors.Is(err, errPACNameMismatch) {
			t.Fatalf("want the name mismatch refusal, got: %v", err)
		}
	})

	// Authorization data this service cannot read is not a PAC: the ticket
	// must count as PAC-less, not slip past the requirement.
	t.Run("a listed realm refuses authorization data that is not a PAC", func(t *testing.T) {
		k := f.authenticator(t, RequirePAC([]string{pacTestRealm}))
		ad := types.AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: []byte{0xff}}}
		_, err := k.AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName(pacTestAccount), ad)))
		if !errors.Is(err, errPACMissing) {
			t.Fatalf("want the missing-PAC refusal, got: %v", err)
		}
	})
}

// A realm that sends PACs but is not listed is one whose requesters can drop
// the PAC to avoid the name check, so the operator is told, once per realm.
func TestAuthenticateRequest_WarnsOnceWhenAnUnlistedRealmSendsAPAC(t *testing.T) {
	f := newPACFixture(t)
	logs := captureLogs(t)
	k := f.authenticator(t)
	for range 3 {
		if _, err := k.AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName(pacTestAccount), f.pac))); err != nil {
			t.Fatalf("AuthenticateRequest: %v", err)
		}
	}
	out := logs.String()
	if n := strings.Count(out, "auth.kerberos.pac_not_required"); n != 1 {
		t.Fatalf("auth.kerberos.pac_not_required logged %d times, want 1:\n%s", n, out)
	}
	for _, want := range []string{"level=WARN", pacTestRealm, "require_pac_realms"} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q:\n%s", want, out)
		}
	}

	t.Run("a listed realm is not warned about", func(t *testing.T) {
		logs := captureLogs(t)
		k := f.authenticator(t, RequirePAC([]string{pacTestRealm}))
		if _, err := k.AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName(pacTestAccount), f.pac))); err != nil {
			t.Fatalf("AuthenticateRequest: %v", err)
		}
		if out := logs.String(); strings.Contains(out, "auth.kerberos.pac_not_required") {
			t.Fatalf("a listed realm was reported as unlisted:\n%s", out)
		}
	})
}

// Authorization data the library cannot decode is data this service does not
// understand. It must be skipped, as the library intends, and not bring the
// request down.
func TestAuthenticateRequest_SkipsUnreadableAuthorizationData(t *testing.T) {
	f := newPACFixture(t)
	ad := types.AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: []byte{0xff}}}
	user, err := f.authenticator(t).AuthenticateRequest(negotiateRequest(t, f.apReq(t, userName("alice"), ad)))
	if err != nil {
		t.Fatalf("ticket with unreadable optional authorization data refused: %v", err)
	}
	if user.Username != "alice" || user.Realm != pacTestRealm {
		t.Fatalf("identity = %+v, want alice@%s", user, pacTestRealm)
	}
}

// The set of realms already reported is fed by tickets, so it must not grow
// without bound.
func TestReportOnce_IsBounded(t *testing.T) {
	k := newPACFixture(t).authenticator(t)
	for i := range maxReportedRealms {
		realm := "REALM" + string(rune('A'+i%26)) + string(rune('A'+i/26)) + ".EXAMPLE.COM"
		if !k.reportOnce(realm) {
			t.Fatalf("realm %d (%s) was not reported on first sight", i, realm)
		}
		if k.reportOnce(realm) {
			t.Fatalf("realm %d (%s) was reported twice", i, realm)
		}
	}
	if k.reportOnce("ONE.TOO.MANY.EXAMPLE.COM") {
		t.Fatalf("a realm past the limit of %d was recorded", maxReportedRealms)
	}
	if got := len(k.reported); got != maxReportedRealms {
		t.Fatalf("remembered %d realms, want %d", got, maxReportedRealms)
	}
}
