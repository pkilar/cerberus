package authz

import (
	"testing"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"
)

// A self_principal.deny entry may be a short uid or a full uid@REALM identity.
// An operator who writes root@FOO.COM means "root in FOO.COM", so the entry
// must stop that caller; matched against the short uid alone it stops nobody.
func TestAuthorizeSelf_DenyEntryMayNameAFullIdentity(t *testing.T) {
	t.Parallel()
	realms := []string{"FOO.COM", "BAR.COM", "OIDC"}
	for _, tc := range []struct {
		name, deny, caller string
		wantAllowed        bool
	}{
		{"identity entry stops that caller", "root@FOO.COM", "root@FOO.COM", false},
		{"entry in another letter case", "Root@foo.com", "root@FOO.COM", false},
		{"caller in another letter case", "root@FOO.COM", "ROOT@FOO.COM", false},
		{"identity entry whose uid holds an @", "alice@example.org@OIDC", "alice@example.org@OIDC", false},

		// The entry names one realm; the same uid elsewhere is not on the list.
		{"same uid in another realm", "root@FOO.COM", "root@BAR.COM", true},
		{"longer uid", "root@FOO.COM", "rootx@FOO.COM", true},
		{"shorter uid", "root@FOO.COM", "oot@FOO.COM", true},
		{"uid that merely ends like the entry", "root@FOO.COM", "xroot@FOO.COM", true},

		// A short-uid entry keeps its meaning: that uid in every realm.
		{"short uid, first realm", "root", "root@FOO.COM", false},
		{"short uid, second realm", "root", "root@BAR.COM", false},
		{"short uid that holds an @", "alice@example.org", "alice@example.org@OIDC", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, err := NewCasbinAuthorizer(selfCfg(true, realms, []string{"daemon", tc.deny}), nil)
			if err != nil {
				t.Fatalf("NewCasbinAuthorizer: %v", err)
			}
			res, err := a.AuthorizeSelf(t.Context(), tc.caller)
			if err != nil {
				t.Fatalf("AuthorizeSelf: %v", err)
			}
			if res.Allowed != tc.wantAllowed {
				t.Fatalf("deny=[%q] caller=%q: Allowed=%v (granted %v), want %v",
					tc.deny, tc.caller, res.Allowed, res.GrantedPrincipals, tc.wantAllowed)
			}
		})
	}
}

// A $self mapping issues the caller's own uid through the same gate, so an
// identity entry stops it there as well.
func TestAuthorize_SelfTargetHonoursAnIdentityDenyEntry(t *testing.T) {
	t.Parallel()
	groups := map[string]config.Group{
		"humans": {
			Members: []string{"dave@REALM.COM", "erin@REALM.COM"},
			CertificateRules: config.CertificateRules{
				Validity:          "8h",
				AllowedPrincipals: config.PrincipalRules{{Requested: "root", Issued: config.SelfTarget}},
			},
		},
	}
	a, err := NewCasbinAuthorizer(selfMappingConfig("REALM.COM", []string{"dave@REALM.COM"}, groups), nil)
	if err != nil {
		t.Fatalf("NewCasbinAuthorizer: %v", err)
	}

	res, err := a.Authorize(t.Context(), "dave@REALM.COM", []string{"root"})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if res.Allowed {
		t.Fatalf("dave@REALM.COM is on the deny list and must not be issued through a $self mapping, got %+v", res)
	}

	// Control: the other member of the same group is unaffected.
	res, err = a.Authorize(t.Context(), "erin@REALM.COM", []string{"root"})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if !res.Allowed || len(res.GrantedPrincipals) != 1 || res.GrantedPrincipals[0] != "erin" {
		t.Fatalf("erin@REALM.COM must still be issued her own uid, got %+v", res)
	}
}
