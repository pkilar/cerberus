package authz

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"
	"github.com/pkilar/cerberus/ssh-cert-api/internal/ldap"
)

// stubLDAPClient is an ldap.Client that returns canned DNs and records the uids
// it was asked about.
type stubLDAPClient struct {
	dns  []string
	uids []string
}

func (s *stubLDAPClient) UserGroups(_ context.Context, uid string) ([]string, error) {
	s.uids = append(s.uids, uid)
	return s.dns, nil
}
func (s *stubLDAPClient) HealthCheck(context.Context) error { return nil }
func (s *stubLDAPClient) Close() error                      { return nil }

var _ ldap.Client = (*stubLDAPClient)(nil)

// sharedDN is the group DN both directories serve. Directory case differs on
// purpose: DN matching is case-insensitive, which is how a dev directory cloned
// from prod ends up "the same" group.
const sharedDN = "cn=sudoers,ou=groups,dc=example,dc=com"

func rootGroup(backend string) config.Group {
	return config.Group{
		LDAPGroups:  []string{sharedDN},
		LDAPBackend: backend,
		CertificateRules: config.CertificateRules{
			Validity:          "1h",
			AllowedPrincipals: config.PlainPrincipals("root"),
		},
	}
}

// crossBackendAuthorizer wires two real resolvers' worth of backends: prod and
// dev both return the same group DN for their respective users. The groups map
// is supplied by the caller so each test picks which backends are bound.
func crossBackendAuthorizer(t *testing.T, groups map[string]config.Group) *CasbinAuthorizer {
	t.Helper()
	cfg := &config.Config{
		Groups: groups,
		LDAP:   []config.LDAPBackend{{Name: "prod"}, {Name: "dev"}},
	}
	res := NewLDAPResolver(map[string]ldap.Client{
		"prod": &stubLDAPClient{dns: []string{sharedDN}},
		"dev":  &stubLDAPClient{dns: []string{"CN=sudoers,OU=groups,DC=example,DC=com"}},
	}, map[string]string{"PROD.EXAMPLE": "prod", "DEV.EXAMPLE": "dev"})
	a, err := NewCasbinAuthorizer(cfg, res)
	if err != nil {
		t.Fatalf("NewCasbinAuthorizer: %v", err)
	}
	return a
}

// TestAuthorize_LDAPGroupDoesNotMatchAcrossBackends is the regression for a
// bare DN carrying no directory identity: a dev-realm user whose directory
// serves a DN identical to prod's must not receive the group bound to prod.
func TestAuthorize_LDAPGroupDoesNotMatchAcrossBackends(t *testing.T) {
	t.Parallel()
	a := crossBackendAuthorizer(t, map[string]config.Group{"prod-root": rootGroup("prod")})

	denied, err := a.Authorize(t.Context(), "mallory@DEV.EXAMPLE", []string{"root"})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if denied.Allowed {
		t.Fatalf("dev-realm user matched a prod-bound group via an identical DN: %+v", denied)
	}

	// Positive control: the same group does serve a prod-realm user, so the
	// denial above is the backend scoping and not a broken resolver.
	granted, err := a.Authorize(t.Context(), "alice@PROD.EXAMPLE", []string{"root"})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if !granted.Allowed || granted.GroupName != "prod-root" || granted.Source != "ldap" {
		t.Fatalf("prod-realm user should get prod-root via ldap, got %+v", granted)
	}
}

func TestAuthorize_LDAPGroupsResolveToTheirOwnBackend(t *testing.T) {
	t.Parallel()
	// "a-prod-root" sorts first, so without backend scoping it would win for
	// the dev user as well.
	a := crossBackendAuthorizer(t, map[string]config.Group{
		"a-prod-root": rootGroup("prod"),
		"z-dev-root":  rootGroup("dev"),
	})
	for _, tc := range []struct{ principal, wantGroup string }{
		{"mallory@DEV.EXAMPLE", "z-dev-root"},
		{"alice@PROD.EXAMPLE", "a-prod-root"},
	} {
		got, err := a.Authorize(t.Context(), tc.principal, []string{"root"})
		if err != nil {
			t.Fatalf("Authorize(%s): %v", tc.principal, err)
		}
		if !got.Allowed || got.GroupName != tc.wantGroup {
			t.Errorf("%s: got allowed=%v group=%q, want %q", tc.principal, got.Allowed, got.GroupName, tc.wantGroup)
		}
	}
	// The all-principals expansion path selects its group the same way.
	all, err := a.AuthorizeAll(t.Context(), "mallory@DEV.EXAMPLE")
	if err != nil {
		t.Fatal(err)
	}
	if !all.Allowed || all.GroupName != "z-dev-root" {
		t.Errorf("AuthorizeAll: got allowed=%v group=%q, want z-dev-root", all.Allowed, all.GroupName)
	}
}

func TestAuthorize_LDAPSingleBackendImplied(t *testing.T) {
	t.Parallel()
	// No ldap_backend anywhere: the one configured backend is implied, so a
	// pre-existing single-backend config keeps working unchanged.
	cfg := &config.Config{
		Groups: map[string]config.Group{"root-users": rootGroup("")},
		LDAP:   []config.LDAPBackend{{Name: "corp"}},
	}
	res := NewLDAPResolver(map[string]ldap.Client{
		"corp": &stubLDAPClient{dns: []string{sharedDN}},
	}, map[string]string{"CORP.EXAMPLE": "corp"})
	a, err := NewCasbinAuthorizer(cfg, res)
	if err != nil {
		t.Fatalf("NewCasbinAuthorizer: %v", err)
	}
	got, err := a.Authorize(t.Context(), "alice@CORP.EXAMPLE", []string{"root"})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Allowed || got.GroupName != "root-users" {
		t.Fatalf("implied single backend: got %+v", got)
	}
	// Building the authorizer must not rewrite the caller's config.
	if cfg.Groups["root-users"].LDAPBackend != "" {
		t.Fatal("NewCasbinAuthorizer mutated the Config")
	}
}

func TestNewCasbinAuthorizer_RefusesUnscopedLDAPGroups(t *testing.T) {
	t.Parallel()
	two := []config.LDAPBackend{{Name: "prod"}, {Name: "dev"}}
	tests := []struct {
		name    string
		cfg     *config.Config
		wantErr string
	}{
		{"ambiguous", &config.Config{Groups: map[string]config.Group{"g": rootGroup("")}, LDAP: two}, "set ldap_backend"},
		{"unknown backend", &config.Config{Groups: map[string]config.Group{"g": rootGroup("qa")}, LDAP: two}, `unknown ldap_backend "qa"`},
		{"no backends", &config.Config{Groups: map[string]config.Group{"g": rootGroup("")}}, "no ldap: backends"},
	}
	for _, tc := range tests {
		_, err := NewCasbinAuthorizer(tc.cfg, nil)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.wantErr, err)
		}
	}
}

// TestLDAPResolver_SplitsAtLastAt keeps the resolver's idea of "uid" and "realm"
// the same as casbin.go's: the realm is whatever follows the LAST '@'.
func TestLDAPResolver_SplitsAtLastAt(t *testing.T) {
	t.Parallel()
	client := &stubLDAPClient{dns: []string{sharedDN}}
	r := NewLDAPResolver(map[string]ldap.Client{"corp": client},
		map[string]string{"CORP.EXAMPLE": "corp", "EVIL@CORP.EXAMPLE": "evil"})

	dns, backend, ok, err := r.GroupsForPrincipal(t.Context(), "alice@evil@CORP.EXAMPLE")
	if err != nil || !ok || backend != "corp" || !slices.Equal(dns, []string{sharedDN}) {
		t.Fatalf("got dns=%v backend=%q ok=%v err=%v", dns, backend, ok, err)
	}
	if !slices.Equal(client.uids, []string{"alice@evil"}) {
		t.Fatalf("directory was asked about uid %v, want [alice@evil]", client.uids)
	}

	// With a first-'@' split the realm would read "evil@CORP.EXAMPLE", which the
	// index above deliberately maps to a backend that does not exist: that must
	// not be reachable.
	for _, bad := range []string{"@CORP.EXAMPLE", "alice@", "alice@@"} {
		if _, _, ok, err := r.GroupsForPrincipal(t.Context(), bad); ok || err == nil {
			t.Errorf("%q: want a malformed-principal error, got ok=%v err=%v", bad, ok, err)
		}
	}
}
