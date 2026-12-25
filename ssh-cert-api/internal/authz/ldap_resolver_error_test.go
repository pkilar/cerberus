package authz

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/ldap"
)

// lookupLDAPClient is an ldap.Client whose group lookup returns a canned result.
type lookupLDAPClient struct {
	dns []string
	err error
}

func (c *lookupLDAPClient) UserGroups(context.Context, string) ([]string, error) {
	return c.dns, c.err
}
func (c *lookupLDAPClient) HealthCheck(context.Context) error { return nil }
func (c *lookupLDAPClient) Close() error                      { return nil }

var _ ldap.Client = (*lookupLDAPClient)(nil)

// A directory failure must reach the authorizer as an error, which is what makes
// it deny. Swallowed, it reads as "no LDAP groups" and static grants still apply
// during an outage.
func TestLDAPResolver_ClientErrorPropagates(t *testing.T) {
	t.Parallel()
	groups := []string{"cn=sudoers,ou=groups,dc=example,dc=com"}
	resolve := func(client *lookupLDAPClient) ([]string, string, bool, error) {
		res := NewLDAPResolver(map[string]ldap.Client{"prod": client}, map[string]string{"PROD.EXAMPLE": "prod"})
		return res.GroupsForPrincipal(t.Context(), "alice@PROD.EXAMPLE")
	}

	dns, backend, ok, err := resolve(&lookupLDAPClient{dns: groups})
	if err != nil || !ok || backend != "prod" || !slices.Equal(dns, groups) {
		t.Fatalf("successful lookup = (%v, %q, %v, %v), want (%v, \"prod\", true, nil)", dns, backend, ok, err, groups)
	}

	// The client still returns DNs beside the error, so the resolver has to drop them.
	lookupErr := errors.New("directory unreachable")
	dns, backend, ok, err = resolve(&lookupLDAPClient{dns: groups, err: lookupErr})
	if !errors.Is(err, lookupErr) {
		t.Fatalf("err = %v, want it to wrap %v", err, lookupErr)
	}
	if ok || dns != nil || backend != "" {
		t.Fatalf("failed lookup = (%v, %q, %v), want (nil, \"\", false)", dns, backend, ok)
	}
}
