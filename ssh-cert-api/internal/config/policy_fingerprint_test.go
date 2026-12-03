package config

import (
	"reflect"
	"regexp"
	"testing"
	"time"
)

// fingerprintConfig builds a two-group policy; mapped=true turns the sysadmins
// root entry into a mapping, which must change the fingerprint.
func fingerprintConfig(mapped bool) *Config {
	rules := PlainPrincipals("root", "ec2-user")
	if mapped {
		rules = PrincipalRules{{Requested: "root", Issued: "global-root"}, {Requested: "ec2-user", Issued: "ec2-user"}}
	}
	return &Config{
		KeytabPath: "/etc/krb5.keytab",
		Listen:     ":8443",
		Groups: map[string]Group{
			"sysadmins":  {Members: []string{"dave@REALM.COM"}, CertificateRules: CertificateRules{Validity: "8h", AllowedPrincipals: rules}},
			"webmasters": {Members: []string{"erin@REALM.COM"}, CertificateRules: CertificateRules{Validity: "4h", AllowedPrincipals: PlainPrincipals("www")}},
		},
	}
}

func TestPolicyFingerprint_ShapeAndDeterminism(t *testing.T) {
	t.Parallel()
	fp := fingerprintConfig(false).PolicyFingerprint()
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(fp) {
		t.Fatalf("fingerprint %q is not 64 lowercase hex chars", fp)
	}
	if again := fingerprintConfig(false).PolicyFingerprint(); again != fp {
		t.Fatalf("same policy produced different fingerprints: %s vs %s", fp, again)
	}
}

func TestPolicyFingerprint_IgnoresNonPolicyFields(t *testing.T) {
	t.Parallel()
	base := fingerprintConfig(false).PolicyFingerprint()
	c := fingerprintConfig(false)
	c.Listen = ":9443"
	c.KeytabPath = "/other/keytab"
	c.TlsCert = "/x/cert.pem"
	c.EnclaveMetricsInterval = 42 * time.Second
	c.ServicePrincipal = "HTTP/cerberus.example.com@REALM.COM"
	c.ObservabilityHTTP = ObservabilityHTTPConfig{Enabled: true, Port: 9109}
	if got := c.PolicyFingerprint(); got != base {
		t.Fatalf("transport/credential fields must not affect the fingerprint: %s vs %s", got, base)
	}
}

func TestPolicyFingerprint_ChangesWithPolicy(t *testing.T) {
	t.Parallel()
	base := fingerprintConfig(false).PolicyFingerprint()
	if got := fingerprintConfig(true).PolicyFingerprint(); got == base {
		t.Fatal("enabling a principal mapping must change the fingerprint")
	}
	c := fingerprintConfig(false)
	wm := c.Groups["webmasters"]
	wm.Members = append(wm.Members, "frank@REALM.COM")
	c.Groups["webmasters"] = wm
	if got := c.PolicyFingerprint(); got == base {
		t.Fatal("changing a group's members must change the fingerprint")
	}
	c = fingerprintConfig(false)
	c.StripRealms = []string{"REALM.COM"}
	if got := c.PolicyFingerprint(); got == base {
		t.Fatal("strip_realms must be part of the fingerprint")
	}
	c = fingerprintConfig(false)
	c.SelfPrincipal = SelfPrincipalConfig{Enabled: true, Realms: []string{"REALM.COM"}, CertificateRules: CertificateRules{Validity: "1h"}}
	if got := c.PolicyFingerprint(); got == base {
		t.Fatal("self_principal must be part of the fingerprint")
	}
}

func TestPolicyFingerprint_MapOrderIndependent(t *testing.T) {
	t.Parallel()
	a := fingerprintConfig(false)
	b := &Config{Groups: map[string]Group{}}
	b.Groups["webmasters"] = a.Groups["webmasters"]
	b.Groups["sysadmins"] = a.Groups["sysadmins"]
	if a.PolicyFingerprint() != b.PolicyFingerprint() {
		t.Fatal("fingerprint must not depend on map insertion order or on non-policy fields")
	}
}

// goldenFingerprintConfig is a fixed policy covering every group source. Its
// digest is pinned below: the fingerprint is what cssh clients compare to decide
// whether a cached certificate is stale, so a change to the hashed shape for a
// config that does not use a new field would make every client re-sign on
// upgrade.
func goldenFingerprintConfig() *Config {
	return &Config{
		Groups: map[string]Group{
			"ldap-admins": {
				LDAPGroups:       []string{"CN=admins,DC=corp,DC=example"},
				CertificateRules: CertificateRules{Validity: "8h", AllowedPrincipals: PlainPrincipals("root")},
			},
			"static": {
				Members:          []string{"dave@REALM.COM"},
				CertificateRules: CertificateRules{Validity: "4h", AllowedPrincipals: PlainPrincipals("www")},
			},
		},
		StripRealms: []string{"REALM.COM"},
	}
}

func TestPolicyFingerprint_StableWithoutLDAPBackend(t *testing.T) {
	t.Parallel()
	const want = "0f4da3fae86818336d475c334c3ad9c33adb7fd3475f79f06336d3d9755cacf4"
	if got := goldenFingerprintConfig().PolicyFingerprint(); got != want {
		t.Fatalf("fingerprint of a config with no ldap_backend changed:\n got %s\nwant %s", got, want)
	}
}

func TestPolicyFingerprint_ChangesWhenLDAPBackendSet(t *testing.T) {
	t.Parallel()
	base := goldenFingerprintConfig().PolicyFingerprint()
	c := goldenFingerprintConfig()
	g := c.Groups["ldap-admins"]
	g.LDAPBackend = "corp"
	c.Groups["ldap-admins"] = g
	if c.PolicyFingerprint() == base {
		t.Fatal("binding a group to a backend must change the policy fingerprint")
	}
}

// goldenFingerprintConfig2 is a second pinned policy: it exercises the fields
// goldenFingerprintConfig leaves at their zero value (an enabled self_principal
// with a deny list and full certificate rules, mapped and $self principals, an
// oidc_groups binding, login_as_issued) while using neither oauth: nor ldap:.
// Its digest was computed on the code before oauth and ldap routing fields were
// added to the fingerprint.
func goldenFingerprintConfig2() *Config {
	return &Config{
		KeytabPath: "/etc/krb5.keytab",
		Groups: map[string]Group{
			"oidc-team": {
				OIDCGroups: []string{"platform-eng"},
				CertificateRules: CertificateRules{
					Validity:          "2h",
					AllowedPrincipals: PrincipalRules{{Requested: "root-ro", Issued: SelfTarget}},
					LoginAsIssued:     true,
				},
			},
			"ops": {
				Members: []string{"alice@REALM.COM", "bob@REALM.COM"},
				CertificateRules: CertificateRules{
					Validity:          "8h",
					AllowedPrincipals: PrincipalRules{{Requested: "root", Issued: "global-root"}, {Requested: "deploy", Issued: "deploy"}},
					Permissions:       map[string]string{"permit-pty": ""},
					StaticAttributes:  map[string]string{"team@example.com": "sre"},
					CriticalOptions:   map[string]string{"source-address": "10.0.0.0/8"},
				},
			},
		},
		StripRealms: []string{"REALM.COM"},
		SelfPrincipal: SelfPrincipalConfig{
			Enabled: true,
			Realms:  []string{"REALM.COM"},
			Deny:    []string{"daemon"},
			CertificateRules: CertificateRules{
				Validity:    "1h",
				Permissions: map[string]string{"permit-pty": ""},
			},
		},
	}
}

func TestPolicyFingerprint_StableWithoutOAuthOrLDAP(t *testing.T) {
	t.Parallel()
	const want = "595a84eb2f14695109f014828a891bd11ed4f6469a9ef6f0f7a7680d46965702"
	if got := goldenFingerprintConfig2().PolicyFingerprint(); got != want {
		t.Fatalf("fingerprint of a config with neither oauth: nor ldap: changed:\n got %s\nwant %s", got, want)
	}
}

// A disabled block is not policy: leftover values in it must not churn the
// digest, exactly as a disabled block is not validated.
func TestPolicyFingerprint_DisabledOAuthAndEmptyLDAPAreIgnored(t *testing.T) {
	t.Parallel()
	base := goldenFingerprintConfig2().PolicyFingerprint()
	c := goldenFingerprintConfig2()
	c.OAuth = OAuthConfig{Enabled: false, Realm: "OIDC", UsernameClaim: "email", GroupsClaim: "roles", Issuer: "https://idp.example.com"}
	c.LDAP = []LDAPBackend{}
	if got := c.PolicyFingerprint(); got != base {
		t.Fatalf("a disabled oauth block and an empty ldap list must not affect the fingerprint: %s vs %s", got, base)
	}
}

func fingerprintWithOAuth() *Config {
	c := goldenFingerprintConfig2()
	c.OAuth = OAuthConfig{
		Enabled: true, Issuer: "https://idp.example.com", Audiences: []string{"cerberus"},
		UsernameClaim: "sub", GroupsClaim: "groups", Realm: "OIDC", Algorithms: []string{"RS256"},
		Leeway: time.Minute, HTTPTimeout: 5 * time.Second,
	}
	return c
}

func TestPolicyFingerprint_OAuthPolicyFields(t *testing.T) {
	t.Parallel()
	none := goldenFingerprintConfig2().PolicyFingerprint()
	base := fingerprintWithOAuth().PolicyFingerprint()
	if base == none {
		t.Fatal("enabling oauth must change the fingerprint: OIDC identities become issuable")
	}

	// Fields that decide who an OIDC identity is, or which groups it asserts.
	changes := map[string]func(c *Config){
		"realm":          func(c *Config) { c.OAuth.Realm = "OIDC2" },
		"username_claim": func(c *Config) { c.OAuth.UsernameClaim = "preferred_username" },
		"groups_claim":   func(c *Config) { c.OAuth.GroupsClaim = "roles" },
	}
	for name, mutate := range changes {
		c := fingerprintWithOAuth()
		mutate(c)
		if c.PolicyFingerprint() == base {
			t.Errorf("oauth.%s decides which principals an identity is issued and must change the fingerprint", name)
		}
	}

	// Trust and transport settings: they decide whether a token is accepted, not
	// what an accepted identity is issued, and must not churn client caches.
	same := map[string]func(c *Config){
		"issuer":       func(c *Config) { c.OAuth.Issuer = "https://other-idp.example.com" },
		"audiences":    func(c *Config) { c.OAuth.Audiences = []string{"cerberus", "other"} },
		"algorithms":   func(c *Config) { c.OAuth.Algorithms = []string{"ES256"} },
		"leeway":       func(c *Config) { c.OAuth.Leeway = 2 * time.Minute },
		"http_timeout": func(c *Config) { c.OAuth.HTTPTimeout = 9 * time.Second },
	}
	for name, mutate := range same {
		c := fingerprintWithOAuth()
		mutate(c)
		if got := c.PolicyFingerprint(); got != base {
			t.Errorf("oauth.%s is not policy and must not change the fingerprint", name)
		}
	}
}

func fingerprintWithLDAP() *Config {
	c := goldenFingerprintConfig2()
	c.LDAP = []LDAPBackend{
		{
			Name: "corp", Realms: []string{"CORP.EXAMPLE.COM", "CORP2.EXAMPLE.COM"},
			URL: "ldaps://ad.corp.example:636", UserBaseDN: "DC=corp,DC=example", UserFilter: "(sAMAccountName=%s)",
			GroupMembershipAttr: "memberOf", TLSMode: LDAPTLSModeLDAPS, Timeout: 5 * time.Second, CacheTTL: time.Minute,
			Bind: LDAPBind{Method: LDAPBindSimple, DN: "CN=svc,DC=corp,DC=example", PasswordFile: "/etc/cerberus/ldap.pw"},
			TLS:  LDAPTLS{CAFile: "/etc/cerberus/ca.pem"},
		},
		{
			Name: "dev", Realms: []string{"DEV.EXAMPLE.COM"},
			SRV:        &LDAPSRV{Domain: "dev.example.com", Service: "ldap", Proto: "tcp", CacheTTL: 30 * time.Second},
			UserBaseDN: "DC=dev,DC=example", UserFilter: "(uid=%s)", GroupMembershipAttr: "memberOf",
		},
	}
	return c
}

func TestPolicyFingerprint_LDAPRoutingFields(t *testing.T) {
	t.Parallel()
	none := goldenFingerprintConfig2().PolicyFingerprint()
	base := fingerprintWithLDAP().PolicyFingerprint()
	if base == none {
		t.Fatal("configuring LDAP backends must change the fingerprint: users start resolving to LDAP-backed groups")
	}

	// Fields that decide which backend answers for a user and which groups it returns.
	changes := map[string]func(c *Config){
		"name":                  func(c *Config) { c.LDAP[0].Name = "corp-renamed" },
		"realms (replace)":      func(c *Config) { c.LDAP[0].Realms = []string{"CORP.EXAMPLE.COM"} },
		"realms (add)":          func(c *Config) { c.LDAP[0].Realms = append(c.LDAP[0].Realms, "OTHER.EXAMPLE.COM") },
		"user_base_dn":          func(c *Config) { c.LDAP[0].UserBaseDN = "OU=people,DC=corp,DC=example" },
		"user_filter":           func(c *Config) { c.LDAP[0].UserFilter = "(userPrincipalName=%s)" },
		"group_membership_attr": func(c *Config) { c.LDAP[0].GroupMembershipAttr = "isMemberOf" },
		"backend added": func(c *Config) {
			c.LDAP = append(c.LDAP, LDAPBackend{Name: "third", Realms: []string{"THIRD.EXAMPLE.COM"}})
		},
		"backend removed":       func(c *Config) { c.LDAP = c.LDAP[:1] },
		"second backend filter": func(c *Config) { c.LDAP[1].UserFilter = "(cn=%s)" },
	}
	for name, mutate := range changes {
		c := fingerprintWithLDAP()
		mutate(c)
		if c.PolicyFingerprint() == base {
			t.Errorf("ldap %s changes which groups a user resolves to and must change the fingerprint", name)
		}
	}

	// Connection, credential and timing settings: where and how to ask, not what
	// the answer means. They must neither churn client caches nor leak secrets
	// into the digest.
	same := map[string]func(c *Config){
		"url":                   func(c *Config) { c.LDAP[0].URL = "ldaps://other.corp.example:636" },
		"srv.domain":            func(c *Config) { c.LDAP[1].SRV.Domain = "other.example.com" },
		"srv.cache_ttl":         func(c *Config) { c.LDAP[1].SRV.CacheTTL = time.Minute },
		"srv.allowed_targets":   func(c *Config) { c.LDAP[1].SRV.AllowedTargetDomains = []string{"hosts.example.com"} },
		"tls_mode":              func(c *Config) { c.LDAP[0].TLSMode = LDAPTLSModeStartTLS },
		"bind.method":           func(c *Config) { c.LDAP[0].Bind.Method = LDAPBindAnonymous },
		"bind.dn":               func(c *Config) { c.LDAP[0].Bind.DN = "CN=other,DC=corp,DC=example" },
		"bind.password_file":    func(c *Config) { c.LDAP[0].Bind.PasswordFile = "/etc/cerberus/other.pw" },
		"bind.client_principal": func(c *Config) { c.LDAP[0].Bind.ClientPrincipal = "svc@CORP.EXAMPLE.COM" },
		"bind.krb5_conf_path":   func(c *Config) { c.LDAP[0].Bind.Krb5ConfPath = "/etc/other-krb5.conf" },
		"tls.ca_file":           func(c *Config) { c.LDAP[0].TLS.CAFile = "/etc/cerberus/other-ca.pem" },
		"tls.insecure":          func(c *Config) { c.LDAP[0].TLS.InsecureSkipVerify = true },
		"timeout":               func(c *Config) { c.LDAP[0].Timeout = 9 * time.Second },
		"cache_ttl":             func(c *Config) { c.LDAP[0].CacheTTL = 5 * time.Minute },
		"backend order":         func(c *Config) { c.LDAP[0], c.LDAP[1] = c.LDAP[1], c.LDAP[0] },
		"realm order":           func(c *Config) { c.LDAP[0].Realms = []string{"CORP2.EXAMPLE.COM", "CORP.EXAMPLE.COM"} },
	}
	for name, mutate := range same {
		c := fingerprintWithLDAP()
		mutate(c)
		if got := c.PolicyFingerprint(); got != base {
			t.Errorf("ldap %s is not policy and must not change the fingerprint", name)
		}
	}
}

// The reason secrets are excluded by construction: the digest is computed over an
// explicit view, so adding a field to LDAPBackend or OAuthConfig never leaks it
// into the hash by default. This pins the view's field set against the config
// types, so a new field forces a deliberate decision.
func TestPolicyFingerprint_ViewFieldsAreDeliberate(t *testing.T) {
	t.Parallel()
	covered := map[string]bool{"Name": true, "Realms": true, "UserBaseDN": true, "UserFilter": true, "GroupMembershipAttr": true}
	excluded := map[string]bool{"URL": true, "SRV": true, "TLSMode": true, "Bind": true, "TLS": true, "Timeout": true, "CacheTTL": true}
	typ := reflect.TypeFor[LDAPBackend]()
	for f := range typ.Fields() {
		if !covered[f.Name] && !excluded[f.Name] {
			t.Errorf("LDAPBackend.%s is new: decide whether it changes which groups a user resolves to, then add it to ldapPolicyView or to this test's excluded set", f.Name)
		}
	}
	coveredO := map[string]bool{"Enabled": true, "Realm": true, "UsernameClaim": true, "GroupsClaim": true}
	excludedO := map[string]bool{"Issuer": true, "Audiences": true, "Algorithms": true, "Leeway": true, "HTTPTimeout": true}
	for f := range reflect.TypeFor[OAuthConfig]().Fields() {
		if !coveredO[f.Name] && !excludedO[f.Name] {
			t.Errorf("OAuthConfig.%s is new: decide whether it changes what an identity is issued, then add it to oauthPolicyView or to this test's excluded set", f.Name)
		}
	}
}
