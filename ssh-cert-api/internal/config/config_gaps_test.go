package config

import (
	"slices"
	"strings"
	"testing"
)

// gapsBase is a valid config that touches every place a certificate extension
// or critical option name is accepted (a static group and self_principal) and
// every place a Kerberos realm is named (an LDAP backend, strip_realms, a static
// member, self_principal.realms), with OIDC enabled under a distinct realm.
// Negative tests change exactly one thing about it, so a refusal can only come
// from the check under test (Rule 11); TestValidate_GapsBaseIsValid pins that
// the unchanged fixture loads.
func gapsBase() *Config {
	cfg := validOAuthConfig()
	cfg.StripRealms = []string{"STRIP.EXAMPLE.COM"}
	cfg.LDAP = []LDAPBackend{{
		Name:       "corp",
		Realms:     []string{"LDAP.EXAMPLE.COM"},
		URL:        "ldaps://ad.corp.example:636",
		UserBaseDN: "DC=corp,DC=example",
		UserFilter: "(sAMAccountName=%s)",
		Bind:       LDAPBind{Method: LDAPBindSimple, DN: "CN=svc,DC=corp,DC=example", PasswordFile: "/etc/cerberus/ldap.pw"},
	}}
	cfg.Groups["ops"] = Group{
		Members: []string{"alice@KRB.EXAMPLE.COM"},
		CertificateRules: CertificateRules{
			Validity:          "1h",
			AllowedPrincipals: PlainPrincipals("deploy"),
			Permissions:       map[string]string{"permit-pty": ""},
			StaticAttributes:  map[string]string{"team@example.com": "sre"},
			CriticalOptions:   map[string]string{"force-command": "/usr/bin/restricted"},
		},
	}
	cfg.SelfPrincipal = SelfPrincipalConfig{
		Enabled: true,
		Realms:  []string{"KRB.EXAMPLE.COM", "OIDC"},
		CertificateRules: CertificateRules{
			Validity:         "1h",
			Permissions:      map[string]string{"permit-pty": ""},
			StaticAttributes: map[string]string{"team@example.com": "sre"},
			CriticalOptions:  map[string]string{"source-address": "10.0.0.0/8"},
		},
	}
	return &cfg
}

func TestValidate_GapsBaseIsValid(t *testing.T) {
	cfg := gapsBase()
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the shared fixture must be valid, otherwise every negative test below proves nothing: %v", err)
	}
	if w := cfg.Warnings(); len(w) != 0 {
		t.Fatalf("the shared fixture must be warning-free: %+v", w)
	}
}

// mutateRules applies f to the named owner's CertificateRules: a group name, or
// "self_principal".
func mutateRules(cfg *Config, owner string, f func(r *CertificateRules)) {
	if owner == "self_principal" {
		f(&cfg.SelfPrincipal.CertificateRules)
		return
	}
	g := cfg.Groups[owner]
	f(&g.CertificateRules)
	cfg.Groups[owner] = g
}

// The reserved extension has one source (login_as_issued). It was refused in a
// group's static_attributes only: self_principal's attributes and any
// permissions map accepted it, and in permissions it collides with the
// extension the API adds, which the enclave refuses, so every /sign of that
// group failed with a 500.
func TestValidate_LoginAsExtensionReservedEverywhere(t *testing.T) {
	for _, owner := range []string{"ops", "self_principal"} {
		for _, field := range []string{"permissions", "static_attributes", "critical_options"} {
			t.Run(owner+"/"+field, func(t *testing.T) {
				cfg := gapsBase()
				mutateRules(cfg, owner, func(r *CertificateRules) {
					m := map[string]string{LoginAsIssuedExtension: ""}
					switch field {
					case "permissions":
						r.Permissions = m
					case "static_attributes":
						r.StaticAttributes = m
					case "critical_options":
						r.CriticalOptions = m
					}
				})
				err := cfg.Validate()
				if err == nil {
					t.Fatalf("%s.%s must refuse %s", owner, field, LoginAsIssuedExtension)
				}
				for _, part := range []string{"reserved", LoginAsIssuedExtension, field, "login_as_issued"} {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("error %q must contain %q", err, part)
					}
				}
				if owner == "ops" && !strings.Contains(err.Error(), "ops") {
					t.Errorf("error %q must name the group", err)
				}
			})
		}
	}
}

// force-command and source-address are critical options. Under permissions or
// static_attributes they become extensions, which sshd ignores, so the
// restriction vanishes without a trace.
func TestValidate_CriticalOptionNamesRefusedAsExtensions(t *testing.T) {
	for _, owner := range []string{"ops", "self_principal"} {
		for _, field := range []string{"permissions", "static_attributes"} {
			for _, name := range []string{"force-command", "source-address", "verify-required"} {
				t.Run(owner+"/"+field+"/"+name, func(t *testing.T) {
					cfg := gapsBase()
					mutateRules(cfg, owner, func(r *CertificateRules) {
						m := map[string]string{name: ""}
						if field == "permissions" {
							r.Permissions = m
						} else {
							r.StaticAttributes = m
						}
					})
					err := cfg.Validate()
					if err == nil {
						t.Fatalf("%s.%s must refuse the critical option %q", owner, field, name)
					}
					for _, part := range []string{"critical option", name, field, "critical_options"} {
						if !strings.Contains(err.Error(), part) {
							t.Errorf("error %q must contain %q", err, part)
						}
					}
				})
			}
		}
	}
}

// The mirror image: the standard extensions are not critical options. sshd
// refuses a certificate carrying a critical option it does not know, so the
// group's certificates would be unusable.
func TestValidate_ExtensionNamesRefusedAsCriticalOptions(t *testing.T) {
	for _, owner := range []string{"ops", "self_principal"} {
		for _, name := range []string{
			"permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding",
			"permit-pty", "permit-user-rc", "no-touch-required",
		} {
			t.Run(owner+"/"+name, func(t *testing.T) {
				cfg := gapsBase()
				mutateRules(cfg, owner, func(r *CertificateRules) { r.CriticalOptions = map[string]string{name: ""} })
				err := cfg.Validate()
				if err == nil {
					t.Fatalf("%s.critical_options must refuse the extension %q", owner, name)
				}
				for _, part := range []string{"extension", name, "critical_options", "permissions"} {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("error %q must contain %q", err, part)
					}
				}
			})
		}
	}
}

// Both maps merge into the certificate's Extensions, and the enclave refuses a
// key present in both, so such a group could never sign anything.
func TestValidate_PermissionsAndStaticAttributesMustNotOverlap(t *testing.T) {
	for _, owner := range []string{"ops", "self_principal"} {
		t.Run(owner, func(t *testing.T) {
			cfg := gapsBase()
			mutateRules(cfg, owner, func(r *CertificateRules) {
				r.Permissions = map[string]string{"permit-pty": "", "team@example.com": ""}
				r.StaticAttributes = map[string]string{"team@example.com": "sre"}
			})
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "team@example.com") || !strings.Contains(err.Error(), "both permissions and static_attributes") {
				t.Fatalf("want an overlap refusal naming the key, got %v", err)
			}
		})
	}
}

// Positive controls: the legitimate placement of every name keeps loading, and
// an unknown (site-specific) extension is still passed through.
func TestValidate_ExtensionPlacementPositiveControls(t *testing.T) {
	for _, owner := range []string{"ops", "self_principal"} {
		t.Run(owner, func(t *testing.T) {
			cfg := gapsBase()
			mutateRules(cfg, owner, func(r *CertificateRules) {
				r.Permissions = map[string]string{
					"permit-X11-forwarding": "", "permit-agent-forwarding": "", "permit-port-forwarding": "",
					"permit-pty": "", "permit-user-rc": "", "no-touch-required": "", "site-ext@example.com": "x",
				}
				r.CriticalOptions = map[string]string{
					"force-command": "/usr/bin/restricted", "source-address": "10.0.0.0/8", "verify-required": "",
				}
				r.StaticAttributes = map[string]string{"team@example.com": "sre"}
				r.LoginAsIssued = true // the sanctioned way to get the reserved extension
			})
			if err := cfg.Validate(); err != nil {
				t.Fatalf("legitimate placement must load: %v", err)
			}
		})
	}
}

// oauth.realm must never equal a Kerberos realm the config references: the OIDC
// identity user@REALM would be indistinguishable from a Kerberos principal in
// the KeyID, audit logs and rate limiting, would route to that realm's LDAP
// backend, and would have its realm stripped like a Kerberos one.
func TestValidate_OAuthRealmMustNotBeAKerberosRealm(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(c *Config)
		realm  string
		where  string
	}{
		{"ldap backend realm", func(c *Config) {}, "LDAP.EXAMPLE.COM", "ldap"},
		{"strip_realms entry", func(c *Config) {}, "STRIP.EXAMPLE.COM", "strip_realms"},
		{"realm of a static member", func(c *Config) {}, "KRB.EXAMPLE.COM", "members"},
		{"service_principal realm", func(c *Config) { c.ServicePrincipal = "HTTP/cerberus.example.com@SVC.EXAMPLE.COM" }, "SVC.EXAMPLE.COM", "service_principal"},
		{"case-folded ldap realm", func(c *Config) {}, "ldap.example.com", "ldap"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := gapsBase()
			tc.mutate(cfg)
			cfg.OAuth.Realm = tc.realm
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("oauth.realm %q must be refused", tc.realm)
			}
			for _, part := range []string{"oauth.realm", tc.realm, tc.where} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q must contain %q", err, part)
				}
			}
		})
	}
}

// self_principal.realms is the documented way to opt OIDC users into
// self-issuance (docs/RUNBOOK.md), so listing the OIDC realm there must keep
// working; it is not a Kerberos-realm reference.
func TestValidate_OAuthRealmInSelfPrincipalRealmsStillLoads(t *testing.T) {
	cfg := gapsBase() // self_principal.realms already lists "OIDC"
	if !slices.Contains(cfg.SelfPrincipal.Realms, cfg.OAuth.Realm) {
		t.Fatal("fixture drifted: the OIDC realm must be listed in self_principal.realms")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("opting OIDC into self_principal must keep loading: %v", err)
	}
}

func TestWarnings_OAuthRealmNotSelfEligible(t *testing.T) {
	cfg := gapsBase()
	cfg.SelfPrincipal.Realms = []string{"KRB.EXAMPLE.COM"} // OIDC realm no longer listed
	if err := cfg.Validate(); err != nil {
		t.Fatalf("fixture must stay valid: %v", err)
	}
	var got []Warning
	for _, w := range cfg.Warnings() {
		if w.Kind == WarnOAuthRealmNotSelfEligible {
			got = append(got, w)
		}
	}
	if len(got) != 1 || got[0].Key != "OIDC" || !strings.Contains(got[0].Detail, "self_principal.realms") {
		t.Fatalf("want one %s warning naming the realm and self_principal.realms, got %+v", WarnOAuthRealmNotSelfEligible, got)
	}

	// No warning when either feature is off, or when the realm is listed.
	for name, mutate := range map[string]func(c *Config){
		"realm listed":       func(c *Config) { c.SelfPrincipal.Realms = []string{"OIDC"} },
		"self_principal off": func(c *Config) { c.SelfPrincipal.Enabled = false },
		"oauth off":          func(c *Config) { c.OAuth.Enabled = false },
	} {
		c := gapsBase()
		c.SelfPrincipal.Realms = []string{"KRB.EXAMPLE.COM"}
		mutate(c)
		for _, w := range c.Warnings() {
			if w.Kind == WarnOAuthRealmNotSelfEligible {
				t.Errorf("%s: unexpected warning %+v", name, w)
			}
		}
	}
}
