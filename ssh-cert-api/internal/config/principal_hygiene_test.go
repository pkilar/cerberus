package config

import (
	"slices"
	"strings"
	"testing"
)

// hygieneBase is a valid config exercising every name-bearing field once: a
// static group with a plain entry and a $self mapping, and an enabled
// self_principal with a deny list. Each negative test below changes exactly one
// field of it (Rule 11), so a refusal can only come from that field's check.
func hygieneBase() *Config {
	return &Config{
		KeytabPath: "/etc/krb5.keytab",
		Groups: map[string]Group{
			"ops": {
				Members: []string{"alice@EXAMPLE.COM", "host/build.example.com@EXAMPLE.COM"},
				CertificateRules: CertificateRules{
					Validity:          "1h",
					AllowedPrincipals: PrincipalRules{{"deploy", "deploy"}, {"root", SelfTarget}},
				},
			},
		},
		SelfPrincipal: SelfPrincipalConfig{
			Enabled:          true,
			Realms:           []string{"EXAMPLE.COM"},
			Deny:             []string{"daemon"},
			CertificateRules: CertificateRules{Validity: "1h"},
		},
	}
}

func TestValidate_HygieneBaseIsValid(t *testing.T) {
	if err := hygieneBase().Validate(); err != nil {
		t.Fatalf("the shared fixture must be valid, otherwise every negative test below proves nothing: %v", err)
	}
}

func TestValidate_PrincipalNameHygiene(t *testing.T) {
	// Each case replaces one string in the valid base. want is a fragment of the
	// refusal that names the defect AND the field it was found in.
	cases := []struct {
		name   string
		mutate func(c *Config, bad string)
		field  string
	}{
		{"requested principal", func(c *Config, bad string) {
			r := c.Groups["ops"].CertificateRules
			r.AllowedPrincipals = PrincipalRules{{bad, bad}, {"root", SelfTarget}}
			c.Groups["ops"] = Group{Members: c.Groups["ops"].Members, CertificateRules: r}
		}, "allowed_principals[0]"},
		{"mapping target", func(c *Config, bad string) {
			r := c.Groups["ops"].CertificateRules
			r.AllowedPrincipals = PrincipalRules{{"deploy", bad}}
			c.Groups["ops"] = Group{Members: c.Groups["ops"].Members, CertificateRules: r}
		}, "allowed_principals[0]"},
		{"member", func(c *Config, bad string) {
			g := c.Groups["ops"]
			g.Members = []string{"alice@EXAMPLE.COM", bad}
			c.Groups["ops"] = g
		}, "members[1]"},
		{"group name", func(c *Config, bad string) {
			g := c.Groups["ops"]
			delete(c.Groups, "ops")
			c.Groups[bad] = g
		}, "group name"},
		{"self_principal deny", func(c *Config, bad string) {
			c.SelfPrincipal.Deny = []string{"daemon", bad}
		}, "self_principal.deny[1]"},
	}
	bads := []struct {
		label string
		value string
		part  string
	}{
		{"leading space", " deploy", "whitespace"},
		{"trailing space", "deploy ", "whitespace"},
		{"interior space", "de ploy", "whitespace"},
		{"tab", "de\tploy", "whitespace"},
		{"newline", "deploy\n", "whitespace"},
		{"NUL", "de\x00ploy", "control"},
		{"DEL", "de\x7fploy", "control"},
		{"invalid utf-8", "de\xffploy", "UTF-8"},
		{"comma", "dep,loy", "','"},
		{"hash", "dep#loy", "'#'"},
	}
	for _, c := range cases {
		for _, b := range bads {
			t.Run(c.name+"/"+b.label, func(t *testing.T) {
				cfg := hygieneBase()
				c.mutate(cfg, b.value)
				err := cfg.Validate()
				if err == nil {
					t.Fatalf("%s %q must be refused at load", c.name, b.value)
				}
				msg := err.Error()
				if !strings.Contains(msg, b.part) || !strings.Contains(msg, c.field) ||
					!strings.Contains(msg, "invalid principal name") {
					t.Fatalf("refusal %q must name the defect (%q) and the field (%q)", msg, b.part, c.field)
				}
				if !strings.Contains(msg, `"`) { // %q-quoted offending value
					t.Fatalf("refusal %q must quote the offending value", msg)
				}
				if slices.Contains([]string{"requested principal", "mapping target", "member"}, c.name) &&
					!strings.Contains(msg, "'ops'") {
					t.Fatalf("refusal %q must name the group", msg)
				}
			})
		}
	}
}

// The reported bug: a mapping target written " $self" passed Validate (which
// trimmed before comparing) while the runtime compared exactly, so the literal
// string " $self" was issued as a certificate principal.
func TestValidate_LeadingSpaceSelfTargetRefused(t *testing.T) {
	cfg := hygieneBase()
	r := cfg.Groups["ops"].CertificateRules
	r.AllowedPrincipals = PrincipalRules{{"root", " " + SelfTarget}}
	cfg.Groups["ops"] = Group{Members: cfg.Groups["ops"].Members, CertificateRules: r}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "whitespace") || !strings.Contains(err.Error(), `" $self"`) {
		t.Fatalf(`" $self" must be refused as whitespace-bearing, quoting the value; got %v`, err)
	}
}

// Reserved tokens are compared exactly: a whitespace-padded wildcard is not a
// wildcard, and is refused as a bad name rather than silently trimmed into one.
func TestValidate_ReservedTokensAreNotTrimmed(t *testing.T) {
	for bad, want := range map[string]string{
		" *":              "whitespace",
		"* ":              "whitespace",
		" " + SelfTarget:  "whitespace",
		SelfTarget + " ":  "unknown reserved target", // starts with '$' but is not exactly $self
		SelfTarget + "\t": "unknown reserved target",
	} {
		cfg := hygieneBase()
		r := cfg.Groups["ops"].CertificateRules
		r.AllowedPrincipals = PrincipalRules{{"root", bad}}
		cfg.Groups["ops"] = Group{Members: cfg.Groups["ops"].Members, CertificateRules: r}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("target %q: want a %q refusal, got %v", bad, want, err)
		}
	}
}

// Positive controls: names real deployments use must keep loading.
func TestValidate_PrincipalNameHygiene_PositiveControls(t *testing.T) {
	for _, name := range []string{"host/foo", "jürgen", "名前", "svc.deploy-1_x", "user@REALM.COM"} {
		cfg := hygieneBase()
		g := cfg.Groups["ops"]
		g.Members = []string{name}
		g.CertificateRules.AllowedPrincipals = PrincipalRules{{name, name}, {"root", SelfTarget}}
		cfg.Groups["ops"] = g
		cfg.SelfPrincipal.Deny = []string{name}
		if err := cfg.Validate(); err != nil {
			t.Errorf("%q must keep loading: %v", name, err)
		}
	}
	cfg := hygieneBase()
	g := cfg.Groups["ops"]
	g.CertificateRules.AllowedPrincipals = PrincipalRules{{"*", "*"}}
	cfg.Groups["ops"] = g
	if err := cfg.Validate(); err != nil {
		t.Errorf("the plain wildcard must keep loading: %v", err)
	}
}
