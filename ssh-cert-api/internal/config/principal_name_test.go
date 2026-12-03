package config

import (
	"strings"
	"testing"
)

func TestValidatePrincipalName(t *testing.T) {
	t.Parallel()
	valid := []string{
		"root", "ec2-user", "svc_deploy", "jsmith.admin", "host/foo.example.com", "user@REALM.COM",
		"jürgen", "名前", "Ωmega", "a", "*", SelfTarget, "x:y", "a+b", "a=b",
	}
	for _, s := range valid {
		t.Run("valid/"+s, func(t *testing.T) {
			t.Parallel()
			if err := ValidatePrincipalName(s); err != nil {
				t.Fatalf("%q must be accepted, got %v", s, err)
			}
		})
	}

	invalid := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "empty"},
		{"leading space", " root", "whitespace"},
		{"trailing space", "root ", "whitespace"},
		{"leading space on the reserved target", " " + SelfTarget, "whitespace"},
		{"interior space", "ro ot", "whitespace"},
		{"tab", "ro\tot", "whitespace"},
		{"newline", "root\n", "whitespace"},
		{"carriage return", "ro\rot", "whitespace"},
		{"no-break space", "ro ot", "whitespace"},
		{"line separator", "ro ot", "whitespace"},
		{"NUL", "ro\x00ot", "control"},
		{"escape", "ro\x1bot", "control"},
		{"zero-width space", "root\u200b", "invisible formatting"},
		{"zero-width joiner", "ro\u200dot", "invisible formatting"},
		{"right-to-left override", "\u202eroot", "invisible formatting"},
		{"byte order mark", "\ufeffroot", "invisible formatting"},
		{"soft hyphen", "ro\u00adot", "invisible formatting"},
		{"DEL", "ro\x7fot", "control"},
		{"C1 control", "ro\u0085ot", "whitespace"}, // U+0085 is both a control and a space; the space test runs first
		{"invalid utf-8", "ro\xffot", "UTF-8"},
		{"truncated utf-8", "ro\xe2\x82", "UTF-8"},
		{"replacement character", "ro\ufffdot", "replacement"},
		{"comma", "a,b", "','"},
		{"hash", "a#b", "'#'"},
		{"leading hash", "#root", "'#'"},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePrincipalName(tc.in)
			if err == nil {
				t.Fatalf("%q must be refused", tc.in)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name the defect %q", err, tc.want)
			}
			if tc.in != "" && !strings.Contains(err.Error(), "invalid principal name") {
				t.Fatalf("error %q should be identifiable", err)
			}
		})
	}
}
