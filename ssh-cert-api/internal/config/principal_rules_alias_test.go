package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A mapping key decides which name may be requested. An alias there holds its
// anchor's name, not the anchored value, so loading it would grant a principal
// nobody wrote; a sequence or mapping key names none at all.
func TestPrincipalRules_UnmarshalYAML_AliasKeyRejected(t *testing.T) {
	t.Parallel()
	var accepted PrincipalRules
	if err := yaml.Unmarshal([]byte("- &adm root\n- admin: target\n"), &accepted); err != nil {
		t.Fatalf("scalar key refused: %v", err)
	}

	for _, tt := range []struct {
		name, doc, kind string
	}{
		{"alias key", "- &adm root\n- *adm : target\n", "an alias"},
		{"sequence key", "- &adm root\n- [a, b]: target\n", "a sequence"},
		{"mapping key", "- &adm root\n- {a: b}: target\n", "a mapping"},
	} {
		var rules PrincipalRules
		err := yaml.Unmarshal([]byte(tt.doc), &rules)
		want := "line 2: mapping key must be a scalar, got " + tt.kind
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: (rules %v, err %v), want an error containing %q", tt.name, rules, err, want)
		}
	}
}
