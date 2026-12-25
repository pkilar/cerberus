package config

import (
	"slices"
	"testing"
)

// The API authenticates only one-part Kerberos client names, so a static member
// written as a multi-part name (a service such as host/build.example.com, or an
// instance such as alice/admin) can never match a caller. The entry still loads;
// the operator is told at startup.
func TestWarnings_MemberWithAMultiPartName(t *testing.T) {
	cfg := gapsBase()
	g := cfg.Groups["ops"]
	g.Members = []string{
		"alice@KRB.EXAMPLE.COM",
		"host/build.example.com@KRB.EXAMPLE.COM",
		"bob/admin",
		"carol@example.org@KRB.EXAMPLE.COM",
	}
	cfg.Groups["ops"] = g
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a multi-part member must still load: %v", err)
	}

	var got []string
	for _, w := range cfg.Warnings() {
		if w.Kind != WarnMemberMultiPartName {
			t.Fatalf("unexpected warning: %+v", w)
		}
		if w.Group != "ops" {
			t.Errorf("warning names group %q, want ops: %+v", w.Group, w)
		}
		got = append(got, w.Key)
	}
	slices.Sort(got)
	if want := []string{"bob/admin", "host/build.example.com@KRB.EXAMPLE.COM"}; !slices.Equal(got, want) {
		t.Fatalf("warned about %q, want %q", got, want)
	}
}
