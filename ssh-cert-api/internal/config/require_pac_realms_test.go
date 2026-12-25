package config

import (
	"slices"
	"strings"
	"testing"
)

// require_pac_realms names the Kerberos realms whose tickets must carry a PAC.
// A typo in it leaves the requirement off for the realm the operator meant, so
// the list is parsed strictly and checked at load.

func TestLoadConfig_RequirePACRealms(t *testing.T) {
	cfg, err := LoadConfig(writeConfigFile(t, strictBase+`
require_pac_realms:
  - CORP.EXAMPLE.COM
  - emea.example.com
`))
	if err != nil {
		t.Fatalf("a config that lists require_pac_realms must load: %v", err)
	}
	if want := []string{"CORP.EXAMPLE.COM", "emea.example.com"}; !slices.Equal(cfg.RequirePACRealms, want) {
		t.Fatalf("RequirePACRealms = %v, want %v", cfg.RequirePACRealms, want)
	}

	// Omitting the key keeps every realm PAC-optional, as before.
	cfg, err = LoadConfig(writeConfigFile(t, strictBase))
	if err != nil {
		t.Fatalf("strictBase must load: %v", err)
	}
	if len(cfg.RequirePACRealms) != 0 {
		t.Fatalf("RequirePACRealms = %v, want none", cfg.RequirePACRealms)
	}
}

func TestValidate_RequirePACRealms(t *testing.T) {
	accepted := [][]string{
		nil,
		{"CORP.EXAMPLE.COM"},
		{"CORP.EXAMPLE.COM", "emea.example.com"},
	}
	for _, realms := range accepted {
		t.Run("accepts "+strings.Join(realms, ","), func(t *testing.T) {
			cfg := gapsBase()
			cfg.RequirePACRealms = realms
			cfg.applyDefaults()
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() refused require_pac_realms %q: %v", realms, err)
			}
		})
	}

	refused := []struct {
		name   string
		realms []string
	}{
		{"an empty entry", []string{"CORP.EXAMPLE.COM", ""}},
		{"a blank entry", []string{"   "}},
		{"a trailing space", []string{"CORP.EXAMPLE.COM "}},
		{"a leading tab", []string{"\tCORP.EXAMPLE.COM"}},
		{"a space inside", []string{"CORP EXAMPLE.COM"}},
		{"a principal where a realm belongs", []string{"alice@CORP.EXAMPLE.COM"}},
		{"a leading at sign", []string{"@CORP.EXAMPLE.COM"}},
		{"a control character", []string{"CORP.EXAMPLE.COM\x00"}},
	}
	for _, tc := range refused {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			cfg := gapsBase()
			cfg.RequirePACRealms = tc.realms
			cfg.applyDefaults()
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() accepted require_pac_realms %q", tc.realms)
			}
			if !strings.Contains(err.Error(), "require_pac_realms[") {
				t.Fatalf("refused for another reason: %v", err)
			}
		})
	}
}

// An OIDC identity is user@<oauth.realm>; that label must not be a Kerberos
// realm named anywhere in the config, this list included.
func TestValidate_OAuthRealmMustNotBeAPACRealm(t *testing.T) {
	cfg := gapsBase()
	cfg.RequirePACRealms = []string{strings.ToLower(cfg.OAuth.Realm)}
	cfg.applyDefaults()
	err := cfg.Validate()
	if err == nil {
		t.Fatalf("Validate() accepted oauth.realm %q although require_pac_realms names it as a Kerberos realm", cfg.OAuth.Realm)
	}
	if !strings.Contains(err.Error(), "oauth.realm") || !strings.Contains(err.Error(), "require_pac_realms") {
		t.Fatalf("refused for another reason: %v", err)
	}
}

// The list decides which tickets are accepted, not what an accepted identity is
// issued, so changing it must not make clients discard their certificates.
func TestPolicyFingerprint_IgnoresRequirePACRealms(t *testing.T) {
	base := fingerprintConfig(false).PolicyFingerprint()
	c := fingerprintConfig(false)
	c.RequirePACRealms = []string{"CORP.EXAMPLE.COM"}
	if got := c.PolicyFingerprint(); got != base {
		t.Fatalf("require_pac_realms changed the policy fingerprint: %s vs %s", got, base)
	}
}
