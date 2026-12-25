package config

import (
	"strings"
	"testing"
)

// self_principal has its own certificate_rules and its own validation code, so
// the checks a group gets have to be shown to run for it too. Each case changes
// one thing about gapsBase (a valid config), so the refusal can only come from
// the check named in wantErr.
func TestValidate_SelfPrincipalValidityBounds(t *testing.T) {
	cases := []struct {
		validity string
		wantErr  string // "" means the config must load
	}{
		{"24h", ""}, // exactly the enclave's maximum
		{"1s", ""},
		{"24h0m1s", "exceeds maximum allowed"},
		{"8760h", "exceeds maximum allowed"},
		{"0s", "must be positive"},
		{"-1h", "must be positive"},
		{"", "no validity period defined"},
		{"tomorrow", "invalid self_principal validity duration"},
	}
	for _, tc := range cases {
		t.Run(tc.validity, func(t *testing.T) {
			cfg := gapsBase()
			cfg.SelfPrincipal.CertificateRules.Validity = tc.validity
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("self_principal validity %q must load: %v", tc.validity, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "self_principal") {
				t.Fatalf("self_principal validity %q: err = %v, want a self_principal error containing %q", tc.validity, err, tc.wantErr)
			}
		})
	}
}

// A flag-style option carries no value. sshd treats a non-empty payload as a
// corrupt certificate, so a value here would make every certificate issued
// under these rules unusable; for verify-required it would also mean the
// restriction the operator asked for is not the one sshd enforces.
func TestValidate_FlagOptionsMustBeEmptyForEveryOwner(t *testing.T) {
	cases := []struct {
		field string
		key   string
	}{
		{"permissions", "permit-pty"},
		{"permissions", "permit-port-forwarding"},
		{"critical_options", "verify-required"},
	}
	for _, owner := range []string{"ops", "self_principal"} {
		for _, tc := range cases {
			t.Run(owner+"/"+tc.field+"/"+tc.key, func(t *testing.T) {
				set := func(value string) error {
					cfg := gapsBase()
					mutateRules(cfg, owner, func(r *CertificateRules) {
						m := map[string]string{tc.key: value}
						if tc.field == "permissions" {
							r.Permissions = m
						} else {
							r.CriticalOptions = m
						}
					})
					return cfg.Validate()
				}
				// The same entry with an empty value loads, so the value is the
				// only thing the refusal below can be about.
				if err := set(""); err != nil {
					t.Fatalf("%s.%s %q with an empty value must load: %v", owner, tc.field, tc.key, err)
				}
				err := set("yes")
				if err == nil {
					t.Fatalf("%s.%s %q=\"yes\" must be refused", owner, tc.field, tc.key)
				}
				for _, part := range []string{"must have empty value", tc.key, tc.field, owner} {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("error %q must contain %q", err, part)
					}
				}
			})
		}
	}
}
