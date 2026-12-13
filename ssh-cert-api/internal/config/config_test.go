package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	tempDir := t.TempDir()

	tests := []struct {
		name        string
		yamlContent string
		expectError bool
		errSubstr   string
	}{
		{
			name: "valid config",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  admin:
    members:
      - admin@example.com
      - root@example.com
    certificate_rules:
      validity: "24h"
      allowed_principals:
        - admin
        - root
      permissions:
        permit-pty: ""
        permit-user-rc: ""
      static_attributes:
        environment: "production"
  users:
    members:
      - user1@example.com
      - user2@example.com
    certificate_rules:
      validity: "1h"
      allowed_principals:
        - user1
        - user2
      permissions:
        permit-pty: ""
`,
			expectError: false,
		},
		{
			name: "invalid YAML",
			yamlContent: `
groups:
  admin:
    members:
      - admin@example.com
    certificate_rules:
      validity: "24h"
      allowed_principals:
        - admin
      permissions:
        permit-pty: ""
      invalid_indent:
    bad_yaml
`,
			expectError: true,
		},
		{
			name: "empty groups",
			yamlContent: `
groups: {}
`,
			expectError: true,
		},
		{
			name: "group with no members",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  admin:
    members: []
    certificate_rules:
      validity: "24h"
      allowed_principals:
        - admin
`,
			expectError: true,
			errSubstr:   "has no members",
		},
		{
			name: "group with no validity",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  admin:
    members:
      - admin@example.com
    certificate_rules:
      allowed_principals:
        - admin
`,
			expectError: true,
			errSubstr:   "no validity period defined",
		},
		{
			name: "invalid validity duration",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  admin:
    members:
      - admin@example.com
    certificate_rules:
      validity: "invalid-duration"
      allowed_principals:
        - admin
`,
			expectError: true,
			errSubstr:   "invalid validity duration",
		},
		{
			name: "no allowed principals",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  admin:
    members:
      - admin@example.com
    certificate_rules:
      validity: "24h"
      allowed_principals: []
`,
			expectError: true,
			errSubstr:   "no allowed_principals",
		},
		{
			name: "principal mapping entries load",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  sysadmins:
    members:
      - dave@example.com
    certificate_rules:
      validity: "8h"
      allowed_principals:
        - root: global-root
        - ec2-user
`,
			expectError: false,
		},
		{
			name: "principal mapping trailing colon is rejected with a line number",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  sysadmins:
    members:
      - dave@example.com
    certificate_rules:
      validity: "8h"
      allowed_principals:
        - root:
`,
			expectError: true,
			errSubstr:   `"root" has no target`,
		},
		{
			name: "principal mapping to a list is rejected",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  sysadmins:
    members:
      - dave@example.com
    certificate_rules:
      validity: "8h"
      allowed_principals:
        - root: [global-root, other-root]
`,
			expectError: true,
			errSubstr:   `target of "root" must be a single scalar, got a sequence`,
		},
		{
			name: "principal mapping wildcard target is rejected",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  sysadmins:
    members:
      - dave@example.com
    certificate_rules:
      validity: "8h"
      allowed_principals:
        - root: "*"
`,
			expectError: true,
			errSubstr:   "'root' cannot be mapped to the wildcard '*'",
		},
		{
			name: "principal mapping conflicting duplicate is rejected",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  sysadmins:
    members:
      - dave@example.com
    certificate_rules:
      validity: "8h"
      allowed_principals:
        - root: global-root
        - root
`,
			expectError: true,
			errSubstr:   "principal 'root' is listed twice with different targets ('global-root' and 'root')",
		},
		{
			name: "self mapping without self_principal is rejected",
			yamlContent: `
keytab_path: "/etc/keytab/test.keytab"
groups:
  humans:
    members:
      - jsmith@example.com
    certificate_rules:
      validity: "8h"
      allowed_principals:
        - root: $self
`,
			expectError: true,
			errSubstr:   "self_principal is not enabled",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create test file
			testFile := filepath.Join(tempDir, "test-config.yaml")
			err := os.WriteFile(testFile, []byte(tt.yamlContent), 0644)
			if err != nil {
				t.Fatalf("failed to write test file: %v", err)
			}

			// Load config
			cfg, err := LoadConfig(testFile)

			if tt.expectError {
				if err == nil {
					t.Error("expected error but got none")
				}
				if cfg != nil {
					t.Error("expected nil config on error")
				}
				if tt.errSubstr != "" && err != nil && !strings.Contains(err.Error(), tt.errSubstr) {
					t.Errorf("expected error containing %q, got: %v", tt.errSubstr, err)
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				if cfg == nil {
					t.Error("expected config but got nil")
				}
			}
		})
	}
}

func TestLoadConfig_PrincipalMappingParsed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `
keytab_path: "/etc/keytab/test.keytab"
groups:
  sysadmins:
    members:
      - dave@example.com
    certificate_rules:
      validity: "8h"
      allowed_principals:
        - deploy
        - root: global-root
        - admin: global-root
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	got := cfg.Groups["sysadmins"].CertificateRules.AllowedPrincipals
	want := PrincipalRules{{"deploy", "deploy"}, {"root", "global-root"}, {"admin", "global-root"}}
	if !slices.Equal(got, want) {
		t.Fatalf("AllowedPrincipals = %+v, want %+v", got, want)
	}
	if r := got.Requestable(); !slices.Equal(r, []string{"deploy", "root", "admin"}) {
		t.Fatalf("Requestable = %v", r)
	}
	if i := got.Issued(""); !slices.Equal(i, []string{"deploy", "global-root"}) {
		t.Fatalf("Issued = %v", i)
	}
}

// strictBase is a valid config; the strict-decoding tests splice one defect
// into it so nothing else can be what rejects the file (Rule 11).
const strictBase = `
keytab_path: "/etc/keytab/test.keytab"
groups:
  admin:
    members:
      - admin@example.com
    certificate_rules:
      validity: "24h"
      allowed_principals:
        - admin
`

func writeConfigFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// TestLoadConfig_StrictDecoding pins that a misspelled key is a load error that
// names the key. yaml.Unmarshal ignores unknown keys, so a typo in a security
// setting (critical_options, self_principal.deny) would silently drop the
// restriction.
func TestLoadConfig_StrictDecoding(t *testing.T) {
	if _, err := LoadConfig(writeConfigFile(t, strictBase)); err != nil {
		t.Fatalf("strictBase must load: %v", err)
	}

	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "critical_option typo drops a restriction",
			yaml: strictBase + `      critical_option:
        source-address: "10.0.0.0/8"
`,
			wantErr: "critical_option",
		},
		{
			name: "deny_list typo under self_principal",
			yaml: strictBase + `self_principal:
  enabled: true
  realms: [EXAMPLE.COM]
  certificate_rules:
    validity: "1h"
  deny_list: [root]
`,
			wantErr: "deny_list",
		},
		{
			name:    "unknown top-level key",
			yaml:    strictBase + "strip_realm: [EXAMPLE.COM]\n",
			wantErr: "strip_realm",
		},
		{
			name:    "second document",
			yaml:    strictBase + "---\n" + strictBase,
			wantErr: "multiple YAML documents",
		},
		{
			name:    "empty file",
			yaml:    "",
			wantErr: "empty",
		},
		{
			name:    "comment-only file",
			yaml:    "# nothing here\n",
			wantErr: "empty",
		},
		{
			name: "duplicate key",
			yaml: strictBase + `      validity: "1h"
`,
			wantErr: "already defined",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadConfig(writeConfigFile(t, tc.yaml))
			if err == nil {
				t.Fatalf("LoadConfig accepted %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadConfig_FileNotFound(t *testing.T) {
	_, err := LoadConfig("/nonexistent/file.yaml")
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		config      Config
		expectError bool
		errSubstr   string
	}{
		{
			name: "valid config",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "24h",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: false,
		},
		{
			name: "empty groups",
			config: Config{
				Groups: map[string]Group{},
			},
			expectError: true,
		},
		{
			name: "group with no members",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{},
						CertificateRules: CertificateRules{
							Validity:          "24h",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "has no members",
		},
		{
			name: "group with empty validity",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "no validity period defined",
		},
		{
			name: "group with invalid validity duration",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "invalid",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "invalid validity duration",
		},
		{
			name: "group with no allowed principals",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "24h",
							AllowedPrincipals: PlainPrincipals(),
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "no allowed_principals",
		},
		{
			name: "mapping wildcard key rejected",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "24h",
							AllowedPrincipals: PrincipalRules{{"*", "global-root"}},
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "the wildcard '*' cannot be mapped",
		},
		{
			name: "mapping conflicting duplicate rejected",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "24h",
							AllowedPrincipals: PrincipalRules{{"root", "a"}, {"root", "b"}},
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "listed twice with different targets",
		},
		{
			// PR #35 added the d <= 0 guard. 0s would otherwise produce a cert
			// "valid" only inside the 300s clock-skew window.
			name: "zero validity",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "0s",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "must be positive",
		},
		{
			// Negative validity would produce ValidBefore < ValidAfter which
			// sshd refuses. Catch at startup, not at the user's terminal.
			name: "negative validity",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "-1h",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "must be positive",
		},
		{
			name: "validity exceeds 24h max",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "25h",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: true,
		},
		{
			// Regression test: a non-empty value on a flag-style extension
			// (permit-pty: "yes") produces a wire-format payload that sshd
			// rejects as `Certificate option "permit-pty" corrupt (extra data)`.
			// Validate must catch this at config load.
			name: "flag extension with non-empty value",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "1h",
							AllowedPrincipals: PlainPrincipals("admin"),
							Permissions: map[string]string{
								"permit-pty": "yes",
							},
						},
					},
				},
			},
			expectError: true,
		},
		{
			name: "flag extension under critical_options with non-empty value",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "1h",
							AllowedPrincipals: PlainPrincipals("admin"),
							CriticalOptions: map[string]string{
								"verify-required": "true",
							},
						},
					},
				},
			},
			expectError: true,
		},
		{
			// All flag extensions empty plus a non-flag critical option with
			// a payload (force-command) is the correct shape and must pass.
			name: "all flag extensions empty + force-command with payload",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin@example.com"},
						CertificateRules: CertificateRules{
							Validity:          "1h",
							AllowedPrincipals: PlainPrincipals("admin"),
							Permissions: map[string]string{
								"permit-X11-forwarding":   "",
								"permit-agent-forwarding": "",
								"permit-port-forwarding":  "",
								"permit-pty":              "",
								"permit-user-rc":          "",
							},
							CriticalOptions: map[string]string{
								"force-command":  "/usr/bin/restricted-shell",
								"source-address": "10.0.0.0/8",
							},
						},
					},
				},
			},
			expectError: false,
		},
		{
			name: "valid strip_realms",
			config: Config{
				KeytabPath:  "/etc/keytab/test.keytab",
				StripRealms: []string{"EXAMPLE.COM", "OTHER.COM"},
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin"},
						CertificateRules: CertificateRules{
							Validity:          "24h",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: false,
		},
		{
			name: "strip_realms with empty entry",
			config: Config{
				KeytabPath:  "/etc/keytab/test.keytab",
				StripRealms: []string{"EXAMPLE.COM", ""},
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin"},
						CertificateRules: CertificateRules{
							Validity:          "24h",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "strip_realms",
		},
		{
			name: "strip_realms with whitespace entry",
			config: Config{
				KeytabPath:  "/etc/keytab/test.keytab",
				StripRealms: []string{"   "},
				Groups: map[string]Group{
					"admin": {
						Members: []string{"admin"},
						CertificateRules: CertificateRules{
							Validity:          "24h",
							AllowedPrincipals: PlainPrincipals("admin"),
						},
					},
				},
			},
			expectError: true,
			errSubstr:   "strip_realms",
		},
		{
			name: "valid self_principal",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				SelfPrincipal: SelfPrincipalConfig{
					Enabled:          true,
					Realms:           []string{"FOO.COM"},
					Deny:             []string{"deploy"},
					CertificateRules: CertificateRules{Validity: "8h"},
				},
				Groups: map[string]Group{
					"admin": {Members: []string{"admin@FOO.COM"}, CertificateRules: CertificateRules{Validity: "24h", AllowedPrincipals: PlainPrincipals("admin")}},
				},
			},
			expectError: false,
		},
		{
			name: "self_principal enabled without realms",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				SelfPrincipal: SelfPrincipalConfig{
					Enabled:          true,
					CertificateRules: CertificateRules{Validity: "8h"},
				},
				Groups: map[string]Group{
					"admin": {Members: []string{"admin@FOO.COM"}, CertificateRules: CertificateRules{Validity: "24h", AllowedPrincipals: PlainPrincipals("admin")}},
				},
			},
			expectError: true,
			errSubstr:   "self_principal",
		},
		{
			name: "self_principal enabled without validity",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				SelfPrincipal: SelfPrincipalConfig{
					Enabled: true,
					Realms:  []string{"FOO.COM"},
				},
				Groups: map[string]Group{
					"admin": {Members: []string{"admin@FOO.COM"}, CertificateRules: CertificateRules{Validity: "24h", AllowedPrincipals: PlainPrincipals("admin")}},
				},
			},
			expectError: true,
			errSubstr:   "self_principal",
		},
		{
			name: "self_principal disabled is not validated",
			config: Config{
				KeytabPath: "/etc/keytab/test.keytab",
				// Enabled=false with an otherwise-incomplete block must not fail.
				SelfPrincipal: SelfPrincipalConfig{Enabled: false},
				Groups: map[string]Group{
					"admin": {Members: []string{"admin@FOO.COM"}, CertificateRules: CertificateRules{Validity: "24h", AllowedPrincipals: PlainPrincipals("admin")}},
				},
			},
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.config.Validate()
			if tt.expectError && err == nil {
				t.Error("expected error but got none")
			}
			if !tt.expectError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if tt.expectError && err != nil && tt.errSubstr != "" && !strings.Contains(err.Error(), tt.errSubstr) {
				t.Errorf("expected error containing %q, got: %v", tt.errSubstr, err)
			}
		})
	}
}

func TestValidate_ValidityDurationParsing(t *testing.T) {
	t.Parallel()
	validDurations := []string{
		"1h",
		"24h",
		"1h30m",
		"30m",
		"3600s",
		"1h0m0s",
	}

	for _, duration := range validDurations {
		t.Run(duration, func(t *testing.T) {
			t.Parallel()
			config := Config{
				KeytabPath: "/etc/keytab/test.keytab",
				Groups: map[string]Group{
					"test": {
						Members: []string{"test@example.com"},
						CertificateRules: CertificateRules{
							Validity:          duration,
							AllowedPrincipals: PlainPrincipals("test"),
						},
					},
				},
			}

			err := config.Validate()
			if err != nil {
				t.Errorf("expected valid duration %s to pass validation, got error: %v", duration, err)
			}

			// Also test that the duration can actually be parsed
			_, parseErr := time.ParseDuration(duration)
			if parseErr != nil {
				t.Errorf("duration %s should be parseable: %v", duration, parseErr)
			}
		})
	}
}

func TestConfigStructure(t *testing.T) {
	t.Parallel()
	// Test that the config structure matches expected YAML structure
	config := Config{
		KeytabPath: "/etc/keytab/test.keytab",
		Groups: map[string]Group{
			"admin": {
				Members: []string{"admin@example.com", "root@example.com"},
				CertificateRules: CertificateRules{
					Validity:          "24h",
					AllowedPrincipals: PlainPrincipals("admin", "root"),
					Permissions: map[string]string{
						"permit-pty":     "",
						"permit-user-rc": "",
					},
					StaticAttributes: map[string]string{
						"environment": "production",
						"purpose":     "administrative",
					},
				},
			},
			"users": {
				Members: []string{"user1@example.com", "user2@example.com"},
				CertificateRules: CertificateRules{
					Validity:          "1h",
					AllowedPrincipals: PlainPrincipals("user1", "user2"),
					Permissions: map[string]string{
						"permit-pty": "",
					},
					StaticAttributes: map[string]string{
						"environment": "production",
					},
				},
			},
		},
	}

	// Validate the structure
	err := config.Validate()
	if err != nil {
		t.Errorf("valid config structure failed validation: %v", err)
	}

	// Test access to nested fields
	adminGroup := config.Groups["admin"]
	if len(adminGroup.Members) != 2 {
		t.Errorf("expected 2 admin members, got %d", len(adminGroup.Members))
	}

	if adminGroup.CertificateRules.Validity != "24h" {
		t.Errorf("expected validity 24h, got %s", adminGroup.CertificateRules.Validity)
	}

	if len(adminGroup.CertificateRules.AllowedPrincipals) != 2 {
		t.Errorf("expected 2 allowed principals, got %d", len(adminGroup.CertificateRules.AllowedPrincipals))
	}

	if adminGroup.CertificateRules.Permissions["permit-pty"] != "" {
		t.Errorf("expected empty permit-pty permission")
	}

	if adminGroup.CertificateRules.StaticAttributes["environment"] != "production" {
		t.Errorf("expected environment production, got %s", adminGroup.CertificateRules.StaticAttributes["environment"])
	}
}

func TestConfigValidation_MultipleGroups(t *testing.T) {
	t.Parallel()
	config := Config{
		KeytabPath: "/etc/keytab/test.keytab",
		Groups: map[string]Group{
			"admin": {
				Members: []string{"admin@example.com"},
				CertificateRules: CertificateRules{
					Validity:          "24h",
					AllowedPrincipals: PlainPrincipals("admin"),
				},
			},
			"users": {
				Members: []string{"user@example.com"},
				CertificateRules: CertificateRules{
					Validity:          "1h",
					AllowedPrincipals: PlainPrincipals("user"),
				},
			},
			"invalid": {
				Members: []string{"test@example.com"},
				CertificateRules: CertificateRules{
					Validity:          "invalid-duration",
					AllowedPrincipals: PlainPrincipals("test"),
				},
			},
		},
	}

	err := config.Validate()
	if err == nil {
		t.Error("expected validation to fail due to invalid group")
	}

	// Error should mention the specific group that failed
	if err.Error() != "invalid validity duration for group 'invalid': time: invalid duration \"invalid-duration\"" {
		t.Errorf("unexpected error message: %s", err.Error())
	}
}

func TestWarnings_StaticAttributesNamespacing(t *testing.T) {
	t.Parallel()
	mkBare := func(group, key string) Warning {
		return Warning{
			Kind:   WarnStaticAttributeNotNamespaced,
			Group:  group,
			Key:    key,
			Detail: "rename to " + key + "@<domain> per PROTOCOL.certkeys §4",
		}
	}
	tests := []struct {
		name string
		cfg  Config
		want []Warning
	}{
		{
			name: "no groups",
			cfg:  Config{},
			want: nil,
		},
		{
			name: "all namespaced",
			cfg: Config{
				Groups: map[string]Group{
					"admin": {
						CertificateRules: CertificateRules{
							StaticAttributes: map[string]string{
								"team@example.com":         "platform",
								"access-level@example.com": "prod",
							},
						},
					},
				},
			},
			want: nil,
		},
		{
			name: "mixed namespaced and bare across multiple groups",
			cfg: Config{
				Groups: map[string]Group{
					"users": {
						CertificateRules: CertificateRules{
							StaticAttributes: map[string]string{
								"tier@example.com": "gold",
								"region":           "us-east-1",
							},
						},
					},
					"admin": {
						CertificateRules: CertificateRules{
							StaticAttributes: map[string]string{
								"team":         "platform",
								"access-level": "prod",
							},
						},
					},
					"clean": {
						CertificateRules: CertificateRules{
							StaticAttributes: map[string]string{
								"env@example.com": "production",
							},
						},
					},
				},
			},
			// Sorted by (kind, backend, group, key); kind and backend are
			// equal here so it reduces to (group, key).
			want: []Warning{
				mkBare("admin", "access-level"),
				mkBare("admin", "team"),
				mkBare("users", "region"),
			},
		},
		{
			name: "no static_attributes field set",
			cfg: Config{
				Groups: map[string]Group{
					"empty": {CertificateRules: CertificateRules{}},
				},
			},
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.cfg.Warnings()
			if !slices.Equal(got, tt.want) {
				t.Errorf("Warnings() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// validLDAPConfig returns a Config that passes Validate with one LDAP backend
// and one LDAP-backed group. Each test mutates a clone before calling Validate.
func validLDAPConfig() Config {
	return Config{
		KeytabPath: "/etc/keytab",
		LDAP: []LDAPBackend{{
			Name:       "corp",
			Realms:     []string{"REALM.EXAMPLE.COM"},
			URL:        "ldaps://ad.corp.example:636",
			UserBaseDN: "DC=corp,DC=example",
			UserFilter: "(sAMAccountName=%s)",
			Bind: LDAPBind{
				Method:       LDAPBindSimple,
				DN:           "CN=svc,DC=corp,DC=example",
				PasswordFile: "/etc/cerberus/ldap.pw",
			},
		}},
		Groups: map[string]Group{
			"ssh-admins": {
				LDAPGroups: []string{"CN=ssh-admins,DC=corp,DC=example"},
				CertificateRules: CertificateRules{
					Validity:          "8h",
					AllowedPrincipals: PlainPrincipals("root"),
				},
			},
		},
	}
}

func TestValidate_LDAP(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{
			name:    "baseline valid",
			mutate:  func(c *Config) {},
			wantErr: "",
		},
		{
			name: "missing backend name",
			mutate: func(c *Config) {
				c.LDAP[0].Name = ""
			},
			wantErr: "name is required",
		},
		{
			name: "duplicate backend names",
			mutate: func(c *Config) {
				dup := c.LDAP[0]
				dup.Realms = []string{"OTHER.EXAMPLE.COM"}
				c.LDAP = append(c.LDAP, dup)
			},
			wantErr: "duplicate backend name",
		},
		{
			name: "empty realms",
			mutate: func(c *Config) {
				c.LDAP[0].Realms = nil
			},
			wantErr: "realms must be non-empty",
		},
		{
			name: "overlapping realms across backends",
			mutate: func(c *Config) {
				dup := c.LDAP[0]
				dup.Name = "second"
				c.LDAP = append(c.LDAP, dup)
			},
			wantErr: "is claimed by both backends",
		},
		{
			name: "missing url",
			mutate: func(c *Config) {
				c.LDAP[0].URL = ""
			},
			wantErr: "one of url or srv is required",
		},
		{
			name: "missing user_base_dn",
			mutate: func(c *Config) {
				c.LDAP[0].UserBaseDN = ""
			},
			wantErr: "user_base_dn is required",
		},
		{
			name: "user_filter missing %s",
			mutate: func(c *Config) {
				c.LDAP[0].UserFilter = "(uid=fixed)"
			},
			wantErr: "user_filter must contain exactly one",
		},
		{
			name: "user_filter has two %s",
			mutate: func(c *Config) {
				c.LDAP[0].UserFilter = "(|(uid=%s)(sAMAccountName=%s))"
			},
			wantErr: "user_filter must contain exactly one",
		},
		{
			// "%%s" passes a naive strings.Count("%s")==1 check but fmt reads
			// "%%" as a literal percent, dropping the substitution entirely.
			name: "user_filter escaped %%s is rejected",
			mutate: func(c *Config) {
				c.LDAP[0].UserFilter = "(uid=%%s)"
			},
			wantErr: "user_filter must contain exactly one",
		},
		{
			name: "realms with whitespace-only entry",
			mutate: func(c *Config) {
				c.LDAP[0].Realms = []string{"  "}
			},
			wantErr: "must not contain empty or whitespace entries",
		},
		{
			name: "simple bind missing dn",
			mutate: func(c *Config) {
				c.LDAP[0].Bind.DN = ""
			},
			wantErr: "simple bind requires dn",
		},
		{
			name: "simple bind missing password_file",
			mutate: func(c *Config) {
				c.LDAP[0].Bind.PasswordFile = ""
			},
			wantErr: "simple bind requires password_file",
		},
		{
			name: "gssapi bind missing client_principal",
			mutate: func(c *Config) {
				c.LDAP[0].Bind = LDAPBind{Method: LDAPBindGSSAPI}
			},
			wantErr: "gssapi bind requires client_principal",
		},
		{
			name: "gssapi client_principal not user@REALM",
			mutate: func(c *Config) {
				c.LDAP[0].Bind = LDAPBind{
					Method:          LDAPBindGSSAPI,
					ClientPrincipal: "svc-account",
				}
			},
			wantErr: "must be in user@REALM form",
		},
		{
			name: "anonymous bind ok",
			mutate: func(c *Config) {
				c.LDAP[0].Bind = LDAPBind{Method: LDAPBindAnonymous}
			},
			wantErr: "",
		},
		{
			name: "unknown bind method",
			mutate: func(c *Config) {
				c.LDAP[0].Bind.Method = "kerberos5"
			},
			wantErr: "unknown bind method",
		},
		{
			name: "cache_ttl too long",
			mutate: func(c *Config) {
				c.LDAP[0].CacheTTL = 20 * time.Minute
			},
			wantErr: "cache_ttl",
		},
		{
			name: "negative cache_ttl",
			mutate: func(c *Config) {
				c.LDAP[0].CacheTTL = -1 * time.Second
			},
			wantErr: "cache_ttl must not be negative",
		},
		{
			name: "timeout too long",
			mutate: func(c *Config) {
				c.LDAP[0].Timeout = 60 * time.Second
			},
			wantErr: "timeout",
		},
		{
			name: "group has both members and ldap_groups",
			mutate: func(c *Config) {
				g := c.Groups["ssh-admins"]
				g.Members = []string{"bob@REALM.EXAMPLE.COM"}
				c.Groups["ssh-admins"] = g
			},
			wantErr: "mutually exclusive",
		},
		{
			name: "group references ldap_groups but no backends",
			mutate: func(c *Config) {
				c.LDAP = nil
			},
			wantErr: "no ldap: backends are configured",
		},
		{
			name: "group has neither members nor ldap_groups",
			mutate: func(c *Config) {
				g := c.Groups["ssh-admins"]
				g.LDAPGroups = nil
				c.Groups["ssh-admins"] = g
			},
			wantErr: "no members, ldap_groups, or oidc_groups",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validLDAPConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("expected no error, got: %v", err)
			case tt.wantErr != "" && err == nil:
				t.Errorf("expected error containing %q, got nil", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Errorf("expected error containing %q, got: %v", tt.wantErr, err)
			}
		})
	}
}

func validSRVBackendForTest() LDAPBackend {
	return LDAPBackend{
		Name:       "corp",
		Realms:     []string{"CORP.EXAMPLE.COM"},
		SRV:        &LDAPSRV{Domain: "corp.example.com"},
		TLSMode:    LDAPTLSModeStartTLS,
		UserBaseDN: "DC=corp,DC=example",
		UserFilter: "(sAMAccountName=%s)",
		Bind:       LDAPBind{Method: LDAPBindAnonymous},
	}
}

func TestValidate_LDAPSRV(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(b *LDAPBackend)
		wantErr string // substring; "" means valid
	}{
		{"valid srv", func(b *LDAPBackend) {}, ""},
		{"both url and srv", func(b *LDAPBackend) { b.URL = "ldaps://x:636" }, "not both"},
		{"neither url nor srv", func(b *LDAPBackend) { b.SRV = nil; b.TLSMode = "" }, "one of url or srv"},
		{"tls_mode with url", func(b *LDAPBackend) { b.SRV = nil; b.URL = "ldaps://x:636" }, "tls_mode is only valid with srv"},
		{"srv missing domain", func(b *LDAPBackend) { b.SRV.Domain = "" }, "srv.domain is required"},
		{"srv domain with scheme", func(b *LDAPBackend) { b.SRV.Domain = "ldap://corp.example.com" }, "bare domain"},
		{"srv domain underscore prefix", func(b *LDAPBackend) { b.SRV.Domain = "_ldap._tcp.corp.example.com" }, "must not start with '_'"},
		{"srv domain whitespace", func(b *LDAPBackend) { b.SRV.Domain = "corp .example.com" }, "whitespace"},
		{"tls_mode missing", func(b *LDAPBackend) { b.TLSMode = "" }, "tls_mode is required"},
		{"tls_mode invalid", func(b *LDAPBackend) { b.TLSMode = "tls" }, "invalid tls_mode"},
		{"srv service bad label", func(b *LDAPBackend) { b.SRV.Service = "ld.ap" }, "srv.service"},
		{"srv cache_ttl negative", func(b *LDAPBackend) { b.SRV.CacheTTL = -time.Second }, "must not be negative"},
		{"srv cache_ttl over max", func(b *LDAPBackend) { b.SRV.CacheTTL = 20 * time.Minute }, "exceeds maximum"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := validSRVBackendForTest()
			tt.mutate(&b)
			c := &Config{LDAP: []LDAPBackend{b}}
			err := c.validateLDAP()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected valid, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("want error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

// twoBackendLDAPConfig is validLDAPConfig plus a second backend "dev" for a
// disjoint realm; its single group is bound to the first backend explicitly.
func twoBackendLDAPConfig() Config {
	c := validLDAPConfig()
	dev := c.LDAP[0]
	dev.Name = "dev"
	dev.Realms = []string{"DEV.EXAMPLE.COM"}
	dev.URL = "ldaps://ad.dev.example:636"
	c.LDAP = append(c.LDAP, dev)
	g := c.Groups["ssh-admins"]
	g.LDAPBackend = "corp"
	c.Groups["ssh-admins"] = g
	return c
}

func TestValidate_LDAPBackendBinding(t *testing.T) {
	tests := []struct {
		name    string
		build   func() Config
		wantErr string // "" means valid
	}{
		{"single backend, implied", func() Config { return validLDAPConfig() }, ""},
		{"single backend, explicit", func() Config {
			c := validLDAPConfig()
			g := c.Groups["ssh-admins"]
			g.LDAPBackend = "corp"
			c.Groups["ssh-admins"] = g
			return c
		}, ""},
		{"two backends, explicit", func() Config { return twoBackendLDAPConfig() }, ""},
		{"two backends, group bound to the other one", func() Config {
			c := twoBackendLDAPConfig()
			g := c.Groups["ssh-admins"]
			g.LDAPBackend = "dev"
			c.Groups["ssh-admins"] = g
			return c
		}, ""},
		{"two backends, ldap_backend omitted", func() Config {
			c := twoBackendLDAPConfig()
			g := c.Groups["ssh-admins"]
			g.LDAPBackend = ""
			c.Groups["ssh-admins"] = g
			return c
		}, `group 'ssh-admins' uses ldap_groups with 2 ldap backends configured (corp, dev); set ldap_backend`},
		{"unknown backend", func() Config {
			c := twoBackendLDAPConfig()
			g := c.Groups["ssh-admins"]
			g.LDAPBackend = "prod"
			c.Groups["ssh-admins"] = g
			return c
		}, `unknown ldap_backend "prod"`},
		{"unknown backend, single-backend deployment", func() Config {
			c := validLDAPConfig()
			g := c.Groups["ssh-admins"]
			g.LDAPBackend = "prod"
			c.Groups["ssh-admins"] = g
			return c
		}, `unknown ldap_backend "prod"`},
		{"ldap_backend without ldap_groups", func() Config {
			c := validLDAPConfig()
			c.Groups["static"] = Group{
				Members:          []string{"alice@REALM.EXAMPLE.COM"},
				LDAPBackend:      "corp",
				CertificateRules: CertificateRules{Validity: "1h", AllowedPrincipals: PlainPrincipals("alice")},
			}
			return c
		}, "ldap_backend is set but the group has no ldap_groups"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := tt.build()
			c.applyDefaults()
			err := c.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected valid, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("want error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestEffectiveLDAPBackend(t *testing.T) {
	t.Parallel()
	one := validLDAPConfig()
	if got, err := one.EffectiveLDAPBackend("ssh-admins"); err != nil || got != "corp" {
		t.Fatalf("single backend implied: got %q, %v", got, err)
	}
	two := twoBackendLDAPConfig()
	if got, err := two.EffectiveLDAPBackend("ssh-admins"); err != nil || got != "corp" {
		t.Fatalf("explicit binding: got %q, %v", got, err)
	}
	// Validate must stay read-only: resolving the implied backend never writes
	// it back into the group.
	if one.Groups["ssh-admins"].LDAPBackend != "" {
		t.Fatalf("EffectiveLDAPBackend mutated the config: %+v", one.Groups["ssh-admins"])
	}
	// A group with no ldap_groups has no LDAP backend.
	static := validLDAPConfig()
	static.Groups["static"] = Group{Members: []string{"a@R"}}
	if got, err := static.EffectiveLDAPBackend("static"); err != nil || got != "" {
		t.Fatalf("static group: got %q, %v", got, err)
	}
}

func TestLoadConfig_LDAPBackendBinding(t *testing.T) {
	const ldapBlocks = `ldap:
  - name: corp
    realms: [CORP.EXAMPLE.COM]
    url: ldaps://ad.corp.example:636
    user_base_dn: "DC=corp,DC=example"
    user_filter: "(uid=%s)"
    bind: {method: anonymous}
  - name: dev
    realms: [DEV.EXAMPLE.COM]
    url: ldaps://ad.dev.example:636
    user_base_dn: "DC=dev,DC=example"
    user_filter: "(uid=%s)"
    bind: {method: anonymous}
`
	groupYAML := func(extra string) string {
		return ldapBlocks + `keytab_path: "/etc/keytab/test.keytab"
groups:
  root-users:
    ldap_groups: ["CN=root,DC=example"]
` + extra + `    certificate_rules:
      validity: "1h"
      allowed_principals: [root]
`
	}
	cfg, err := LoadConfig(writeConfigFile(t, groupYAML("    ldap_backend: dev\n")))
	if err != nil {
		t.Fatalf("explicit binding must load: %v", err)
	}
	if got := cfg.Groups["root-users"].LDAPBackend; got != "dev" {
		t.Fatalf("ldap_backend = %q, want dev", got)
	}
	_, err = LoadConfig(writeConfigFile(t, groupYAML("")))
	if err == nil || !strings.Contains(err.Error(), "root-users") || !strings.Contains(err.Error(), "corp, dev") {
		t.Fatalf("want an error naming the group and listing both backends, got %v", err)
	}
}

func TestValidate_LDAPURLScheme(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr string // "" means valid
	}{
		{"ldaps", "ldaps://ad.corp.example:636", ""},
		{"ldap", "ldap://ad.corp.example:389", ""},
		// url.Parse lowercases the scheme, so an uppercase scheme parses
		// cleanly; it must be refused so no layer can disagree about TLS.
		{"uppercase LDAPS", "LDAPS://ad.corp.example:636", "scheme"},
		{"mixed case Ldaps", "Ldaps://ad.corp.example:636", "scheme"},
		{"uppercase LDAP", "LDAP://ad.corp.example:389", "scheme"},
		{"http", "http://ad.corp.example", "scheme"},
		{"ldapi", "ldapi:///var/run/ldapi", "scheme"},
		{"no scheme", "ad.corp.example:636", "scheme"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := validLDAPConfig()
			c.LDAP[0].URL = tt.url
			err := c.validateLDAP()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected valid, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("want error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestLoadConfig_RejectsUppercaseLDAPScheme(t *testing.T) {
	const ldapBlock = `ldap:
  - name: corp
    realms: [CORP.EXAMPLE.COM]
    url: %s
    user_base_dn: "DC=corp,DC=example"
    user_filter: "(uid=%%s)"
    bind:
      method: anonymous
`
	good := strictBase + fmt.Sprintf(ldapBlock, "ldaps://ad.corp.example:636")
	if _, err := LoadConfig(writeConfigFile(t, good)); err != nil {
		t.Fatalf("baseline must load: %v", err)
	}
	bad := strictBase + fmt.Sprintf(ldapBlock, "LDAPS://ad.corp.example:636")
	_, err := LoadConfig(writeConfigFile(t, bad))
	if err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("want a scheme error for LDAPS://, got %v", err)
	}
}

func TestValidate_LDAPSRVAllowedTargetDomains(t *testing.T) {
	tests := []struct {
		name    string
		domains []string
		wantErr string // "" means valid
	}{
		{"unset", nil, ""},
		{"one domain", []string{"dirs.example.net"}, ""},
		{"several, trailing dot", []string{"dirs.example.net", "corp.example.com."}, ""},
		{"empty entry", []string{""}, "allowed_target_domains"},
		{"whitespace", []string{"dirs .example.net"}, "whitespace"},
		{"leading space", []string{" dirs.example.net"}, "whitespace"},
		{"url", []string{"ldap://dirs.example.net"}, "bare domain"},
		{"underscore", []string{"_msdcs.example.net"}, "must not start with '_'"},
		{"wildcard", []string{"*.example.net"}, "wildcard"},
		{"leading dot", []string{".example.net"}, "allowed_target_domains"},
		// A bare TLD or single-label name would trust every host under it and
		// defeat the pin.
		{"tld", []string{"com"}, "at least two labels"},
		{"single label", []string{"corp"}, "at least two labels"},
		{"single label with trailing dot", []string{"local."}, "at least two labels"},
		{"one bad entry among good ones", []string{"dirs.example.net", "net"}, "at least two labels"},
		{"empty label", []string{"dirs..example.net"}, "at least two labels"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := validSRVBackendForTest()
			b.SRV.AllowedTargetDomains = tt.domains
			c := &Config{LDAP: []LDAPBackend{b}}
			err := c.validateLDAP()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected valid, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("want error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

// TestValidate_LDAPSRVImpliedAllowedDomain pins the same breadth rule for the
// default bound: srv.domain becomes the allowed target domain when
// allowed_target_domains is empty, so a single-label domain would trust every
// host under it. When the list is set, srv.domain is only the query name.
func TestValidate_LDAPSRVImpliedAllowedDomain(t *testing.T) {
	tests := []struct {
		name    string
		domain  string
		allowed []string
		wantErr string // "" means valid
	}{
		{"two labels", "corp.example", nil, ""},
		{"two labels with trailing dot", "corp.example.", nil, ""},
		{"single label, implied", "corp", nil, "at least two labels"},
		{"single label with trailing dot, implied", "corp.", nil, "at least two labels"},
		{"upper-case TLD, implied", "COM", nil, "at least two labels"},
		{"single label, list set", "corp", []string{"dirs.example.net"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := validSRVBackendForTest()
			b.SRV.Domain = tt.domain
			b.SRV.AllowedTargetDomains = tt.allowed
			c := &Config{LDAP: []LDAPBackend{b}}
			err := c.validateLDAP()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected valid, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), "srv.domain") {
				t.Fatalf("want an srv.domain error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestWarnings_LDAPSRVSystemRoots(t *testing.T) {
	warnFor := func(mode, caFile string) []Warning {
		b := validSRVBackendForTest()
		b.TLSMode = mode
		b.TLS.CAFile = caFile
		c := &Config{LDAP: []LDAPBackend{b}}
		var out []Warning
		for _, w := range c.Warnings() {
			if w.Kind == WarnLDAPSRVSystemRoots {
				out = append(out, w)
			}
		}
		return out
	}
	for _, mode := range []string{LDAPTLSModeLDAPS, LDAPTLSModeStartTLS} {
		got := warnFor(mode, "")
		if len(got) != 1 || got[0].Backend != "corp" || !strings.Contains(got[0].Detail, "ca_file") {
			t.Errorf("tls_mode %s without ca_file: want one warning naming ca_file, got %+v", mode, got)
		}
		if got := warnFor(mode, "/etc/cerberus/ldap-ca.pem"); len(got) != 0 {
			t.Errorf("tls_mode %s with ca_file: want no warning, got %+v", mode, got)
		}
	}
	// No TLS at all: the plaintext warning already covers it.
	if got := warnFor(LDAPTLSModeNone, ""); len(got) != 0 {
		t.Errorf("tls_mode none: want no system-roots warning, got %+v", got)
	}
	// A url backend names its host explicitly; DNS does not pick it.
	c := validLDAPConfig()
	for _, w := range c.Warnings() {
		if w.Kind == WarnLDAPSRVSystemRoots {
			t.Errorf("url backend must not raise the srv warning: %+v", w)
		}
	}
}

func TestWarnings_LDAP(t *testing.T) {
	t.Parallel()
	mkWarn := func(kind, backend, key, detail string) Warning {
		return Warning{Kind: kind, Backend: backend, Key: key, Detail: detail}
	}
	tests := []struct {
		name   string
		mutate func(c *Config)
		want   []Warning
	}{
		{
			name:   "no warnings on baseline",
			mutate: func(c *Config) {},
			want:   nil,
		},
		{
			name: "insecure_skip_verify true",
			mutate: func(c *Config) {
				c.LDAP[0].TLS.InsecureSkipVerify = true
			},
			want: []Warning{
				mkWarn(WarnLDAPInsecureSkipVerify, "corp", "",
					"tls.insecure_skip_verify=true disables server certificate validation"),
			},
		},
		{
			name: "plaintext ldap on non-loopback",
			mutate: func(c *Config) {
				c.LDAP[0].URL = "ldap://ad.corp.example:389"
			},
			want: []Warning{
				mkWarn(WarnLDAPPlaintextURL, "corp", "",
					"url uses plaintext ldap:// against a non-loopback host; prefer ldaps://"),
			},
		},
		{
			name: "plaintext ldap on loopback is silent",
			mutate: func(c *Config) {
				c.LDAP[0].URL = "ldap://127.0.0.1:3893"
			},
			want: nil,
		},
		{
			name: "anonymous bind non-loopback",
			mutate: func(c *Config) {
				c.LDAP[0].Bind = LDAPBind{Method: LDAPBindAnonymous}
			},
			want: []Warning{
				mkWarn(WarnLDAPAnonymousNonLoopback, "corp", "",
					"anonymous bind is used against a non-loopback host; consider simple or gssapi bind"),
			},
		},
		{
			name: "anonymous bind on loopback is silent",
			mutate: func(c *Config) {
				c.LDAP[0].URL = "ldap://localhost:3893"
				c.LDAP[0].Bind = LDAPBind{Method: LDAPBindAnonymous}
			},
			want: nil,
		},
		{
			name: "long cache_ttl",
			mutate: func(c *Config) {
				c.LDAP[0].CacheTTL = 8 * time.Minute
			},
			want: []Warning{
				mkWarn(WarnLDAPCacheTTLLong, "corp", "",
					"cache_ttl=8m0s exceeds 5m; LDAP-removed users remain authorized until expiry"),
			},
		},
		{
			name: "lowercase realm",
			mutate: func(c *Config) {
				c.LDAP[0].Realms = []string{"realm.example.com"}
			},
			want: []Warning{
				mkWarn(WarnLDAPRealmLowercase, "corp", "realm.example.com",
					"Kerberos realms are conventionally uppercase; matching is case-sensitive"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validLDAPConfig()
			tt.mutate(&cfg)
			cfg.applyDefaults()
			got := cfg.Warnings()
			if !slices.Equal(got, tt.want) {
				t.Errorf("Warnings() =\n  %+v\nwant:\n  %+v", got, tt.want)
			}
		})
	}
}

func TestWarnings_StripRealm(t *testing.T) {
	t.Parallel()
	// An uppercase realm is silent; a lowercase one warns (it would strip
	// nothing, since KDC realms are conventionally uppercase and matching is
	// case-sensitive).
	cfg := Config{
		KeytabPath:  "/etc/keytab/test.keytab",
		StripRealms: []string{"EXAMPLE.COM", "lower.example.com"},
		Groups: map[string]Group{
			"admin": {
				Members: []string{"admin"},
				CertificateRules: CertificateRules{
					Validity:          "24h",
					AllowedPrincipals: PlainPrincipals("admin"),
				},
			},
		},
	}
	want := []Warning{
		{
			Kind:   WarnStripRealmLowercase,
			Key:    "lower.example.com",
			Detail: "Kerberos realms are conventionally uppercase; strip_realms matching is case-sensitive",
		},
	}
	got := cfg.Warnings()
	if !slices.Equal(got, want) {
		t.Errorf("Warnings() =\n  %+v\nwant:\n  %+v", got, want)
	}
}

func TestWarnings_SelfPrincipalRealm(t *testing.T) {
	t.Parallel()
	cfg := Config{
		KeytabPath: "/etc/keytab/test.keytab",
		SelfPrincipal: SelfPrincipalConfig{
			Enabled:          true,
			Realms:           []string{"FOO.COM", "lower.foo.com"},
			CertificateRules: CertificateRules{Validity: "8h"},
		},
		Groups: map[string]Group{
			"admin": {Members: []string{"admin"}, CertificateRules: CertificateRules{Validity: "24h", AllowedPrincipals: PlainPrincipals("admin")}},
		},
	}
	want := []Warning{
		{
			Kind:   WarnSelfPrincipalRealmLowercase,
			Key:    "lower.foo.com",
			Detail: "Kerberos realms are conventionally uppercase; self_principal.realms matching is case-sensitive",
		},
	}
	got := cfg.Warnings()
	if !slices.Equal(got, want) {
		t.Errorf("Warnings() =\n  %+v\nwant:\n  %+v", got, want)
	}
}

func TestApplyDefaults_LDAP(t *testing.T) {
	t.Parallel()
	cfg := validLDAPConfig()
	cfg.applyDefaults()
	if cfg.LDAP[0].Timeout != 5*time.Second {
		t.Errorf("timeout default = %v, want 5s", cfg.LDAP[0].Timeout)
	}
	if cfg.LDAP[0].CacheTTL != 60*time.Second {
		t.Errorf("cache_ttl default = %v, want 60s", cfg.LDAP[0].CacheTTL)
	}
	if cfg.LDAP[0].GroupMembershipAttr != "memberOf" {
		t.Errorf("group_membership_attr default = %q, want memberOf", cfg.LDAP[0].GroupMembershipAttr)
	}
}

func TestApplyDefaults_LDAPKrb5ConfOnlyForGSSAPI(t *testing.T) {
	t.Parallel()
	cfg := validLDAPConfig()
	cfg.applyDefaults()
	if cfg.LDAP[0].Bind.Krb5ConfPath != "" {
		t.Errorf("krb5_conf_path should stay empty for simple bind, got %q", cfg.LDAP[0].Bind.Krb5ConfPath)
	}
	cfg.LDAP[0].Bind = LDAPBind{Method: LDAPBindGSSAPI, ClientPrincipal: "svc@REALM"}
	cfg.applyDefaults()
	if cfg.LDAP[0].Bind.Krb5ConfPath != "/etc/krb5.conf" {
		t.Errorf("krb5_conf_path default for gssapi = %q, want /etc/krb5.conf", cfg.LDAP[0].Bind.Krb5ConfPath)
	}
}

func TestApplyDefaults_LDAPSRV(t *testing.T) {
	c := &Config{LDAP: []LDAPBackend{{
		Name: "corp", Realms: []string{"CORP.EXAMPLE.COM"},
		SRV: &LDAPSRV{Domain: "corp.example.com"}, TLSMode: LDAPTLSModeStartTLS,
	}}}
	c.applyDefaults()
	s := c.LDAP[0].SRV
	if s.Service != "ldap" || s.Proto != "tcp" || s.CacheTTL != 30*time.Second {
		t.Fatalf("srv defaults not applied: %+v", s)
	}
}

func TestWarnings_LDAPTLSModeNone(t *testing.T) {
	// Non-loopback domain + tls_mode:none -> warned.
	c := &Config{LDAP: []LDAPBackend{{
		Name: "corp", Realms: []string{"CORP.EXAMPLE.COM"},
		SRV: &LDAPSRV{Domain: "corp.example.com"}, TLSMode: LDAPTLSModeNone,
		UserBaseDN: "DC=corp,DC=example", UserFilter: "(uid=%s)",
		Bind: LDAPBind{Method: LDAPBindAnonymous},
	}}}
	found := false
	for _, w := range c.Warnings() {
		if w.Kind == WarnLDAPTLSModeNone {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected WarnLDAPTLSModeNone for non-loopback tls_mode:none")
	}

	// Loopback domain -> not warned.
	c.LDAP[0].SRV.Domain = "localhost"
	for _, w := range c.Warnings() {
		if w.Kind == WarnLDAPTLSModeNone {
			t.Fatalf("did not expect WarnLDAPTLSModeNone for loopback domain")
		}
	}
}

func TestEnclaveMetricsInterval_Defaults(t *testing.T) {
	// Cannot t.Parallel here: we mutate a process-global env var.
	t.Setenv("ENCLAVE_METRICS_INTERVAL", "")

	c := &Config{}
	c.applyDefaults()
	if c.EnclaveMetricsInterval != 15*time.Second {
		t.Errorf("default = %v, want 15s", c.EnclaveMetricsInterval)
	}
}

func TestEnclaveMetricsInterval_EnvOverride(t *testing.T) {
	tests := []struct {
		name     string
		envValue string
		yaml     time.Duration
		want     time.Duration
	}{
		{name: "env wins over yaml", envValue: "30s", yaml: 10 * time.Second, want: 30 * time.Second},
		{name: "yaml used when env empty", envValue: "", yaml: 10 * time.Second, want: 10 * time.Second},
		{name: "default when both empty", envValue: "", yaml: 0, want: 15 * time.Second},
		{name: "invalid env falls back to yaml", envValue: "not-a-duration", yaml: 10 * time.Second, want: 10 * time.Second},
		{name: "negative env falls back to default", envValue: "-5s", yaml: 0, want: 15 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ENCLAVE_METRICS_INTERVAL", tt.envValue)
			c := &Config{EnclaveMetricsInterval: tt.yaml}
			c.applyDefaults()
			if c.EnclaveMetricsInterval != tt.want {
				t.Errorf("got %v, want %v", c.EnclaveMetricsInterval, tt.want)
			}
		})
	}
}

func TestEnclaveMetricsInterval_Validate(t *testing.T) {
	t.Parallel()
	base := func(d time.Duration) Config {
		return Config{
			KeytabPath:             "/tmp/k",
			EnclaveMetricsInterval: d,
			Groups: map[string]Group{
				"g": {
					Members: []string{"u@example.com"},
					CertificateRules: CertificateRules{
						Validity:          "1h",
						AllowedPrincipals: PlainPrincipals("u"),
					},
				},
			},
		}
	}
	tests := []struct {
		name      string
		interval  time.Duration
		wantError bool
		errSubstr string
	}{
		{name: "zero is OK (defaults will fill)", interval: 0, wantError: false},
		{name: "5 seconds is OK", interval: 5 * time.Second, wantError: false},
		{name: "1 hour is OK", interval: time.Hour, wantError: false},
		{name: "negative rejected", interval: -1 * time.Second, wantError: true, errSubstr: "must not be negative"},
		{name: "sub-second rejected", interval: 100 * time.Millisecond, wantError: true, errSubstr: "minimum is 1s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := base(tt.interval)
			err := cfg.Validate()
			if tt.wantError && err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.errSubstr)
			}
			if !tt.wantError && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantError && tt.errSubstr != "" && !strings.Contains(err.Error(), tt.errSubstr) {
				t.Errorf("error %v does not contain %q", err, tt.errSubstr)
			}
		})
	}
}

func TestValidateListen(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		addr      string
		wantError bool
		errSubstr string
	}{
		{name: "empty allowed (defaults handle it)", addr: "", wantError: false},
		{name: "all-interfaces shorthand", addr: ":8443", wantError: false},
		{name: "explicit ipv4 host:port", addr: "0.0.0.0:8443", wantError: false},
		{name: "loopback host:port", addr: "127.0.0.1:8443", wantError: false},
		{name: "ipv6 bracketed", addr: "[::1]:8443", wantError: false},
		{name: "host without port", addr: "0.0.0.0", wantError: true, errSubstr: "missing port"},
		{name: "host without port (loopback)", addr: "127.0.0.1", wantError: true, errSubstr: "missing port"},
		{name: "non-numeric port", addr: "0.0.0.0:https", wantError: true, errSubstr: "non-numeric port"},
		{name: "port zero", addr: ":0", wantError: true, errSubstr: "pick a fixed port"},
		{name: "port too high", addr: ":70000", wantError: true, errSubstr: "out of range"},
		{name: "port negative", addr: ":-1", wantError: true, errSubstr: "out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateListen(tt.addr)
			if tt.wantError && err == nil {
				t.Fatalf("expected error for %q, got nil", tt.addr)
			}
			if !tt.wantError && err != nil {
				t.Fatalf("unexpected error for %q: %v", tt.addr, err)
			}
			if tt.wantError && tt.errSubstr != "" && !strings.Contains(err.Error(), tt.errSubstr) {
				t.Errorf("expected error containing %q, got: %v", tt.errSubstr, err)
			}
		})
	}
}

// validOAuthConfig returns a config with OIDC bearer-auth enabled and a single
// oidc_groups-backed group — the analog of validLDAPConfig for the OAuth tests.
func validOAuthConfig() Config {
	return Config{
		KeytabPath: "/etc/keytab",
		OAuth: OAuthConfig{
			Enabled:       true,
			Issuer:        "https://idp.example.com",
			Audiences:     []string{"cerberus"},
			UsernameClaim: "sub",
			GroupsClaim:   "groups",
			Realm:         "OIDC",
			Algorithms:    []string{"RS256"},
		},
		Groups: map[string]Group{
			"ssh-admins": {
				OIDCGroups: []string{"platform-eng"},
				CertificateRules: CertificateRules{
					Validity:          "8h",
					AllowedPrincipals: PlainPrincipals("root"),
				},
			},
		},
	}
}

func TestValidate_OAuth(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{name: "baseline valid", mutate: func(c *Config) {}, wantErr: ""},
		{
			name:    "missing issuer",
			mutate:  func(c *Config) { c.OAuth.Issuer = "" },
			wantErr: "no issuer",
		},
		{
			name:    "relative issuer",
			mutate:  func(c *Config) { c.OAuth.Issuer = "/realms/main" },
			wantErr: "must be an absolute URL",
		},
		{
			name:    "cleartext issuer on a non-loopback host",
			mutate:  func(c *Config) { c.OAuth.Issuer = "http://idp.example.com" },
			wantErr: "oauth.issuer",
		},
		{
			name:    "cleartext issuer on a private address",
			mutate:  func(c *Config) { c.OAuth.Issuer = "http://10.0.0.5:8080" },
			wantErr: "oauth.issuer",
		},
		{
			name:    "cleartext issuer on a host merely starting with localhost",
			mutate:  func(c *Config) { c.OAuth.Issuer = "http://localhost.example.com" },
			wantErr: "oauth.issuer",
		},
		{
			name:    "non-http scheme even on loopback",
			mutate:  func(c *Config) { c.OAuth.Issuer = "ftp://localhost" },
			wantErr: "oauth.issuer",
		},
		{name: "https issuer", mutate: func(c *Config) { c.OAuth.Issuer = "https://idp.example.com/realms/main" }},
		{name: "cleartext issuer on localhost", mutate: func(c *Config) { c.OAuth.Issuer = "http://localhost:8080" }},
		{name: "cleartext issuer on 127.0.0.1", mutate: func(c *Config) { c.OAuth.Issuer = "http://127.0.0.1:8080" }},
		{name: "cleartext issuer on 127.0.0.2", mutate: func(c *Config) { c.OAuth.Issuer = "http://127.0.0.2:8080" }},
		{name: "cleartext issuer on ::1", mutate: func(c *Config) { c.OAuth.Issuer = "http://[::1]:8080" }},
		{
			name:    "no audiences",
			mutate:  func(c *Config) { c.OAuth.Audiences = nil },
			wantErr: "no audiences",
		},
		{
			name:    "empty audience entry",
			mutate:  func(c *Config) { c.OAuth.Audiences = []string{" "} },
			wantErr: "must not be empty",
		},
		{
			name:    "missing realm",
			mutate:  func(c *Config) { c.OAuth.Realm = "" },
			wantErr: "no realm",
		},
		{
			name:    "realm with @",
			mutate:  func(c *Config) { c.OAuth.Realm = "OIDC@x" },
			wantErr: "must not contain '@'",
		},
		{
			name:    "no algorithms",
			mutate:  func(c *Config) { c.OAuth.Algorithms = nil },
			wantErr: "no algorithms",
		},
		{
			name:    "algorithm none rejected",
			mutate:  func(c *Config) { c.OAuth.Algorithms = []string{"none"} },
			wantErr: "algorithm confusion",
		},
		{
			name:    "HMAC algorithm rejected",
			mutate:  func(c *Config) { c.OAuth.Algorithms = []string{"HS256"} },
			wantErr: "algorithm confusion",
		},
		{
			name:    "leeway too long",
			mutate:  func(c *Config) { c.OAuth.Leeway = 10 * time.Minute },
			wantErr: "exceeds maximum",
		},
		{
			name:    "negative leeway",
			mutate:  func(c *Config) { c.OAuth.Leeway = -1 },
			wantErr: "must not be negative",
		},
		{
			name:    "http_timeout too long",
			mutate:  func(c *Config) { c.OAuth.HTTPTimeout = time.Minute },
			wantErr: "exceeds maximum",
		},
		{
			name: "oidc_groups group while oauth disabled",
			mutate: func(c *Config) {
				c.OAuth.Enabled = false
			},
			wantErr: "oauth is not enabled",
		},
		{
			name: "group mixing oidc_groups and members",
			mutate: func(c *Config) {
				g := c.Groups["ssh-admins"]
				g.Members = []string{"alice@EXAMPLE.COM"}
				c.Groups["ssh-admins"] = g
			},
			wantErr: "mutually exclusive",
		},
		{
			name: "disabled oauth skips validation",
			mutate: func(c *Config) {
				// A blank-but-disabled block must not fail startup; drop the
				// oidc group so the only oauth reference is the disabled block.
				c.OAuth = OAuthConfig{Enabled: false, Issuer: ""}
				c.Groups = map[string]Group{
					"admins": {
						Members: []string{"admin@REALM"},
						CertificateRules: CertificateRules{
							Validity:          "8h",
							AllowedPrincipals: PlainPrincipals("root"),
						},
					},
				}
			},
			wantErr: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validOAuthConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("expected no error, got: %v", err)
			case tt.wantErr != "" && err == nil:
				t.Errorf("expected error containing %q, got nil", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Errorf("expected error containing %q, got: %v", tt.wantErr, err)
			}
		})
	}
}

func TestApplyDefaults_OAuth(t *testing.T) {
	t.Parallel()
	cfg := Config{
		KeytabPath: "/etc/keytab",
		OAuth: OAuthConfig{
			Enabled:   true,
			Issuer:    "https://idp.example.com",
			Audiences: []string{"cerberus"},
			Realm:     "OIDC",
		},
		Groups: map[string]Group{
			"admins": {
				OIDCGroups:       []string{"admins"},
				CertificateRules: CertificateRules{Validity: "8h", AllowedPrincipals: PlainPrincipals("root")},
			},
		},
	}
	cfg.applyDefaults()
	if cfg.OAuth.UsernameClaim != "sub" {
		t.Errorf("UsernameClaim default = %q, want sub", cfg.OAuth.UsernameClaim)
	}
	if cfg.OAuth.GroupsClaim != "groups" {
		t.Errorf("GroupsClaim default = %q, want groups", cfg.OAuth.GroupsClaim)
	}
	if !slices.Equal(cfg.OAuth.Algorithms, []string{"RS256"}) {
		t.Errorf("Algorithms default = %v, want [RS256]", cfg.OAuth.Algorithms)
	}
	if cfg.OAuth.Leeway != 60*time.Second {
		t.Errorf("Leeway default = %v, want 60s", cfg.OAuth.Leeway)
	}
	if cfg.OAuth.HTTPTimeout != 5*time.Second {
		t.Errorf("HTTPTimeout default = %v, want 5s", cfg.OAuth.HTTPTimeout)
	}
	// Defaults must not touch a disabled block.
	disabled := Config{OAuth: OAuthConfig{Enabled: false}}
	disabled.applyDefaults()
	if disabled.OAuth.UsernameClaim != "" || disabled.OAuth.Leeway != 0 {
		t.Errorf("applyDefaults mutated a disabled oauth block: %+v", disabled.OAuth)
	}
}

func TestWarnings_OAuth(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(c *Config)
		want   []Warning
	}{
		{name: "no warnings on baseline", mutate: func(c *Config) {}, want: nil},
		{
			name:   "loopback http issuer",
			mutate: func(c *Config) { c.OAuth.Issuer = "http://127.0.0.1:8080" },
			want: []Warning{{
				Kind:   WarnOAuthIssuerNotHTTPS,
				Detail: `oauth.issuer "http://127.0.0.1:8080" is not https://; discovery and JWKS are fetched over an unauthenticated channel`,
			}},
		},
		{
			name:   "long leeway",
			mutate: func(c *Config) { c.OAuth.Leeway = 3 * time.Minute },
			want: []Warning{{
				Kind:   WarnOAuthLeewayLong,
				Detail: "oauth.leeway=3m0s exceeds 2m; widens the window in which expired or not-yet-valid tokens are accepted",
			}},
		},
		{
			name: "disabled oauth is silent",
			mutate: func(c *Config) {
				c.OAuth.Enabled = false
				c.OAuth.Issuer = "http://idp.example.com"
				c.OAuth.Leeway = 9 * time.Minute
				// swap the oidc group for a static one so the disabled config is valid
				c.Groups = map[string]Group{
					"admins": {
						Members:          []string{"admin@REALM"},
						CertificateRules: CertificateRules{Validity: "8h", AllowedPrincipals: PlainPrincipals("root")},
					},
				}
			},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validOAuthConfig()
			tt.mutate(&cfg)
			cfg.applyDefaults()
			got := cfg.Warnings()
			if !slices.Equal(got, tt.want) {
				t.Errorf("Warnings() =\n  %+v\nwant:\n  %+v", got, tt.want)
			}
		})
	}
}

// TestLoadConfig_ShippedExample keeps configs/config-example.yaml honest: it is
// installed verbatim by every packaging and is the operator's copy-paste source,
// so it must load through the real LoadConfig and carry the documented mapping.
func TestLoadConfig_ShippedExample(t *testing.T) {
	cfg, err := LoadConfig("../../configs/config-example.yaml")
	if err != nil {
		t.Fatalf("shipped example must load: %v", err)
	}
	sa := cfg.Groups["sysadmins"].CertificateRules.AllowedPrincipals
	if got, _ := sa.Resolve("root", ""); got != "global-root" {
		t.Fatalf("sysadmins: root resolves to %q, want global-root", got)
	}
	wm := cfg.Groups["webmasters"].CertificateRules.AllowedPrincipals
	if got, _ := wm.Resolve("root", ""); got != "webserver-root" {
		t.Fatalf("webmasters: root resolves to %q, want webserver-root", got)
	}
	if !slices.Equal(sa.Issued(""), []string{"ec2-user", "global-root"}) {
		t.Fatalf("sysadmins issued set = %v", sa.Issued(""))
	}
}

func TestValidate_ServicePrincipalShape(t *testing.T) {
	base := func() *Config {
		return &Config{
			KeytabPath: "/etc/krb5.keytab",
			Groups: map[string]Group{
				"admin": {Members: []string{"admin@EXAMPLE.COM"}, CertificateRules: CertificateRules{Validity: "1h", AllowedPrincipals: PlainPrincipals("root")}},
			},
		}
	}
	cases := []struct {
		sp      string
		wantErr bool
	}{
		{"", false},
		{"HTTP/cerberus.example.com", false},
		{"HTTP/cerberus.example.com@EXAMPLE.COM", false},
		{"host/cerberus.example.com", false},
		{"cerberus.example.com", true},             // bare hostname: matches no HTTP/ keytab entry
		{"cerberus.example.com@EXAMPLE.COM", true}, // bare hostname with realm
		{"/cerberus.example.com", true},
		{"HTTP/", true},
		{"HTTP/cerberus example.com", true},
	}
	for _, tc := range cases {
		t.Run(tc.sp, func(t *testing.T) {
			c := base()
			c.ServicePrincipal = tc.sp
			err := c.Validate()
			if tc.wantErr && (err == nil || !strings.Contains(err.Error(), "must be a full service principal")) {
				t.Fatalf("service_principal %q: expected a shape error, got %v", tc.sp, err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("service_principal %q: unexpected error %v", tc.sp, err)
			}
		})
	}
}

func TestValidate_SelfTargetRequiresSelfPrincipal(t *testing.T) {
	base := func() *Config {
		return &Config{
			KeytabPath: "/etc/krb5.keytab",
			Groups: map[string]Group{
				"humans": {
					Members: []string{"jsmith@EXAMPLE.COM"},
					CertificateRules: CertificateRules{
						Validity:          "8h",
						AllowedPrincipals: PrincipalRules{{Requested: "root", Issued: SelfTarget}},
					},
				},
			},
		}
	}
	err := base().Validate()
	if err == nil || !strings.Contains(err.Error(), "self_principal is not enabled") {
		t.Fatalf("a $self mapping without self_principal must fail config load, got %v", err)
	}
	if !strings.Contains(err.Error(), "humans") || !strings.Contains(err.Error(), "root") {
		t.Fatalf("the error must name the group and the requested principal: %v", err)
	}

	c := base()
	c.SelfPrincipal = SelfPrincipalConfig{
		Enabled:          true,
		Realms:           []string{"EXAMPLE.COM"},
		CertificateRules: CertificateRules{Validity: "1h"},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("an enabled self_principal must accept a $self mapping: %v", err)
	}
}

func TestLoadConfig_LoginAsIssued(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `
keytab_path: "/etc/keytab/test.keytab"
groups:
  roam-users:
    members:
      - jsmith@example.com
    certificate_rules:
      validity: "1h"
      login_as_issued: true
      allowed_principals:
        - root-ro: roam
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Groups["roam-users"].CertificateRules.LoginAsIssued {
		t.Fatal("login_as_issued did not survive the round trip")
	}
	// Absent means false, so existing configs are untouched.
	other := Config{Groups: map[string]Group{"g": {}}}
	if other.Groups["g"].CertificateRules.LoginAsIssued {
		t.Fatal("login_as_issued must default to false")
	}
}

func TestValidate_LoginAsIssuedExtensionIsReserved(t *testing.T) {
	c := &Config{
		KeytabPath: "/etc/krb5.keytab",
		Groups: map[string]Group{
			"roam-users": {
				Members: []string{"jsmith@EXAMPLE.COM"},
				CertificateRules: CertificateRules{
					Validity:          "1h",
					AllowedPrincipals: PrincipalRules{{Requested: "root-ro", Issued: "roam"}},
					StaticAttributes:  map[string]string{LoginAsIssuedExtension: ""},
				},
			},
		},
	}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "reserved extension") {
		t.Fatalf("hand-rolling the reserved extension must be refused, got %v", err)
	}
	if !strings.Contains(err.Error(), "login_as_issued") {
		t.Fatalf("the error must point at the flag that replaces it: %v", err)
	}
}
