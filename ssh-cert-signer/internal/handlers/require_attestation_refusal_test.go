package handlers

import (
	"path/filepath"
	"strings"
	"testing"
)

// A mistyped or blanked REQUIRE_ATTESTATION must stop the load before the key
// file is read, or the key could be decrypted without attestation.
func TestBeginKeyLoad_InvalidRequireAttestationRefuses(t *testing.T) {
	t.Setenv("CA_KEY_FILE_PATH", filepath.Join(t.TempDir(), "missing.enc"))

	// With a valid value the load gets as far as reading the key file.
	t.Setenv("REQUIRE_ATTESTATION", "false")
	if _, err := BeginKeyLoad(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "failed to read encrypted key file") {
		t.Fatalf("want the key-file read error, got %v", err)
	}

	for value, want := range map[string]string{
		"ture": "REQUIRE_ATTESTATION has unrecognized value",
		"":     "REQUIRE_ATTESTATION is set but empty",
		"   ":  "REQUIRE_ATTESTATION is set but empty",
	} {
		t.Setenv("REQUIRE_ATTESTATION", value)
		result, err := BeginKeyLoad(t.Context(), nil)
		if result != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("REQUIRE_ATTESTATION=%q: got result %v, error %v; want %q", value, result, err, want)
		}
	}
}
