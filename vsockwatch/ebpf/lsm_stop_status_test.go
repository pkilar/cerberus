package ebpf

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pkilar/cerberus/constants"
	"github.com/pkilar/cerberus/vsockwatch"
)

// cerberus-api warns about an unprotected enclave port only when the status file
// does not say "enforce", so a gate that stops must overwrite it with "off".
// The embedded object is replaced so Run fails at startup with or without privilege.
func TestLSMGuard_Run_StoppedGatePublishesOff(t *testing.T) {
	orig := lsmProgramObject
	lsmProgramObject = []byte("not an ELF object")
	t.Cleanup(func() { lsmProgramObject = orig })

	status := filepath.Join(t.TempDir(), "lsm-status")
	vsockwatch.WriteLSMStatus(status, constants.VsockWatchLSMEnforce)
	requireStatus := func(want string) {
		t.Helper()
		got, err := os.ReadFile(status)
		if err != nil {
			t.Fatalf("reading status file: %v", err)
		}
		if string(got) != want+"\n" {
			t.Fatalf("status file = %q, want %q", got, want+"\n")
		}
	}
	requireStatus(constants.VsockWatchLSMEnforce)

	g := &LSMGuard{
		Enforce:     true,
		PublishMode: func(mode string) { vsockwatch.WriteLSMStatus(status, mode) },
	}
	if err := g.Run(t.Context(), nil); err == nil {
		t.Fatal("Run() = nil, want a startup error")
	}
	requireStatus(constants.VsockWatchLSMOff)
}
