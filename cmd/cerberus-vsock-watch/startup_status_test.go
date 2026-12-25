package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/pkilar/cerberus/constants"
)

// With the gate disabled nothing else writes the status file, so startup must
// replace an "enforce" left by a previous run or cerberus-api would trust it.
// The missing audit log makes run() exit by itself once the detector has failed.
func TestRun_GateDisabledReplacesStaleEnforceStatus(t *testing.T) {
	dir := t.TempDir()
	status := filepath.Join(dir, "lsm-status")
	if err := os.WriteFile(status, []byte(constants.VsockWatchLSMEnforce+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NOTIFY_SOCKET", "")

	origArgs, origFlags := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = origArgs, origFlags })
	flag.CommandLine = flag.NewFlagSet("cerberus-vsock-watch", flag.ContinueOnError)
	os.Args = []string{
		"cerberus-vsock-watch",
		"--audit-log=" + filepath.Join(dir, "no-such-audit.log"),
		"--lsm-status-file=" + status,
		"--lsm-monitor=false",
		"--lsm-enforce=false",
		"--disable-ebpf=true",
		"--block=false",
		"--webhook-url=",
		"--heartbeat-url=",
		"--tamper-check-interval=1h",
	}

	if code := run(); code != 1 {
		t.Fatalf("run() = %d, want 1 (the only detector failed)", code)
	}
	got, err := os.ReadFile(status)
	if err != nil {
		t.Fatalf("reading status file: %v", err)
	}
	if want := constants.VsockWatchLSMOff + "\n"; string(got) != want {
		t.Fatalf("status file = %q, want %q", got, want)
	}
}
