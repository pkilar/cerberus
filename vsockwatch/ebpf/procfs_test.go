package ebpf

import (
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pkilar/cerberus/vsockwatch"
)

// TestResolveExe_ReplacedBinaryClassifiesIndeterminate drives the real
// /proc/<pid>/exe resolver against a process whose binary was unlinked after it
// started -- what rpm/dpkg do to a running ssh-cert-api on upgrade -- and feeds
// the result to Allowlist.Classify. The legitimate API must alert (Indeterminate)
// but never be Blockworthy.
func TestResolveExe_ReplacedBinaryClassifiesIndeterminate(t *testing.T) {
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary available")
	}
	cur, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}

	dst := filepath.Join(t.TempDir(), "ssh-cert-api")
	src, err := os.Open(sleepPath)
	if err != nil {
		t.Fatalf("open %s: %v", sleepPath, err)
	}
	defer src.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o755) //nolint:gosec // test binary must be executable
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, src); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	cmd := exec.CommandContext(t.Context(), dst, "5")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot execute the copied binary here: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if err := os.Remove(dst); err != nil {
		t.Fatalf("remove: %v", err)
	}

	exe, err := defaultResolveExe(uint32(cmd.Process.Pid)) //nolint:gosec // pid fits uint32
	if err != nil {
		t.Fatalf("defaultResolveExe: %v", err)
	}
	if !strings.HasSuffix(exe, " (deleted)") {
		t.Fatalf("resolved exe = %q, want the kernel's \" (deleted)\" suffix", exe)
	}

	a := vsockwatch.NewAllowlist(dst, cur.Username, "cerberus-api.service")
	cls := a.Classify(vsockwatch.Event{
		PID: uint32(cmd.Process.Pid), UID: uint32(os.Getuid()), Exe: exe, //nolint:gosec // pid/uid fit uint32
		Addr: vsockwatch.EnclaveVMAddr(), Source: vsockwatch.SourceEBPF,
	})
	if cls.Verdict != vsockwatch.Indeterminate {
		t.Fatalf("Verdict = %v (%s), want Indeterminate", cls.Verdict, cls.Reason)
	}
	if cls.Verdict.Blockworthy() {
		t.Error("a replaced binary must never be Blockworthy")
	}
}
