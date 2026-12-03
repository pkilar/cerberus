package vsockwatch

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteLSMStatus_ContentAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lsm-status")
	WriteLSMStatus(path, "enforce")

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "enforce\n" {
		t.Fatalf("content = %q, want %q", got, "enforce\n")
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v, want 0644", fi.Mode().Perm())
	}
}

func TestWriteLSMStatus_OverwriteLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lsm-status")
	WriteLSMStatus(path, "monitor")
	WriteLSMStatus(path, "off")

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "off\n" {
		t.Fatalf("content = %q, want %q", got, "off\n")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("dir has %d entries, want only the status file: %v", len(entries), entries)
	}
}

func TestWriteLSMStatus_EmptyPathIsNoOp(t *testing.T) {
	WriteLSMStatus("", "enforce") // must not panic or create anything
}

func TestWriteLSMStatus_UnwritableDirLogsAndReturns(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	WriteLSMStatus(filepath.Join(t.TempDir(), "missing", "lsm-status"), "monitor")

	if !strings.Contains(buf.String(), "vsockwatch.lsm.status_write_failed") {
		t.Fatalf("expected status_write_failed warning, got %q", buf.String())
	}
}
