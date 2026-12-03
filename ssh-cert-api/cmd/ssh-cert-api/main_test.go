package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testGrace = 2 * time.Second

// httpListener wraps an http.Server serving on ln as a listener.
func httpListener(ln net.Listener) listener {
	srv := &http.Server{Handler: http.NewServeMux(), ReadHeaderTimeout: time.Second}
	return listener{
		serve:    func() error { return srv.Serve(ln) },
		shutdown: srv.Shutdown,
	}
}

func loopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// run starts runServers and fails the test (instead of hanging) if it does
// not return within the timeout.
func run(t *testing.T, ctx context.Context, ls ...listener) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- runServers(ctx, testGrace, ls...) }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("runServers did not return: a surviving listener kept it blocked")
		return nil
	}
}

func TestRunServersOneFailsOtherHealthy(t *testing.T) {
	boom := errors.New("bad cert path")
	failing := listener{
		serve:    func() error { return boom },
		shutdown: func(context.Context) error { return nil },
	}
	err := run(t, t.Context(), failing, httpListener(loopback(t)))
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}
}

func TestRunServersFailingListenerLast(t *testing.T) {
	boom := errors.New("observability bind")
	failing := listener{
		serve:    func() error { return boom },
		shutdown: func(context.Context) error { return nil },
	}
	err := run(t, t.Context(), httpListener(loopback(t)), failing)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}
}

func TestRunServersCancelShutsDownBoth(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	a, b := loopback(t), loopback(t)
	la, lb := httpListener(a), httpListener(b)
	go func() {
		// Let both servers start serving before asking them to stop.
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	if err := run(t, ctx, la, lb); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	for _, ln := range []net.Listener{a, b} {
		if c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
			_ = c.Close()
			t.Errorf("%s still accepting after shutdown", ln.Addr())
		}
	}
}

func TestRunServersObservabilityPortInUse(t *testing.T) {
	taken := loopback(t) // held open, so binding it again fails
	obs := &http.Server{Addr: taken.Addr().String(), ReadHeaderTimeout: time.Second}
	obsListener := listener{serve: obs.ListenAndServe, shutdown: obs.Shutdown}

	err := run(t, t.Context(), httpListener(loopback(t)), obsListener)
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("err = %v, want EADDRINUSE", err)
	}
}

func TestLoadCanary(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	okPath := write("ok.enc", []byte("ciphertext"))
	emptyPath := write("empty.enc", nil)
	maxPath := write("max.enc", bytes.Repeat([]byte{1}, maxCanaryBytes))
	bigPath := write("big.enc", bytes.Repeat([]byte{1}, maxCanaryBytes+1))

	tests := []struct {
		name    string
		path    string
		set     bool
		want    []byte
		wantErr string // substring; "" means success
	}{
		{"unset", "", false, nil, ""},
		{"unset ignores a path value", okPath, false, nil, ""},
		{"blank", "", true, nil, "set but empty"},
		{"whitespace", "  \t", true, nil, "set but empty"},
		{"missing", filepath.Join(dir, "nope.enc"), true, nil, "read canary"},
		{"empty file", emptyPath, true, nil, "is empty"},
		{"oversize", bigPath, true, nil, "larger than"},
		{"exactly at the cap", maxPath, true, bytes.Repeat([]byte{1}, maxCanaryBytes), ""},
		{"ok", okPath, true, []byte("ciphertext"), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := loadCanary(tc.path, tc.set)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
				if got != nil {
					t.Errorf("an error must not return data, got %d bytes", len(got))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("got %d bytes, want %d", len(got), len(tc.want))
			}
		})
	}
}

func TestKMSPolicyReminder(t *testing.T) {
	off, on := kmsPolicyReminder(false), kmsPolicyReminder(true)
	if !strings.Contains(off, "KMS_POLICY_CANARY_PATH") || !strings.Contains(off, "docs/kms-attestation-policy.md") {
		t.Errorf("unset reminder must name the env var and the doc: %q", off)
	}
	if !strings.Contains(on, "docs/kms-attestation-policy.md") {
		t.Errorf("reminder must keep the doc pointer: %q", on)
	}
	if on == off {
		t.Error("the reminder must differ when the canary is configured")
	}
}
