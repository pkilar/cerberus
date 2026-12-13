package enclave

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// dialAndCheck stands up a listener, dials it through dialSigner via the
// endpoint env var, and confirms a real connection was established by
// round-tripping a byte.
func dialAndCheck(t *testing.T, network, addr, endpoint string) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("listen %s %s: %v", network, addr, err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1)
		if _, err := c.Read(buf); err == nil {
			_, _ = c.Write(buf) // echo
		}
	}()

	t.Setenv(SignerEndpointEnv, endpoint)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := dialSigner(ctx, 16)
	if err != nil {
		t.Fatalf("dialSigner(%q): %v", endpoint, err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte{0x42}); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 1)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(buf); err != nil || buf[0] != 0x42 {
		t.Fatalf("echo failed: %v (got %v)", err, buf)
	}
	<-done
}

func TestDialSignerTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // reuse the picked address
	dialAndCheck(t, "tcp", addr, "tcp://"+addr)
}

func TestDialSignerUnix(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "signer.sock")
	dialAndCheck(t, "unix", sock, "unix://"+sock)
}

func TestDialSignerUnixBareSlash(t *testing.T) {
	// `unix:/path` (single slash) must work too.
	sock := filepath.Join(t.TempDir(), "signer.sock")
	dialAndCheck(t, "unix", sock, "unix:"+sock)
}

func TestDialSignerErrors(t *testing.T) {
	for _, ep := range []string{
		"ftp://nope",
		"garbage-without-scheme",
		"vsock://notanumber:5000",
		"vsock://16",
	} {
		t.Setenv(SignerEndpointEnv, ep)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		conn, err := dialSigner(ctx, 16)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Errorf("expected error for endpoint %q, got nil", ep)
		}
	}
}

// stubVSockDial swaps the VSOCK dial for the duration of a test. The tests that
// use it must not run in parallel: the seam is package state.
func stubVSockDial(t *testing.T, f func(ctx context.Context, cid, port uint32) (net.Conn, error)) {
	t.Helper()
	orig := vsockDial
	vsockDial = f
	t.Cleanup(func() { vsockDial = orig })
}

// TestDialSigner_VSockDialHonoursContext covers the production dial and the
// vsock:// endpoint: a dial that is still in progress when the context is
// cancelled must return promptly with the context's error, not wait for the
// kernel's connect to finish.
func TestDialSigner_VSockDialHonoursContext(t *testing.T) {
	for _, tc := range []struct{ name, endpoint string }{
		{"production default", ""},
		{"vsock endpoint", "vsock://16:5000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(SignerEndpointEnv, tc.endpoint)
			started := make(chan struct{})
			stubVSockDial(t, func(ctx context.Context, _, _ uint32) (net.Conn, error) {
				close(started)
				<-ctx.Done() // a connect that never completes on its own
				return nil, ctx.Err()
			})

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			type result struct {
				conn net.Conn
				err  error
			}
			res := make(chan result, 1)
			go func() {
				c, err := dialSigner(ctx, 16)
				res <- result{c, err}
			}()

			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("dialSigner never reached the VSOCK dial")
			}
			cancel()
			select {
			case r := <-res:
				if !errors.Is(r.err, context.Canceled) {
					t.Errorf("dialSigner error = %v, want context.Canceled", r.err)
				}
				if r.conn != nil {
					t.Errorf("dialSigner returned a non-nil conn %v alongside the error", r.conn)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("dialSigner did not return after its context was cancelled")
			}
		})
	}
}

// TestDialSigner_VSockDialSuccessAndTarget checks the normal path: the conn the
// dial produces is what dialSigner returns, with the CID and port the caller
// (default) or the endpoint (vsock://) names.
func TestDialSigner_VSockDialSuccessAndTarget(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint string
		wantCID        uint32
		wantPort       uint32
	}{
		{"production default", "", 16, 5000},
		{"vsock endpoint", "vsock://7:1234", 7, 1234},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(SignerEndpointEnv, tc.endpoint)
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			var gotCID, gotPort uint32
			stubVSockDial(t, func(_ context.Context, cid, port uint32) (net.Conn, error) {
				gotCID, gotPort = cid, port
				return client, nil
			})

			conn, err := dialSigner(t.Context(), 16)
			if err != nil {
				t.Fatalf("dialSigner: %v", err)
			}
			if conn != client {
				t.Errorf("dialSigner returned %v, want the conn the VSOCK dial produced", conn)
			}
			if gotCID != tc.wantCID || gotPort != tc.wantPort {
				t.Errorf("dialled cid=%d port=%d, want cid=%d port=%d", gotCID, gotPort, tc.wantCID, tc.wantPort)
			}
		})
	}
}

// TestDialSigner_VSockDialErrorIsUntypedNil guards the nil-interface trap: a
// failed dial must hand back a nil net.Conn, not a nil pointer inside one.
func TestDialSigner_VSockDialErrorIsUntypedNil(t *testing.T) {
	t.Setenv(SignerEndpointEnv, "")
	wantErr := errors.New("dial refused")
	stubVSockDial(t, func(context.Context, uint32, uint32) (net.Conn, error) { return nil, wantErr })

	conn, err := dialSigner(t.Context(), 16)
	if !errors.Is(err, wantErr) {
		t.Fatalf("dialSigner error = %v, want %v", err, wantErr)
	}
	if conn != nil {
		t.Errorf("dialSigner conn = %#v, want an untyped nil", conn)
	}
}

// TestVSockDial_DefaultHonoursCancelledContext runs the real default dial (no
// stub) with an already-cancelled context. A dial that honours its context
// returns context.Canceled without waiting for the kernel; one built on the
// context-free vsock.Dial reaches connect(2) and fails with the host's own
// error (or hangs). Hosts without AF_VSOCK cannot run it.
func TestVSockDial_DefaultHonoursCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	conn, err := vsockDial(ctx, 16, 5000)
	if conn != nil {
		_ = conn.Close()
		t.Fatalf("dial with a cancelled context returned a connection %v", conn)
	}
	for _, unsupported := range []error{syscall.EAFNOSUPPORT, syscall.EPROTONOSUPPORT, syscall.EPERM, syscall.EACCES} {
		if errors.Is(err, unsupported) {
			t.Skipf("AF_VSOCK sockets are not available here: %v", err)
		}
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("dial error = %v, want context.Canceled", err)
	}
}
