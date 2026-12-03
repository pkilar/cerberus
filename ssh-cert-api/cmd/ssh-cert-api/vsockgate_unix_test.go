//go:build unix

package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The status file lives in cerberus-vsock-watch's runtime directory, which that
// service's account can write. A FIFO planted there must not hang the API's
// startup: opening a FIFO for reading blocks until a writer appears.
func TestReadVsockGateState_FIFODoesNotBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lsm-status")
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	type result struct {
		state string
		err   error
	}
	done := make(chan result, 1)
	go func() {
		state, err := readVsockGateState(path)
		done <- result{state, err}
	}()

	select {
	case r := <-done:
		if r.state != vsockGateUnrecognized {
			t.Errorf("state = %q (err %v), want %q for a non-regular file", r.state, r.err, vsockGateUnrecognized)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("readVsockGateState blocked on a FIFO; API startup would hang")
	}
}
