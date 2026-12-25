package main

import (
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pkilar/cerberus/messages"
)

// deadlineConn hands out one request per Read and records, in order, every
// read, write and deadline call made on it.
type deadlineConn struct {
	net.Conn
	t        *testing.T
	requests []string
	events   []string
}

func (c *deadlineConn) record(kind string, deadline time.Time) {
	c.t.Helper()
	c.events = append(c.events, kind)
	if left := time.Until(deadline); left < connDeadline-time.Second || left > connDeadline {
		c.t.Errorf("%s: deadline is %v from now, want about %v", kind, left, connDeadline)
	}
}

func (c *deadlineConn) SetReadDeadline(d time.Time) error {
	c.record("read-deadline", d)
	return nil
}

func (c *deadlineConn) SetWriteDeadline(d time.Time) error {
	c.record("write-deadline", d)
	return nil
}

func (c *deadlineConn) Read(p []byte) (int, error) {
	c.events = append(c.events, "read")
	if len(c.requests) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.requests[0])
	c.requests = c.requests[1:]
	return n, nil
}

func (c *deadlineConn) Write(p []byte) (int, error) {
	c.events = append(c.events, "write")
	return len(p), nil
}

func (c *deadlineConn) Close() error { return nil }

// The enclave has a fixed number of connection slots, so an idle or stalled peer
// must be timed out: a fresh deadline precedes every read and every reply.
func TestHandleConnection_SetsDeadlinesAroundEveryRequest(t *testing.T) {
	conn := &deadlineConn{t: t, requests: []string{"{\"ping\":{}}\n", "{\"ping\":{}}\n"}}

	handleConnection(t.Context(), conn)

	served := []string{"read-deadline", "read", "write-deadline", "write"}
	want := slices.Concat(served, served, []string{"read-deadline", "read"})
	if !slices.Equal(conn.events, want) {
		t.Fatalf("calls = %v, want %v", conn.events, want)
	}
}

// A peer that never reads its reply must not hold the connection open for ever.
// The pipe and its deadline run on the bubble's clock, so the wait costs no real
// time; without a write deadline the write never returns and the bubble reports
// the deadlock.
func TestSendResponse_GivesUpOnAPeerThatNeverReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() {
			_ = client.Close()
			_ = server.Close()
		}()

		start := time.Now()
		err := sendResponse(server, messages.Response{Pong: &messages.PingResponse{}})
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("got %v, want a deadline error", err)
		}
		if waited := time.Since(start); waited != connDeadline {
			t.Errorf("gave up after %v, want %v", waited, connDeadline)
		}
	})
}
