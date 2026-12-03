package ldap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"
)

// The tests in this file drive the real client against ldapStub, so the way
// goldap reports each failure (and which of them it dresses up as a network
// error) is the library's own, not something the test invents.
//
// Several of them swap slog's process-wide default to read log events, so none
// of them run in parallel.

func stubBackend(url string) config.LDAPBackend {
	return config.LDAPBackend{
		Name:                "stub",
		URL:                 url,
		Bind:                config.LDAPBind{Method: config.LDAPBindAnonymous},
		UserBaseDN:          "dc=example,dc=test",
		UserFilter:          "(uid=%s)",
		GroupMembershipAttr: "memberOf",
		Timeout:             5 * time.Second,
		CacheTTL:            time.Minute,
	}
}

func newTestClient(t *testing.T, b config.LDAPBackend, resolver srvResolver) *client {
	t.Helper()
	c := &client{
		backend:  b,
		bindCred: &bindCreds{method: b.Bind.Method},
		resolver: resolver,
		cache:    newCache(b.CacheTTL),
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func captureLogs(t *testing.T) *logBuffer {
	t.Helper()
	buf := &logBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

func memberOf(dn string, groups ...string) stubEntry {
	return stubEntry{dn: dn, attrs: map[string][]string{"memberOf": groups}}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// blockingSRV is a resolver whose lookup stays in flight until released, and
// gives up with the caller's context error if that context ends first, as the
// real resolver does.
type blockingSRV struct {
	recs    []*net.SRV
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newBlockingSRV(recs []*net.SRV) *blockingSRV {
	return &blockingSRV{recs: recs, entered: make(chan struct{}), release: make(chan struct{})}
}

func (b *blockingSRV) LookupSRV(ctx context.Context, _, _, _ string) (string, []*net.SRV, error) {
	b.once.Do(func() { close(b.entered) })
	select {
	case <-b.release:
		return "", b.recs, nil
	case <-ctx.Done():
		return "", nil, ctx.Err()
	}
}

// TestUserGroups_LeaderCancelDoesNotFailWaiters is the end-to-end form of the
// singleflight contract: concurrent lookups of one uid share a single fetch, and
// the client that started it disconnecting must not turn the others' lookups
// into denials.
func TestUserGroups_LeaderCancelDoesNotFailWaiters(t *testing.T) {
	stub := newLDAPStub(t, func(uid string) stubReply {
		return stubReply{entries: []stubEntry{memberOf("uid="+uid, "cn=ops")}}
	})
	resolver := newBlockingSRV([]*net.SRV{{Target: "localhost.", Port: uint16(stub.port())}})
	b := stubBackend("")
	b.URL = ""
	b.SRV = &config.LDAPSRV{Domain: "localhost", Service: "ldap", Proto: "tcp", CacheTTL: time.Minute}
	b.TLSMode = config.LDAPTLSModeNone
	c := newTestClient(t, b, resolver)

	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	defer cancelLeader()
	leaderErr := make(chan error, 1)
	go func() {
		_, err := c.UserGroups(leaderCtx, "alice")
		leaderErr <- err
	}()
	<-resolver.entered // the shared fetch is in flight, blocked in the SRV lookup

	const waiters = 4
	type result struct {
		groups []string
		err    error
	}
	results := make(chan result, waiters)
	for range waiters {
		go func() {
			g, err := c.UserGroups(t.Context(), "alice")
			results <- result{g, err}
		}()
	}
	waitFor(t, "waiters to miss the cache", func() bool { return c.cache.Misses() >= waiters+1 })
	time.Sleep(50 * time.Millisecond) // and park on the in-flight fetch

	cancelLeader()
	select {
	case err := <-leaderErr:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("leader: got %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("leader did not return after its own cancellation")
	}

	close(resolver.release)
	for range waiters {
		r := <-results
		if r.err != nil {
			t.Errorf("waiter: UserGroups: %v (a cancelled leader must not fail its waiters)", r.err)
			continue
		}
		if !slices.Equal(r.groups, []string{"cn=ops"}) {
			t.Errorf("waiter groups = %v, want [cn=ops]", r.groups)
		}
	}
}

// flipCtx reports no error until cancel is called, and signals when its Err is
// first read. That pins "cancelled after the first check, while queued on the
// lock" without sleeping. Done is never closed: the code under test only polls
// Err on this path.
type flipCtx struct {
	context.Context
	seen      chan struct{}
	seenOnce  sync.Once
	cancelled atomic.Bool
}

func newFlipCtx(parent context.Context) *flipCtx {
	return &flipCtx{Context: parent, seen: make(chan struct{})}
}

func (f *flipCtx) Err() error {
	f.seenOnce.Do(func() { close(f.seen) })
	if f.cancelled.Load() {
		return context.Canceled
	}
	return nil
}

func (f *flipCtx) cancel() { f.cancelled.Store(true) }

// TestSearch_CancelledWhileQueuedOnLockRunsNoQuery: a request whose context ended
// while it waited for the connection lock must give up when it gets the lock,
// not dial, bind and query for a caller that is gone.
func TestSearch_CancelledWhileQueuedOnLockRunsNoQuery(t *testing.T) {
	stub := newLDAPStub(t, func(string) stubReply { return stubReply{} })
	c := newTestClient(t, stubBackend(fmt.Sprintf("ldap://127.0.0.1:%d", stub.port())), nil)

	ctx := newFlipCtx(t.Context())
	c.mu.Lock() // an in-flight request holds the connection
	errc := make(chan error, 1)
	go func() { errc <- c.HealthCheck(ctx) }()
	<-ctx.seen // the request passed its first check and is queued on the lock
	ctx.cancel()
	c.mu.Unlock()

	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if n := stub.searches.Load(); n != 0 {
		t.Errorf("stub saw %d searches for a cancelled request, want 0", n)
	}
	if n := stub.conns.Load(); n != 0 {
		t.Errorf("stub saw %d connections for a cancelled request, want 0", n)
	}
}

// TestUserGroups_AmbiguousUserKeepsConnection: a uid that matches several
// entries is a directory problem with one user, not a dead connection. The
// lookup is denied, the connection survives, and the next user is unaffected.
func TestUserGroups_AmbiguousUserKeepsConnection(t *testing.T) {
	dup := func(n, code int) func(string) stubReply {
		return func(uid string) stubReply {
			if uid != "dup" {
				return stubReply{entries: []stubEntry{memberOf("uid="+uid, "cn=ops")}}
			}
			var entries []stubEntry
			for i := range n {
				entries = append(entries, memberOf(fmt.Sprintf("uid=dup%d", i), "cn=ops"))
			}
			return stubReply{entries: entries, code: code}
		}
	}
	tests := []struct {
		name string
		// reply controls what the server sends for the duplicated uid.
		reply func(string) stubReply
	}{
		// The server honours the size limit of 2: two entries, then result code 4.
		{"server_size_limit_exceeded", dup(2, 4)},
		// The server ignores it: a third entry makes goldap itself report
		// ErrSizeLimitExceeded, which it dresses up as a network error.
		{"client_size_limit_exceeded", dup(3, 0)},
		// Exactly two matches: no error from goldap, two parsed entries.
		{"two_entries", dup(2, 0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLogs(t)
			stub := newLDAPStub(t, tt.reply)
			c := newTestClient(t, stubBackend(fmt.Sprintf("ldap://127.0.0.1:%d", stub.port())), nil)

			groups, err := c.UserGroups(t.Context(), "dup")
			if err == nil {
				t.Fatalf("UserGroups(dup) = %v, want a denial", groups)
			}
			if !strings.Contains(err.Error(), "more than one entry") {
				t.Errorf("error = %q, want it to say the filter matched more than one entry", err)
			}
			if out := logs.String(); !strings.Contains(out, "ldap.query.ambiguous_user") || !strings.Contains(out, "uid=dup") {
				t.Errorf("log lacks ldap.query.ambiguous_user for uid=dup:\n%s", out)
			}
			if n := stub.conns.Load(); n != 1 {
				t.Errorf("connections after ambiguous lookup = %d, want 1 (no redial)", n)
			}

			got, err := c.UserGroups(t.Context(), "alice")
			if err != nil {
				t.Fatalf("UserGroups(alice): %v", err)
			}
			if !slices.Equal(got, []string{"cn=ops"}) {
				t.Errorf("alice groups = %v, want [cn=ops]", got)
			}
			if n := stub.conns.Load(); n != 1 {
				t.Errorf("connections after the following lookup = %d, want 1 (connection reused)", n)
			}
		})
	}
}

// TestUserGroups_ResultCodeErrorKeepsConnection: any result code the server
// answered with is a query error on a healthy connection.
func TestUserGroups_ResultCodeErrorKeepsConnection(t *testing.T) {
	const insufficientAccess = 50
	stub := newLDAPStub(t, func(uid string) stubReply {
		if uid == "denied" {
			return stubReply{code: insufficientAccess}
		}
		return stubReply{entries: []stubEntry{memberOf("uid="+uid, "cn=ops")}}
	})
	c := newTestClient(t, stubBackend(fmt.Sprintf("ldap://127.0.0.1:%d", stub.port())), nil)

	if _, err := c.UserGroups(t.Context(), "denied"); err == nil {
		t.Fatal("UserGroups(denied) succeeded, want the server's refusal")
	}
	if _, err := c.UserGroups(t.Context(), "alice"); err != nil {
		t.Fatalf("UserGroups(alice): %v", err)
	}
	if n := stub.conns.Load(); n != 1 {
		t.Errorf("connections = %d, want 1", n)
	}
}

// TestUserGroups_DroppedConnectionRedials keeps the other half honest: a
// connection that really died is still redialled and the query retried.
func TestUserGroups_DroppedConnectionRedials(t *testing.T) {
	var searches atomic.Int32
	stub := newLDAPStub(t, func(uid string) stubReply {
		if searches.Add(1) == 1 {
			return stubReply{hangup: true}
		}
		return stubReply{entries: []stubEntry{memberOf("uid="+uid, "cn=ops")}}
	})
	c := newTestClient(t, stubBackend(fmt.Sprintf("ldap://127.0.0.1:%d", stub.port())), nil)

	got, err := c.UserGroups(t.Context(), "alice")
	if err != nil {
		t.Fatalf("UserGroups: %v", err)
	}
	if !slices.Equal(got, []string{"cn=ops"}) {
		t.Errorf("groups = %v, want [cn=ops]", got)
	}
	if n := stub.conns.Load(); n != 2 {
		t.Errorf("connections = %d, want 2 (one redial)", n)
	}
}

// TestUserGroups_SocketTimeoutRedials: a server that accepts the request and
// then goes silent past the backend timeout is a failed connection, reported by
// goldap as a network error, and is redialled like a dropped one.
func TestUserGroups_SocketTimeoutRedials(t *testing.T) {
	var searches atomic.Int32
	var stub *ldapStub
	stub = newLDAPStub(t, func(uid string) stubReply {
		if searches.Add(1) == 1 {
			<-stub.done // never answer the first search
			return stubReply{hangup: true}
		}
		return stubReply{entries: []stubEntry{memberOf("uid="+uid, "cn=ops")}}
	})
	b := stubBackend(fmt.Sprintf("ldap://127.0.0.1:%d", stub.port()))
	b.Timeout = 200 * time.Millisecond
	c := newTestClient(t, b, nil)

	got, err := c.UserGroups(t.Context(), "alice")
	if err != nil {
		t.Fatalf("UserGroups: %v", err)
	}
	if !slices.Equal(got, []string{"cn=ops"}) {
		t.Errorf("groups = %v, want [cn=ops]", got)
	}
	if n := stub.conns.Load(); n != 2 {
		t.Errorf("connections = %d, want 2 (one redial)", n)
	}
}
