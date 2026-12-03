package ldap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"
)

// The tests in this file drive the real client against ldapStub, so the way
// goldap reports each failure is the library's own, not something the test
// invents.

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
