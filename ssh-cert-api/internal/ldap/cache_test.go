package ldap

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCache_HitWithinTTL(t *testing.T) {
	t.Parallel()
	c := newCache(time.Minute)
	calls := atomic.Int64{}
	fetch := func(ctx context.Context) ([]string, error) {
		calls.Add(1)
		return []string{"g1", "g2"}, nil
	}
	for range 5 {
		got, _, err := c.groups(t.Context(), "alice", fetch)
		if err != nil {
			t.Fatalf("groups: %v", err)
		}
		if !slices.Equal(got, []string{"g1", "g2"}) {
			t.Fatalf("got %v", got)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("fetch called %d times, want 1", got)
	}
	if c.Hits() != 4 || c.Misses() != 1 {
		t.Errorf("counters: hits=%d misses=%d, want 4/1", c.Hits(), c.Misses())
	}
}

func TestCache_ExpiryTriggersRefresh(t *testing.T) {
	t.Parallel()
	c := newCache(50 * time.Millisecond)
	// Inject a controllable clock so the test is wall-clock-independent.
	current := time.Unix(0, 0)
	c.now = func() time.Time { return current }

	calls := atomic.Int64{}
	fetch := func(ctx context.Context) ([]string, error) {
		calls.Add(1)
		return []string{"g1"}, nil
	}

	if _, _, err := c.groups(t.Context(), "alice", fetch); err != nil {
		t.Fatalf("first: %v", err)
	}
	current = current.Add(100 * time.Millisecond) // past TTL
	if _, _, err := c.groups(t.Context(), "alice", fetch); err != nil {
		t.Fatalf("second: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("fetch called %d times, want 2", got)
	}
}

func TestCache_ErrorsNotCached(t *testing.T) {
	t.Parallel()
	c := newCache(time.Minute)
	sentinel := errors.New("ldap down")
	calls := atomic.Int64{}
	fetch := func(ctx context.Context) ([]string, error) {
		calls.Add(1)
		return nil, sentinel
	}
	for range 3 {
		_, _, err := c.groups(t.Context(), "alice", fetch)
		if !errors.Is(err, sentinel) {
			t.Fatalf("expected sentinel, got %v", err)
		}
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("fetch called %d times, want 3 (errors never cached)", got)
	}
}

// TestCache_Singleflight_Collapses verifies that many concurrent goroutines
// requesting the same uid simultaneously result in exactly one underlying
// fetch. This is the boundary case the cache exists to defend against —
// without singleflight, a TTL expiry burst would N-multiply the LDAP load.
func TestCache_Singleflight_Collapses(t *testing.T) {
	t.Parallel()
	c := newCache(time.Minute)
	start := make(chan struct{})
	gate := make(chan struct{})
	calls := atomic.Int64{}
	fetch := func(ctx context.Context) ([]string, error) {
		calls.Add(1)
		<-gate // hold the leader until all followers have arrived
		return []string{"g1"}, nil
	}

	const n = 16
	var wg sync.WaitGroup
	wg.Add(n)
	for range n {
		go func() {
			defer wg.Done()
			<-start
			_, _, err := c.groups(t.Context(), "alice", fetch)
			if err != nil {
				t.Errorf("groups: %v", err)
			}
		}()
	}
	close(start)
	// Give goroutines a moment to all enter singleflight.Do for the same key.
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Errorf("fetch called %d times, want 1 (singleflight should have collapsed)", got)
	}
}

// TestCache_GroupsReportsHitMiss asserts that groups reports hit/miss for the
// calling goroutine directly (the value the Prometheus counters key on), not
// inferred from a shared counter snapshot.
func TestCache_GroupsReportsHitMiss(t *testing.T) {
	t.Parallel()
	c := newCache(time.Minute)
	fetch := func(ctx context.Context) ([]string, error) { return []string{"g1"}, nil }

	if _, hit, err := c.groups(t.Context(), "alice", fetch); err != nil || hit {
		t.Fatalf("first call: hit=%v err=%v, want hit=false (miss)", hit, err)
	}
	if _, hit, err := c.groups(t.Context(), "alice", fetch); err != nil || !hit {
		t.Fatalf("second call: hit=%v err=%v, want hit=true", hit, err)
	}

	// A propagated error is reported as a miss (errors are never cached).
	sentinel := errors.New("ldap down")
	failing := func(ctx context.Context) ([]string, error) { return nil, sentinel }
	if _, hit, err := c.groups(t.Context(), "bob", failing); !errors.Is(err, sentinel) || hit {
		t.Fatalf("error call: hit=%v err=%v, want hit=false and sentinel error", hit, err)
	}
}

// TestCache_LeaderCancelDoesNotFailWaiters pins the singleflight contract: the
// shared fetch belongs to every caller waiting on it, so cancelling the request
// that happened to start it must not fail the others. The leader itself returns
// its own context error as soon as it is cancelled.
func TestCache_LeaderCancelDoesNotFailWaiters(t *testing.T) {
	t.Parallel()
	c := newCache(time.Minute)
	started := make(chan struct{})
	gate := make(chan struct{})
	var calls atomic.Int64
	fetch := func(ctx context.Context) ([]string, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-gate:
			return []string{"g1"}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	defer cancelLeader()
	leaderErr := make(chan error, 1)
	go func() {
		_, _, err := c.groups(leaderCtx, "alice", fetch)
		leaderErr <- err
	}()
	<-started

	const waiters = 5
	type result struct {
		groups []string
		err    error
	}
	results := make(chan result, waiters)
	for range waiters {
		go func() {
			g, _, err := c.groups(t.Context(), "alice", fetch)
			results <- result{g, err}
		}()
	}
	for c.Misses() < waiters+1 { // every waiter is past its cache lookup
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // and parked on the in-flight fetch

	cancelLeader()
	select {
	case err := <-leaderErr:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("leader: got %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("leader did not return after its own cancellation")
	}

	close(gate)
	for range waiters {
		r := <-results
		if r.err != nil {
			t.Errorf("waiter: %v (a cancelled leader must not fail its waiters)", r.err)
			continue
		}
		if !slices.Equal(r.groups, []string{"g1"}) {
			t.Errorf("waiter groups = %v, want [g1]", r.groups)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("fetch called %d times, want 1", got)
	}
}

// TestCache_CancelledCallerRunsNoFetch covers the request that arrives already
// dead: it must not start a directory query nobody is waiting for.
func TestCache_CancelledCallerRunsNoFetch(t *testing.T) {
	t.Parallel()
	c := newCache(time.Minute)
	var calls atomic.Int64
	fetch := func(context.Context) ([]string, error) {
		calls.Add(1)
		return []string{"g1"}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := c.groups(ctx, "alice", fetch)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if got := calls.Load(); got != 0 {
		t.Errorf("fetch ran %d times for a cancelled caller, want 0", got)
	}
}
