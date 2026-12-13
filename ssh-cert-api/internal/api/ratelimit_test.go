package api

import (
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func TestPrincipalLimiter_PerPrincipalBuckets(t *testing.T) {
	// rps=0 means no replenishment within the test window; only the burst
	// pool is available. Two hits allowed for alice, the third denied.
	p := newPrincipalLimiterWith(0, 2, time.Now)

	if !p.allow("alice@EXAMPLE.COM") {
		t.Fatal("alice: first request should be allowed")
	}
	if !p.allow("alice@EXAMPLE.COM") {
		t.Fatal("alice: second request should be allowed (burst)")
	}
	if p.allow("alice@EXAMPLE.COM") {
		t.Fatal("alice: third request should be denied after burst")
	}

	// Different principal gets its own bucket.
	if !p.allow("bob@EXAMPLE.COM") {
		t.Fatal("bob: first request should be allowed (independent bucket)")
	}
}

// TestPrincipalLimiter_KeyIsCaseFolded verifies that spellings of one name
// that differ only in case share a single bucket, so a directory that treats
// names case-insensitively cannot hand one user a bucket per spelling.
func TestPrincipalLimiter_KeyIsCaseFolded(t *testing.T) {
	p := newPrincipalLimiterWith(0, 2, time.Now)

	for i, who := range []string{"Alice@EXAMPLE.COM", "alice@EXAMPLE.COM"} {
		if !p.allow(who) {
			t.Fatalf("request %d (%q) should be allowed within the shared burst", i+1, who)
		}
	}
	for _, who := range []string{"ALICE@EXAMPLE.COM", "alice@EXAMPLE.COM", "Alice@EXAMPLE.COM"} {
		if p.allow(who) {
			t.Errorf("%q was allowed after the shared burst was spent: want denied", who)
		}
	}
	if got := len(p.m); got != 1 {
		t.Errorf("limiter holds %d buckets for one name in three spellings, want 1", got)
	}
}

func TestPrincipalLimiter_DefaultsFromEnv(t *testing.T) {
	t.Setenv("RATE_LIMIT_RPS", "1")
	t.Setenv("RATE_LIMIT_BURST", "3")

	p := newPrincipalLimiter()
	if p.rps != rate.Limit(1) {
		t.Errorf("expected rps=1 from env, got %v", p.rps)
	}
	if p.burst != 3 {
		t.Errorf("expected burst=3 from env, got %d", p.burst)
	}
}

func TestPrincipalLimiter_InvalidEnvFallsBackToDefault(t *testing.T) {
	t.Setenv("RATE_LIMIT_RPS", "not-a-number")
	t.Setenv("RATE_LIMIT_BURST", "-5")

	p := newPrincipalLimiter()
	if p.rps != rate.Limit(defaultRateLimitRPS) {
		t.Errorf("expected default rps after invalid env, got %v", p.rps)
	}
	if p.burst != defaultRateLimitBurst {
		t.Errorf("expected default burst after invalid env, got %d", p.burst)
	}
}

// TestPrincipalLimiter_Concurrent exercises the map+mutex under concurrent
// load to catch regressions under `go test -race`. With rps=0 and burst=N,
// the total number of allowed requests across all goroutines MUST equal N
// per principal regardless of scheduling.
func TestPrincipalLimiter_Concurrent(t *testing.T) {
	const (
		burst        = 10
		goroutines   = 50
		perGoroutine = 4 // 50 * 4 = 200 requests per principal
		principals   = 8
	)
	p := newPrincipalLimiterWith(0, burst, time.Now)

	var wg sync.WaitGroup
	allowed := make(map[string]*atomic.Int64, principals)
	for i := range principals {
		allowed[principalName(i)] = new(atomic.Int64)
	}

	for range goroutines {
		for pIdx := range principals {
			who := principalName(pIdx)
			wg.Go(func() {
				for range perGoroutine {
					if p.allow(who) {
						allowed[who].Add(1)
					}
				}
			})
		}
	}
	wg.Wait()

	// Each principal has its own bucket; at rps=0 the total allowed equals
	// the burst exactly — no more, no fewer.
	for who, n := range allowed {
		got := n.Load()
		if got != int64(burst) {
			t.Errorf("%s: allowed %d, want %d (burst only)", who, got, burst)
		}
	}
}

func principalName(i int) string {
	return "user" + string(rune('a'+i)) + "@EXAMPLE.COM"
}

// fakeClock is a hand-advanced clock for deterministic limiter tests.
type fakeClock struct{ t time.Time }

func newFakeClock() *fakeClock { return &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

// sweepDue reports whether a sweep is still due at now.
func (p *principalLimiter) sweepDue(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !now.Before(p.nextSweep)
}

func (p *principalLimiter) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.m)
}

// drain counts how many consecutive allows succeed for principal.
func drain(p *principalLimiter, principal string, limit int) int {
	n := 0
	for n < limit && p.allow(principal) {
		n++
	}
	return n
}

func TestIdleEvictAfter(t *testing.T) {
	cases := []struct {
		name  string
		rps   rate.Limit
		burst int
		want  time.Duration
	}{
		{"floor applies to fast refill", 5, 10, time.Minute},
		{"refill time above the floor", 0.01, 3, 300 * time.Second},
		{"no refill never evicts", 0, 3, math.MaxInt64},
		{"overflowing refill time never evicts", 1e-300, 10, math.MaxInt64},
	}
	for _, tc := range cases {
		if got := idleEvictAfter(tc.rps, tc.burst); got != tc.want {
			t.Errorf("%s: idleEvictAfter(%v, %d) = %v, want %v", tc.name, tc.rps, tc.burst, got, tc.want)
		}
	}
}

// Would fail if the sweep in allow were removed: the map would keep every
// principal ever seen, which is unbounded when the identity string varies.
func TestPrincipalLimiter_EvictsIdleEntries(t *testing.T) {
	clk := newFakeClock()
	p := newPrincipalLimiterWith(5, 10, clk.Now) // refill 2s, floored to 1m
	for i := range 100 {
		p.allow(principalName(i % 8)) // 8 distinct
		p.allow("forged-" + strings.Repeat("x", i) + "@VICTIM.REALM")
	}
	if got := p.size(); got != 108 {
		t.Fatalf("setup: %d entries, want 108", got)
	}

	clk.Advance(p.idleAfter + time.Second)
	if !p.allow("alice@EXAMPLE.COM") {
		t.Fatal("alice should be allowed")
	}
	if got := p.size(); got != 1 {
		t.Fatalf("after idle period map holds %d entries, want 1 (only alice)", got)
	}
}

// Would fail if eviction ignored last use (e.g. keyed on creation time): alice
// is active, bob is idle, only bob may go.
func TestPrincipalLimiter_KeepsRecentlyUsedEntries(t *testing.T) {
	clk := newFakeClock()
	p := newPrincipalLimiterWith(5, 10, clk.Now)
	p.allow("alice@EXAMPLE.COM")
	p.allow("bob@EXAMPLE.COM")

	clk.Advance(p.idleAfter - 10*time.Second)
	p.allow("alice@EXAMPLE.COM")  // alice touched shortly before the sweep
	clk.Advance(11 * time.Second) // first sweep is now due
	p.allow("carol@EXAMPLE.COM")

	p.mu.Lock()
	_, alice := p.m["alice@example.com"]
	_, bob := p.m["bob@example.com"]
	_, carol := p.m["carol@example.com"]
	p.mu.Unlock()
	if !alice || bob || !carol {
		t.Fatalf("alice kept=%v bob kept=%v carol kept=%v; want true, false, true", alice, bob, carol)
	}
}

// Would fail if idleAfter ignored burst/rps (a flat 1m threshold) or the sweep
// evicted on creation time: alice's bucket is still part empty when the
// sweep runs, and dropping her would hand out a fresh burst of 3.
func TestPrincipalLimiter_PartiallyRefilledBucketSurvivesSweep(t *testing.T) {
	clk := newFakeClock()
	p := newPrincipalLimiterWith(0.01, 3, clk.Now) // 300s to refill from empty; first sweep due at +300s
	if got := drain(p, "alice@EXAMPLE.COM", 10); got != 3 {
		t.Fatalf("initial burst = %d, want 3", got)
	}

	clk.Advance(150 * time.Second) // 1.5 tokens back
	if !p.allow("alice@EXAMPLE.COM") {
		t.Fatal("alice should have a token after 150s")
	}
	// Bucket now holds 0.5 token. The sweep falls due at +300s, when alice has
	// been idle for only 160s of the 300s a full refill needs.
	clk.Advance(160 * time.Second)
	p.allow("bob@EXAMPLE.COM") // runs the sweep
	if p.sweepDue(clk.Now()) {
		t.Fatal("setup: the sweep should have run")
	}
	if got := drain(p, "alice@EXAMPLE.COM", 10); got != 2 {
		t.Fatalf("alice got %d tokens, want exactly 2 (0.5 kept + 1.6 refilled), not a fresh burst of 3", got)
	}
}

// Eviction is invisible to callers: an entry dropped after a full refill
// behaves exactly like the one that was kept (a fresh bucket == a full bucket).
func TestPrincipalLimiter_EvictionAfterFullRefillIsEquivalent(t *testing.T) {
	clk := newFakeClock()
	p := newPrincipalLimiterWith(0.01, 3, clk.Now)
	drain(p, "alice@EXAMPLE.COM", 10)

	clk.Advance(p.idleAfter + time.Second)
	p.allow("bob@EXAMPLE.COM")
	if p.size() != 1 {
		t.Fatalf("alice should have been evicted, map has %d entries", p.size())
	}
	if got := drain(p, "alice@EXAMPLE.COM", 10); got != 3 {
		t.Fatalf("after eviction alice got %d tokens, want a full burst of 3", got)
	}
}

// A bucket that never refills must never be evicted, or eviction would hand
// the principal fresh tokens.
func TestPrincipalLimiter_NonRefillingBucketIsNeverEvicted(t *testing.T) {
	clk := newFakeClock()
	p := newPrincipalLimiterWith(0, 2, clk.Now)
	drain(p, "alice@EXAMPLE.COM", 10)
	clk.Advance(100 * 24 * time.Hour)
	p.allow("bob@EXAMPLE.COM")
	if p.allow("alice@EXAMPLE.COM") {
		t.Fatal("alice regained tokens on a bucket that never refills")
	}
}
