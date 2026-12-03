package vsockwatch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// shipperFunc adapts a plain function to the Shipper interface, for tests
// that don't need a full fakeShipper's call-recording.
type shipperFunc func(context.Context, Alert) error

func (f shipperFunc) Ship(ctx context.Context, a Alert) error { return f(ctx, a) }

// blockingShipper blocks in Ship until unblock is closed, then records the
// Alert. Simulates a stalled webhook peer without needing a real HTTP server.
type blockingShipper struct {
	unblock <-chan struct{}

	mu      sync.Mutex
	shipped []Alert
}

func (b *blockingShipper) Ship(_ context.Context, a Alert) error {
	<-b.unblock
	b.mu.Lock()
	b.shipped = append(b.shipped, a)
	b.mu.Unlock()
	return nil
}

func (b *blockingShipper) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.shipped)
}

// startAndWait runs shipper.Run(ctx) in a goroutine and registers a
// t.Cleanup that cancels ctx and blocks until Run has fully returned
// (including any drain() call). Without waiting, a straggler goroutine from
// one test can still be running drain() -- which reads the package-level
// shipDrainTimeout -- while a later test mutates that var, a real data race
// under -race (not just a hypothetical one: this is exactly what
// TestAsyncShipper_RunDrainsQueuedAlertOnShutdown's mutation used to race
// against before this helper existed).
func startAndWait(t *testing.T, ctx context.Context, cancel context.CancelFunc, shipper *AsyncShipper) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		_ = shipper.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("AsyncShipper.Run did not return within 5s of cancellation")
		}
	})
}

func TestAsyncShipper_ShipDoesNotBlockOnSlowDelivery(t *testing.T) {
	unblock := make(chan struct{})
	inner := &blockingShipper{unblock: unblock}
	shipper := NewAsyncShipper(inner, 4)

	ctx, cancel := context.WithCancel(t.Context())
	startAndWait(t, ctx, cancel, shipper)

	start := time.Now()
	if err := shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Ship took %v, want it to return immediately while delivery is stalled", elapsed)
	}

	close(unblock)
	deadline := time.Now().Add(2 * time.Second)
	for inner.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if inner.count() != 1 {
		t.Fatalf("inner shipper received %d alerts, want 1 once unblocked", inner.count())
	}
}

func TestAsyncShipper_OverflowDropsRatherThanBlocks(t *testing.T) {
	// Deliberately never closed by the test body: this exercises delivery
	// that's stalled for the entire test. Closed via defer so the Run
	// goroutine can eventually unwind during cleanup instead of leaking past
	// this test and racing a later test's package-level var mutations (see
	// startAndWait's doc comment) -- defers run before t.Cleanup callbacks,
	// so by the time startAndWait's cleanup calls cancel() and waits on
	// done, unblock is already closed and the stuck inner.Ship can return.
	unblock := make(chan struct{})
	defer close(unblock)
	inner := &blockingShipper{unblock: unblock}
	shipper := NewAsyncShipper(inner, 1)

	ctx, cancel := context.WithCancel(t.Context())
	startAndWait(t, ctx, cancel, shipper)

	// The first Ship is picked up by Run and blocks delivery for the rest of
	// this test's active body; the second Ship fills the size-1 queue; the
	// third must overflow rather than block.
	if err := shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly}); err != nil {
		t.Fatalf("first Ship: %v", err)
	}
	time.Sleep(50 * time.Millisecond) // let Run's goroutine pick up the first alert
	if err := shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly}); err != nil {
		t.Fatalf("second Ship: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly}) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an overflow error for the third Ship call")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("third Ship call blocked instead of returning an overflow error")
	}
}

func TestAsyncShipper_RunDeliversEveryEnqueuedAlert(t *testing.T) {
	var mu sync.Mutex
	var got []Alert
	inner := shipperFunc(func(_ context.Context, a Alert) error {
		mu.Lock()
		got = append(got, a)
		mu.Unlock()
		return nil
	})
	shipper := NewAsyncShipper(inner, 8)

	ctx, cancel := context.WithCancel(t.Context())
	startAndWait(t, ctx, cancel, shipper)

	for i := range 3 {
		if err := shipper.Ship(ctx, Alert{Reason: fmt.Sprintf("alert-%d", i)}); err != nil {
			t.Fatalf("Ship: %v", err)
		}
	}

	countGot := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for countGot() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := countGot(); n != 3 {
		t.Fatalf("delivered %d alerts, want 3", n)
	}
}

func TestAsyncShipper_DeliveryErrorIsLoggedNotPropagated(t *testing.T) {
	// Run's job is to attempt delivery and log failures itself (the caller
	// that called Ship has long since returned by the time delivery
	// happens) -- this test just confirms an erroring inner Shipper doesn't
	// crash or wedge the drain loop, leaving it able to keep processing.
	inner := shipperFunc(func(context.Context, Alert) error {
		return fmt.Errorf("delivery failed")
	})
	shipper := NewAsyncShipper(inner, 4)

	ctx, cancel := context.WithCancel(t.Context())
	startAndWait(t, ctx, cancel, shipper)

	for range 3 {
		if err := shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly}); err != nil {
			t.Fatalf("Ship: %v", err)
		}
	}
	// No assertion beyond "this doesn't hang or panic" -- give Run a moment
	// to process before the test ends.
	time.Sleep(50 * time.Millisecond)
}

func TestAsyncShipper_RunDrainsQueuedAlertOnShutdown(t *testing.T) {
	orig := shipDrainTimeout
	shipDrainTimeout = 500 * time.Millisecond
	defer func() { shipDrainTimeout = orig }()

	var mu sync.Mutex
	var got []Alert
	inner := shipperFunc(func(_ context.Context, a Alert) error {
		mu.Lock()
		got = append(got, a)
		mu.Unlock()
		return nil
	})
	shipper := NewAsyncShipper(inner, 8)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		_ = shipper.Run(ctx)
		close(done)
	}()

	// Enqueue, then cancel almost immediately: whether Run's main select
	// picks up the item before noticing ctx.Done(), or drain() picks it up
	// during shutdown, the alert must be delivered either way.
	if err := shipper.Ship(context.Background(), Alert{Reason: "before-cancel"}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after ctx cancellation + drain")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("delivered %d alerts, want 1 (queued-before-cancel alert must still be flushed on shutdown)", len(got))
	}
}

func TestNewAsyncShipper_NonPositiveSizeUsesDefault(t *testing.T) {
	shipper := NewAsyncShipper(shipperFunc(func(context.Context, Alert) error { return nil }), 0)
	if cap(shipper.queue) != defaultShipQueueSize {
		t.Errorf("queue capacity = %d, want defaultShipQueueSize (%d)", cap(shipper.queue), defaultShipQueueSize)
	}
}

// collectingShipper records every Alert it is given.
type collectingShipper struct {
	mu     sync.Mutex
	alerts []Alert
}

func (c *collectingShipper) Ship(_ context.Context, a Alert) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.alerts = append(c.alerts, a)
	return nil
}

func (c *collectingShipper) snapshot() []Alert {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Alert(nil), c.alerts...)
}

// waitFor polls cond until it is true or 3s pass.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// The local record must not share fate with the webhook queue: it is written
// synchronously inside Ship, before (and regardless of) any enqueue, even when
// Run is not draining and the queue is full.
func TestAsyncShipper_LocalCopyIsSynchronousAndSurvivesFullQueue(t *testing.T) {
	local := &collectingShipper{}
	remote := shipperFunc(func(context.Context, Alert) error { return nil })
	shipper := NewAsyncShipper(remote, 1, WithLocal(local)) // Run deliberately not started

	var queueFull int
	for i := range 3 {
		if err := shipper.Ship(t.Context(), Alert{Kind: KindVSockAnomaly, PID: uint32(100 + i)}); err != nil {
			queueFull++
		}
	}
	if queueFull != 2 {
		t.Fatalf("queue-full errors = %d, want 2 (size-1 queue, nothing draining)", queueFull)
	}
	if got := len(local.snapshot()); got != 3 {
		t.Fatalf("local log recorded %d alerts, want all 3 even though 2 were dropped from the webhook queue", got)
	}
}

// failFirstN serves status for the first n requests and 200 afterwards.
func failFirstN(t *testing.T, n int32, status int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) <= n {
			w.WriteHeader(status)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

var fastRetry = RetryPolicy{MaxAttempts: 4, Base: time.Millisecond, Max: 4 * time.Millisecond}

func TestAsyncShipper_RetriesTransientWebhookFailures(t *testing.T) {
	srv, hits := failFirstN(t, 2, http.StatusServiceUnavailable)
	shipper := NewAsyncShipper(WebhookShipper{URL: srv.URL}, 4, WithRetry(fastRetry))
	ctx, cancel := context.WithCancel(t.Context())
	startAndWait(t, ctx, cancel, shipper)

	if err := shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly, PID: 1}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	waitFor(t, "third attempt to reach the server", func() bool { return hits.Load() >= 3 })
	time.Sleep(30 * time.Millisecond)
	if got := hits.Load(); got != 3 {
		t.Fatalf("server saw %d requests, want exactly 3 (2 failures then one success, no further retries)", got)
	}
}

func TestAsyncShipper_RetryIsBounded(t *testing.T) {
	srv, hits := failFirstN(t, 1000, http.StatusInternalServerError)
	shipper := NewAsyncShipper(WebhookShipper{URL: srv.URL}, 4, WithRetry(fastRetry))
	ctx, cancel := context.WithCancel(t.Context())
	startAndWait(t, ctx, cancel, shipper)

	if err := shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly, PID: 1}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	waitFor(t, "attempts to be exhausted", func() bool { return hits.Load() >= int32(fastRetry.MaxAttempts) })
	time.Sleep(60 * time.Millisecond)
	if got := hits.Load(); got != int32(fastRetry.MaxAttempts) {
		t.Fatalf("server saw %d requests, want exactly MaxAttempts=%d", got, fastRetry.MaxAttempts)
	}
}

// A 4xx other than 408/429 means the receiver rejected the alert itself (bad
// URL, revoked token); repeating it only hammers the endpoint.
func TestAsyncShipper_DoesNotRetryPermanentRejection(t *testing.T) {
	srv, hits := failFirstN(t, 1000, http.StatusBadRequest)
	shipper := NewAsyncShipper(WebhookShipper{URL: srv.URL}, 4, WithRetry(fastRetry))
	ctx, cancel := context.WithCancel(t.Context())
	startAndWait(t, ctx, cancel, shipper)

	if err := shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly, PID: 1}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	waitFor(t, "first attempt", func() bool { return hits.Load() >= 1 })
	time.Sleep(60 * time.Millisecond)
	if got := hits.Load(); got != 1 {
		t.Fatalf("server saw %d requests for a 400 response, want 1", got)
	}
}

func TestAsyncShipper_RetriesTooManyRequests(t *testing.T) {
	srv, hits := failFirstN(t, 1, http.StatusTooManyRequests)
	shipper := NewAsyncShipper(WebhookShipper{URL: srv.URL}, 4, WithRetry(fastRetry))
	ctx, cancel := context.WithCancel(t.Context())
	startAndWait(t, ctx, cancel, shipper)

	if err := shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly, PID: 1}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	waitFor(t, "retry after 429", func() bool { return hits.Load() >= 2 })
}

// The backoff wait must be interruptible: with an hour-long backoff, canceling
// the shipper context has to end Run promptly rather than sleeping it out.
func TestAsyncShipper_BackoffWaitHonorsContext(t *testing.T) {
	orig := shipDrainTimeout
	shipDrainTimeout = 100 * time.Millisecond
	t.Cleanup(func() { shipDrainTimeout = orig })

	srv, hits := failFirstN(t, 1000, http.StatusServiceUnavailable)
	slow := RetryPolicy{MaxAttempts: 5, Base: time.Hour, Max: time.Hour}
	shipper := NewAsyncShipper(WebhookShipper{URL: srv.URL}, 4, WithRetry(slow))

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { _ = shipper.Run(ctx); close(done) }()

	if err := shipper.Ship(ctx, Alert{Kind: KindVSockAnomaly, PID: 1}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	waitFor(t, "first attempt (Run is now in its backoff wait)", func() bool { return hits.Load() >= 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run stayed in its backoff wait after the context was canceled")
	}
}

func TestAsyncShipper_DedupeSuppressesFloodAndCountsRepeats(t *testing.T) {
	local := &collectingShipper{}
	remote := &collectingShipper{}
	now := time.Unix(1_000_000, 0)
	shipper := NewAsyncShipper(remote, 8, WithLocal(local), WithDedupe(time.Minute))
	shipper.now = func() time.Time { return now }

	flood := Alert{Kind: KindVSockAnomaly, PID: 7, Exe: "/tmp/evil", Target: "16:5000", Reason: "anomalous"}
	distinct := Alert{Kind: KindVSockAnomaly, PID: 8, Exe: "/tmp/other", Target: "16:5000", Reason: "anomalous"}

	// A flood far larger than the 8-slot queue, with a distinct alert behind
	// it. Run is not draining yet: if the copies reached the queue, the
	// distinct alert would be dropped as queue-full.
	for range 1000 {
		if err := shipper.Ship(t.Context(), flood); err != nil {
			t.Fatalf("flood Ship: %v", err)
		}
	}
	if err := shipper.Ship(t.Context(), distinct); err != nil {
		t.Fatalf("distinct alert hidden behind the flood: %v", err)
	}
	if got := len(local.snapshot()); got != 1001 {
		t.Errorf("local log has %d records, want all 1001 (dedupe applies to the webhook only)", got)
	}

	ctx, cancel := context.WithCancel(t.Context())
	startAndWait(t, ctx, cancel, shipper)
	waitFor(t, "two deliveries", func() bool { return len(remote.snapshot()) >= 2 })
	got := remote.snapshot()
	if len(got) != 2 || got[0].PID != 7 || got[1].PID != 8 {
		t.Fatalf("remote got %+v, want exactly the first flood alert then the distinct one", got)
	}
	if got[0].SuppressedRepeats != 0 {
		t.Errorf("first alert SuppressedRepeats = %d, want 0", got[0].SuppressedRepeats)
	}

	// After the window, the next identical alert carries the suppressed count.
	now = now.Add(2 * time.Minute)
	if err := shipper.Ship(ctx, flood); err != nil {
		t.Fatalf("Ship after window: %v", err)
	}
	waitFor(t, "third delivery", func() bool { return len(remote.snapshot()) >= 3 })
	if r := remote.snapshot()[2]; r.PID != 7 || r.SuppressedRepeats != 999 {
		t.Errorf("post-window alert = pid %d repeats %d, want pid 7 with 999 suppressed repeats", r.PID, r.SuppressedRepeats)
	}
}

func TestAsyncShipper_DedupeDistinguishesIdentityFields(t *testing.T) {
	remote := &collectingShipper{}
	shipper := NewAsyncShipper(remote, 16, WithDedupe(time.Minute))
	base := Alert{Kind: KindVSockAnomaly, Detector: SourceEBPF, PID: 7, Exe: "/tmp/evil", Target: "16:5000"}
	variants := []Alert{base}
	for _, mut := range []func(*Alert){
		func(a *Alert) { a.Kind = KindVSockLSMBlock },
		func(a *Alert) { a.PID = 9 },
		func(a *Alert) { a.Exe = "/tmp/other" },
		func(a *Alert) { a.Target = "unknown" },
		func(a *Alert) { a.Detector = SourceAuditd },
	} {
		v := base
		mut(&v)
		variants = append(variants, v)
	}
	for _, v := range variants {
		if err := shipper.Ship(t.Context(), v); err != nil {
			t.Fatalf("Ship: %v", err)
		}
	}
	if got := len(shipper.queue); got != len(variants) {
		t.Fatalf("queued %d alerts, want %d: every identity field must keep alerts distinct", got, len(variants))
	}
}

// Process-less alerts (detector tamper) have no pid/exe/target, so their
// reason is what tells two of them apart.
func TestAsyncShipper_DedupeKeepsDistinctTamperReasons(t *testing.T) {
	shipper := NewAsyncShipper(&collectingShipper{}, 8, WithDedupe(time.Minute))
	for _, reason := range []string{"auditd rule removed", "ebpf watcher stopped", "auditd rule removed"} {
		if err := shipper.Ship(t.Context(), NewTamperAlert(SourceAuditd, reason)); err != nil {
			t.Fatalf("Ship: %v", err)
		}
	}
	if got := len(shipper.queue); got != 2 {
		t.Fatalf("queued %d tamper alerts, want 2 (two distinct reasons, one duplicate)", got)
	}
}

// A burst whose window expires with no later identical alert would lose its
// count; flushDedupe ships it instead.
func TestAsyncShipper_FlushDedupeShipsOrphanedRepeatCount(t *testing.T) {
	remote := &collectingShipper{}
	now := time.Unix(1_000_000, 0)
	shipper := NewAsyncShipper(remote, 8, WithDedupe(time.Minute))
	shipper.now = func() time.Time { return now }

	a := Alert{Kind: KindVSockAnomaly, PID: 7, Exe: "/tmp/evil", Target: "16:5000"}
	for range 5 {
		_ = shipper.Ship(t.Context(), a)
	}
	shipper.flushDedupe(t.Context()) // window still open: nothing to flush
	if got := len(remote.snapshot()); got != 0 {
		t.Fatalf("flushed %d alerts inside the window", got)
	}
	now = now.Add(2 * time.Minute)
	shipper.flushDedupe(t.Context())
	got := remote.snapshot()
	if len(got) != 1 || got[0].SuppressedRepeats != 4 {
		t.Fatalf("flush delivered %+v, want one alert with 4 suppressed repeats", got)
	}
	shipper.flushDedupe(t.Context())
	if got := len(remote.snapshot()); got != 1 {
		t.Fatalf("a second flush re-sent the count (%d deliveries)", got)
	}
}
