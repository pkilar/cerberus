package vsockwatch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// This file decouples alert delivery from event classification. Both
// AuditWatcher and ebpf.Watcher call Shipper.Ship synchronously from their
// single event-consumption goroutine (docs/vsock-connect-detection.md §4.2).
// Without this layer, a slow or hung external channel — WebhookShipper's
// HTTP POST, bounded only by webhookTimeout (default 10s) — stalls that
// goroutine on every alert. For the eBPF path specifically, that stall lets
// the kernel-side ring buffer keep filling from new connect() events with no
// consumer draining it; once full, the BPF program's bpf_ringbuf_reserve()
// fails and the kernel silently drops the event with no signal to userspace
// at all. It also delays the opt-in reactive-kill Blocker for whatever event
// is stuck behind the stalled Ship call.

// defaultShipQueueSize bounds how many not-yet-delivered alerts AsyncShipper
// buffers before it starts dropping. Sized generously for a detective
// control that should see anomalies rarely in healthy operation — this is
// not a high-throughput pipeline — while still bounding worst-case memory if
// a delivery channel is down for an extended period.
const defaultShipQueueSize = 256

// defaultPriorityQueueSize is the capacity of the reserved queue for the alerts
// that must survive an ordinary-queue flood (see Kind.highPriority). It is small
// because the lane coalesces (priorityLane): it holds one pending alert per
// distinct reason, and there are only a handful of those.
const defaultPriorityQueueSize = 64

// shipDrainTimeout bounds how long AsyncShipper.Run spends attempting to
// flush its queue after ctx is canceled, so shutdown doesn't hang
// indefinitely on a dead delivery channel. A var (not const) so tests can
// shorten it.
var shipDrainTimeout = 5 * time.Second

// AsyncShipper wraps a Shipper so Ship never blocks its caller: it enqueues
// the Alert on a bounded channel and returns immediately, while Run drains
// the channel on a separate goroutine and performs the actual (potentially
// slow) delivery via the wrapped Shipper. The caller must start Run in its
// own goroutine before any Ship call can be delivered; Run returns once ctx
// is canceled and a best-effort drain (bounded by shipDrainTimeout)
// completes.
type AsyncShipper struct {
	// inner is the slow, remote channel (the webhook): queued, retried and
	// deduplicated. May be nil when no remote channel is configured.
	inner Shipper
	queue chan Alert
	// priority is the reserved lane for high-priority kinds: Run always drains
	// it before queue, and a full queue never makes a priority alert drop. It
	// coalesces by reason (see priorityLane), so it cannot be filled at a rate
	// an attacker drives.
	priority *priorityLane

	// local, if set, records every alert synchronously inside Ship, before and
	// independent of the remote queue. It is the always-available copy, so a
	// slow, failing or full webhook path can never lose the local record.
	local Shipper
	retry RetryPolicy
	// dedupe is nil when disabled.
	dedupe *dedupeTable
	// now is time.Now; a field so tests can move the dedupe clock.
	now func() time.Time
}

// AsyncOption configures optional AsyncShipper behavior.
type AsyncOption func(*AsyncShipper)

// WithLocal sets the Shipper that records every alert synchronously, ahead
// of the remote queue (see AsyncShipper.local). It must be fast and must not
// depend on the network: it runs on the detector's event-consumption
// goroutine. Every alert reaches it, including duplicates the remote dedupe
// suppresses -- the local log is the complete record.
func WithLocal(l Shipper) AsyncOption {
	return func(s *AsyncShipper) { s.local = l }
}

// RetryPolicy bounds how a failed remote delivery is retried. The zero value
// makes a single attempt.
type RetryPolicy struct {
	// MaxAttempts is the total number of attempts (first try included); values
	// below 2 mean no retry.
	MaxAttempts int
	// Base is the wait before the first retry; it doubles per attempt up to
	// Max, and the actual wait is jittered to between half and all of that.
	Base time.Duration
	Max  time.Duration
}

// DefaultRetryPolicy gives a transient webhook outage roughly 15s of retries
// (0.5s, 1s, 2s, 4s, 8s, each jittered) before the alert is given up on -- the
// local log already holds it by then.
var DefaultRetryPolicy = RetryPolicy{MaxAttempts: 6, Base: 500 * time.Millisecond, Max: 8 * time.Second}

// DefaultDedupeWindow is the window main wires for WithDedupe: long enough to
// collapse a connect() flood into one webhook message plus a count, short
// enough that a persistent attacker is re-announced every half minute.
const DefaultDedupeWindow = 30 * time.Second

// WithRetry enables bounded, jittered, context-aware retry of remote delivery.
func WithRetry(p RetryPolicy) AsyncOption {
	return func(s *AsyncShipper) { s.retry = p }
}

// WithDedupe suppresses remote copies of identical alerts (same kind,
// detector, pid, exe and target) arriving within window of the first. See
// dedupeTable.
func WithDedupe(window time.Duration) AsyncOption {
	return func(s *AsyncShipper) {
		if window > 0 {
			s.dedupe = newDedupeTable(window)
		}
	}
}

// NewAsyncShipper builds an AsyncShipper around inner with a bounded queue
// of size. A size <= 0 uses defaultShipQueueSize.
func NewAsyncShipper(inner Shipper, size int, opts ...AsyncOption) *AsyncShipper {
	if size <= 0 {
		size = defaultShipQueueSize
	}
	s := &AsyncShipper{
		inner:    inner,
		queue:    make(chan Alert, size),
		priority: newPriorityLane(defaultPriorityQueueSize),
		now:      time.Now,
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

var _ Shipper = (*AsyncShipper)(nil)

// Ship records a on the local channel (synchronously, always), then enqueues
// it for remote delivery and returns immediately. If the queue is full —
// inner is delivering slower than alerts arrive — the remote copy is dropped
// rather than blocking the caller; the caller is expected to log the
// returned error (see AuditWatcher.handleLine / ebpf.Watcher.Run), since a
// full delivery queue must never be a silent gap in an already-fired alert.
// The local record exists by then either way. With dedupe enabled, an alert
// identical to one already sent within the window is counted instead of
// queued, so a flood of copies can neither fill the queue nor push a distinct
// alert out of it.
func (s *AsyncShipper) Ship(ctx context.Context, a Alert) error {
	var errs []error
	if s.local != nil {
		if err := s.local.Ship(ctx, a); err != nil {
			errs = append(errs, fmt.Errorf("local: %w", err))
		}
	}
	if s.inner != nil {
		if err := s.enqueue(a); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *AsyncShipper) enqueue(a Alert) error {
	if s.dedupe != nil {
		repeats, send := s.dedupe.admit(a, s.now())
		if !send {
			return nil
		}
		a.SuppressedRepeats = repeats
	}
	// High-priority kinds use the reserved queue so a flood of ordinary alerts
	// that fills s.queue cannot make a tamper or enforcement-down alert drop.
	// Both enqueues stay non-blocking; each queue drops (and reports) on its own.
	if a.Kind.highPriority() {
		if !s.priority.push(a) {
			return fmt.Errorf("vsockwatch: priority ship queue full (size %d), %s alert dropped", s.priority.size, a.Kind)
		}
		return nil
	}
	select {
	case s.queue <- a:
		return nil
	default:
		return fmt.Errorf("vsockwatch: ship queue full (size %d), alert dropped", cap(s.queue))
	}
}

// next returns the next queued alert without blocking, reserved queue first.
func (s *AsyncShipper) next() (Alert, bool) {
	if a, ok := s.priority.pop(); ok {
		return a, true
	}
	select {
	case a := <-s.queue:
		return a, true
	default:
		return Alert{}, false
	}
}

// Run drains the queue and delivers each Alert via inner until ctx is
// canceled, then makes a best-effort attempt (bounded by shipDrainTimeout)
// to flush whatever is still queued before returning — an alert Ship already
// accepted should not be silently lost just because shutdown began a moment
// later.
func (s *AsyncShipper) Run(ctx context.Context) error {
	var flushC <-chan time.Time
	if s.dedupe != nil {
		t := time.NewTicker(s.dedupe.window)
		defer t.Stop()
		flushC = t.C
	}
	// deliverOne delivers a and reports whether Run must stop because shutdown
	// interrupted it.
	deliverOne := func(a Alert) bool {
		if err := s.deliver(ctx, a); err != nil && ctx.Err() != nil {
			// Interrupted by shutdown mid-retry (or before the first
			// attempt): not delivered, so give it the drain's fresh,
			// bounded context rather than losing it.
			s.drain(a) //nolint:contextcheck
			return true
		}
		return false
	}
	for {
		// The reserved queue always goes first: a ready priority alert is taken
		// before any ordinary one, whichever of them the select below would
		// have picked at random.
		if a, ok := s.next(); ok {
			if deliverOne(a) {
				return ctx.Err()
			}
			continue
		}
		select {
		case <-s.priority.wake:
			// A priority alert arrived: the loop top delivers it.
		case a := <-s.queue:
			if deliverOne(a) {
				return ctx.Err()
			}
		case <-flushC:
			s.flushDedupe(ctx)
		case <-ctx.Done():
			// drain() deliberately does not take ctx (already canceled here)
			// -- it uses its own independent context internally so a
			// best-effort final delivery isn't killed by the same
			// cancellation it's racing. Same false-positive shape as
			// main.go's fatalShutdown; see that nolint for precedent.
			s.drain() //nolint:contextcheck
			return ctx.Err()
		}
	}
}

// flushDedupe delivers, for every dedupe entry whose window has closed with
// suppressed copies outstanding, one alert carrying that count. Without it a
// burst followed by silence would take its repeat count to the grave: the
// count normally rides on the NEXT identical alert, which may never come.
func (s *AsyncShipper) flushDedupe(ctx context.Context) {
	if s.dedupe == nil || s.inner == nil {
		return
	}
	for _, a := range s.dedupe.expire(s.now()) {
		_ = s.deliver(ctx, a)
	}
}

// deliver sends a via inner, retrying per s.retry. It logs a final failure
// itself and also returns it, so Run can tell a shutdown interruption from an
// ordinary delivery failure.
func (s *AsyncShipper) deliver(ctx context.Context, a Alert) error {
	err := s.retry.do(ctx, func() error { return s.inner.Ship(ctx, a) })
	if err != nil {
		slog.Error("vsockwatch.ship.delivery_failed", "kind", a.Kind, "detector", a.Detector, "error", err)
	}
	return err
}

// drain makes a bounded best-effort delivery attempt for pending and
// whatever is left in the queues (reserved queue first) at shutdown, using an independent context
// (not the one Run was canceled with) so delivery isn't killed by the same
// cancellation it's racing — the same pattern main.go's fatalShutdown uses
// for its own final alert. The whole drain, retries included, is bounded by
// shipDrainTimeout.
func (s *AsyncShipper) drain(pending ...Alert) {
	ctx, cancel := context.WithTimeout(context.Background(), shipDrainTimeout)
	defer cancel()
	for _, a := range pending {
		_ = s.deliver(ctx, a)
	}
	for {
		a, ok := s.next()
		if !ok {
			return
		}
		_ = s.deliver(ctx, a)
		if ctx.Err() != nil {
			if n := s.priority.len() + len(s.queue); n > 0 {
				slog.Error("vsockwatch.ship.drain_timed_out", "queued_undelivered", n)
			}
			return
		}
	}
}

// priorityLane is the reserved queue for high-priority alerts. Unlike the
// ordinary queue it COALESCES: at most one pending alert per coalescing key, and
// a newer alert with the same key replaces the pending one in place (latest
// wins, so the freshest counts are what get delivered) instead of taking
// another slot. Some high-priority alerts are produced at a rate an attacker
// drives (a connect flood makes the ring-buffer drop monitor emit a distinct
// alert per poll, each carrying new counts); without coalescing they would fill
// the lane and crowd out the alerts it exists for. Delivery order is
// first-queued-first-delivered among distinct keys; a replacement keeps its
// predecessor's position. When the lane is full of distinct keys a new key is
// refused (the caller reports the drop).
type priorityLane struct {
	size int
	// wake is signalled (never blocking) when an alert is pushed, so the Run
	// loop wakes to deliver it.
	wake chan struct{}

	mu      sync.Mutex
	order   []string
	pending map[string]Alert
}

func newPriorityLane(size int) *priorityLane {
	return &priorityLane{size: size, wake: make(chan struct{}, 1), pending: make(map[string]Alert)}
}

// push queues a, replacing a pending alert with the same coalescing key. It
// reports false (a is dropped) when a is a new key and the lane is full.
func (l *priorityLane) push(a Alert) bool {
	key := coalesceKey(a)
	l.mu.Lock()
	if _, ok := l.pending[key]; ok {
		l.pending[key] = a
	} else {
		if len(l.order) >= l.size {
			l.mu.Unlock()
			return false
		}
		l.order = append(l.order, key)
		l.pending[key] = a
	}
	l.mu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
	return true
}

// pop removes and returns the oldest pending alert.
func (l *priorityLane) pop() (Alert, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.order) == 0 {
		return Alert{}, false
	}
	key := l.order[0]
	l.order = l.order[1:]
	a := l.pending[key]
	delete(l.pending, key)
	return a, true
}

func (l *priorityLane) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.order)
}

// coalesceKey is the identity under which the reserved lane replaces a pending
// alert: kind, detector and reason text with every run of ASCII digits replaced
// by "N". Alerts that differ only in the counts they carry (the ring-buffer drop
// alert's delta and total, an audit lag in seconds) share a key; different
// reason text never does, so one reason cannot overwrite another. It is computed
// here, from the Alert alone, so the alert constructors stay unchanged.
func coalesceKey(a Alert) string {
	return string(a.Kind) + "\x00" + string(a.Detector) + "\x00" + digitRun.ReplaceAllString(a.Reason, "N")
}

var digitRun = regexp.MustCompile(`[0-9]+`)

// permanentError is implemented by delivery errors that retrying cannot fix.
type permanentError interface{ Permanent() bool }

// isPermanent reports whether err (or anything it wraps) says retrying is
// pointless.
func isPermanent(err error) bool {
	var pe permanentError
	return errors.As(err, &pe) && pe.Permanent()
}

// do runs op, retrying a failure per p. The loop checks ctx before every
// attempt, waits out each backoff in a select on ctx.Done (never a bare
// sleep), and jitters the wait so many shippers recovering from one outage do
// not retry in lockstep.
func (p RetryPolicy) do(ctx context.Context, op func() error) error {
	var err error
	for attempt := 1; ; attempt++ {
		if cerr := ctx.Err(); cerr != nil {
			return errors.Join(err, cerr)
		}
		err = op()
		if err == nil || isPermanent(err) || attempt >= p.MaxAttempts {
			return err
		}
		timer := time.NewTimer(p.backoff(attempt))
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(err, ctx.Err())
		case <-timer.C:
		}
	}
}

// backoff is the wait after the given (1-based) failed attempt: Base doubled
// per attempt, capped at Max, then jittered into [d/2, d].
func (p RetryPolicy) backoff(attempt int) time.Duration {
	d := p.Base
	for i := 1; i < attempt && (p.Max <= 0 || d < p.Max); i++ {
		d *= 2
	}
	if p.Max > 0 && d > p.Max {
		d = p.Max
	}
	if d <= 1 {
		return d
	}
	half := d / 2
	// #nosec G404 -- retry jitter only needs to decorrelate retries, not resist prediction.
	return half + time.Duration(rand.Int64N(int64(d-half)+1))
}

// dedupeMaxKeys bounds the dedupe table so a flood of DISTINCT alerts cannot
// grow it without limit; past it, new keys simply bypass dedupe (they are
// sent), which fails toward more alerts, never fewer.
const dedupeMaxKeys = 1024

// dedupeEntry tracks one alert identity inside its window.
type dedupeEntry struct {
	start      time.Time
	suppressed int
	// first is the alert that opened the window, kept so flush can re-send it
	// with the final count.
	first Alert
}

// dedupeTable suppresses repeats of an identical alert within a window.
// The first alert of an identity is sent at once; later ones inside the window
// are only counted. The count is attached to the next delivery of that
// identity (first alert after the window) or, if none comes, to a flush.
type dedupeTable struct {
	window time.Duration

	mu      sync.Mutex
	entries map[string]*dedupeEntry
}

func newDedupeTable(window time.Duration) *dedupeTable {
	return &dedupeTable{window: window, entries: make(map[string]*dedupeEntry)}
}

// dedupeKey is the alert's identity: kind, detector, pid, exe and target.
// An alert not about a specific process (detector tampering has neither pid nor
// exe) has nothing else to tell two of them apart, so its reason joins the key.
func dedupeKey(a Alert) string {
	key := string(a.Kind) + "\x00" + string(a.Detector) + "\x00" + strconv.FormatUint(uint64(a.PID), 10) +
		"\x00" + a.Exe + "\x00" + a.Target
	if a.PID == 0 && a.Exe == "" {
		key += "\x00" + a.Reason
	}
	return key
}

// admit reports whether a should be sent now and, if so, how many identical
// alerts were suppressed since this identity was last sent.
func (t *dedupeTable) admit(a Alert, now time.Time) (repeats int, send bool) {
	key := dedupeKey(a)
	t.mu.Lock()
	defer t.mu.Unlock()

	if e, ok := t.entries[key]; ok {
		if now.Sub(e.start) < t.window {
			e.suppressed++
			return 0, false
		}
		repeats = e.suppressed
		t.entries[key] = &dedupeEntry{start: now, first: a}
		return repeats, true
	}
	if len(t.entries) >= dedupeMaxKeys {
		t.expireLocked(now) // only reclaims space; the returned flushes are not needed here
		if len(t.entries) >= dedupeMaxKeys {
			return 0, true
		}
	}
	t.entries[key] = &dedupeEntry{start: now, first: a}
	return 0, true
}

// expire removes entries whose window has closed and returns, for each one
// with suppressed copies, a copy of its first alert carrying that count.
func (t *dedupeTable) expire(now time.Time) []Alert {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.expireLocked(now)
}

func (t *dedupeTable) expireLocked(now time.Time) []Alert {
	var flush []Alert
	for k, e := range t.entries {
		if now.Sub(e.start) < t.window {
			continue
		}
		delete(t.entries, k)
		if e.suppressed > 0 {
			a := e.first
			a.SuppressedRepeats = e.suppressed
			flush = append(flush, a)
		}
	}
	return flush
}
