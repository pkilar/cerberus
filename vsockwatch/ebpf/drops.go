package ebpf

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	cilium "github.com/cilium/ebpf"

	"github.com/pkilar/cerberus/vsockwatch"
)

// defaultDropPollInterval is how often the kernel-side drop counter is read
// when a Watcher/LSMGuard leaves DropPollInterval zero.
const defaultDropPollInterval = 5 * time.Second

// Both BPF programs bump a per-CPU counter ("drops" map) whenever
// bpf_ringbuf_reserve fails: a full ring buffer discards the event with no
// signal to userspace, which is a detection blind spot (an attacker who can
// flood connect() calls can hide one in the noise). dropMonitor turns that
// counter into a loud alert.

// dropMonitor polls a cumulative kernel-side drop counter and ships a
// tamper-class alert whenever it increases.
type dropMonitor struct {
	// read returns the cumulative number of dropped events. Injected so the
	// delta logic is testable without a privileged BPF load.
	read func() (uint64, error)
	// program names which BPF program the counter belongs to ("tracepoint" or
	// "lsm"), for the log line and alert text.
	program string
	shipper vsockwatch.Shipper
	// last is the previous successful reading; only touched by poll, which
	// run calls from a single goroutine.
	last uint64
}

// poll reads the counter once and reports any increase since the last
// successful read. A read error keeps the previous baseline (so a transient
// failure can neither hide drops nor replay old ones as new).
func (m *dropMonitor) poll(ctx context.Context) {
	total, err := m.read()
	if err != nil {
		slog.Warn("vsockwatch.ringbuf.drops.read_failed", "program", m.program, "error", err)
		return
	}
	if total < m.last {
		// A per-CPU sum can only fall if the map was recreated; re-baseline
		// rather than computing a wrapped delta.
		m.last = total
		return
	}
	delta := total - m.last
	if delta == 0 {
		return
	}
	m.last = total

	slog.Warn("vsockwatch.ringbuf.dropped", "program", m.program, "dropped", delta, "dropped_total", total)
	if m.shipper == nil {
		return
	}
	reason := fmt.Sprintf("%s ring buffer dropped %d event(s) since the last check (%d total): "+
		"connect events were lost, so detection has a blind spot", m.program, delta, total)
	if err := m.shipper.Ship(ctx, vsockwatch.NewTamperAlert(vsockwatch.SourceEBPF, reason)); err != nil {
		slog.Error("vsockwatch.ship.failed", "program", m.program, "error", err)
	}
}

// run polls every interval until ctx is done.
func (m *dropMonitor) run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultDropPollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.poll(ctx)
		}
	}
}

// perCPUDropCounter returns a read func summing m's single per-CPU slot
// (key 0) across all CPUs.
func perCPUDropCounter(m *cilium.Map) func() (uint64, error) {
	return func() (uint64, error) {
		var perCPU []uint64
		if err := m.Lookup(uint32(0), &perCPU); err != nil {
			return 0, fmt.Errorf("reading drops map: %w", err)
		}
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		return sum, nil
	}
}
