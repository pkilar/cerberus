package ebpf

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkilar/cerberus/vsockwatch"
)

// recordShipper captures every shipped Alert for assertions.
type recordShipper struct {
	mu     sync.Mutex
	alerts []vsockwatch.Alert
}

func (r *recordShipper) Ship(_ context.Context, a vsockwatch.Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alerts = append(r.alerts, a)
	return nil
}

func (r *recordShipper) snapshot() []vsockwatch.Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]vsockwatch.Alert(nil), r.alerts...)
}

// scriptedCounter returns successive values (or errors) from a script, then
// repeats the last one.
type scriptedCounter struct {
	vals []uint64
	errs []error
	i    int
}

func (s *scriptedCounter) read() (uint64, error) {
	i := min(s.i, len(s.vals)-1)
	s.i++
	var err error
	if i < len(s.errs) {
		err = s.errs[i]
	}
	return s.vals[i], err
}

func TestDropMonitor_NoIncreaseNoAlert(t *testing.T) {
	sh := &recordShipper{}
	c := &scriptedCounter{vals: []uint64{0, 0, 0}}
	m := &dropMonitor{read: c.read, program: "tracepoint", shipper: sh}
	for range 3 {
		m.poll(t.Context())
	}
	if got := sh.snapshot(); len(got) != 0 {
		t.Fatalf("shipped %d alerts with a flat drop counter, want 0: %+v", len(got), got)
	}
}

func TestDropMonitor_IncreaseShipsTamperAlertWithDelta(t *testing.T) {
	sh := &recordShipper{}
	c := &scriptedCounter{vals: []uint64{0, 7, 7, 10}}
	m := &dropMonitor{read: c.read, program: "tracepoint", shipper: sh}
	for range 4 {
		m.poll(t.Context())
	}
	got := sh.snapshot()
	if len(got) != 2 {
		t.Fatalf("shipped %d alerts, want 2 (one per increase): %+v", len(got), got)
	}
	for _, a := range got {
		if a.Kind != vsockwatch.KindDetectorTamper {
			t.Errorf("alert kind = %q, want %q (dropped events are a blind spot, tamper-class)", a.Kind, vsockwatch.KindDetectorTamper)
		}
		if a.Detector != vsockwatch.SourceEBPF {
			t.Errorf("alert detector = %q, want %q", a.Detector, vsockwatch.SourceEBPF)
		}
		if a.Severity != "critical" {
			t.Errorf("alert severity = %q, want critical", a.Severity)
		}
		if !strings.Contains(a.Reason, "tracepoint") {
			t.Errorf("alert reason %q does not name the program", a.Reason)
		}
	}
	if !strings.Contains(got[0].Reason, "7 ") || !strings.Contains(got[1].Reason, "3 ") {
		t.Errorf("reasons should carry the per-poll delta (7 then 3): %q, %q", got[0].Reason, got[1].Reason)
	}
}

func TestDropMonitor_ReadErrorKeepsBaseline(t *testing.T) {
	sh := &recordShipper{}
	c := &scriptedCounter{
		vals: []uint64{5, 0, 5},
		errs: []error{nil, errors.New("map gone"), nil},
	}
	m := &dropMonitor{read: c.read, program: "lsm", shipper: sh}
	m.poll(t.Context()) // 0 -> 5: one alert
	m.poll(t.Context()) // read error: must not reset the baseline to 0
	m.poll(t.Context()) // still 5: no new alert
	if got := sh.snapshot(); len(got) != 1 {
		t.Fatalf("shipped %d alerts, want 1: %+v", len(got), got)
	}
}

func TestDropMonitor_RunPollsOnInterval(t *testing.T) {
	sh := &recordShipper{}
	c := &scriptedCounter{vals: []uint64{0, 4}}
	m := &dropMonitor{read: c.read, program: "tracepoint", shipper: sh}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { m.run(ctx, 5*time.Millisecond); close(done) }()
	deadline := time.After(2 * time.Second)
	for len(sh.snapshot()) == 0 {
		select {
		case <-deadline:
			t.Fatal("run never shipped the drop alert")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("run did not return after ctx cancel")
	}
}
