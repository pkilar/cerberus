package vsockwatch

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func withFakeAuditRules(t *testing.T, sequence [][]string) {
	t.Helper()
	i := 0
	orig := listAuditRules
	listAuditRules = func(context.Context) ([]string, error) {
		if i >= len(sequence) {
			i = len(sequence) - 1
		}
		lines := sequence[i]
		i++
		return lines, nil
	}
	t.Cleanup(func() { listAuditRules = orig })
}

func TestAuditRulePresent(t *testing.T) {
	withFakeAuditRules(t, [][]string{
		{`-a always,exit -F arch=b64 -S connect -k cerberus_vsock_watch`},
	})
	present, err := AuditRulePresent(context.Background())
	if err != nil {
		t.Fatalf("AuditRulePresent: %v", err)
	}
	if !present {
		t.Error("expected the rule to be reported present")
	}
}

func TestAuditRulePresent_NotPresent(t *testing.T) {
	withFakeAuditRules(t, [][]string{
		{`-a always,exit -F arch=b64 -S execve -k some_other_rule`},
	})
	present, err := AuditRulePresent(context.Background())
	if err != nil {
		t.Fatalf("AuditRulePresent: %v", err)
	}
	if present {
		t.Error("expected the rule to be reported absent")
	}
}

func TestTamperWatch_AlertsOnDisappearance(t *testing.T) {
	withFakeAuditRules(t, [][]string{
		{`-k cerberus_vsock_watch`}, // present
		{`-k cerberus_vsock_watch`}, // still present
		{`-k some_other_rule`},      // disappeared -> alert
		{`-k some_other_rule`},      // stays absent -> no repeat alert
	})
	withFakeAuditStatus(t, nil)
	shipper := &fakeShipper{}
	tw := &TamperWatch{Shipper: shipper, Interval: 5 * time.Millisecond}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_ = tw.RunAuditRuleCheck(ctx)

	if shipper.count() != 1 {
		t.Fatalf("got %d tamper alerts, want exactly 1 (no repeat spam)", shipper.count())
	}
	if shipper.alerts[0].Kind != KindDetectorTamper {
		t.Errorf("Kind = %q, want %q", shipper.alerts[0].Kind, KindDetectorTamper)
	}
	if shipper.alerts[0].Detector != SourceAuditd {
		t.Errorf("Detector = %q, want %q", shipper.alerts[0].Detector, SourceAuditd)
	}
}

func TestTamperWatch_NeverPresent_NoAlert(t *testing.T) {
	withFakeAuditRules(t, [][]string{
		{`-k some_other_rule`},
		{`-k some_other_rule`},
	})
	withFakeAuditStatus(t, nil)
	shipper := &fakeShipper{}
	tw := &TamperWatch{Shipper: shipper, Interval: 5 * time.Millisecond}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_ = tw.RunAuditRuleCheck(ctx)

	if shipper.count() != 0 {
		t.Fatalf("got %d alerts, want 0 (rule was never observed present, so absence isn't tampering)", shipper.count())
	}
}

// withFakeAuditStatus replaces `auditctl -s` with a scripted sequence (the last
// entry repeats). A nil sequence makes every call fail, i.e. "unknown".
func withFakeAuditStatus(t *testing.T, sequence []AuditStatus) *int {
	t.Helper()
	calls := 0
	orig := auditStatus
	auditStatus = func(context.Context) (AuditStatus, error) {
		calls++
		if len(sequence) == 0 {
			return AuditStatus{}, errors.New("auditctl not available")
		}
		return sequence[min(calls, len(sequence))-1], nil
	}
	t.Cleanup(func() { auditStatus = orig })
	return &calls
}

// status builds a healthy AuditStatus with the given fields overridden.
func status(enabled, pid, lost uint64) AuditStatus {
	return AuditStatus{Enabled: enabled, PID: pid, Lost: lost, BacklogLimit: 8192}
}

// statusTamperWatch returns a TamperWatch whose rule check always sees the
// rule present (so only the status checks can alert) and a settable clock.
func statusTamperWatch(t *testing.T) (*TamperWatch, *fakeShipper, *fakeClock) {
	t.Helper()
	withFakeAuditRules(t, [][]string{{`-k cerberus_vsock_watch`}})
	clk := newFakeClock()
	ship := &fakeShipper{}
	return &TamperWatch{Shipper: ship, now: clk.Now}, ship, clk
}

func runStatuses(t *testing.T, tw *TamperWatch, seq ...AuditStatus) {
	t.Helper()
	withFakeAuditStatus(t, seq)
	for range seq {
		tw.check(t.Context())
	}
}

func TestParseAuditStatus_RealOutput(t *testing.T) {
	out := `enabled 1
failure 1
pid 877
rate_limit 0
backlog_limit 8192
lost 3
backlog 5
backlog_wait_time 60000
backlog_wait_time_actual 0
loginuid_immutable 0 unlocked
`
	got, err := parseAuditStatus(out)
	if err != nil {
		t.Fatalf("parseAuditStatus: %v", err)
	}
	want := AuditStatus{Enabled: 1, PID: 877, Lost: 3, Backlog: 5, BacklogLimit: 8192}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestParseAuditStatus_Rejects(t *testing.T) {
	good := "enabled 2\npid 1\nlost 0\n"
	if _, err := parseAuditStatus(good); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, out := range map[string]string{
		"empty":           "",
		"no enabled":      "pid 1\nlost 0\n",
		"no pid":          "enabled 1\nlost 0\n",
		"no lost":         "enabled 1\npid 1\n",
		"enabled not int": "enabled yes\npid 1\nlost 0\n",
		"lost negative":   "enabled 1\npid 1\nlost -1\n",
		"error text":      "Error - audit support not in kernel\n",
	} {
		if st, err := parseAuditStatus(out); err == nil {
			t.Errorf("%s: parsed as %+v, want an error", name, st)
		}
	}
}

func TestTamperWatch_AuditDisabled_AlertsOnceAndRearms(t *testing.T) {
	tw, ship, _ := statusTamperWatch(t)
	runStatuses(t, tw,
		status(1, 10, 0), // armed
		status(0, 10, 0), // auditctl -e 0: alert
		status(0, 10, 0), // stays off: no repeat
		status(2, 10, 0), // enabled again (immutable): re-arm
		status(0, 10, 0), // off again: second alert
	)
	tm := ship.tamperAlerts()
	if len(tm) != 2 {
		t.Fatalf("got %d tamper alerts, want 2 (one per transition to disabled): %+v", len(tm), tm)
	}
	for _, a := range tm {
		if a.Detector != SourceAuditd || !strings.Contains(a.Reason, "turned off") {
			t.Errorf("alert %+v: want detector auditd and a reason naming the disabled switch", a)
		}
	}
}

func TestTamperWatch_AuditDisabled_NeverEnabledNoAlert(t *testing.T) {
	tw, ship, _ := statusTamperWatch(t)
	runStatuses(t, tw, status(0, 10, 0), status(0, 10, 0))
	if n := len(ship.tamperAlerts()); n != 0 {
		t.Errorf("got %d alerts, want 0 for audit that was never observed enabled", n)
	}
}

func TestTamperWatch_AuditDaemonGone_AlertsOnceAndRearms(t *testing.T) {
	tw, ship, _ := statusTamperWatch(t)
	runStatuses(t, tw,
		status(1, 877, 0), // armed
		status(1, 0, 0),   // daemon gone: alert
		status(1, 0, 0),   // no repeat
		status(1, 912, 0), // restarted under a new pid: re-arm, no alert
		status(1, 0, 0),   // gone again: second alert
	)
	tm := ship.tamperAlerts()
	if len(tm) != 2 {
		t.Fatalf("got %d tamper alerts, want 2: %+v", len(tm), tm)
	}
	for _, a := range tm {
		if !strings.Contains(a.Reason, "daemon") {
			t.Errorf("alert reason %q does not name the audit daemon", a.Reason)
		}
	}
}

func TestTamperWatch_AuditDaemonNeverSeenNoAlert(t *testing.T) {
	tw, ship, _ := statusTamperWatch(t)
	runStatuses(t, tw, status(1, 0, 0), status(1, 0, 0))
	if n := len(ship.tamperAlerts()); n != 0 {
		t.Errorf("got %d alerts, want 0 when a daemon was never registered", n)
	}
}

func TestTamperWatch_LostRecords(t *testing.T) {
	tw, ship, clk := statusTamperWatch(t)
	checks := func(lost uint64) {
		t.Helper()
		withFakeAuditStatus(t, []AuditStatus{status(1, 10, lost)})
		tw.check(t.Context())
	}

	checks(100) // first reading is the baseline
	if n := len(ship.tamperAlerts()); n != 0 {
		t.Fatalf("alert on the first reading (%d), want it only as a baseline", n)
	}
	checks(100) // unchanged
	clk.Advance(time.Minute)
	checks(130) // grew by 30: alert
	tm := ship.tamperAlerts()
	if len(tm) != 1 || !strings.Contains(tm[0].Reason, "30") {
		t.Fatalf("alerts = %+v, want one naming the delta of 30", tm)
	}
	clk.Advance(time.Minute)
	checks(140) // grew again 1 minute later: rate limited
	if n := len(ship.tamperAlerts()); n != 1 {
		t.Fatalf("got %d alerts inside the 5-minute limit, want 1", n)
	}
	clk.Advance(5 * time.Minute)
	checks(141) // limit elapsed: alert, with the growth since the last alert
	tm = ship.tamperAlerts()
	if len(tm) != 2 || !strings.Contains(tm[1].Reason, "11") {
		t.Fatalf("alerts = %+v, want a second one naming the delta of 11 since the last alert", tm)
	}
	clk.Advance(10 * time.Minute)
	checks(141) // no growth: silence
	if n := len(ship.tamperAlerts()); n != 2 {
		t.Errorf("got %d alerts with no growth, want 2", n)
	}
}

func TestTamperWatch_LostCounterReset(t *testing.T) {
	tw, ship, clk := statusTamperWatch(t)
	runStatuses(t, tw, status(1, 10, 500), status(1, 10, 0)) // `auditctl --reset-lost` or a reboot
	if n := len(ship.tamperAlerts()); n != 0 {
		t.Fatalf("got %d alerts for a counter that went down, want 0 (new baseline)", n)
	}
	clk.Advance(time.Minute)
	runStatuses(t, tw, status(1, 10, 4))
	tm := ship.tamperAlerts()
	if len(tm) != 1 || !strings.Contains(tm[0].Reason, "4") {
		t.Errorf("alerts = %+v, want one naming growth of 4 from the new baseline", tm)
	}
}

func TestTamperWatch_StatusFailureIsUnknownNotTampering(t *testing.T) {
	tw, ship, _ := statusTamperWatch(t)
	runStatuses(t, tw, status(1, 10, 0)) // armed
	withFakeAuditStatus(t, nil)          // auditctl -s now fails
	for range 3 {
		tw.check(t.Context())
	}
	if n := len(ship.tamperAlerts()); n != 0 {
		t.Fatalf("got %d alerts for a failing auditctl -s, want 0", n)
	}
	// The failures did not disarm anything: a real transition still alerts.
	runStatuses(t, tw, status(0, 10, 0))
	if n := len(ship.tamperAlerts()); n != 1 {
		t.Errorf("got %d alerts after the failures, want 1 for the disable", n)
	}
}

func TestTamperWatch_RuleAndStatusAlertsAreIndependent(t *testing.T) {
	withFakeAuditRules(t, [][]string{{`-k cerberus_vsock_watch`}, {`-k other`}})
	ship := &fakeShipper{}
	tw := &TamperWatch{Shipper: ship, now: newFakeClock().Now}
	runStatuses(t, tw, status(1, 10, 0), status(0, 0, 0))
	// Second check: rule gone, switch off and daemon gone: three alerts.
	if n := len(ship.tamperAlerts()); n != 3 {
		t.Errorf("got %d alerts, want 3 (rule, switch, daemon): %+v", n, ship.tamperAlerts())
	}
}

type fakeHeartbeatClient struct {
	calls int
	err   error
}

func (f *fakeHeartbeatClient) Do(context.Context, string) error {
	f.calls++
	return f.err
}

func TestHeartbeat_Run_PingsRepeatedly(t *testing.T) {
	client := &fakeHeartbeatClient{}
	h := &Heartbeat{URL: "http://example.invalid/heartbeat", Client: client, Interval: 5 * time.Millisecond}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	_ = h.Run(ctx, nil)

	if client.calls < 2 {
		t.Fatalf("got %d heartbeat calls, want at least 2", client.calls)
	}
}

func TestHeartbeat_Run_ErrorDoesNotStopLoop(t *testing.T) {
	client := &fakeHeartbeatClient{err: context.DeadlineExceeded}
	var errCount int
	h := &Heartbeat{URL: "http://example.invalid/heartbeat", Client: client, Interval: 5 * time.Millisecond}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	_ = h.Run(ctx, func(error) { errCount++ })

	if client.calls < 2 {
		t.Fatalf("got %d calls, want at least 2 despite errors", client.calls)
	}
	if errCount != client.calls {
		t.Errorf("onError called %d times, want %d (once per failed call)", errCount, client.calls)
	}
}

// TestHeartbeat_Run_SuppressedWhileUnhealthy: the external heartbeat is the
// signal that does not depend on this host reporting honestly, so it must go
// quiet -- turning the external monitor red -- while any configured detector
// is down, instead of being a bare liveness ping that keeps saying "fine".
func TestHeartbeat_Run_SuppressedWhileUnhealthy(t *testing.T) {
	client := &fakeHeartbeatClient{}
	h := &Heartbeat{
		URL:      "http://example.invalid/heartbeat",
		Client:   client,
		Interval: 5 * time.Millisecond,
		Healthy:  func() bool { return false },
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_ = h.Run(ctx, nil)

	if client.calls != 0 {
		t.Fatalf("got %d heartbeat calls while unhealthy, want 0", client.calls)
	}
}

func TestHeartbeat_Run_ResumesWhenHealthy(t *testing.T) {
	client := &fakeHeartbeatClient{}
	var healthy atomic.Bool
	h := &Heartbeat{
		URL:      "http://example.invalid/heartbeat",
		Client:   client,
		Interval: 5 * time.Millisecond,
		Healthy:  healthy.Load,
	}
	go func() {
		time.Sleep(25 * time.Millisecond)
		healthy.Store(true)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	_ = h.Run(ctx, nil)

	if client.calls < 1 {
		t.Fatal("no heartbeat sent after the detectors became healthy")
	}
}
