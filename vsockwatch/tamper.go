package vsockwatch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// This file implements the "detection tampering" meta-alert from
// docs/vsock-connect-detection.md §4.4: a genuine root attacker CAN disable
// either detector (stop this process, or `auditctl -D`/remove the audit
// rule), so doing so must itself be loud. Neither check here is unbeatable —
// an attacker who also kills this process outright silences both — but see
// §4.4 and §8: pairing this with an EXTERNAL dead-man's-switch heartbeat
// (Heartbeat, below) covers that case, since the absence of a heartbeat is
// judged by a system the host does not control.

// AuditRuleKey is the -k value the auditctl rule in
// docs/vsock-connect-detection.md is installed with. Used both to install
// the rule (packaging, not this package's concern) and to verify it's still
// present.
const AuditRuleKey = "cerberus_vsock_watch"

// listAuditRules runs `auditctl -l` and returns its stdout lines. Declared as
// a var so tests can substitute a fake without invoking a real auditctl
// binary (which requires CAP_AUDIT_CONTROL and won't be present in most
// dev/CI environments).
var listAuditRules = func(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(ctx, "auditctl", "-l").Output()
	if err != nil {
		return nil, fmt.Errorf("vsockwatch: auditctl -l: %w", err)
	}
	return strings.Split(string(out), "\n"), nil
}

// AuditStatus is the part of `auditctl -s` the tamper check reads.
type AuditStatus struct {
	// Enabled is the kernel audit switch: 0 off, 1 on, 2 on and immutable
	// (changing it needs a reboot).
	Enabled uint64
	// PID is the pid of the registered audit daemon; 0 means none, so records
	// go to the kernel log (or are dropped), not to audit.log.
	PID uint64
	// Lost counts records the kernel dropped (backlog full), since boot or the
	// last `auditctl --reset-lost`.
	Lost         uint64
	Backlog      uint64
	BacklogLimit uint64
}

// auditStatus runs `auditctl -s`. Declared as a var for the same reason as
// listAuditRules.
var auditStatus = func(ctx context.Context) (AuditStatus, error) {
	out, err := exec.CommandContext(ctx, "auditctl", "-s").Output()
	if err != nil {
		return AuditStatus{}, fmt.Errorf("vsockwatch: auditctl -s: %w", err)
	}
	return parseAuditStatus(string(out))
}

// parseAuditStatus parses `auditctl -s` output: one `key value...` pair per
// line (e.g. `enabled 1`, `pid 877`, `lost 0`, `backlog_limit 8192`, and
// `loginuid_immutable 0 unlocked`, whose first value is the number). Unknown
// keys are ignored; enabled, pid and lost are required, since a status that
// lacks them says nothing about tampering.
func parseAuditStatus(out string) (AuditStatus, error) {
	var st AuditStatus
	seen := make(map[string]bool)
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		var dst *uint64
		switch fields[0] {
		case "enabled":
			dst = &st.Enabled
		case "pid":
			dst = &st.PID
		case "lost":
			dst = &st.Lost
		case "backlog":
			dst = &st.Backlog
		case "backlog_limit":
			dst = &st.BacklogLimit
		default:
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return AuditStatus{}, fmt.Errorf("vsockwatch: auditctl -s: bad %s value %q", fields[0], fields[1])
		}
		*dst = v
		seen[fields[0]] = true
	}
	for _, k := range []string{"enabled", "pid", "lost"} {
		if !seen[k] {
			return AuditStatus{}, errors.New("vsockwatch: auditctl -s: no " + k + " line in output")
		}
	}
	return st, nil
}

// AuditRulePresent reports whether any auditctl rule carries AuditRuleKey.
func AuditRulePresent(ctx context.Context) (bool, error) {
	lines, err := listAuditRules(ctx)
	if err != nil {
		return false, err
	}
	for _, line := range lines {
		if strings.Contains(line, "key="+AuditRuleKey) || strings.Contains(line, "-k "+AuditRuleKey) {
			return true, nil
		}
	}
	return false, nil
}

// TamperWatch periodically checks that audit-based detection is still
// working, shipping a KindDetectorTamper alert (detector=SourceAuditd) for
// each of:
//
//   - the auditd rule having disappeared after having been observed present;
//   - the kernel audit switch going from on (1, 2) to off (0): `auditctl -e 0`
//     leaves the rules listed but stops all records;
//   - the registered audit daemon going away (`pid` from non-zero to 0): the
//     rules still match but nothing is written to the log;
//   - the kernel's lost-record counter growing (records dropped because the
//     backlog filled), at most one alert per auditLostAlertInterval.
//
// Each transition alerts once and re-arms when the condition clears. It
// intentionally does not alert for a state it never saw healthy (e.g. auditd
// isn't installed on this host at all, or this watcher started before the rule
// was installed) — that's a deployment gap to catch at rollout time
// (docs/vsock-connect-detection.md §6 testing plan), not an in-flight
// tampering event. A failing auditctl is "unknown", never tampering.
type TamperWatch struct {
	Shipper  Shipper
	Interval time.Duration

	// now is the clock for the lost-record rate limit; nil means time.Now.
	now func() time.Time

	everPresent bool

	enabledArmed bool // the audit switch was observed on
	pidArmed     bool // an audit daemon was observed registered

	lostSeen      bool   // lostBaseline is valid
	lostBaseline  uint64 // counter value as of the last alert (or the first/lowest reading)
	lastLostAlert time.Time
}

// auditLostAlertInterval is the minimum spacing of lost-record alerts.
const auditLostAlertInterval = 5 * time.Minute

// RunAuditRuleCheck blocks, checking on Interval until ctx is canceled. A
// check failure (e.g. auditctl not installed) is treated as "unknown", not
// as tampering — see the type doc.
func (t *TamperWatch) RunAuditRuleCheck(ctx context.Context) error {
	interval := t.Interval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			t.check(ctx)
		}
	}
}

// check runs one round of every tamper check.
func (t *TamperWatch) check(ctx context.Context) {
	t.checkRule(ctx)
	t.checkStatus(ctx)
}

func (t *TamperWatch) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// checkStatus reads `auditctl -s` and alerts on the transitions described on
// TamperWatch. A failing auditctl changes nothing.
func (t *TamperWatch) checkStatus(ctx context.Context) {
	st, err := auditStatus(ctx)
	if err != nil {
		return
	}

	if st.Enabled != 0 {
		t.enabledArmed = true
	} else if t.enabledArmed {
		t.enabledArmed = false
		t.ship(ctx, "the kernel audit switch was turned off (auditctl -e 0): the rules are still listed but no records are produced")
	}

	if st.PID != 0 {
		t.pidArmed = true
	} else if t.pidArmed {
		t.pidArmed = false
		t.ship(ctx, "the audit daemon is no longer registered with the kernel (audit pid 0): nothing is being written to the audit log")
	}

	switch {
	case !t.lostSeen || st.Lost < t.lostBaseline:
		// First reading, or the counter was reset (auditctl --reset-lost,
		// reboot): a new baseline, not evidence of loss.
		t.lostSeen, t.lostBaseline = true, st.Lost
	case st.Lost > t.lostBaseline:
		now := t.clock()
		if !t.lastLostAlert.IsZero() && now.Sub(t.lastLostAlert) < auditLostAlertInterval {
			return // rate limited; the baseline stays, so the next alert reports the whole growth
		}
		delta := st.Lost - t.lostBaseline
		t.lostBaseline, t.lastLostAlert = st.Lost, now
		t.ship(ctx, fmt.Sprintf("the kernel dropped %d audit records since the last report (lost=%d, backlog=%d of %d): "+
			"vsock connects in that window may be unobserved; see docs/vsock-connect-detection.md on -b and -f",
			delta, st.Lost, st.Backlog, st.BacklogLimit))
	}
}

func (t *TamperWatch) checkRule(ctx context.Context) {
	present, err := AuditRulePresent(ctx)
	if err != nil {
		return // auditctl unavailable/erroring; not evidence of tampering
	}
	if present {
		t.everPresent = true
		return
	}
	if t.everPresent {
		// Only alert once per disappearance, not on every tick, so a
		// sustained outage doesn't spam the alert channel. Re-arms once the
		// rule is observed present again.
		t.everPresent = false
		t.ship(ctx, fmt.Sprintf("auditctl rule with key=%s is no longer present (was present at a prior check)", AuditRuleKey))
	}
}

func (t *TamperWatch) ship(ctx context.Context, reason string) {
	if t.Shipper == nil {
		return
	}
	if err := t.Shipper.Ship(ctx, NewTamperAlert(SourceAuditd, reason)); err != nil {
		slog.Error("vsockwatch.ship.failed", "detector", SourceAuditd, "error", err)
	}
}

// Heartbeat periodically pings an external URL so a monitoring system NOT
// running on this host can alert on the heartbeat's absence — the strongest
// tamper signal available, since it doesn't depend on the (possibly
// compromised) host to self-report anything at all. See
// docs/vsock-connect-detection.md §4.4 and §8.
type Heartbeat struct {
	URL      string
	Client   httpDoer
	Interval time.Duration
	// Healthy, if set, gates every ping: while it returns false the tick is
	// skipped, so the external dead-man's-switch goes red whenever a
	// configured detector is down rather than a bare "process is alive" ping
	// masking a blinded watcher. Nil means always ping (liveness only).
	Healthy func() bool
}

type httpDoer interface {
	Do(ctx context.Context, url string) error
}

// Run blocks, POSTing a heartbeat on Interval until ctx is canceled. A single
// failed ping is logged (via the returned error, up to the caller) but does
// not stop the loop — a transient network blip must not stop future
// heartbeats from at least being attempted.
func (h *Heartbeat) Run(ctx context.Context, onError func(error)) error {
	interval := h.Interval
	if interval <= 0 {
		interval = 60 * time.Second
	}
	client := h.Client
	if client == nil {
		client = defaultHeartbeatClient{}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	suppressed := false
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if h.Healthy != nil && !h.Healthy() {
				// Log on the transition only, not every tick.
				if !suppressed {
					slog.Warn("vsockwatch.heartbeat.suppressed",
						"reason", "a configured detector is not running; withholding the heartbeat so the external monitor alerts")
					suppressed = true
				}
				continue
			}
			if suppressed {
				slog.Info("vsockwatch.heartbeat.resumed")
				suppressed = false
			}
			if err := client.Do(ctx, h.URL); err != nil && onError != nil {
				onError(err)
			}
		}
	}
}
