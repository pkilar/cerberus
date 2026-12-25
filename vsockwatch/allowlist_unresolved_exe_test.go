package vsockwatch

import (
	"errors"
	"math"
	"testing"
)

// The kernel records the uid at connect time, so a caller under another account
// stays blockable even when its executable can no longer be read.
func TestClassify_UnresolvedExe(t *testing.T) {
	const apiUID = 999
	tests := []struct {
		name   string
		source Source
		uid    uint32
		uidErr error
		want   Verdict
	}{
		{"ebpf foreign uid", SourceEBPF, 1000, nil, Anomalous},
		{"ebpf root", SourceEBPF, 0, nil, Anomalous},
		{"auditd foreign uid", SourceAuditd, 1000, nil, Anomalous},
		{"ebpf expected uid", SourceEBPF, apiUID, nil, Indeterminate},
		{"auditd expected uid", SourceAuditd, apiUID, nil, Indeterminate},
		// The audit parser reports a missing or malformed uid field as 0.
		{"auditd uid zero may be a missing field", SourceAuditd, 0, nil, Indeterminate},
		{"ebpf invalid uid", SourceEBPF, math.MaxUint32, nil, Indeterminate},
		{"auditd unset uid", SourceAuditd, math.MaxUint32, nil, Indeterminate},
		{"expected uid unresolvable", SourceEBPF, 1000, errors.New("no such user"), Indeterminate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := baseEvent()
			ev.Source, ev.UID, ev.Exe = tt.source, tt.uid, ""
			cls := testAllowlist(apiUID, tt.uidErr, 1, nil).Classify(ev)
			if cls.Verdict != tt.want {
				t.Fatalf("Verdict = %v (%s), want %v", cls.Verdict, cls.Reason, tt.want)
			}
		})
	}
}

// A service account recreated under a new uid must not be judged by the cached one.
func TestClassify_UnresolvedExe_RechecksStaleExpectedUID(t *testing.T) {
	a := testAllowlist(999, nil, 1, nil)
	current := uint32(999)
	a.lookupUID = func(string) (uint32, error) { return current, nil }
	if _, err := a.uid(); err != nil {
		t.Fatal(err)
	}
	current = 1001

	ev := baseEvent()
	ev.Source, ev.UID, ev.Exe = SourceEBPF, 1001, ""
	if cls := a.Classify(ev); cls.Verdict != Indeterminate {
		t.Fatalf("Verdict = %v (%s), want Indeterminate", cls.Verdict, cls.Reason)
	}
}

// The uncached re-check exists to forgive a stale cached uid. When it cannot
// run, nothing has been forgiven: the mismatch stands, with or without an exe.
func TestClassify_FailedUIDRecheckKeepsTheMismatch(t *testing.T) {
	// The second case keeps the expected exe, so only the uid can decide.
	for _, exe := range []string{"", baseEvent().Exe} {
		t.Run("exe="+exe, func(t *testing.T) {
			a := testAllowlist(999, nil, 1, nil)
			var lookupErr error
			a.lookupUID = func(string) (uint32, error) { return 999, lookupErr }
			if _, err := a.uid(); err != nil {
				t.Fatal(err)
			}
			lookupErr = errors.New("user database unavailable")

			ev := baseEvent()
			ev.Source, ev.UID, ev.Exe = SourceEBPF, 1000, exe
			if cls := a.Classify(ev); cls.Verdict != Anomalous {
				t.Fatalf("Verdict = %v (%s), want Anomalous", cls.Verdict, cls.Reason)
			}
		})
	}
}
