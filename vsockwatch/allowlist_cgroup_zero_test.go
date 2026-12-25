package vsockwatch

import (
	"strings"
	"testing"
)

// Id 0 is not a real cgroup, so an expected cgroup resolving to it is a failed
// lookup: the event alerts without being killable, and the reason tells the
// operator the lookup is broken rather than that the caller is in the wrong cgroup.
func TestClassify_ExpectedCgroupZeroIsIndeterminate(t *testing.T) {
	ev := baseEvent()
	ev.CgroupID = 4242
	ev.Source = SourceEBPF

	control := testAllowlist(999, nil, 4242, nil).Classify(ev)
	if control.Verdict != Expected {
		t.Fatalf("control: Verdict = %v (%s), want Expected", control.Verdict, control.Reason)
	}

	cls := testAllowlist(999, nil, 0, nil).Classify(ev)
	if cls.Verdict != Indeterminate {
		t.Fatalf("Verdict = %v (%s), want Indeterminate", cls.Verdict, cls.Reason)
	}
	if !cls.Verdict.Alertworthy() || cls.Verdict.Blockworthy() {
		t.Errorf("Verdict %v: want alert-worthy and not block-worthy", cls.Verdict)
	}
	if want := "resolved to id 0"; !strings.Contains(cls.Reason, want) {
		t.Errorf("Reason = %q, want it to contain %q", cls.Reason, want)
	}
}
