package ebpf

import "testing"

// An event queued before the pin was refreshed reaches the consumer when the pin
// and the slice already agree on the new id. A process reporting that id is inside
// the slice (it may be the restarted API), so it must not be killed.
func TestLSMGuard_Consume_QueuedEventFromRefreshedSliceIsNotKilled(t *testing.T) {
	const slice = 200

	outside, _ := runConsume(t, lsmEvent(t, 4242, 999, "/tmp/evil"), slice, constID(slice))
	if got := outside.count(); got != 1 {
		t.Fatalf("control: blocker killed %d process(es) for an event outside the slice, want 1", got)
	}

	inside, shipper := runConsume(t, lsmEvent(t, 4242, slice, "/tmp/evil"), slice, constID(slice))
	if got := inside.count(); got != 0 {
		t.Fatalf("blocker killed %d process(es) inside the pinned slice, want 0", got)
	}
	if got := len(shipper.snapshot()); got != 1 {
		t.Errorf("shipped %d alerts, want 1", got)
	}
}
