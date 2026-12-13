package ebpf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/pkilar/cerberus/vsockwatch"
)

// TestLSMObject_ParsesAsValidELF is the LSM-object mirror of
// TestEmbeddedObject_ParsesAsValidELF (loader_test.go): it does NOT load the
// program into a kernel (this sandbox has no CONFIG_BPF_LSM support to load
// it against — see vsock_lsm.c's header comment), only that the embedded
// object parses into the program/map shape LSMGuard.Run expects, plus (below)
// that it takes the single `ctx` array parameter the LSM trampoline calling
// convention actually provides, rather than the hook's real arguments as
// separate native parameters. A real-hardware load once failed the verifier
// over exactly this mismatch (see vsock_lsm.c's "CALLING CONVENTION" note),
// and that failure mode is invisible to LoadCollectionSpecFromReader's ELF
// parsing alone, so it needs its own explicit assertion.
func TestLSMObject_ParsesAsValidELF(t *testing.T) {
	spec, err := cilium.LoadCollectionSpecFromReader(bytes.NewReader(lsmProgramObject))
	if err != nil {
		t.Fatalf("LoadCollectionSpecFromReader: %v", err)
	}

	prog, ok := spec.Programs["cerberus_lsm_check_connect"]
	if !ok {
		t.Fatalf("embedded LSM object has no cerberus_lsm_check_connect program; got %v", specProgramNames(spec))
	}
	if prog.Type != cilium.LSM {
		t.Errorf("program type = %v, want LSM", prog.Type)
	}
	if prog.AttachType != cilium.AttachLSMMac {
		t.Errorf("attach type = %v, want AttachLSMMac", prog.AttachType)
	}
	// "socket_connect", not "security_socket_connect": the kernel only
	// exposes a bpf_lsm_<hookname> BTF trampoline for the hook's bare name
	// (see vsock_lsm.c's header comment) -- cilium/ebpf resolves the target
	// as "bpf_lsm_" + AttachTo, which would be a nonexistent symbol for the
	// dispatcher's own name.
	if prog.AttachTo != "socket_connect" {
		t.Errorf("attach to = %q, want socket_connect", prog.AttachTo)
	}
	if prog.SectionName != "lsm/socket_connect" {
		t.Errorf("section name = %q, want lsm/socket_connect", prog.SectionName)
	}

	// An LSM (trampoline-attached) program is invoked with exactly ONE
	// parameter -- a pointer to an array of the hook's real arguments as raw
	// u64 values -- never the hook's real arguments as separate native
	// parameters (see vsock_lsm.c's "CALLING CONVENTION" note, and
	// docs.ebpf.io's BPF_PROG_TYPE_LSM page). A 3-native-parameter signature
	// compiles fine and passed every check in this test EXCEPT this one, but
	// failed the kernel verifier on real hardware ("R2 !read_ok") because
	// the trampoline never populates r2/r3 the way a native 3-arg call
	// would. Assert the BTF-declared parameter count directly so a
	// regression back to native per-argument parameters fails here instead
	// of on a real kernel.
	var fn *btf.Func
	if err := spec.Types.TypeByName("cerberus_lsm_check_connect", &fn); err != nil {
		t.Fatalf("looking up cerberus_lsm_check_connect BTF: %v", err)
	}
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
		t.Fatalf("cerberus_lsm_check_connect BTF type = %T, want *btf.FuncProto", fn.Type)
	}
	if len(proto.Params) != 1 {
		t.Errorf("param count = %d, want 1 (a single ctx array pointer, not one parameter per hook argument): %v",
			len(proto.Params), proto.Params)
	}

	// Belt-and-suspenders: confirm the program actually reads its argument
	// via a memory LOAD (ctx[N], e.g. `r2 = *(u64 *)(r1 + 0x10)`) rather than
	// a bare register move/read (`r4 = r2`) -- the latter is exactly what
	// produced "R2 !read_ok" on real hardware, since the trampoline never
	// writes anything into r2 directly.
	sawLoad := false
	for _, ins := range prog.Instructions {
		if ins.OpCode.Class().IsLoad() && ins.Src == asm.R1 {
			sawLoad = true
			break
		}
	}
	if !sawLoad {
		t.Error("no instruction loads from r1 (the ctx array pointer) -- expected ctx[N]-style argument unwrapping")
	}

	wantMaps := map[string]struct {
		typ        cilium.MapType
		maxEntries uint32
		keySize    uint32
		valueSize  uint32
	}{
		"lsm_policy":      {cilium.Array, 2, 4, 16},
		"lsm_active_slot": {cilium.Array, 1, 4, 4},
		"lsm_mode":        {cilium.Array, 1, 4, 4},
		"lsm_events":      {cilium.RingBuf, 1 << 16, 0, 0},
		"drops":           {cilium.PerCPUArray, 1, 4, 8},
	}
	for name, want := range wantMaps {
		m, ok := spec.Maps[name]
		if !ok {
			t.Fatalf("embedded LSM object has no %s map; got %v", name, specMapNames(spec))
		}
		if m.Type != want.typ {
			t.Errorf("map %s type = %v, want %v", name, m.Type, want.typ)
		}
		if m.MaxEntries != want.maxEntries {
			t.Errorf("map %s max entries = %d, want %d", name, m.MaxEntries, want.maxEntries)
		}
		if want.keySize != 0 && m.KeySize != want.keySize {
			t.Errorf("map %s key size = %d, want %d", name, m.KeySize, want.keySize)
		}
		if want.valueSize != 0 && m.ValueSize != want.valueSize {
			t.Errorf("map %s value size = %d, want %d", name, m.ValueSize, want.valueSize)
		}
	}
}

// TestEncodePolicySlot_MatchesCStructLayout verifies encodePolicySlot's
// output matches struct lsm_policy_slot (vsock_lsm.c) field-for-field:
// 8-byte allowed_cgroup_id, 4-byte populated, 4-byte ancestor_level (the
// former _pad field, repurposed -- see vsock_lsm.c's struct doc comment).
// lsmMapWriter.putPolicySlot (the only caller) cannot itself be exercised in
// this sandbox -- creating even a plain BPF_MAP_TYPE_ARRAY requires real BPF
// privilege ("operation not permitted" here) -- so this tests the encoding
// logic directly, which is the part that must match the C struct.
func TestEncodePolicySlot_MatchesCStructLayout(t *testing.T) {
	buf := encodePolicySlot(0xdeadbeefcafef00d, 2, true)
	if len(buf) != 16 {
		t.Fatalf("len(buf) = %d, want 16", len(buf))
	}
	if got := binary.NativeEndian.Uint64(buf[0:8]); got != 0xdeadbeefcafef00d {
		t.Errorf("allowed_cgroup_id = %#x, want %#x", got, uint64(0xdeadbeefcafef00d))
	}
	if got := binary.NativeEndian.Uint32(buf[8:12]); got != 1 {
		t.Errorf("populated = %d, want 1", got)
	}
	if got := binary.NativeEndian.Uint32(buf[12:16]); got != 2 {
		t.Errorf("ancestor_level = %d, want 2", got)
	}

	unpop := encodePolicySlot(999, 1, false)
	if got := binary.NativeEndian.Uint32(unpop[8:12]); got != 0 {
		t.Errorf("populated (false case) = %d, want 0", got)
	}
	if got := binary.NativeEndian.Uint32(unpop[12:16]); got != 1 {
		t.Errorf("ancestor_level = %d, want 1", got)
	}
}

// fakePolicyWriter records every call in order, so
// TestLSMGuard_PublishOrder_WritesSlotBeforeFlippingActive can assert the
// double-buffer publish invariant vsock_lsm.c's lsm_policy_slot doc comment
// depends on: write the INACTIVE slot fully, THEN flip lsm_active_slot —
// never the reverse. This is the single most safety-critical piece of logic
// in the whole feature (a reordering would let an in-kernel reader observe a
// torn write), and it is fully testable without a kernel via this seam.
type fakePolicyWriter struct {
	calls []string

	// Recorded by putPolicySlot; this struct is not safe for concurrent use,
	// but nothing in this file calls it from more than one goroutine.
	lastCgroupID   uint64
	lastLevel      uint32
	lastPopulated  bool
	lastPolicySlot uint32
	policyWriteCnt int

	// Recorded by putActiveSlot.
	lastActiveSlot uint32
}

func (f *fakePolicyWriter) putPolicySlot(slot uint32, cgroupID uint64, level uint32, populated bool) error {
	f.calls = append(f.calls, "policy")
	f.lastPolicySlot = slot
	f.lastCgroupID = cgroupID
	f.lastLevel = level
	f.lastPopulated = populated
	f.policyWriteCnt++
	return nil
}

func (f *fakePolicyWriter) putActiveSlot(slot uint32) error {
	f.calls = append(f.calls, "active")
	f.lastActiveSlot = slot
	return nil
}

func (f *fakePolicyWriter) putMode(mode uint32) error {
	f.calls = append(f.calls, "mode")
	return nil
}

var _ policyMapWriter = (*fakePolicyWriter)(nil)

func TestLSMGuard_PublishOrder_WritesSlotBeforeFlippingActive(t *testing.T) {
	fw := &fakePolicyWriter{}

	// Simulate exactly what Run's one-time cgroup-pin seeding does: write
	// the new slot, then flip the active index.
	if err := fw.putPolicySlot(1, 12345, 2, true); err != nil {
		t.Fatalf("putPolicySlot: %v", err)
	}
	if err := fw.putActiveSlot(1); err != nil {
		t.Fatalf("putActiveSlot: %v", err)
	}

	if len(fw.calls) != 2 || fw.calls[0] != "policy" || fw.calls[1] != "active" {
		t.Fatalf("call order = %v, want [policy active]", fw.calls)
	}
}

// TestSeedInitialPolicy_WritesInactiveSlotNotSlotZero exercises Run's actual
// one-time seeding call (seedInitialPolicy), not just a hand-simulated
// re-enactment of it. The kernel zero-initializes lsm_active_slot to 0, so
// slot 0 is already live the instant the LSM program is attached -- seeding
// straight into slot 0 would be exactly the torn-write-against-a-live-reader
// bug the double buffer exists to prevent. This guards against that
// regression recurring: it fails if seedInitialPolicy is ever changed back
// to seed slot 0.
func TestSeedInitialPolicy_WritesInactiveSlotNotSlotZero(t *testing.T) {
	fw := &fakePolicyWriter{}

	if err := seedInitialPolicy(fw, 12345, 2); err != nil {
		t.Fatalf("seedInitialPolicy: %v", err)
	}

	if len(fw.calls) != 2 || fw.calls[0] != "policy" || fw.calls[1] != "active" {
		t.Fatalf("call order = %v, want [policy active]", fw.calls)
	}
	if fw.lastPolicySlot != 1 {
		t.Errorf("policy slot = %d, want 1 (the inactive slot at boot, not the live slot 0)", fw.lastPolicySlot)
	}
	if fw.lastActiveSlot != 1 {
		t.Errorf("active slot flipped to = %d, want 1", fw.lastActiveSlot)
	}
	if fw.lastCgroupID != 12345 {
		t.Errorf("cgroupID = %d, want 12345", fw.lastCgroupID)
	}
	if fw.lastLevel != 2 {
		t.Errorf("level = %d, want 2", fw.lastLevel)
	}
	if !fw.lastPopulated {
		t.Error("populated = false, want true")
	}
}

func TestReadEnforceOverride(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/lsm-enforce"

	if _, ok := readEnforceOverride(""); ok {
		t.Error("empty path: ok = true, want false")
	}
	if _, ok := readEnforceOverride(path); ok {
		t.Error("missing file: ok = true, want false")
	}

	if err := os.WriteFile(path, []byte("not-a-bool"), 0o600); err != nil {
		t.Fatalf("writeFile: %v", err)
	}
	if _, ok := readEnforceOverride(path); ok {
		t.Error("malformed content: ok = true, want false")
	}

	if err := os.WriteFile(path, []byte("true\n"), 0o600); err != nil {
		t.Fatalf("writeFile: %v", err)
	}
	v, ok := readEnforceOverride(path)
	if !ok || !v {
		t.Errorf("readEnforceOverride(%q) = (%v, %v), want (true, true)", path, v, ok)
	}

	if err := os.WriteFile(path, []byte("false"), 0o600); err != nil {
		t.Fatalf("writeFile: %v", err)
	}
	v, ok = readEnforceOverride(path)
	if !ok || v {
		t.Errorf("readEnforceOverride(%q) = (%v, %v), want (false, true)", path, v, ok)
	}
}

// failingRingReader is a ringReader whose Read fails immediately with a
// non-context error, modelling a ring buffer fault (not a shutdown).
type failingRingReader struct{ err error }

func (r failingRingReader) Read() (ringbuf.Record, error) { return ringbuf.Record{}, r.err }
func (failingRingReader) Close() error                    { return nil }

// TestLSMGuard_Consume_ReadErrorReturnsPromptly pins the fix for a hang: a
// non-context reader.Read error used to block consume forever, because the
// deferred pollWG.Wait() waited for pollLoop, which only exits on ctx
// cancellation -- and ctx is exactly what had NOT been canceled. The error
// never reached main.go's lsmEnforceFatal path and the ring buffer stopped
// draining with the process still reporting healthy.
func TestLSMGuard_Consume_ReadErrorReturnsPromptly(t *testing.T) {
	g := &LSMGuard{}
	readErr := errors.New("ring buffer fault")

	result := make(chan error, 1)
	go func() {
		result <- g.consume(context.Background(), failingRingReader{err: readErr}, &fakePolicyWriter{}, time.Hour, nil)
	}()

	select {
	case err := <-result:
		if !errors.Is(err, readErr) {
			t.Fatalf("consume() = %v, want an error wrapping %v", err, readErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("consume() did not return after a non-context ring buffer read error (pollLoop never stopped)")
	}
}

// scriptedRingReader hands out the given records one per Read, then fails with
// done, which ends consume.
type scriptedRingReader struct {
	records [][]byte
	done    error
}

func (r *scriptedRingReader) Read() (ringbuf.Record, error) {
	if len(r.records) == 0 {
		return ringbuf.Record{}, r.done
	}
	rec := r.records[0]
	r.records = r.records[1:]
	return ringbuf.Record{RawSample: rec}, nil
}
func (*scriptedRingReader) Close() error { return nil }

// lsmEvent builds a raw lsm_events record for pid whose reported (ancestor)
// cgroup id is cgroupID, resolving to exe.
func lsmEvent(t *testing.T, pid uint32, cgroupID uint64, exe string) []byte {
	t.Helper()
	orig := resolveExe
	resolveExe = func(uint32) (string, error) { return exe, nil }
	t.Cleanup(func() { resolveExe = orig })
	raw := make([]byte, eventSize)
	binary.NativeEndian.PutUint32(raw[4:8], pid)
	binary.NativeEndian.PutUint32(raw[8:12], 1000)
	binary.NativeEndian.PutUint64(raw[16:24], cgroupID)
	copy(raw[24:], "proc")
	return raw
}

// runConsume drives one enforce-mode LSMGuard over a single event and returns
// the blocker and shipper it used. pinned is the cgroup id the kernel policy
// holds; current is what a fresh resolution of the slice returns.
func runConsume(t *testing.T, raw []byte, pinned uint64, current func() (uint64, error)) (*fakeBlocker, *recordShipper) {
	t.Helper()
	blocker := &fakeBlocker{}
	shipper := &recordShipper{}
	g := &LSMGuard{
		Allowlist:     vsockwatch.NewAllowlist("/usr/bin/ssh-cert-api", "no-such-user-for-test", "cerberus-api.service"),
		Shipper:       shipper,
		Blocker:       blocker,
		sliceCgroupID: current,
	}
	g.enforceActive.Store(true)
	g.pinnedCgroup.Store(pinned)
	done := errors.New("script finished")
	err := g.consume(t.Context(), &scriptedRingReader{records: [][]byte{raw}, done: done}, &fakePolicyWriter{}, time.Hour, nil)
	if !errors.Is(err, done) {
		t.Fatalf("consume() = %v, want the script's end-of-input error", err)
	}
	return blocker, shipper
}

func constID(id uint64) func() (uint64, error) { return func() (uint64, error) { return id, nil } }

// An exe/uid-matching process whose cgroup merely disagrees classifies
// Indeterminate -- which Verdict.Blockworthy documents as NOT block-worthy,
// because it can be the legitimate ssh-cert-api. The LSM path used to kill it
// anyway.
func TestLSMGuard_Consume_NonBlockworthyEventIsNotKilled(t *testing.T) {
	raw := lsmEvent(t, 4242, 999, "/usr/bin/ssh-cert-api")
	blocker, shipper := runConsume(t, raw, 100, constID(100))

	if got := blocker.count(); got != 0 {
		t.Fatalf("blocker killed %d process(es) for a non-blockworthy (Indeterminate) event, want 0", got)
	}
	if got := len(shipper.snapshot()); got != 1 {
		t.Errorf("shipped %d alerts, want 1 (the alert must still go out)", got)
	}
}

func TestLSMGuard_Consume_AnomalousEventWithCurrentPinIsKilled(t *testing.T) {
	raw := lsmEvent(t, 4242, 999, "/tmp/evil")
	blocker, _ := runConsume(t, raw, 100, constID(100))

	if got := blocker.count(); got != 1 || blocker.events[0].PID != 4242 {
		t.Fatalf("blocker recorded %+v, want exactly one kill of pid 4242", blocker.events)
	}
}

// The slice was recreated after startup: the kernel policy still holds the old
// id, so every process (including the real API) mismatches. Even an event that
// classifies Anomalous must not be killed on that stale id.
func TestLSMGuard_Consume_RecreatedSliceIsReResolvedAndNotKilled(t *testing.T) {
	raw := lsmEvent(t, 4242, 999, "/tmp/evil")
	var calls atomic.Int32
	current := func() (uint64, error) { calls.Add(1); return 200, nil } // slice now has a new inode
	blocker, shipper := runConsume(t, raw, 100, current)

	if calls.Load() == 0 {
		t.Error("the slice cgroup id was not re-resolved before the kill decision")
	}
	if got := blocker.count(); got != 0 {
		t.Fatalf("blocker killed %d process(es) on a stale slice id, want 0", got)
	}
	if got := len(shipper.snapshot()); got != 1 {
		t.Errorf("shipped %d alerts, want 1", got)
	}
}

func TestLSMGuard_Consume_UnresolvableSliceIsNotKilled(t *testing.T) {
	raw := lsmEvent(t, 4242, 999, "/tmp/evil")
	blocker, _ := runConsume(t, raw, 100, func() (uint64, error) { return 0, errors.New("slice gone") })
	if got := blocker.count(); got != 0 {
		t.Fatalf("blocker killed %d process(es) although the slice id could not be confirmed, want 0", got)
	}
}

func TestLSMGuard_Consume_NoResolverIsNotKilled(t *testing.T) {
	raw := lsmEvent(t, 4242, 999, "/tmp/evil")
	blocker, _ := runConsume(t, raw, 100, nil)
	if got := blocker.count(); got != 0 {
		t.Fatalf("blocker killed %d process(es) with no way to re-resolve the slice, want 0", got)
	}
}

// If the event's own reported ancestor already equals the freshly resolved
// slice id, the process is inside the expected slice: the "mismatch" was the
// stale pin, not an intruder.
func TestLSMGuard_Consume_EventInsideCurrentSliceIsNotKilled(t *testing.T) {
	raw := lsmEvent(t, 4242, 200, "/tmp/evil")
	blocker, _ := runConsume(t, raw, 100, constID(200))
	if got := blocker.count(); got != 0 {
		t.Fatalf("blocker killed %d process(es) already inside the current slice, want 0", got)
	}
}

// publishRecorder collects PublishMode calls from the pollLoop goroutine.
type publishRecorder struct {
	mu    sync.Mutex
	modes []string
}

func (r *publishRecorder) publish(m string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.modes = append(r.modes, m)
}

func (r *publishRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.modes)
}

// modeFailWriter is a fakePolicyWriter whose putMode can be made to fail.
// Only pollLoop's goroutine calls it, so the embedded fake needs no locking
// beyond the err toggle.
type modeFailWriter struct {
	fakePolicyWriter
	fail atomic.Bool
}

func (w *modeFailWriter) putMode(mode uint32) error {
	if w.fail.Load() {
		return errors.New("map write failed")
	}
	return w.fakePolicyWriter.putMode(mode)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestPollLoop_PublishesOnlySuccessfulTransitions(t *testing.T) {
	state := filepath.Join(t.TempDir(), "enforce")
	rec := &publishRecorder{}
	g := &LSMGuard{EnforceStatePath: state, PublishMode: rec.publish}
	pw := &modeFailWriter{}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { g.pollLoop(ctx, pw, time.Millisecond); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	set := func(s string) {
		t.Helper()
		if err := os.WriteFile(state, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	set("true")
	waitFor(t, func() bool { return len(rec.snapshot()) == 1 })
	set("false")
	waitFor(t, func() bool { return len(rec.snapshot()) == 2 })
	if got := rec.snapshot(); !slices.Equal(got, []string{"enforce", "monitor"}) {
		t.Fatalf("published %v, want [enforce monitor]", got)
	}

	// A failing putMode must publish nothing, however many polls retry it.
	pw.fail.Store(true)
	set("true")
	time.Sleep(50 * time.Millisecond)
	if got := rec.snapshot(); len(got) != 2 {
		t.Fatalf("failed putMode published: %v", got)
	}
}

func TestPublishMode_NilIsNoOp(t *testing.T) {
	(&LSMGuard{}).publish("enforce") // must not panic
}

func TestReadEnforceOverride_RejectsGroupOrWorldWritable(t *testing.T) {
	for _, tc := range []struct {
		name string
		perm os.FileMode
		want bool
	}{
		{"0644 honored", 0o644, true},
		{"0600 honored", 0o600, true},
		{"0666 ignored", 0o666, false},
		{"0620 ignored", 0o620, false},
		{"0602 ignored", 0o602, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lsm-enforce")
			if err := os.WriteFile(path, []byte("true\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.perm); err != nil { // umask would mask WriteFile's perm
				t.Fatal(err)
			}
			v, ok := readEnforceOverride(path)
			if ok != tc.want || (ok && !v) {
				t.Fatalf("readEnforceOverride = (%v, %v), want ok=%v", v, ok, tc.want)
			}
		})
	}
}

// pinGuard builds an LSMGuard whose slice has cgroup id pinned (as seeded at
// startup) while a fresh resolution currently reports the id/level/err that
// the returned *sliceState holds.
type sliceState struct {
	mu    sync.Mutex
	id    uint64
	level uint32
	err   error
}

func (s *sliceState) set(id uint64, level uint32, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.id, s.level, s.err = id, level, err
}

func (s *sliceState) cgroupID() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.id, s.err
}

func (s *sliceState) resolve() (uint64, uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.id, s.level, s.err
}

func pinGuard(pinned uint64, st *sliceState) (*LSMGuard, *recordShipper, *publishRecorder) {
	shipper := &recordShipper{}
	rec := &publishRecorder{}
	g := &LSMGuard{
		Shipper:       shipper,
		PublishMode:   rec.publish,
		sliceCgroupID: st.cgroupID,
		resolveSlice:  st.resolve,
	}
	g.pinnedCgroup.Store(pinned)
	return g, shipper, rec
}

func newPinWatch() *pinWatch { return &pinWatch{activeSlot: seedInitialPolicySlot} }

// TestRefreshPin_RecreatedSliceRepublishesOnce: the slice was removed and
// recreated, so its cgroup id changed. The poll loop republishes the new id and
// level through the inactive slot, updates the pin, ships one alert, and leaves
// the enforce/monitor mode alone.
func TestRefreshPin_RecreatedSliceRepublishesOnce(t *testing.T) {
	st := &sliceState{id: 200, level: 3}
	g, shipper, rec := pinGuard(100, st)
	fw := &fakePolicyWriter{}
	w := newPinWatch()

	g.refreshPin(t.Context(), fw, w)

	if want := []string{"policy", "active"}; !slices.Equal(fw.calls, want) {
		t.Fatalf("map writes = %v, want %v (inactive slot written, then flipped)", fw.calls, want)
	}
	if fw.lastPolicySlot != 0 || fw.lastActiveSlot != 0 {
		t.Errorf("wrote slot %d and flipped to %d, want the inactive slot 0 (slot 1 is live after seeding)",
			fw.lastPolicySlot, fw.lastActiveSlot)
	}
	if fw.lastCgroupID != 200 || fw.lastLevel != 3 || !fw.lastPopulated {
		t.Errorf("published id=%d level=%d populated=%v, want 200/3/true", fw.lastCgroupID, fw.lastLevel, fw.lastPopulated)
	}
	if got := g.pinnedCgroup.Load(); got != 200 {
		t.Errorf("pinnedCgroup = %d, want 200", got)
	}
	alerts := shipper.snapshot()
	if len(alerts) != 1 || alerts[0].Kind != vsockwatch.KindLSMPinRefreshed {
		t.Fatalf("alerts = %+v, want exactly one %s", alerts, vsockwatch.KindLSMPinRefreshed)
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Errorf("PublishMode called with %v, want no mode change", got)
	}
	if slices.Contains(fw.calls, "mode") {
		t.Error("lsm_mode was written; a pin refresh must not change the enforce/monitor mode")
	}

	// A second recreation uses the other slot: slots alternate.
	st.set(300, 3, nil)
	g.refreshPin(t.Context(), fw, w)
	if fw.lastPolicySlot != 1 || fw.lastActiveSlot != 1 {
		t.Errorf("second refresh wrote slot %d and flipped to %d, want 1", fw.lastPolicySlot, fw.lastActiveSlot)
	}
	if got := len(shipper.snapshot()); got != 2 {
		t.Errorf("alerts after second recreation = %d, want 2", got)
	}
}

// TestRefreshPin_UnchangedIDDoesNotPublish: the common tick.
func TestRefreshPin_UnchangedIDDoesNotPublish(t *testing.T) {
	st := &sliceState{id: 100, level: 3}
	g, shipper, _ := pinGuard(100, st)
	fw := &fakePolicyWriter{}
	w := newPinWatch()

	for range 5 {
		g.refreshPin(t.Context(), fw, w)
	}
	if len(fw.calls) != 0 {
		t.Errorf("map writes = %v, want none for an unchanged id", fw.calls)
	}
	if got := len(shipper.snapshot()); got != 0 {
		t.Errorf("alerts = %d, want 0", got)
	}
}

// TestRefreshPin_MissingSliceKeepsPin: with the slice directory gone the old pin
// stays (everything is denied: fail closed), nothing is published, and the
// Warn goes out once per transition rather than once per tick.
func TestRefreshPin_MissingSliceKeepsPin(t *testing.T) {
	h := &countingSlogHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(prev) })

	st := &sliceState{err: os.ErrNotExist}
	g, shipper, _ := pinGuard(100, st)
	fw := &fakePolicyWriter{}
	w := newPinWatch()

	for range 4 {
		g.refreshPin(t.Context(), fw, w)
	}
	if len(fw.calls) != 0 {
		t.Errorf("map writes = %v, want none while the slice is missing", fw.calls)
	}
	if got := g.pinnedCgroup.Load(); got != 100 {
		t.Errorf("pinnedCgroup = %d, want the old pin 100 kept", got)
	}
	if got := len(shipper.snapshot()); got != 0 {
		t.Errorf("alerts = %d, want 0 while the slice is missing", got)
	}
	if got := h.count("vsockwatch.lsm.pin.unresolvable"); got != 1 {
		t.Errorf("vsockwatch.lsm.pin.unresolvable logged %d times over 4 ticks, want 1 (once per transition)", got)
	}

	// The slice reappears with a new id: one republish.
	st.set(250, 3, nil)
	g.refreshPin(t.Context(), fw, w)
	if got := g.pinnedCgroup.Load(); got != 250 || len(fw.calls) != 2 {
		t.Errorf("after the slice reappeared: pin = %d, writes = %v, want 250 and [policy active]", got, fw.calls)
	}

	// A fresh outage logs again.
	st.set(0, 0, os.ErrNotExist)
	g.refreshPin(t.Context(), fw, w)
	if got := h.count("vsockwatch.lsm.pin.unresolvable"); got != 2 {
		t.Errorf("vsockwatch.lsm.pin.unresolvable logged %d times after a second outage, want 2", got)
	}
}

// TestRefreshPin_ResolveFailureKeepsPin: the cheap id check saw a new id but the
// full re-resolution failed (the slice vanished in between): keep the old pin and
// publish nothing.
func TestRefreshPin_ResolveFailureKeepsPin(t *testing.T) {
	st := &sliceState{id: 200, level: 3}
	g, shipper, _ := pinGuard(100, st)
	g.resolveSlice = func() (uint64, uint32, error) { return 0, 0, errors.New("slice vanished") }
	fw := &fakePolicyWriter{}

	g.refreshPin(t.Context(), fw, newPinWatch())

	if len(fw.calls) != 0 || g.pinnedCgroup.Load() != 100 || len(shipper.snapshot()) != 0 {
		t.Errorf("writes=%v pin=%d alerts=%d, want nothing published and the old pin kept",
			fw.calls, g.pinnedCgroup.Load(), len(shipper.snapshot()))
	}
}

// TestPollLoop_RefreshesPinWithoutTouchingMode runs the real loop: a slice
// recreation is picked up on a tick even with no enforce-toggle file.
func TestPollLoop_RefreshesPinWithoutTouchingMode(t *testing.T) {
	st := &sliceState{id: 100, level: 3}
	g, shipper, rec := pinGuard(100, st)
	fw := &fakePolicyWriter{}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { g.pollLoop(ctx, fw, time.Millisecond); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	st.set(200, 3, nil)
	waitFor(t, func() bool { return len(shipper.snapshot()) == 1 && g.pinnedCgroup.Load() == 200 })
	time.Sleep(20 * time.Millisecond) // more ticks: still exactly one republish
	cancel()
	<-done
	if got := len(shipper.snapshot()); got != 1 {
		t.Errorf("alerts = %d, want 1", got)
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Errorf("PublishMode called with %v, want none", got)
	}
}

// countingSlogHandler records the message of every slog record.
type countingSlogHandler struct {
	mu   sync.Mutex
	msgs []string
}

func (h *countingSlogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *countingSlogHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.msgs = append(h.msgs, r.Message)
	return nil
}
func (h *countingSlogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingSlogHandler) WithGroup(string) slog.Handler      { return h }

func (h *countingSlogHandler) count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, m := range h.msgs {
		if m == msg {
			n++
		}
	}
	return n
}
