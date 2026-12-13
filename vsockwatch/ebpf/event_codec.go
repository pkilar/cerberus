package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/pkilar/cerberus/vsockwatch"
)

// eventSize matches sizeof(struct vsock_connect_event) in vsock_connect.c
// (and vsock_lsm.c, which uses the same 40-byte layout): 4+4+4+4 (flags or tid, tgid,
// uid, gid) + 8 (cgroup_id) + 16 (comm) = 40 bytes, no padding since
// cgroup_id falls on an 8-byte-aligned offset already.
const eventSize = 40

// evFlagAddrUnreadable is bit 0 of the first 32-bit word of a TRACEPOINT event
// (struct vsock_connect_event.flags in vsock_connect.c): the program saw a
// connect() whose sockaddr bpf_probe_read_user could not read, so it could not
// tell whether the target was the enclave. The LSM program's event keeps the
// kernel tid in that word and never sets this -- see decodeEvent.
const evFlagAddrUnreadable uint32 = 1 << 0

// decodeConnectEvent decodes a tracepoint (vsock_connect.c) event: decodeEvent
// plus the flags word. Only the tracepoint's events carry flags; LSMGuard must
// keep using decodeEvent, whose first word is a tid.
func decodeConnectEvent(raw []byte) (vsockwatch.Event, error) {
	ev, err := decodeEvent(raw)
	if err != nil {
		return vsockwatch.Event{}, err
	}
	if binary.NativeEndian.Uint32(raw[0:4])&evFlagAddrUnreadable != 0 {
		ev.AddrUnreadable = true
		ev.Addr = vsockwatch.VMAddr{} // never saw the target; do not claim the enclave
	}
	return ev, nil
}

// decodeEvent parses raw ring buffer bytes into a vsockwatch.Event. raw must
// be exactly eventSize bytes, matching struct vsock_connect_event field-for-
// field. Both Watcher (vsock_connect.c's tracepoint ringbuf) and LSMGuard
// (vsock_lsm.c's lsm_events ringbuf) decode this identical wire format, so
// this lives here rather than duplicated in each file.
func decodeEvent(raw []byte) (vsockwatch.Event, error) {
	if len(raw) < eventSize {
		return vsockwatch.Event{}, fmt.Errorf("vsockwatch/ebpf: ring buffer record too short: got %d bytes, want %d", len(raw), eventSize)
	}

	// raw[0:4] is the C struct's first word: the kernel tid for the LSM
	// program, flags for the tracepoint program (see decodeConnectEvent).
	// Intentionally not decoded here; "tgid" below is the userspace-visible
	// pid we actually want.
	tgid := binary.NativeEndian.Uint32(raw[4:8])
	uid := binary.NativeEndian.Uint32(raw[8:12])
	gid := binary.NativeEndian.Uint32(raw[12:16])
	cgroupID := binary.NativeEndian.Uint64(raw[16:24])
	comm := trimComm(raw[24:40])

	exe, _ := resolveExe(tgid)

	return vsockwatch.Event{
		// Decode time: the ring buffer record carries no timestamp. The
		// reactive kill (ProcessKiller.Block) compares this with the
		// process's start time, and refuses an event with no time.
		Time:     time.Now(),
		PID:      tgid, // the userspace-visible pid; ev.pid in C is the kernel tid, intentionally not surfaced
		UID:      uid,
		GID:      gid,
		Comm:     comm,
		Exe:      exe,
		CgroupID: cgroupID,
		Addr:     enclaveAddr(),
		Source:   vsockwatch.SourceEBPF,
	}, nil
}

func trimComm(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// enclaveAddr is a fixed VMAddr representing the enclave target, since both
// vsock_connect.c and vsock_lsm.c only ever emit events that already matched
// the enclave's (CID, port) in-kernel — there's nothing left to decode on
// this side, but Event.Addr is populated for symmetry with the auditd path
// and so Allowlist.Classify's IsEnclaveTarget() defensive check still passes.
func enclaveAddr() vsockwatch.VMAddr {
	return vsockwatch.EnclaveVMAddr()
}

// resolveExe reads /proc/<pid>/exe. Declared as a var so tests can override
// it without needing a real process tree.
var resolveExe = defaultResolveExe
