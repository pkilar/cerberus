package vsockwatch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// This file implements an OPT-IN, best-effort reactive response, distinct
// from detection: see docs/vsock-connect-detection.md §4.5. Neither detector
// can block the connect() itself — the auditd path only observes the
// syscall after auditd has already logged it, and the eBPF path is attached
// to the sys_enter_connect tracepoint, which has no return value the kernel
// acts on. By the time a Blocker runs, the connect() (and any request the
// offending process already sent to the enclave over it) may have already
// completed. Its value is cutting off a persistent attacker's ability to
// retry, not stopping the first attempt. True prevention requires a kernel
// LSM BPF hook on the socket_connect hook, which can actually deny the
// connect — built as the separate, narrower, cgroup-only preventive control
// in vsockwatch/ebpf/lsm.go (§4.6), opt-in and monitor-first, and still
// needing real-hardware verification (same caveat as the existing
// tracepoint probe, per the doc's top-of-file status note).

// Blocker attempts to stop the process behind a Blockworthy Event from doing
// further harm. Both AuditWatcher and ebpf.Watcher call this, if configured,
// only for Verdict.Blockworthy() classifications — never for Indeterminate,
// see that method's doc comment.
type Blocker interface {
	Block(ctx context.Context, ev Event) error
}

// processHandle is a stable reference to one process: signalling through it
// cannot hit a different process that later reuses the pid. *os.Process
// satisfies it.
type processHandle interface {
	Kill() error
	Release() error
}

// openProcess returns a handle on pid. A package-level var so tests can
// substitute a fake rather than signalling real processes. On Linux
// os.FindProcess opens a pidfd (pidfd_open(2)) and signals through
// pidfd_send_signal(2), which is guaranteed to name one particular process;
// only on a kernel without pidfd support does the standard library silently
// fall back to a bare pid, which leaves the start-time check in Block as the
// only guard.
var openProcess = func(pid int) (processHandle, error) {
	return os.FindProcess(pid)
}

// procRoot is where procfs is mounted; a var so tests can point it at a
// fixture tree.
var procRoot = "/proc"

// procStartTime returns when pid started, as a wall-clock time. A var for the
// same reason as openProcess.
var procStartTime = readProcStartTime

// blockStartSlack is how far after an event's time a process may have started
// and still be treated as the process that produced it. A process always starts
// before its own connect, and nearly every measurement error runs the safe way:
// btime and the starttime tick count are both rounded down, so the computed
// start is never later than the real one, and the eBPF path stamps the event
// when it decodes the record, after the connect. The one error the other way is
// the audit timestamp, which the kernel takes from its coarse clock, up to one
// timer tick (10 ms at HZ=100) behind. The allowance covers that with margin
// and no more: everything it adds is time in which a reused pid passes.
const blockStartSlack = 100 * time.Millisecond

// userHZ is the unit of /proc/<pid>/stat's starttime: clock ticks, fixed at
// 100 per second in the kernel ABI (USER_HZ), independent of CONFIG_HZ.
const userHZ = 100

var (
	errBlockNoTime  = errors.New("event has no time to check the process against")
	errBlockPIDUsed = errors.New("process started after the event: the pid has been reused")
)

// ProcessKiller is a Blocker that sends SIGKILL to the offending PID.
// Sending a signal to a process owned by a different uid than this one
// requires CAP_KILL — granted to the packaged cerberus-vsock-watch.service
// units, since cerberus-audit deliberately runs as a different, unprivileged
// service account than ssh-cert-api or any attacker process (see
// docs/vsock-connect-detection.md §4.3).
type ProcessKiller struct{}

var _ Blocker = ProcessKiller{}

// maxKillablePID bounds ev.PID before it is narrowed to int for openProcess.
// Linux's own pid_max tops out at 4,194,304 (2^22) even on its most
// permissive configuration, so any value anywhere near this bound is already
// not a real PID — but the check exists for the conversion itself, not just
// plausibility: int is 32 bits on a 32-bit build, and POSIX kill(2) treats a
// *negative* pid as "send to that process group" instead of one process. An
// unchecked uint32-to-int conversion could turn a corrupted or wildly wrong
// PID into a negative int on such a build, silently escalating a targeted
// kill into a process-group-wide one. Capped at math.MaxInt32 so the
// conversion is provably safe on both 32- and 64-bit int.
const maxKillablePID = math.MaxInt32

// Block sends SIGKILL to the process behind ev, after checking it is still
// that process. A pid alone is not an identity: when a detector is behind, the
// pid in an old event may belong to an unrelated process by the time it is
// handled. So Block (1) opens a handle on the pid, (2) reads the process's
// start time from /proc/<pid>/stat, (3) refuses, without signalling, if it
// started after ev.Time (plus blockStartSlack), or if ev has no time, and (4)
// signals through the handle, so the check and the kill name the same process.
// A pid reused before the handle was opened is caught by (3); one reused after
// it cannot be signalled by (4). Event.PID is otherwise never used for
// identity in this package (Classify keys on exe/uid/cgroup).
func (ProcessKiller) Block(_ context.Context, ev Event) error {
	if ev.PID == 0 {
		return fmt.Errorf("vsockwatch: refusing to block: event has no pid")
	}
	if ev.PID > maxKillablePID {
		return fmt.Errorf("vsockwatch: refusing to block: pid %d exceeds a valid process id", ev.PID)
	}
	if ev.Time.IsZero() {
		return fmt.Errorf("vsockwatch: refusing to block pid %d: %w", ev.PID, errBlockNoTime)
	}
	pid := int(ev.PID)

	// Handle first, start time second: whatever the start time then says
	// about the pid, the handle can only ever name the process it was opened on.
	h, err := openProcess(pid)
	if err != nil {
		return fmt.Errorf("vsockwatch: opening pid %d: %w", ev.PID, err)
	}
	defer func() { _ = h.Release() }()

	started, err := procStartTime(pid)
	if err != nil {
		return fmt.Errorf("vsockwatch: refusing to block pid %d: reading its start time: %w", ev.PID, err)
	}
	if started.After(ev.Time.Add(blockStartSlack)) {
		return fmt.Errorf("vsockwatch: refusing to block pid %d (started %s, event at %s): %w",
			ev.PID, started.UTC().Format(time.RFC3339), ev.Time.UTC().Format(time.RFC3339), errBlockPIDUsed)
	}
	if err := h.Kill(); err != nil {
		return fmt.Errorf("vsockwatch: killing pid %d: %w", ev.PID, err)
	}
	return nil
}

// readProcStartTime returns pid's start time from procRoot: starttime from
// /proc/<pid>/stat (clock ticks since boot) plus btime from /proc/stat.
func readProcStartTime(pid int) (time.Time, error) {
	// #nosec G304 -- procRoot is a constant (a fixture path in tests) and pid a
	// bounded integer; neither is attacker-controlled text.
	stat, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return time.Time{}, err
	}
	ticks, err := parseProcStatStartTicks(stat)
	if err != nil {
		return time.Time{}, err
	}
	// #nosec G304 -- see above.
	sys, err := os.ReadFile(filepath.Join(procRoot, "stat"))
	if err != nil {
		return time.Time{}, err
	}
	btime, err := parseProcBtime(sys)
	if err != nil {
		return time.Time{}, err
	}
	if ticks > math.MaxInt64/uint64(time.Second/userHZ) {
		return time.Time{}, fmt.Errorf("starttime %d out of range", ticks)
	}
	return time.Unix(btime, 0).Add(time.Duration(ticks) * (time.Second / userHZ)), nil
}

// parseProcStatStartTicks extracts field 22 (starttime) of a /proc/<pid>/stat
// line. comm (field 2) is parenthesised and may itself contain spaces and
// parentheses, so fields are counted from the LAST ')'.
func parseProcStatStartTicks(stat []byte) (uint64, error) {
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, errors.New("malformed /proc/<pid>/stat: no ')' ending comm")
	}
	// After "pid (comm)" the next field is 3 (state); starttime is field 22.
	fields := strings.Fields(string(stat[end+1:]))
	const startIdx = 22 - 3
	if len(fields) <= startIdx {
		return 0, fmt.Errorf("malformed /proc/<pid>/stat: %d fields after comm, need %d", len(fields), startIdx+1)
	}
	ticks, err := strconv.ParseUint(fields[startIdx], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("malformed /proc/<pid>/stat starttime: %w", err)
	}
	return ticks, nil
}

// parseProcBtime extracts the boot time (seconds since the epoch) from
// /proc/stat.
func parseProcBtime(stat []byte) (int64, error) {
	for line := range strings.Lines(string(stat)) {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			btime, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil || btime <= 0 {
				return 0, fmt.Errorf("malformed btime line %q", strings.TrimSpace(line))
			}
			return btime, nil
		}
	}
	return 0, errors.New("no btime line in /proc/stat")
}
