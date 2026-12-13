package vsockwatch

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// fakeProcess is a processHandle that records what was done to it.
type fakeProcess struct {
	kills, releases int
	killErr         error
}

func (f *fakeProcess) Kill() error {
	f.kills++
	return f.killErr
}

func (f *fakeProcess) Release() error {
	f.releases++
	return nil
}

// blockRig replaces the seams so Block never touches a real process or /proc.
type blockRig struct {
	proc     *fakeProcess
	opened   []int
	openErr  error
	started  time.Time
	startErr error
}

func newBlockRig(t *testing.T, started time.Time) *blockRig {
	t.Helper()
	r := &blockRig{proc: &fakeProcess{}, started: started}
	origOpen, origStart := openProcess, procStartTime
	t.Cleanup(func() { openProcess, procStartTime = origOpen, origStart })
	openProcess = func(pid int) (processHandle, error) {
		r.opened = append(r.opened, pid)
		if r.openErr != nil {
			return nil, r.openErr
		}
		return r.proc, nil
	}
	procStartTime = func(int) (time.Time, error) { return r.started, r.startErr }
	return r
}

func TestProcessKiller_Block_KillsProcessStartedBeforeEvent(t *testing.T) {
	evTime := time.Now()
	r := newBlockRig(t, evTime.Add(-time.Hour))

	if err := (ProcessKiller{}).Block(t.Context(), Event{PID: 4242, Time: evTime}); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if len(r.opened) != 1 || r.opened[0] != 4242 {
		t.Errorf("opened pids = %v, want [4242]", r.opened)
	}
	if r.proc.kills != 1 {
		t.Errorf("kills = %d, want 1", r.proc.kills)
	}
	if r.proc.releases != 1 {
		t.Errorf("releases = %d, want the handle released once", r.proc.releases)
	}
}

func TestProcessKiller_Block_KillsProcessStartedWithinSlack(t *testing.T) {
	evTime := time.Now()
	r := newBlockRig(t, evTime.Add(blockStartSlack-time.Millisecond))

	if err := (ProcessKiller{}).Block(t.Context(), Event{PID: 4242, Time: evTime}); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if r.proc.kills != 1 {
		t.Errorf("kills = %d, want 1 (start time inside the slack is the same process)", r.proc.kills)
	}
}

func TestProcessKiller_Block_RefusesProcessStartedAfterEvent(t *testing.T) {
	evTime := time.Now()
	// Half a second is far beyond any clock-reading error (one kernel timer
	// tick), so a process that started that long after the event is another one.
	r := newBlockRig(t, evTime.Add(500*time.Millisecond))

	err := (ProcessKiller{}).Block(t.Context(), Event{PID: 4242, Time: evTime})
	if !errors.Is(err, errBlockPIDUsed) {
		t.Fatalf("Block error = %v, want errBlockPIDUsed", err)
	}
	if r.proc.kills != 0 {
		t.Errorf("kills = %d, want 0: the pid now belongs to a process that did not make the connect", r.proc.kills)
	}
	if r.proc.releases != 1 {
		t.Errorf("releases = %d, want the handle released even when refusing", r.proc.releases)
	}
}

func TestProcessKiller_Block_RefusesEventWithoutTime(t *testing.T) {
	r := newBlockRig(t, time.Now().Add(-time.Hour))

	err := (ProcessKiller{}).Block(t.Context(), Event{PID: 4242})
	if !errors.Is(err, errBlockNoTime) {
		t.Fatalf("Block error = %v, want errBlockNoTime", err)
	}
	if len(r.opened) != 0 || r.proc.kills != 0 {
		t.Errorf("opened=%v kills=%d, want neither for an event with no time", r.opened, r.proc.kills)
	}
}

func TestProcessKiller_Block_RefusesWhenStartTimeUnreadable(t *testing.T) {
	r := newBlockRig(t, time.Time{})
	r.startErr = errors.New("no such process")

	if err := (ProcessKiller{}).Block(t.Context(), Event{PID: 4242, Time: time.Now()}); err == nil {
		t.Fatal("expected an error when the start time cannot be read")
	}
	if r.proc.kills != 0 {
		t.Errorf("kills = %d, want 0: an unverifiable process must not be signalled", r.proc.kills)
	}
}

func TestProcessKiller_Block_NoPID(t *testing.T) {
	r := newBlockRig(t, time.Now().Add(-time.Hour))

	if err := (ProcessKiller{}).Block(t.Context(), Event{PID: 0, Time: time.Now()}); err == nil {
		t.Fatal("expected an error for a zero pid")
	}
	if len(r.opened) != 0 {
		t.Error("a process was opened although the event has no pid")
	}
}

func TestProcessKiller_Block_RejectsOversizedPID(t *testing.T) {
	r := newBlockRig(t, time.Now().Add(-time.Hour))

	// math.MaxInt32+1: on a 32-bit int build this would wrap to a negative
	// value, which POSIX kill(2) reinterprets as "signal this process
	// GROUP" instead of a single process — must be refused, not converted.
	if err := (ProcessKiller{}).Block(t.Context(), Event{PID: math.MaxInt32 + 1, Time: time.Now()}); err == nil {
		t.Fatal("expected an error for a pid beyond maxKillablePID")
	}
	if len(r.opened) != 0 {
		t.Error("a process was opened for an out-of-range pid")
	}
}

func TestProcessKiller_Block_PropagatesKillError(t *testing.T) {
	r := newBlockRig(t, time.Now().Add(-time.Hour))
	r.proc.killErr = errors.New("operation not permitted")

	err := (ProcessKiller{}).Block(t.Context(), Event{PID: 1, Time: time.Now()})
	if !errors.Is(err, r.proc.killErr) {
		t.Fatalf("Block error = %v, want the kill error to propagate", err)
	}
}

func TestProcessKiller_Block_PropagatesOpenError(t *testing.T) {
	r := newBlockRig(t, time.Now().Add(-time.Hour))
	r.openErr = errors.New("no pidfd")

	if err := (ProcessKiller{}).Block(t.Context(), Event{PID: 1, Time: time.Now()}); !errors.Is(err, r.openErr) {
		t.Fatalf("Block error = %v, want the open error to propagate", err)
	}
}

func TestParseProcStatStartTicks(t *testing.T) {
	// Fields 4..21 are filler; field 22 is starttime.
	const tail = " S 1 1 1 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 "
	for _, tc := range []struct {
		name string
		stat string
		want uint64
		ok   bool
	}{
		{"plain comm", "4242 (sshd)" + tail + "9641605 12345 6 7\n", 9641605, true},
		{"comm with space and parens", "4242 (a) (b)" + tail + "777 12345 6 7\n", 777, true},
		{"comm that looks like the rest of the line", "4242 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5)" + tail + "888 1\n", 888, true},
		{"too few fields", "4242 (sshd) S 1 1 1\n", 0, false},
		{"no closing paren", "4242 sshd S 1\n", 0, false},
		{"starttime not a number", "4242 (sshd)" + tail + "abc 1 2\n", 0, false},
	} {
		got, err := parseProcStatStartTicks([]byte(tc.stat))
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%s: got %d, %v; want %d, ok=%v", tc.name, got, err, tc.want, tc.ok)
		}
	}
}

func TestParseProcBtime(t *testing.T) {
	got, err := parseProcBtime([]byte("cpu  1 2 3\nintr 5\nbtime 1797084676\nprocesses 99\n"))
	if err != nil || got != 1797084676 {
		t.Errorf("parseProcBtime = %d, %v; want 1797084676", got, err)
	}
	for _, bad := range []string{"", "cpu 1\n", "btime x\n", "btime 0\n", "xbtime 5\n"} {
		if got, err := parseProcBtime([]byte(bad)); err == nil {
			t.Errorf("parseProcBtime(%q) = %d, want an error", bad, got)
		}
	}
}

func TestReadProcStartTime_FromFixtureTree(t *testing.T) {
	root := t.TempDir()
	orig := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = orig })

	if err := os.MkdirAll(filepath.Join(root, "4242"), 0o700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "stat"), "cpu 1 2 3\nbtime 1700000000\n")
	// starttime 250 ticks = 2.5 s after boot; comm contains ") (".
	mustWrite(t, filepath.Join(root, "4242", "stat"),
		"4242 (a) (b) S 1 1 1 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 250 12345 6 7\n")

	got, err := readProcStartTime(4242)
	if err != nil {
		t.Fatalf("readProcStartTime: %v", err)
	}
	if want := time.Unix(1700000002, 500_000_000); !got.Equal(want) {
		t.Errorf("start time = %v, want %v", got, want)
	}
	if _, err := readProcStartTime(4243); err == nil {
		t.Error("expected an error for a pid with no /proc entry")
	}
}

// TestReadProcStartTime_RealProcess checks the parser against the kernel's
// own output for this very process.
func TestReadProcStartTime_RealProcess(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skipf("no procfs: %v", err)
	}
	got, err := readProcStartTime(os.Getpid())
	if err != nil {
		t.Fatalf("readProcStartTime(self): %v", err)
	}
	now := time.Now()
	if got.After(now.Add(blockStartSlack)) || got.Before(now.Add(-24*time.Hour)) {
		t.Errorf("own start time %v is not shortly before now (%v)", got, now)
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(os.Getpid())); err != nil {
		t.Fatal(err)
	}
}

// TestProcessKiller_Block_RealChild exercises the real seams (pidfd handle,
// /proc start time) against a child process this test started and owns.
func TestProcessKiller_Block_RealChild(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skipf("no procfs: %v", err)
	}
	start := func(t *testing.T) *exec.Cmd {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "sleep", "60")
		if err := cmd.Start(); err != nil {
			t.Skipf("cannot start sleep: %v", err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return cmd
	}

	t.Run("event after the child started kills it", func(t *testing.T) {
		cmd := start(t)
		if err := (ProcessKiller{}).Block(t.Context(), Event{PID: uint32(cmd.Process.Pid), Time: time.Now()}); err != nil {
			t.Fatalf("Block: %v", err)
		}
		err := cmd.Wait()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != -1 {
			t.Errorf("child Wait = %v, want it killed by a signal", err)
		}
	})

	t.Run("event before the child started leaves it alone", func(t *testing.T) {
		cmd := start(t)
		err := (ProcessKiller{}).Block(t.Context(), Event{PID: uint32(cmd.Process.Pid), Time: time.Now().Add(-time.Hour)})
		if !errors.Is(err, errBlockPIDUsed) {
			t.Fatalf("Block error = %v, want errBlockPIDUsed", err)
		}
		if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
			t.Errorf("the child was disturbed: %v", err)
		}
	})
}
