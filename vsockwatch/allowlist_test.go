package vsockwatch

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func testAllowlist(uid uint32, uidErr error, cgroupID uint64, cgroupErr error) *Allowlist {
	return &Allowlist{
		ExePath:    "/usr/bin/ssh-cert-api",
		Username:   "cerberus",
		Unit:       "cerberus-api.service",
		Slice:      "system.slice",
		CgroupRoot: "/sys/fs/cgroup",
		lookupUID: func(string) (uint32, error) {
			if uidErr != nil {
				return 0, uidErr
			}
			return uid, nil
		},
		statCgroupID: func(string) (uint64, error) {
			if cgroupErr != nil {
				return 0, cgroupErr
			}
			return cgroupID, nil
		},
		cacheTTL: time.Minute,
	}
}

func baseEvent() Event {
	return Event{
		PID:  1234,
		UID:  999,
		GID:  999,
		Comm: "ssh-cert-api",
		Exe:  "/usr/bin/ssh-cert-api",
		Addr: EnclaveVMAddr(),
	}
}

func TestClassify_ExpectedCaller(t *testing.T) {
	a := testAllowlist(999, nil, 0, errors.New("no cgroup v2 on this host"))
	cls := a.Classify(baseEvent())
	if cls.Verdict != Expected {
		t.Fatalf("Verdict = %v (%s), want Expected", cls.Verdict, cls.Reason)
	}
}

func TestClassify_WrongExe(t *testing.T) {
	a := testAllowlist(999, nil, 0, errors.New("no cgroup"))
	ev := baseEvent()
	ev.Exe = "/tmp/evil"
	cls := a.Classify(ev)
	if cls.Verdict != Anomalous {
		t.Fatalf("Verdict = %v, want Anomalous", cls.Verdict)
	}
}

func TestClassify_WrongUID(t *testing.T) {
	a := testAllowlist(999, nil, 0, errors.New("no cgroup"))
	ev := baseEvent()
	ev.UID = 0 // root
	cls := a.Classify(ev)
	if cls.Verdict != Anomalous {
		t.Fatalf("Verdict = %v, want Anomalous", cls.Verdict)
	}
}

func TestClassify_EmptyExe_Indeterminate(t *testing.T) {
	a := testAllowlist(999, nil, 0, errors.New("no cgroup"))
	ev := baseEvent()
	ev.Exe = ""
	cls := a.Classify(ev)
	if cls.Verdict != Indeterminate {
		t.Fatalf("Verdict = %v, want Indeterminate", cls.Verdict)
	}
}

func TestClassify_UIDLookupFails_Indeterminate(t *testing.T) {
	a := testAllowlist(0, errors.New("user lookup failed"), 0, errors.New("no cgroup"))
	cls := a.Classify(baseEvent())
	if cls.Verdict != Indeterminate {
		t.Fatalf("Verdict = %v, want Indeterminate", cls.Verdict)
	}
}

func TestClassify_CgroupMismatch_Indeterminate(t *testing.T) {
	// exe and uid already matched, so a cgroup mismatch that persists even
	// after the full retry budget (same resolver every attempt, so this
	// isn't just a stale cache or a brief settling race) is Indeterminate,
	// not Anomalous -- alert-worthy but never Blockworthy, since even a
	// bounded retry can't guarantee it always wins systemd's cgroup-settling
	// race around a legitimate restart (see Classify's doc comment).
	origAttempts, origInterval := cgroupRevalidateAttempts, cgroupRevalidateInterval
	cgroupRevalidateAttempts, cgroupRevalidateInterval = 2, time.Millisecond
	defer func() { cgroupRevalidateAttempts, cgroupRevalidateInterval = origAttempts, origInterval }()

	a := testAllowlist(999, nil, 777, nil)
	ev := baseEvent()
	ev.CgroupID = 111 // does not match the resolved 777, even after every retry
	cls := a.Classify(ev)
	if cls.Verdict != Indeterminate {
		t.Fatalf("Verdict = %v, want Indeterminate (cgroup mismatch persists after the full retry budget)", cls.Verdict)
	}
	if cls.Verdict.Blockworthy() {
		t.Error("Indeterminate must never be Blockworthy -- a cgroup-settling race must not let --block kill a legitimate process")
	}
}

func TestClassify_CgroupMismatch_MatchesPartwayThroughRetries(t *testing.T) {
	// Simulates systemd's cgroup settling resolving mid-retry (not on the
	// very first recheck, but before the retry budget is exhausted): the
	// resolver reports the stale value for the first two calls, then the
	// event's actual (current) cgroup from then on.
	origAttempts, origInterval := cgroupRevalidateAttempts, cgroupRevalidateInterval
	cgroupRevalidateAttempts, cgroupRevalidateInterval = 5, time.Millisecond
	defer func() { cgroupRevalidateAttempts, cgroupRevalidateInterval = origAttempts, origInterval }()

	calls := 0
	a := &Allowlist{
		ExePath:    "/usr/bin/ssh-cert-api",
		Username:   "cerberus",
		Unit:       "cerberus-api.service",
		Slice:      "system.slice",
		CgroupRoot: "/sys/fs/cgroup",
		lookupUID: func(string) (uint32, error) {
			return 999, nil
		},
		statCgroupID: func(string) (uint64, error) {
			calls++
			if calls <= 2 {
				return 777, nil // still stale, systemd hasn't settled yet
			}
			return 111, nil // settled: matches the event
		},
		cacheTTL: time.Minute,
	}
	ev := baseEvent()
	ev.CgroupID = 111

	cls := a.Classify(ev)
	if cls.Verdict != Expected {
		t.Fatalf("Verdict = %v (%s), want Expected -- a match partway through the retry budget must not be treated as a mismatch", cls.Verdict, cls.Reason)
	}
}

func TestClassify_CgroupMismatch_RevalidatesStaleCacheBeforeAnomalous(t *testing.T) {
	// Simulates a legitimate cerberus-api.service restart that changed its
	// cgroup (systemd can rmdir+recreate an empty transient cgroup between
	// stop and start): the cache holds a STALE value (777) from before the
	// restart, but the resolver now reports the CURRENT cgroup (111), which
	// matches the event. A stale cache alone must not misclassify this as
	// Anomalous once a fresh lookup confirms the match.
	a := &Allowlist{
		ExePath:      "/usr/bin/ssh-cert-api",
		Username:     "cerberus",
		Unit:         "cerberus-api.service",
		Slice:        "system.slice",
		CgroupRoot:   "/sys/fs/cgroup",
		lookupUID:    func(string) (uint32, error) { return 999, nil },
		statCgroupID: func(string) (uint64, error) { return 111, nil }, // the current cgroup
		cacheTTL:     time.Minute,
		cachedCG:     777, // stale, pre-restart value
		cgResolved:   true,
		cgAt:         time.Now(),
	}
	ev := baseEvent()
	ev.CgroupID = 111 // the connecting process's actual, current cgroup

	cls := a.Classify(ev)
	if cls.Verdict != Expected {
		t.Fatalf("Verdict = %v (%s), want Expected -- a stale cached cgroup must not misclassify a legitimate process once a fresh lookup confirms a match", cls.Verdict, cls.Reason)
	}
}

func TestClassify_UIDMismatch_RevalidatesStaleCacheBeforeAnomalous(t *testing.T) {
	a := &Allowlist{
		ExePath:      "/usr/bin/ssh-cert-api",
		Username:     "cerberus",
		lookupUID:    func(string) (uint32, error) { return 999, nil }, // the current uid
		statCgroupID: func(string) (uint64, error) { return 0, errors.New("no cgroup") },
		cacheTTL:     time.Minute,
		cachedUID:    1000, // stale
		uidResolved:  true,
		uidAt:        time.Now(),
	}
	ev := baseEvent()
	ev.UID = 999 // matches the current (fresh) uid, not the stale cached one

	cls := a.Classify(ev)
	if cls.Verdict != Expected {
		t.Fatalf("Verdict = %v (%s), want Expected -- a stale cached uid must not misclassify a legitimate process once a fresh lookup confirms a match", cls.Verdict, cls.Reason)
	}
}

func TestClassify_UIDMismatch_StillAnomalousWhenRefreshAlsoMismatches(t *testing.T) {
	a := testAllowlist(999, nil, 0, errors.New("no cgroup"))
	ev := baseEvent()
	ev.UID = 0 // root: mismatches both the cache and a fresh re-check (same resolver)
	cls := a.Classify(ev)
	if cls.Verdict != Anomalous {
		t.Fatalf("Verdict = %v, want Anomalous (uid mismatch persists after revalidation)", cls.Verdict)
	}
}

func TestClassify_CgroupMatch_Expected(t *testing.T) {
	a := testAllowlist(999, nil, 777, nil)
	ev := baseEvent()
	ev.CgroupID = 777
	cls := a.Classify(ev)
	if cls.Verdict != Expected {
		t.Fatalf("Verdict = %v (%s), want Expected", cls.Verdict, cls.Reason)
	}
}

func TestClassify_CgroupUnresolvable_SkippedNotFailed(t *testing.T) {
	// The auditd path never populates CgroupID, so this must not become
	// Indeterminate just because cgroup resolution errors — it's an optional
	// strengthening, not a requirement.
	a := testAllowlist(999, nil, 0, errors.New("cgroup v1 host"))
	ev := baseEvent()
	ev.CgroupID = 0
	cls := a.Classify(ev)
	if cls.Verdict != Expected {
		t.Fatalf("Verdict = %v, want Expected when cgroup id is unavailable", cls.Verdict)
	}
}

func TestClassify_NotEnclaveTarget_NeverAlerts(t *testing.T) {
	a := testAllowlist(999, nil, 0, errors.New("no cgroup"))
	ev := baseEvent()
	ev.Exe = "/tmp/evil" // would otherwise be Anomalous
	ev.Addr = VMAddr{Family: 2, CID: 0, Port: 443}
	cls := a.Classify(ev)
	if cls.Verdict != Expected {
		t.Fatalf("Verdict = %v, want Expected (non-enclave traffic must never alert)", cls.Verdict)
	}
}

func TestAllowlist_LookupDoesNotBlockOtherCachedReads(t *testing.T) {
	started := make(chan struct{})
	unblock := make(chan struct{})
	a := &Allowlist{
		ExePath:  "/usr/bin/ssh-cert-api",
		Username: "cerberus",
		lookupUID: func(string) (uint32, error) {
			close(started)
			<-unblock // simulates a slow/hung NSS- or LDAP-backed lookup
			return 999, nil
		},
		statCgroupID: func(string) (uint64, error) {
			t.Error("statCgroupID must not be called: cgroupID()'s cache is pre-warmed and valid")
			return 0, errors.New("unexpected call")
		},
		cacheTTL: time.Minute,
		// Pre-warm the cgroup cache so cgroupID() below takes the cached
		// fast path instead of calling statCgroupID.
		cachedCG:   777,
		cgResolved: true,
		cgAt:       time.Now(),
	}

	go func() { _, _ = a.uid() }() // blocks in lookupUID, unlocked
	<-started

	done := make(chan struct{})
	go func() {
		if _, err := a.cgroupID(); err != nil {
			t.Errorf("cgroupID(): %v", err)
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cgroupID() blocked while uid()'s lookupUID was in flight — I/O must not run under a.mu")
	}
	close(unblock)
}

func TestAllowlist_UIDCache(t *testing.T) {
	calls := 0
	a := &Allowlist{
		ExePath: "/usr/bin/ssh-cert-api",
		lookupUID: func(string) (uint32, error) {
			calls++
			return 999, nil
		},
		statCgroupID: func(string) (uint64, error) { return 0, errors.New("skip") },
		cacheTTL:     time.Minute,
	}
	for range 3 {
		if _, err := a.uid(); err != nil {
			t.Fatalf("uid(): %v", err)
		}
	}
	if calls != 1 {
		t.Errorf("lookupUID called %d times, want 1 (cached)", calls)
	}
}

// TestAllowlist_CgroupID_ResolvesUnderConfiguredSlice reproduces the bug an
// adversarial review of PR #125 caught: refreshCgroupID used to hardcode
// "system.slice/<Unit>" as ssh-cert-api's expected cgroup path, but the
// packaged cerberus-api.service now sets Slice=cerberus-api.slice
// unconditionally (packaging/*/cerberus-api.service) -- ssh-cert-api's real
// cgroup lives at .../cerberus.slice/cerberus-api.slice/cerberus-api.service,
// two levels below system.slice. With the old hardcoded assumption, EVERY
// packaged deployment would silently fail this resolution and Classify would
// silently drop the cgroup signal, degrading to exe/uid-only classification
// -- not a crash (Classify already treats an unresolvable cgroup as "skip,
// don't alert"), but a silent loss of the "stronger, optional" signal
// docs/vsock-connect-detection.md §4.1 describes, for every install.
//
// This test uses REAL directories (not a faked statCgroupID) so it actually
// exercises SliceCgroupPath + the real os.Stat-based resolution end to end,
// and explicitly proves the OLD (system.slice) assumption would NOT have
// found this path -- confirming Slice is load-bearing, not just plumbed
// through unused.
func TestAllowlist_CgroupID_ResolvesUnderConfiguredSlice(t *testing.T) {
	dir := t.TempDir()
	unitDir := dir + "/cerberus.slice/cerberus-api.slice/cerberus-api.service"
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	a := NewAllowlist("/usr/bin/ssh-cert-api", "cerberus", "cerberus-api.service")
	a.CgroupRoot = dir
	a.Slice = "cerberus-api.slice"

	cg, err := a.CgroupID()
	if err != nil {
		t.Fatalf("CgroupID() with Slice=cerberus-api.slice: %v -- the dedicated-slice packaging change is not resolvable", err)
	}
	if cg == 0 {
		t.Error("cg = 0, want a nonzero inode")
	}

	// The OLD, pre-fix assumption (NewAllowlist's default Slice,
	// "system.slice", left unoverridden here) must NOT resolve this same
	// directory tree -- otherwise this test isn't actually distinguishing
	// the bug from the fix.
	oldAssumption := NewAllowlist("/usr/bin/ssh-cert-api", "cerberus", "cerberus-api.service")
	oldAssumption.CgroupRoot = dir
	if _, err := oldAssumption.CgroupID(); err == nil {
		t.Error("CgroupID() under the old system.slice assumption unexpectedly succeeded -- this test no longer distinguishes the bug from the fix")
	}
}

// TestClassify_AddrUnreadable_Indeterminate: when the eBPF probe could not read
// the sockaddr (e.g. a page the process never touched, which the program cannot
// fault in, yet which the kernel's own copy at connect() would), the target is
// unknown. That must alert -- never pass -- even for a caller whose exe/uid/
// cgroup all match, and must never be Blockworthy: we cannot even say the
// connect targeted the enclave.
func TestClassify_AddrUnreadable_Indeterminate(t *testing.T) {
	a := testAllowlist(999, nil, 777, nil)
	ev := baseEvent()
	ev.Addr = VMAddr{}
	ev.AddrUnreadable = true
	ev.CgroupID = 777
	cls := a.Classify(ev)
	if cls.Verdict != Indeterminate {
		t.Fatalf("Verdict = %v (%s), want Indeterminate", cls.Verdict, cls.Reason)
	}
	if cls.Verdict.Blockworthy() {
		t.Error("an unreadable-address event must never be Blockworthy: the target is unknown")
	}
	if !strings.Contains(cls.Reason, "unreadable") {
		t.Errorf("Reason = %q, want it to say the address was unreadable", cls.Reason)
	}
}

// ebpfCgroupEvent is a baseEvent as the eBPF path produces it: Source ebpf and
// a nonzero cgroup id from bpf_get_current_cgroup_id().
func ebpfCgroupEvent(cg uint64) Event {
	ev := baseEvent()
	ev.Source = SourceEBPF
	ev.CgroupID = cg
	return ev
}

// TestClassify_EBPFCgroupUnresolvable_Indeterminate: the event carries a
// cgroup id but the EXPECTED cgroup cannot be resolved (wrong --api-slice,
// cgroup v1, unit missing). That used to be silently skipped -- an unnoticed
// misconfiguration quietly dropped the strongest identity signal for every
// classification. It must now be Indeterminate (alert, never Blockworthy).
func TestClassify_EBPFCgroupUnresolvable_Indeterminate(t *testing.T) {
	tests := []struct {
		name string
		a    *Allowlist
	}{
		{"lookup error", testAllowlist(999, nil, 0, errors.New("stat: no such file"))},
		{"resolves to zero", testAllowlist(999, nil, 0, nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cls := tt.a.Classify(ebpfCgroupEvent(777))
			if cls.Verdict != Indeterminate {
				t.Fatalf("Verdict = %v (%s), want Indeterminate", cls.Verdict, cls.Reason)
			}
			if cls.Verdict.Blockworthy() {
				t.Error("an unresolvable expected cgroup must never be Blockworthy")
			}
			if !strings.Contains(cls.Reason, "cgroup") {
				t.Errorf("Reason = %q, want it to name the cgroup problem", cls.Reason)
			}
		})
	}
}

func TestClassify_EBPFCgroupResolvable_StillExpected(t *testing.T) {
	a := testAllowlist(999, nil, 777, nil)
	if cls := a.Classify(ebpfCgroupEvent(777)); cls.Verdict != Expected {
		t.Fatalf("Verdict = %v (%s), want Expected when the expected cgroup resolves and matches", cls.Verdict, cls.Reason)
	}
}

// countingHandler is a slog.Handler that records every record, so a test can
// assert how many Warns a code path emitted.
type countingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *countingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *countingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r)
	return nil
}
func (h *countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingHandler) WithGroup(string) slog.Handler      { return h }

func (h *countingHandler) count(level slog.Level, msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		if r.Level == level && r.Message == msg {
			n++
		}
	}
	return n
}

// TestClassify_CgroupLookupFailure_WarnsOncePerStateChange: a broken lookup
// is surfaced at Warn, but once per transition into the failing state -- not
// once per event (every sign request is one event; that would be a log flood).
func TestClassify_CgroupLookupFailure_WarnsOncePerStateChange(t *testing.T) {
	h := &countingHandler{}
	old := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })

	failing := true
	a := testAllowlist(999, nil, 777, nil)
	a.cacheTTL = 0 // re-resolve on every call so the lookup state can change
	a.statCgroupID = func(string) (uint64, error) {
		if failing {
			return 0, errors.New("stat: no such file")
		}
		return 777, nil
	}

	for range 5 {
		a.Classify(ebpfCgroupEvent(777))
	}
	if n := h.count(slog.LevelWarn, "vsockwatch.allowlist.cgroup_lookup_failed"); n != 1 {
		t.Fatalf("5 failing events logged %d Warns, want exactly 1", n)
	}

	failing = false
	if cls := a.Classify(ebpfCgroupEvent(777)); cls.Verdict != Expected {
		t.Fatalf("after recovery Verdict = %v (%s), want Expected", cls.Verdict, cls.Reason)
	}
	if n := h.count(slog.LevelInfo, "vsockwatch.allowlist.cgroup_lookup_recovered"); n != 1 {
		t.Errorf("recovery logged %d times, want 1", n)
	}

	failing = true
	a.Classify(ebpfCgroupEvent(777))
	a.Classify(ebpfCgroupEvent(777))
	if n := h.count(slog.LevelWarn, "vsockwatch.allowlist.cgroup_lookup_failed"); n != 2 {
		t.Errorf("after a second failure episode got %d Warns total, want 2 (one per state change)", n)
	}
}

// auditCgroupAllowlist builds an Allowlist whose expected cgroup resolves to
// 777 and whose per-path stat maps the audited process's cgroup path to
// procCG (0 and a nonzero err for "does not exist").
func auditCgroupAllowlist(procPath string, procErr error, procCG uint64) *Allowlist {
	a := testAllowlist(999, nil, 777, nil)
	a.statCgroupID = func(path string) (uint64, error) {
		if path == "/sys/fs/cgroup/system.slice/cerberus-api.service" {
			return 777, nil // the expected unit cgroup (testAllowlist's Slice + Unit)
		}
		if procCG == 0 {
			return 0, errors.New("stat: no such file")
		}
		return procCG, nil
	}
	a.procCgroupPath = func(uint32) (string, error) { return procPath, procErr }
	return a
}

func auditEvent() Event {
	ev := baseEvent()
	ev.Source = SourceAuditd // no cgroup id: the audit log does not carry one
	return ev
}

// TestClassify_Auditd_BestEffortProcCgroup: the audit path has no cgroup id, so
// the check was never applied to it. It now reads /proc/<pid>/cgroup and runs
// the same comparison; a process that already exited cannot be checked and is
// Indeterminate rather than passed.
func TestClassify_Auditd_BestEffortProcCgroup(t *testing.T) {
	origAttempts, origInterval := cgroupRevalidateAttempts, cgroupRevalidateInterval
	cgroupRevalidateAttempts, cgroupRevalidateInterval = 2, time.Millisecond
	defer func() { cgroupRevalidateAttempts, cgroupRevalidateInterval = origAttempts, origInterval }()

	t.Run("matching cgroup is Expected", func(t *testing.T) {
		a := auditCgroupAllowlist("/system.slice/cerberus-api.service", nil, 0)
		if cls := a.Classify(auditEvent()); cls.Verdict != Expected {
			t.Fatalf("Verdict = %v (%s), want Expected", cls.Verdict, cls.Reason)
		}
	})
	t.Run("foreign cgroup is Indeterminate", func(t *testing.T) {
		a := auditCgroupAllowlist("/user.slice/evil.scope", nil, 111)
		cls := a.Classify(auditEvent())
		if cls.Verdict != Indeterminate {
			t.Fatalf("Verdict = %v (%s), want Indeterminate", cls.Verdict, cls.Reason)
		}
		if cls.Verdict.Blockworthy() {
			t.Error("must not be Blockworthy")
		}
	})
	t.Run("process already gone is Indeterminate", func(t *testing.T) {
		a := auditCgroupAllowlist("", os.ErrNotExist, 0)
		cls := a.Classify(auditEvent())
		if cls.Verdict != Indeterminate {
			t.Fatalf("Verdict = %v (%s), want Indeterminate", cls.Verdict, cls.Reason)
		}
		if !strings.Contains(cls.Reason, "cgroup") {
			t.Errorf("Reason = %q, want it to name the cgroup lookup", cls.Reason)
		}
	})
	t.Run("cgroup path no longer exists is Indeterminate", func(t *testing.T) {
		a := auditCgroupAllowlist("/system.slice/cerberus-api.service (deleted)", nil, 0)
		if cls := a.Classify(auditEvent()); cls.Verdict != Indeterminate {
			t.Fatalf("Verdict = %v (%s), want Indeterminate", cls.Verdict, cls.Reason)
		}
	})
	t.Run("expected cgroup unresolvable is Indeterminate", func(t *testing.T) {
		a := testAllowlist(999, nil, 0, errors.New("no unit"))
		a.procCgroupPath = func(uint32) (string, error) { return "/x", nil }
		if cls := a.Classify(auditEvent()); cls.Verdict != Indeterminate {
			t.Fatalf("Verdict = %v (%s), want Indeterminate", cls.Verdict, cls.Reason)
		}
	})
}

func TestParseProcCgroupV2(t *testing.T) {
	tests := []struct {
		name, in, want string
		wantErr        bool
	}{
		{"pure v2", "0::/cerberus-api.slice/cerberus-api.service\n", "/cerberus-api.slice/cerberus-api.service", false},
		{"hybrid keeps only the v2 line", "12:cpu:/foo\n1:name=systemd:/foo\n0::/a.slice/b.service\n", "/a.slice/b.service", false},
		{"v1 only has no v2 entry", "12:cpu:/foo\n1:name=systemd:/foo\n", "", true},
		{"empty", "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseProcCgroupV2(tt.in)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("parseProcCgroupV2(%q) = %q, %v; want %q, err=%v", tt.in, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// deletedExe is what /proc/<pid>/exe (and auditd's exe= field) reads for a
// process whose binary was replaced on disk, e.g. by a package upgrade.
const deletedExe = "/usr/bin/ssh-cert-api (deleted)"

// TestClassify_ReplacedBinary: after a package upgrade the still-running API's
// exe reads "<path> (deleted)". That is the expected path with the file replaced
// on disk, so it passes the exe comparison -- but never as a clean Expected, and
// the uid and cgroup checks still run unchanged.
func TestClassify_ReplacedBinary(t *testing.T) {
	origAttempts, origInterval := cgroupRevalidateAttempts, cgroupRevalidateInterval
	cgroupRevalidateAttempts, cgroupRevalidateInterval = 2, time.Millisecond
	defer func() { cgroupRevalidateAttempts, cgroupRevalidateInterval = origAttempts, origInterval }()

	tests := []struct {
		name string
		ev   func() Event
		a    *Allowlist
		want Verdict
		hint string
	}{
		{
			"ebpf: right uid and cgroup is Indeterminate",
			func() Event { ev := ebpfCgroupEvent(777); ev.Exe = deletedExe; return ev },
			testAllowlist(999, nil, 777, nil), Indeterminate, "replaced",
		},
		{
			"auditd: right uid and cgroup is Indeterminate",
			func() Event { ev := auditEvent(); ev.Exe = deletedExe; return ev },
			auditCgroupAllowlist("/system.slice/cerberus-api.service", nil, 0), Indeterminate, "replaced",
		},
		{
			"no cgroup id (check skipped) is Indeterminate",
			func() Event { ev := baseEvent(); ev.Exe = deletedExe; return ev },
			testAllowlist(999, nil, 0, errors.New("no cgroup")), Indeterminate, "replaced",
		},
		{
			"wrong uid stays Anomalous",
			func() Event { ev := ebpfCgroupEvent(777); ev.Exe = deletedExe; ev.UID = 0; return ev },
			testAllowlist(999, nil, 777, nil), Anomalous, "uid",
		},
		{
			"wrong cgroup stays Indeterminate on the cgroup reason",
			func() Event { ev := ebpfCgroupEvent(111); ev.Exe = deletedExe; return ev },
			testAllowlist(999, nil, 777, nil), Indeterminate, "cgroup id 111",
		},
		{
			"a different path ending in (deleted) is Anomalous",
			func() Event { ev := ebpfCgroupEvent(777); ev.Exe = "/tmp/evil (deleted)"; return ev },
			testAllowlist(999, nil, 777, nil), Anomalous, "exe",
		},
		{
			"the expected path plus extra suffix text is Anomalous",
			func() Event { ev := ebpfCgroupEvent(777); ev.Exe = "/usr/bin/ssh-cert-api (deleted) x"; return ev },
			testAllowlist(999, nil, 777, nil), Anomalous, "exe",
		},
		{
			"a path that merely starts with the expected path is Anomalous",
			func() Event { ev := ebpfCgroupEvent(777); ev.Exe = "/usr/bin/ssh-cert-api-evil (deleted)"; return ev },
			testAllowlist(999, nil, 777, nil), Anomalous, "exe",
		},
		{
			"the plain path is still Expected",
			func() Event { return ebpfCgroupEvent(777) },
			testAllowlist(999, nil, 777, nil), Expected, "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cls := tt.a.Classify(tt.ev())
			if cls.Verdict != tt.want {
				t.Fatalf("Verdict = %v (%s), want %v", cls.Verdict, cls.Reason, tt.want)
			}
			if tt.want != Anomalous && cls.Verdict.Blockworthy() {
				t.Errorf("Verdict %v must not be Blockworthy", cls.Verdict)
			}
			if !strings.Contains(cls.Reason, tt.hint) {
				t.Errorf("Reason = %q, want it to contain %q", cls.Reason, tt.hint)
			}
		})
	}

	t.Run("the replaced-binary reason says to restart the service", func(t *testing.T) {
		ev := ebpfCgroupEvent(777)
		ev.Exe = deletedExe
		cls := testAllowlist(999, nil, 777, nil).Classify(ev)
		if !strings.Contains(cls.Reason, "restart") {
			t.Errorf("Reason = %q, want it to tell the operator to restart the service", cls.Reason)
		}
	})
}

// TestClassify_ReplacedBinary_NotEnclaveTargetStaysExpected: the replaced-binary
// downgrade applies only to enclave-bound connects; other traffic never alerts.
func TestClassify_ReplacedBinary_NotEnclaveTargetStaysExpected(t *testing.T) {
	a := testAllowlist(999, nil, 777, nil)
	ev := baseEvent()
	ev.Exe = deletedExe
	ev.Addr = VMAddr{CID: 99, Port: 1}
	if cls := a.Classify(ev); cls.Verdict != Expected {
		t.Fatalf("Verdict = %v (%s), want Expected for traffic not bound for the enclave", cls.Verdict, cls.Reason)
	}
}
