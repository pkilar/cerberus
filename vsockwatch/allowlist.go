package vsockwatch

import (
	"fmt"
	"log/slog"
	"math"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Allowlist decides whether an observed Event came from the known-good
// ssh-cert-api process. Per docs/vsock-connect-detection.md §4.1, a
// connection is expected iff it comes from the configured exe path, the
// configured service account's uid, and — when resolvable — the configured
// systemd unit's cgroup. Nothing here consults Casbin, group config, or any
// other authorization state: this package only answers "was this the right
// PROCESS", never "was this request authorized".
type Allowlist struct {
	// ExePath is the expected absolute path to the ssh-cert-api binary, e.g.
	// "/usr/bin/ssh-cert-api" (the RPM/deb/arch packaged location).
	ExePath string
	// Username is the service account ssh-cert-api runs as (systemd unit's
	// User=), e.g. "cerberus". The uid is resolved dynamically at classify
	// time (cached, see uidTTL) rather than hardcoded, since it differs per
	// install.
	Username string
	// Unit is the systemd unit whose cgroup the caller is expected to be
	// in, e.g. "cerberus-api.service". Used for the cgroup check (§4.1); if
	// the unit's cgroup can't be resolved (cgroup v1, non-systemd host, wrong
	// Slice, unit not running) the check cannot pass, so the event is
	// Indeterminate (never silently skipped) and the failure is logged at Warn
	// once per state change.
	Unit string
	// Slice is the systemd slice Unit actually runs under, e.g.
	// "cerberus-api.slice" -- ssh-cert-api's cgroup is expected at
	// SliceCgroupPath(CgroupRoot, Slice) + "/" + Unit, not hardcoded under
	// "system.slice" the way this check originally assumed. Defaults to
	// "system.slice" in NewAllowlist, preserving the original behavior for
	// any deployment that doesn't set Slice= on the unit -- but the packaged
	// cerberus-api.service now sets Slice=cerberus-api.slice unconditionally
	// (see packaging/*/cerberus-api.service and
	// vsockwatch/ebpf/lsm.go's LSMGuard, which pins its OWN ancestor-cgroup
	// check against the same slice), so cmd/cerberus-vsock-watch/main.go
	// overrides this to the same derived value LSMGuard uses -- both
	// consumers must agree on where ssh-cert-api's process actually lives.
	// Getting this wrong doesn't crash anything, but the expected cgroup then
	// cannot be resolved, so every enclave connect -- including the legitimate
	// ssh-cert-api's -- is reported Indeterminate (with a Warn on the first
	// failure) until Slice matches the unit's real slice.
	Slice string
	// CgroupRoot is the cgroup v2 mount point, normally "/sys/fs/cgroup".
	// Overridable for tests.
	CgroupRoot string

	// lookupUID resolves Username to a uid. Defaults to a real os/user
	// lookup; overridden in tests.
	lookupUID func(username string) (uint32, error)
	// statCgroupID resolves the cgroup directory for Unit to its inode
	// (matching what bpf_get_current_cgroup_id() returns for a process in
	// that cgroup). Overridden in tests.
	statCgroupID func(path string) (uint64, error)
	// procCgroupPath returns the cgroup v2 path (relative to the cgroup root,
	// e.g. "/cerberus-api.slice/cerberus-api.service") the process pid
	// currently belongs to. Used only for events whose detector carries no
	// cgroup id (the auditd path). Defaults to reading /proc/<pid>/cgroup;
	// overridden in tests.
	procCgroupPath func(pid uint32) (string, error)

	cacheTTL time.Duration

	mu          sync.Mutex
	cachedUID   uint32
	uidResolved bool
	uidAt       time.Time
	cachedCG    uint64
	cgResolved  bool
	cgAt        time.Time
	// cgLookupFailing records whether the expected-cgroup lookup is currently
	// failing, so the failure is logged on the transition only, not once per
	// classified event (every sign request is one event).
	cgLookupFailing bool
}

// deletedExeSuffix is what the kernel appends to the /proc/<pid>/exe link (and
// auditd to its exe= field) for a process whose binary was unlinked or replaced.
const deletedExeSuffix = " (deleted)"

// DefaultCacheTTL bounds how long a resolved uid/cgroup is trusted before
// re-resolving, so a service-account change or unit reinstall is picked up
// without restarting the watcher.
const DefaultCacheTTL = 5 * time.Second

// cgroupRevalidateAttempts and cgroupRevalidateInterval bound how hard
// Classify retries a cgroup mismatch before giving up and downgrading to
// Indeterminate (see Classify). A single immediate recheck isn't always
// enough: on a real cerberus-api.service restart, the kernel can assign the
// newly-started process to its new cgroup before the well-known
// system.slice/<unit> path stat()s to that same inode, and confirmed
// real-hardware testing (verify-vsock-watch-hardware.sh's api-restart chaos
// test) showed that settling can outlast one immediate retry. This only
// runs on the mismatch path (rare — in practice, only right around a
// restart), never on every event, so a few hundred milliseconds of bounded
// retry here is a materially different cost than blocking the hot path on
// every event. Vars, not consts, so tests can shrink them rather than
// waiting out the real interval.
var (
	cgroupRevalidateAttempts = 10
	cgroupRevalidateInterval = 50 * time.Millisecond
)

// NewAllowlist builds an Allowlist with real (non-test) resolvers.
func NewAllowlist(exePath, username, unit string) *Allowlist {
	return &Allowlist{
		ExePath:      exePath,
		Username:     username,
		Unit:         unit,
		Slice:        "system.slice",
		CgroupRoot:   "/sys/fs/cgroup",
		lookupUID:    lookupUIDByUsername,
		statCgroupID: statCgroupIno,
		cacheTTL:     DefaultCacheTTL,

		procCgroupPath: readProcCgroupPath,
	}
}

// Classification is the result of Classify: a Verdict plus a human-readable
// reason suitable for the alert payload.
type Classification struct {
	Verdict Verdict
	Reason  string
}

// Classify decides whether ev matches the allowlist. It fails secure: any
// resolution failure (uid lookup, exe mismatch) is not fully able to prove a
// match, so the event is treated as Indeterminate (alert-worthy) rather than
// silently passed as Expected.
func (a *Allowlist) Classify(ev Event) Classification {
	if ev.AddrUnreadable {
		// The target is unknown, so this cannot be waved through as "not an
		// enclave-bound connection" below, and cannot be Anomalous either (we
		// cannot even say it targeted the enclave): Indeterminate alerts and
		// is never Blockworthy.
		return Classification{Verdict: Indeterminate, Reason: "connect() destination address was unreadable to the probe; target unknown"}
	}
	if !ev.Addr.IsEnclaveTarget() {
		// Should not happen if the caller only feeds enclave-bound events,
		// but keep this defensive: never alert on traffic that isn't
		// actually headed to the enclave.
		return Classification{Verdict: Expected, Reason: "not an enclave-bound connection"}
	}
	if ev.Exe == "" {
		return a.classifyUnresolvedExe(ev)
	}
	// After a package replaces the binary, a still-running process's
	// /proc/<pid>/exe (and auditd's exe= field) reads "<path> (deleted)". That
	// exact string is the expected path with the file replaced on disk: it
	// passes the exe comparison, the uid and cgroup checks below still run
	// unchanged, and a match is reported as Indeterminate (alert, never
	// Blockworthy) instead of Expected, so the upgrade is visible but cannot get
	// the legitimate API killed. Nothing else about exe matching loosens: no
	// prefix or suffix matching beyond this one string.
	replaced := a.ExePath != "" && ev.Exe == a.ExePath+deletedExeSuffix
	if ev.Exe != a.ExePath && !replaced {
		return Classification{Verdict: Anomalous, Reason: fmt.Sprintf("exe %q != expected %q", ev.Exe, a.ExePath)}
	}
	// expected is the verdict for an event that matched every check.
	expected := func(reason string) Classification {
		if replaced {
			return Classification{Verdict: Indeterminate, Reason: fmt.Sprintf(
				"binary %q was replaced on disk (exe reads %q); uid/cgroup otherwise match -- restart the service to run the new binary",
				a.ExePath, ev.Exe)}
		}
		return Classification{Verdict: Expected, Reason: reason}
	}

	uid, mismatch, err := a.checkUID(ev.UID)
	if err != nil {
		return a.uidUnresolved(err)
	}
	if mismatch {
		return a.uidMismatch(ev.UID, uid)
	}

	// Cgroup is the strongest identity signal. It is not optional: when the
	// expected cgroup cannot be resolved (wrong --api-slice, cgroup v1, unit
	// missing) the check cannot pass, so the event is Indeterminate rather than
	// silently waved through -- an unnoticed misconfiguration used to drop this
	// signal for every classification. Indeterminate alerts but is never
	// Blockworthy, so this cannot get a legitimate process killed.
	evCG := ev.CgroupID
	if evCG == 0 && ev.Source == SourceAuditd {
		// The audit log carries no cgroup id. Best effort: ask /proc for the
		// audited pid's cgroup. A process that already exited cannot be
		// checked; that is Indeterminate, not a pass.
		id, err := a.procCgroupID(ev.PID)
		if err != nil {
			return Classification{Verdict: Indeterminate, Reason: fmt.Sprintf("cgroup of audited pid %d could not be determined (exited already?): %v", ev.PID, err)}
		}
		evCG = id
	}
	if evCG != 0 {
		cg, err := a.cgroupID()
		if err == nil && cg == 0 {
			err = fmt.Errorf("expected cgroup for %s resolved to id 0", a.Unit)
		}
		a.noteCgroupLookup(err)
		if err != nil {
			return Classification{Verdict: Indeterminate, Reason: fmt.Sprintf("expected cgroup for %s could not be resolved, so the cgroup check cannot pass: %v", a.Unit, err)}
		}
		if evCG != cg {
			// The cached expected cgroup may be stale (systemd can
			// rmdir+recreate a unit's cgroup across a restart, which changes
			// the inode), or the restart may still be racing systemd's own
			// cgroup settling (the kernel can assign the newly-started
			// process to its new cgroup before the well-known
			// system.slice/<unit> path stat()s to that same inode). Retry a
			// bounded number of times with a short interval between: this
			// only runs on the rare mismatch path, not on every event, so a
			// few hundred milliseconds here is a materially different cost
			// than blocking the hot path unconditionally (the problem
			// AsyncShipper exists to avoid on the delivery side).
			matched := false
			for attempt := range cgroupRevalidateAttempts {
				if attempt > 0 {
					time.Sleep(cgroupRevalidateInterval)
				}
				fresh, ferr := a.refreshCgroupID()
				if ferr == nil && fresh != 0 && evCG == fresh {
					matched = true
					break
				}
			}
			if matched {
				return expected("matches exe/uid/cgroup")
			}
			// The retry budget above is generous but not unbounded, and
			// can't guarantee it always wins the settling race. exe and uid
			// already matched by this point, so this is not "any random
			// process" -- Indeterminate still alerts at the same critical
			// severity as Anomalous, but is deliberately never Blockworthy
			// (see that method), so --block cannot SIGKILL the legitimate,
			// freshly-restarted ssh-cert-api if the race is ever lost. A
			// genuine attacker satisfying this narrower bar (same exe, same
			// uid, wrong cgroup) is still loudly alerted on every time, just
			// not auto-killed by this signal alone.
			return Classification{Verdict: Indeterminate, Reason: fmt.Sprintf("cgroup id %d != expected %d (%s)", evCG, cg, a.Unit)}
		}
	}

	suffix := ""
	if evCG != 0 {
		suffix = "/cgroup"
	}
	return expected("matches exe/uid" + suffix)
}

// classifyUnresolvedExe handles an event with no executable path. The uid was
// recorded by the kernel at connect time and does not depend on the process
// still being inspectable, so a known uid other than the service account's is
// Anomalous. Everything else stays Indeterminate.
func (a *Allowlist) classifyUnresolvedExe(ev Event) Classification {
	unresolved := Classification{Verdict: Indeterminate, Reason: "process exe could not be resolved (already exited?)"}
	if !uidKnown(ev) {
		return unresolved
	}
	uid, mismatch, err := a.checkUID(ev.UID)
	if err != nil {
		return a.uidUnresolved(err)
	}
	if mismatch {
		return a.uidMismatch(ev.UID, uid)
	}
	return unresolved
}

// uidKnown reports whether ev.UID is a uid the kernel actually reported. Event
// has no separate "unknown" marker: the audit parser yields 0 for a missing or
// malformed uid field, so 0 is trusted only from the eBPF probe, which reads it
// from the kernel. (uid_t)-1 is never a process's uid.
func uidKnown(ev Event) bool {
	return ev.UID != math.MaxUint32 && (ev.UID != 0 || ev.Source == SourceEBPF)
}

// checkUID compares got with the service account's uid. A mismatch against the
// cached value is confirmed with one uncached lookup, since the cache may be
// stale; that costs a lookup only on the mismatch path.
func (a *Allowlist) checkUID(got uint32) (expected uint32, mismatch bool, err error) {
	expected, err = a.uid()
	if err != nil || got == expected {
		return expected, false, err
	}
	return expected, !a.isFreshUID(got), nil
}

// isFreshUID reports whether got is the service account's uid as an uncached
// lookup returns it. A failed lookup confirms nothing, so the mismatch stands.
func (a *Allowlist) isFreshUID(got uint32) bool {
	fresh, err := a.refreshUID()
	return err == nil && got == fresh
}

func (a *Allowlist) uidUnresolved(err error) Classification {
	return Classification{Verdict: Indeterminate, Reason: fmt.Sprintf("could not resolve expected uid for %q: %v", a.Username, err)}
}

func (a *Allowlist) uidMismatch(got, expected uint32) Classification {
	return Classification{Verdict: Anomalous, Reason: fmt.Sprintf("uid %d != expected %d (%s)", got, expected, a.Username)}
}

// noteCgroupLookup logs the expected-cgroup lookup's health on state CHANGES
// only: one Warn when it starts failing, one Info when it recovers. Logging
// per event would flood the journal on a persistent misconfiguration (one
// event per sign request), and logging nothing is the silent skip this
// replaced.
func (a *Allowlist) noteCgroupLookup(err error) {
	a.mu.Lock()
	changed := (err != nil) != a.cgLookupFailing
	a.cgLookupFailing = err != nil
	a.mu.Unlock()
	if !changed {
		return
	}
	if err != nil {
		slog.Warn("vsockwatch.allowlist.cgroup_lookup_failed",
			"unit", a.Unit, "slice", a.Slice, "cgroup_root", a.CgroupRoot, "error", err,
			"hint", "the cgroup identity check cannot pass; every enclave connect is reported Indeterminate until this resolves (check --api-slice/--unit, cgroup v2)")
		return
	}
	slog.Info("vsockwatch.allowlist.cgroup_lookup_recovered", "unit", a.Unit)
}

// procCgroupID resolves the cgroup id of pid's CURRENT cgroup: its
// /proc/<pid>/cgroup v2 path, stat()ed under CgroupRoot -- the same inode
// bpf_get_current_cgroup_id() would have reported at connect time. Best
// effort by nature: the process may have exited, or its pid been reused, by
// the time an audit record is processed.
func (a *Allowlist) procCgroupID(pid uint32) (uint64, error) {
	if a.procCgroupPath == nil {
		return 0, fmt.Errorf("no /proc cgroup reader configured")
	}
	rel, err := a.procCgroupPath(pid)
	if err != nil {
		return 0, err
	}
	return a.statCgroupID(a.CgroupRoot + rel)
}

// parseProcCgroupV2 extracts the unified-hierarchy ("0::<path>") entry from
// the content of /proc/<pid>/cgroup. An error means no v2 entry exists (a
// pure cgroup v1 host), which the caller treats as "cannot check".
func parseProcCgroupV2(content string) (string, error) {
	for line := range strings.SplitSeq(content, "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok && path != "" {
			return path, nil
		}
	}
	return "", fmt.Errorf("no cgroup v2 (0::) entry in /proc/<pid>/cgroup")
}

// readProcCgroupPath is procCgroupPath's real implementation.
func readProcCgroupPath(pid uint32) (string, error) {
	// #nosec G304 -- the path is built from a numeric pid, not user input.
	data, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cgroup")
	if err != nil {
		return "", err
	}
	return parseProcCgroupV2(string(data))
}

// uid resolves and caches the expected uid. The resolver call itself (real
// impl: os/user.Lookup, which may be NSS/LDAP-backed and hence network-bound)
// runs unlocked: a.mu is only held to read/write the cache, never across the
// lookup itself. This Allowlist is shared between the auditd and eBPF
// watcher goroutines (see cmd/cerberus-vsock-watch/main.go), so holding the
// lock across a slow or hung lookup would delay classification of both
// detectors' events for its duration. A cache miss may race a handful of
// redundant concurrent lookups; that's cheaper than serializing I/O behind
// the mutex.
func (a *Allowlist) uid() (uint32, error) {
	a.mu.Lock()
	if a.uidResolved && time.Since(a.uidAt) < a.cacheTTL {
		cached := a.cachedUID
		a.mu.Unlock()
		return cached, nil
	}
	a.mu.Unlock()
	return a.refreshUID()
}

// refreshUID unconditionally re-resolves the expected uid, bypassing the
// cache, and updates it. Used by uid() on a cache miss, and by Classify to
// double-check a cache-derived mismatch before declaring an event Anomalous.
func (a *Allowlist) refreshUID() (uint32, error) {
	uid, err := a.lookupUID(a.Username)
	if err != nil {
		return 0, err
	}

	a.mu.Lock()
	a.cachedUID, a.uidResolved, a.uidAt = uid, true, time.Now()
	a.mu.Unlock()
	return uid, nil
}

// CgroupID exposes the same cached cgroup-inode resolution Classify uses
// (see cgroupID/refreshCgroupID below). Suitable for a consumer that can
// tolerate up to DefaultCacheTTL of staleness, the same trade-off Classify
// itself accepts on its non-mismatch path. NOT suitable for a consumer that
// needs to track a cerberus-api.service restart promptly — see
// RefreshCgroupID below, which vsockwatch/ebpf/lsm.go's LSMGuard uses
// instead for exactly that reason.
func (a *Allowlist) CgroupID() (uint64, error) {
	return a.cgroupID()
}

// RefreshCgroupID exposes the same uncached cgroup-inode resolution Classify
// uses on its mismatch-retry path (see refreshCgroupID below), bypassing the
// cache entirely. LSMGuard's poll loop (vsockwatch/ebpf/lsm.go) calls this,
// not CgroupID, specifically so its cgroup pin can actually track a real
// cerberus-api.service restart within one poll tick: CgroupID's cache
// (DefaultCacheTTL, 5s) can outlast an entire restart, which -- confirmed on
// real hardware -- meant the preventive LSM gate denied the legitimate,
// freshly-restarted ssh-cert-api for the whole 5-second staleness window
// every single time, regardless of how tight the poll interval was. The
// detective path can tolerate that staleness because Classify has its own
// separate bounded uncached retry specifically for a cgroup mismatch
// (cgroupRevalidateAttempts/cgroupRevalidateInterval); the preventive path
// has no such fallback -- a mismatch there is an immediate real denial, so
// staleness itself is the bug, not something a retry can paper over after
// the fact.
func (a *Allowlist) RefreshCgroupID() (uint64, error) {
	return a.refreshCgroupID()
}

// StatCgroupID returns the cgroup v2 inode number of the cgroupfs directory
// at path -- the same value bpf_get_current_cgroup_id()/
// bpf_get_current_ancestor_cgroup_id() return for a process in that cgroup.
// Exposed for LSMGuard's one-time API-slice cgroup resolution
// (vsockwatch/ebpf/lsm.go), a different use of the same underlying stat that
// Allowlist's own cgroupID()/RefreshCgroupID() use to resolve ssh-cert-api's
// LEAF cgroup for the detective path.
func StatCgroupID(path string) (uint64, error) {
	return statCgroupIno(path)
}

// cgroupID resolves and caches the expected cgroup inode. See uid's doc
// comment: the resolver call (os.Stat) runs unlocked for the same reason.
func (a *Allowlist) cgroupID() (uint64, error) {
	a.mu.Lock()
	if a.cgResolved && time.Since(a.cgAt) < a.cacheTTL {
		cached := a.cachedCG
		a.mu.Unlock()
		return cached, nil
	}
	a.mu.Unlock()
	return a.refreshCgroupID()
}

// refreshCgroupID unconditionally re-resolves the expected cgroup inode,
// bypassing the cache, and updates it. Used by cgroupID() on a cache miss,
// and by Classify to double-check a cache-derived mismatch before declaring
// an event Anomalous.
func (a *Allowlist) refreshCgroupID() (uint64, error) {
	slicePath, _, err := SliceCgroupPath(a.CgroupRoot, a.Slice)
	if err != nil {
		return 0, err
	}
	cg, err := a.statCgroupID(slicePath + "/" + a.Unit)
	if err != nil {
		return 0, err
	}

	a.mu.Lock()
	a.cachedCG, a.cgResolved, a.cgAt = cg, true, time.Now()
	a.mu.Unlock()
	return cg, nil
}

// lookupUIDByUsername resolves username via os/user (which itself reads
// /etc/passwd or NSS, whichever the host is configured for).
func lookupUIDByUsername(username string) (uint32, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("vsockwatch: unexpected non-numeric uid %q for %q: %w", u.Uid, username, err)
	}
	return uint32(uid), nil
}

// statCgroupIno returns the inode number of the cgroup v2 directory at path,
// which is exactly the id bpf_get_current_cgroup_id() returns for a process
// in that cgroup (cgroup v2 exposes cgroups as kernfs nodes, and their id is
// their inode number).
func statCgroupIno(path string) (uint64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("vsockwatch: cannot determine inode for %q on this platform", path)
	}
	return st.Ino, nil
}
