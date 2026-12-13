package vsockwatch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSplitAuditKV(t *testing.T) {
	fields := splitAuditKV(` arch=c000003e syscall=42 success=yes exe="/usr/bin/ssh-cert-api" comm="ssh-cert-api" pid=4242 uid=999 gid=999 key="cerberus_vsock_watch"`)
	want := map[string]string{
		"arch":    "c000003e",
		"syscall": "42",
		"success": "yes",
		"exe":     "/usr/bin/ssh-cert-api",
		"comm":    "ssh-cert-api",
		"pid":     "4242",
		"uid":     "999",
		"gid":     "999",
		"key":     "cerberus_vsock_watch",
	}
	for k, v := range want {
		if fields[k] != v {
			t.Errorf("fields[%q] = %q, want %q", k, fields[k], v)
		}
	}
}

func TestParseAuditLine_SyscallRecord(t *testing.T) {
	line := `type=SYSCALL msg=audit(1626272718.123:456): arch=c000003e syscall=42 success=yes exit=0 pid=4242 uid=999 gid=999 comm="ssh-cert-api" exe="/usr/bin/ssh-cert-api" key="cerberus_vsock_watch"`
	rec, ok := parseAuditLine(line)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if rec.recordType != "SYSCALL" {
		t.Errorf("recordType = %q, want SYSCALL", rec.recordType)
	}
	if rec.msgID != "1626272718.123:456" {
		t.Errorf("msgID = %q, want 1626272718.123:456", rec.msgID)
	}
	if rec.fields["exe"] != "/usr/bin/ssh-cert-api" {
		t.Errorf("exe = %q", rec.fields["exe"])
	}
}

func TestParseAuditLine_NotAnAuditLine(t *testing.T) {
	if _, ok := parseAuditLine("this is not an audit line"); ok {
		t.Fatal("expected ok=false")
	}
	if _, ok := parseAuditLine(""); ok {
		t.Fatal("expected ok=false for blank line")
	}
}

func sockaddrVMHex(family uint16, port, cid uint32) string {
	return hex.EncodeToString(encodeSockaddrVM(family, port, cid))
}

func TestCorrelator_PairsSyscallAndSockaddr(t *testing.T) {
	c := newCorrelator()
	syscallLine := `type=SYSCALL msg=audit(1.000:1): pid=4242 uid=999 gid=999 comm="evil" exe="/tmp/evil"`
	sockaddrLine := `type=SOCKADDR msg=audit(1.000:1): saddr=` + sockaddrVMHex(40, 5000, 16)

	rec1, _ := parseAuditLine(syscallLine)
	if _, ok := c.feed(rec1); ok {
		t.Fatal("should not emit before the SOCKADDR half arrives")
	}

	rec2, _ := parseAuditLine(sockaddrLine)
	ev, ok := c.feed(rec2)
	if !ok {
		t.Fatal("expected an event once both halves are fed")
	}
	if ev.PID != 4242 || ev.UID != 999 || ev.Exe != "/tmp/evil" {
		t.Errorf("got %+v", ev)
	}
	if !ev.Addr.IsEnclaveTarget() {
		t.Error("expected the decoded addr to match the enclave target")
	}
	if ev.Source != SourceAuditd {
		t.Errorf("Source = %q, want %q", ev.Source, SourceAuditd)
	}
}

func TestCorrelator_OrderIndependent(t *testing.T) {
	// SOCKADDR can arrive before or after SYSCALL in the log; either order
	// must pair correctly.
	c := newCorrelator()
	sockaddrLine := `type=SOCKADDR msg=audit(2.000:2): saddr=` + sockaddrVMHex(40, 5000, 16)
	syscallLine := `type=SYSCALL msg=audit(2.000:2): pid=1 uid=0 gid=0 comm="x" exe="/tmp/x"`

	rec1, _ := parseAuditLine(sockaddrLine)
	if _, ok := c.feed(rec1); ok {
		t.Fatal("should not emit before the SYSCALL half arrives")
	}
	rec2, _ := parseAuditLine(syscallLine)
	if _, ok := c.feed(rec2); !ok {
		t.Fatal("expected an event once both halves are fed")
	}
}

func TestCorrelator_UnrelatedMsgIDsDontCrossPair(t *testing.T) {
	c := newCorrelator()
	rec1, _ := parseAuditLine(`type=SYSCALL msg=audit(1.000:1): pid=1 uid=0 gid=0 comm="a" exe="/a"`)
	rec2, _ := parseAuditLine(`type=SOCKADDR msg=audit(2.000:2): saddr=` + sockaddrVMHex(40, 5000, 16))
	if _, ok := c.feed(rec1); ok {
		t.Fatal("unexpected emit")
	}
	if _, ok := c.feed(rec2); ok {
		t.Fatal("a SOCKADDR for a different msgID must not pair with an unrelated pending SYSCALL")
	}
}

// fakeShipper records every Alert it's given, safe for concurrent use.
type fakeShipper struct {
	mu     sync.Mutex
	alerts []Alert
}

func (f *fakeShipper) Ship(_ context.Context, a Alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alerts = append(f.alerts, a)
	return nil
}

func (f *fakeShipper) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.alerts)
}

// anomalyPIDs returns how many vsock-anomaly alerts were shipped per pid.
func (f *fakeShipper) anomalyPIDs() map[uint32]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[uint32]int)
	for _, a := range f.alerts {
		if a.Kind == KindVSockAnomaly {
			out[a.PID]++
		}
	}
	return out
}

// tamperAlerts returns the detector-tamper alerts shipped so far.
func (f *fakeShipper) tamperAlerts() []Alert {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Alert
	for _, a := range f.alerts {
		if a.Kind == KindDetectorTamper {
			out = append(out, a)
		}
	}
	return out
}

// fakeBlocker records every Event it's asked to block, safe for concurrent use.
type fakeBlocker struct {
	mu     sync.Mutex
	events []Event
	err    error
}

func (f *fakeBlocker) Block(_ context.Context, ev Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, ev)
	return f.err
}

func (f *fakeBlocker) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.events)
}

func TestAuditWatcher_Run_AlertsOnAnomalousConnect(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	shipper := &fakeShipper{}
	allow := testAllowlist(999, nil, 0, errors.New("no cgroup"))
	w := &AuditWatcher{
		Path:         path,
		PollInterval: 10 * time.Millisecond,
		Allowlist:    allow,
		Shipper:      shipper,
	}

	ctx := t.Context()
	go func() { _ = w.Run(ctx, nil) }()

	// Give Run a moment to open the file at EOF before we append, so this
	// isn't racing the initial open.
	time.Sleep(30 * time.Millisecond)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	id := auditMsgID(time.Now(), 3)
	lines := "" +
		`type=SYSCALL msg=audit(` + id + `): pid=666 uid=0 gid=0 comm="evil" exe="/tmp/evil"` + "\n" +
		`type=SOCKADDR msg=audit(` + id + `): saddr=` + sockaddrVMHex(40, 5000, 16) + "\n"
	if _, err := f.WriteString(lines); err != nil {
		t.Fatalf("append: %v", err)
	}
	f.Close()

	deadline := time.Now().Add(2 * time.Second)
	for shipper.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if shipper.count() != 1 {
		t.Fatalf("got %d alerts, want 1", shipper.count())
	}
	if shipper.alerts[0].Exe != "/tmp/evil" {
		t.Errorf("alert exe = %q, want /tmp/evil", shipper.alerts[0].Exe)
	}
}

func TestAuditWatcher_Run_LineSplitAcrossPollTicks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	shipper := &fakeShipper{}
	allow := testAllowlist(999, nil, 0, errors.New("no cgroup"))
	w := &AuditWatcher{
		Path:         path,
		PollInterval: 10 * time.Millisecond,
		Allowlist:    allow,
		Shipper:      shipper,
	}

	ctx := t.Context()
	go func() { _ = w.Run(ctx, nil) }()
	time.Sleep(30 * time.Millisecond)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	defer f.Close()

	// Split the SYSCALL line mid-field (inside the pid value, before any
	// space or '=' completes it) and let a poll tick observe it with no
	// trailing newline yet, then append the rest. A tailer that treats the
	// no-delimiter read as a complete line would record pid=6 (truncated)
	// and lose uid/gid/comm/exe entirely, since the completing half doesn't
	// start with "type=" and gets rejected as its own line.
	id := auditMsgID(time.Now(), 5)
	first := `type=SYSCALL msg=audit(` + id + `): pid=6`
	if _, err := f.WriteString(first); err != nil {
		t.Fatalf("append first half: %v", err)
	}
	time.Sleep(30 * time.Millisecond) // let a poll tick observe the partial line

	rest := `66 uid=0 gid=0 comm="evil" exe="/tmp/evil"` + "\n" +
		`type=SOCKADDR msg=audit(` + id + `): saddr=` + sockaddrVMHex(40, 5000, 16) + "\n"
	if _, err := f.WriteString(rest); err != nil {
		t.Fatalf("append rest: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for shipper.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if shipper.count() != 1 {
		t.Fatalf("got %d alerts, want 1 (the split line must still be reassembled and classified)", shipper.count())
	}
	if shipper.alerts[0].PID != 666 {
		t.Errorf("alert PID = %d, want 666 (line split across ticks must be reassembled, not truncated)", shipper.alerts[0].PID)
	}
	if shipper.alerts[0].Exe != "/tmp/evil" {
		t.Errorf("alert exe = %q, want /tmp/evil (line split across ticks must be reassembled, not dropped)", shipper.alerts[0].Exe)
	}
}

func TestAuditWatcher_Run_NoAlertForExpectedCaller(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	shipper := &fakeShipper{}
	// The audit path now checks the audited pid's cgroup (best effort, via
	// /proc/<pid>/cgroup), so the expected caller must resolve and match.
	allow := testAllowlist(999, nil, 777, nil)
	allow.procCgroupPath = func(uint32) (string, error) { return "/system.slice/cerberus-api.service", nil }
	w := &AuditWatcher{
		Path:         path,
		PollInterval: 10 * time.Millisecond,
		Allowlist:    allow,
		Shipper:      shipper,
	}

	ctx := t.Context()
	go func() { _ = w.Run(ctx, nil) }()
	time.Sleep(30 * time.Millisecond)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	id := auditMsgID(time.Now(), 4)
	lines := "" +
		`type=SYSCALL msg=audit(` + id + `): pid=1 uid=999 gid=999 comm="ssh-cert-api" exe="/usr/bin/ssh-cert-api"` + "\n" +
		`type=SOCKADDR msg=audit(` + id + `): saddr=` + sockaddrVMHex(40, 5000, 16) + "\n"
	if _, err := f.WriteString(lines); err != nil {
		t.Fatalf("append: %v", err)
	}
	f.Close()

	time.Sleep(200 * time.Millisecond)
	if shipper.count() != 0 {
		t.Fatalf("got %d alerts, want 0 for the expected caller", shipper.count())
	}
}

func TestAuditWatcher_Run_BlocksOnAnomalousConnect(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	shipper := &fakeShipper{}
	blocker := &fakeBlocker{}
	allow := testAllowlist(999, nil, 0, errors.New("no cgroup"))
	w := &AuditWatcher{
		Path:         path,
		PollInterval: 10 * time.Millisecond,
		Allowlist:    allow,
		Shipper:      shipper,
		Blocker:      blocker,
	}

	ctx := t.Context()
	go func() { _ = w.Run(ctx, nil) }()
	time.Sleep(30 * time.Millisecond)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	id := auditMsgID(time.Now(), 6)
	lines := "" +
		`type=SYSCALL msg=audit(` + id + `): pid=777 uid=0 gid=0 comm="evil" exe="/tmp/evil"` + "\n" +
		`type=SOCKADDR msg=audit(` + id + `): saddr=` + sockaddrVMHex(40, 5000, 16) + "\n"
	if _, err := f.WriteString(lines); err != nil {
		t.Fatalf("append: %v", err)
	}
	f.Close()

	deadline := time.Now().Add(2 * time.Second)
	for blocker.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if blocker.count() != 1 {
		t.Fatalf("got %d Block calls, want 1 for an Anomalous classification", blocker.count())
	}
	if blocker.events[0].PID != 777 {
		t.Errorf("blocked pid = %d, want 777", blocker.events[0].PID)
	}
}

func TestAuditWatcher_Run_DoesNotBlockOnIndeterminate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	shipper := &fakeShipper{}
	blocker := &fakeBlocker{}
	allow := testAllowlist(999, nil, 0, errors.New("no cgroup"))
	w := &AuditWatcher{
		Path:         path,
		PollInterval: 10 * time.Millisecond,
		Allowlist:    allow,
		Shipper:      shipper,
		Blocker:      blocker,
	}

	ctx := t.Context()
	go func() { _ = w.Run(ctx, nil) }()
	time.Sleep(30 * time.Millisecond)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	// No exe= field at all -> Classify sees ev.Exe == "" -> Indeterminate,
	// which must still alert but must never block (Verdict.Blockworthy's doc
	// comment: an unresolvable allowlist says nothing about ev's own
	// identity, so blocking here risks killing the legitimate process).
	id := auditMsgID(time.Now(), 7)
	lines := "" +
		`type=SYSCALL msg=audit(` + id + `): pid=888 uid=0 gid=0 comm="evil"` + "\n" +
		`type=SOCKADDR msg=audit(` + id + `): saddr=` + sockaddrVMHex(40, 5000, 16) + "\n"
	if _, err := f.WriteString(lines); err != nil {
		t.Fatalf("append: %v", err)
	}
	f.Close()

	deadline := time.Now().Add(2 * time.Second)
	for shipper.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if shipper.count() != 1 {
		t.Fatalf("got %d alerts, want 1 (Indeterminate must still alert)", shipper.count())
	}
	if blocker.count() != 0 {
		t.Fatalf("got %d Block calls, want 0 (Indeterminate must never block)", blocker.count())
	}
}

// readyCounter counts onReady invocations, safe for concurrent use.
type readyCounter struct {
	mu    sync.Mutex
	calls int
}

func (r *readyCounter) mark() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
}

func (r *readyCounter) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func TestAuditWatcher_Run_CallsOnReadyAfterFileOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	w := &AuditWatcher{
		Path:         path,
		PollInterval: 10 * time.Millisecond,
		Allowlist:    testAllowlist(999, nil, 0, errors.New("no cgroup")),
		Shipper:      &fakeShipper{},
	}

	ctx := t.Context()

	ready := &readyCounter{}
	go func() { _ = w.Run(ctx, ready.mark) }()

	deadline := time.Now().Add(2 * time.Second)
	for ready.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := ready.count(); got != 1 {
		t.Fatalf("onReady called %d times, want exactly 1", got)
	}
}

func TestAuditWatcher_Run_DoesNotCallOnReadyIfOpenFails(t *testing.T) {
	w := &AuditWatcher{
		Path:      filepath.Join(t.TempDir(), "does-not-exist", "audit.log"),
		Allowlist: testAllowlist(999, nil, 0, errors.New("no cgroup")),
	}

	ready := &readyCounter{}
	err := w.Run(context.Background(), ready.mark)
	if err == nil {
		t.Fatal("expected an error opening a nonexistent audit log's parent directory")
	}
	if got := ready.count(); got != 0 {
		t.Fatalf("onReady called %d times, want 0 when Run fails before entering its loop", got)
	}
}

// TestCorrelator_PairsSocketcallGroup pins that the correlator handles the
// record group a 32-bit socketcall(2) connect produces: SYSCALL (syscall=102,
// the multiplexer, not connect), an extra SOCKETCALL record, and SOCKADDR (the
// kernel's move_addr_to_kernel audits the sockaddr for socketcall exactly as
// for connect). The correlator never keys on the syscall number, and ignores
// record types it does not know, so the b32 socketcall rule in
// packaging/audit-rules/61-cerberus-vsock.rules needs no code change.
func TestCorrelator_PairsSocketcallGroup(t *testing.T) {
	c := newCorrelator()
	lines := []string{
		`type=SYSCALL msg=audit(9.000:9): arch=40000003 syscall=102 success=yes exit=0 a0=3 pid=4242 uid=999 gid=999 comm="evil32" exe="/tmp/evil32" key="cerberus_vsock_watch"`,
		`type=SOCKETCALL msg=audit(9.000:9): nargs=3 a0=3 a1=ffd0c2a0 a2=10`,
		`type=SOCKADDR msg=audit(9.000:9): saddr=` + sockaddrVMHex(40, 5000, 16),
	}
	var ev Event
	var ok bool
	for i, line := range lines {
		rec, parsed := parseAuditLine(line)
		if !parsed {
			t.Fatalf("line %d did not parse: %s", i, line)
		}
		ev, ok = c.feed(rec)
		if i < len(lines)-1 && ok {
			t.Fatalf("emitted an event before the SOCKADDR record (after line %d)", i)
		}
	}
	if !ok {
		t.Fatal("no event once SYSCALL+SOCKETCALL+SOCKADDR were all fed")
	}
	if ev.PID != 4242 || ev.Exe != "/tmp/evil32" || !ev.Addr.IsEnclaveTarget() {
		t.Errorf("got %+v", ev)
	}
}

// auditMsgID formats the "<sec>.<ms>:<serial>" id auditd stamps on a record.
func auditMsgID(at time.Time, serial int) string {
	return fmt.Sprintf("%d.%03d:%d", at.Unix(), at.Nanosecond()/int(time.Millisecond), serial)
}

// auditConnectLines is the record group auditd writes for one connect():
// SYSCALL, SOCKADDR, then a PROCTITLE the correlator has no use for.
func auditConnectLines(id string, pid int, saddrHex string) string {
	return fmt.Sprintf(`type=SYSCALL msg=audit(%[1]s): arch=c000003e syscall=42 success=yes exit=0 pid=%[2]d uid=1000 gid=1000 comm="x" exe="/tmp/x" key="cerberus_vsock_watch"`+"\n"+
		`type=SOCKADDR msg=audit(%[1]s): saddr=%[3]s`+"\n"+
		`type=PROCTITLE msg=audit(%[1]s): proctitle=78`+"\n", id, pid, saddrHex)
}

func waitUntil(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

func mustWrite(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustRename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatalf("rename %s -> %s: %v", from, to, err)
	}
}

func mustChtimes(t *testing.T, path string, at time.Time) {
	t.Helper()
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}

// startRotationWatcher starts an AuditWatcher on an empty audit.log whose
// mtime is ten minutes old (so files written by the test afterwards are
// unambiguously newer) and returns once it is tailing.
func startRotationWatcher(t *testing.T) (log string, ship *fakeShipper) {
	t.Helper()
	log = filepath.Join(t.TempDir(), "audit.log")
	mustWrite(t, log, "")
	mustChtimes(t, log, time.Now().Add(-10*time.Minute))
	ship = &fakeShipper{}
	w := &AuditWatcher{
		Path:         log,
		PollInterval: 100 * time.Millisecond,
		Allowlist:    testAllowlist(999, nil, 0, errors.New("no cgroup")),
		Shipper:      ship,
	}
	ready := make(chan struct{})
	go func() { _ = w.Run(t.Context(), func() { close(ready) }) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("watcher did not become ready")
	}
	return log, ship
}

// TestAuditWatcher_Rotation_ReadsSkippedMiddleFile: auditd rotated twice
// while the watcher was between polls (or still draining a backlog). The file
// written in between now sits at audit.log.1 and holds the only record of a
// real enclave connect; it must still be read, exactly once.
func TestAuditWatcher_Rotation_ReadsSkippedMiddleFile(t *testing.T) {
	log, ship := startRotationWatcher(t)
	enclave := sockaddrVMHex(40, 5000, 16)
	now := time.Now()

	// First rotation: I0 -> audit.log.1; the new audit.log receives the real connect.
	mustRename(t, log, log+".1")
	mustWrite(t, log, auditConnectLines(auditMsgID(now, 1), 4242, enclave))
	// Second rotation, before the watcher polls: I0 -> .2, I1 -> .1, fresh audit.log.
	mustRename(t, log+".1", log+".2")
	mustRename(t, log, log+".1")
	mustWrite(t, log, auditConnectLines(auditMsgID(now, 2), 4343, enclave))

	if !waitUntil(5*time.Second, func() bool { return ship.anomalyPIDs()[4343] > 0 }) {
		t.Fatalf("sentinel in the current file never alerted: %v", ship.anomalyPIDs())
	}
	if !waitUntil(2*time.Second, func() bool { return ship.anomalyPIDs()[4242] > 0 }) {
		t.Fatalf("enclave connect in the skipped middle file (audit.log.1) raised no alert: %v", ship.anomalyPIDs())
	}
	time.Sleep(400 * time.Millisecond)
	if got := ship.anomalyPIDs(); got[4242] != 1 || got[4343] != 1 {
		t.Errorf("alerts per pid = %v, want exactly one each for 4242 and 4343", got)
	}
}

// TestAuditWatcher_Rotation_SingleRotationAlertsOnce is the control: one
// ordinary rotation must not re-read the file just finished (now audit.log.1).
func TestAuditWatcher_Rotation_SingleRotationAlertsOnce(t *testing.T) {
	log, ship := startRotationWatcher(t)
	enclave := sockaddrVMHex(40, 5000, 16)
	now := time.Now()

	f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(auditConnectLines(auditMsgID(now, 1), 4141, enclave))
	_ = f.Close()
	if !waitUntil(5*time.Second, func() bool { return ship.anomalyPIDs()[4141] > 0 }) {
		t.Fatalf("pre-rotation connect never alerted: %v", ship.anomalyPIDs())
	}

	mustRename(t, log, log+".1")
	mustWrite(t, log, auditConnectLines(auditMsgID(now, 2), 4343, enclave))
	if !waitUntil(5*time.Second, func() bool { return ship.anomalyPIDs()[4343] > 0 }) {
		t.Fatalf("post-rotation connect never alerted: %v", ship.anomalyPIDs())
	}
	time.Sleep(400 * time.Millisecond)
	if got := ship.anomalyPIDs(); got[4141] != 1 || got[4343] != 1 || len(got) != 2 {
		t.Errorf("alerts per pid = %v, want exactly one each for 4141 and 4343", got)
	}
	if tm := ship.tamperAlerts(); len(tm) != 0 {
		t.Errorf("a plain rotation shipped tamper alerts: %+v", tm)
	}
}

// TestAuditWatcher_Rotation_OlderFileNotReread: a numbered file whose mtime is
// before the file being tailed was finished long ago; re-reading it would
// raise stale alerts (and, with a Blocker, stale kills).
func TestAuditWatcher_Rotation_OlderFileNotReread(t *testing.T) {
	log, ship := startRotationWatcher(t)
	enclave := sockaddrVMHex(40, 5000, 16)
	now := time.Now()

	stale := log + ".2"
	mustWrite(t, stale, auditConnectLines(auditMsgID(now.Add(-time.Hour), 1), 1111, enclave))
	mustChtimes(t, stale, now.Add(-time.Hour))

	mustRename(t, log, log+".1")
	mustWrite(t, log, auditConnectLines(auditMsgID(now, 2), 4343, enclave))
	if !waitUntil(5*time.Second, func() bool { return ship.anomalyPIDs()[4343] > 0 }) {
		t.Fatalf("post-rotation connect never alerted: %v", ship.anomalyPIDs())
	}
	time.Sleep(400 * time.Millisecond)
	if got := ship.anomalyPIDs(); got[1111] != 0 {
		t.Errorf("a file older than the one being tailed was re-read: %v", got)
	}
}

// TestAuditWatcher_Rotation_GapIsReported: the file being tailed is not among
// the numbered files (it was rotated out of existence), so records may have
// been lost. That must be loud, once.
func TestAuditWatcher_Rotation_GapIsReported(t *testing.T) {
	log, ship := startRotationWatcher(t)
	enclave := sockaddrVMHex(40, 5000, 16)
	now := time.Now()

	// I0 vanishes; a newer numbered file and a new audit.log take its place.
	mustRename(t, log, filepath.Join(filepath.Dir(log), "gone"))
	mustWrite(t, log+".1", auditConnectLines(auditMsgID(now, 1), 4242, enclave))
	mustWrite(t, log, auditConnectLines(auditMsgID(now, 2), 4343, enclave))

	if !waitUntil(5*time.Second, func() bool { return len(ship.tamperAlerts()) > 0 }) {
		t.Fatal("no tamper alert for a rotation gap")
	}
	time.Sleep(400 * time.Millisecond)
	if tm := ship.tamperAlerts(); len(tm) != 1 || tm[0].Detector != SourceAuditd {
		t.Errorf("tamper alerts = %+v, want exactly one from the auditd detector", tm)
	}
	if got := ship.anomalyPIDs(); got[4242] != 1 || got[4343] != 1 {
		t.Errorf("alerts per pid = %v, want one each for 4242 (numbered file) and 4343", got)
	}
}

// TestAuditWatcher_Run_CancelsPromptlyDuringBacklog: Run must notice ctx
// while draining a large backlog, not only after reaching EOF.
func TestAuditWatcher_Run_CancelsPromptlyDuringBacklog(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.log")
	mustWrite(t, log, "")
	slow := &slowShipper{delay: time.Millisecond}
	w := &AuditWatcher{
		Path:         log,
		PollInterval: 10 * time.Millisecond,
		Allowlist:    testAllowlist(999, nil, 0, errors.New("no cgroup")),
		Shipper:      slow,
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, func() { close(ready) }) }()
	<-ready

	// 4000 alert-worthy connects, each costing the shipper 1 ms: about four
	// seconds of backlog for a reader that does not look at ctx.
	var b strings.Builder
	enclave := sockaddrVMHex(40, 5000, 16)
	now := time.Now()
	for i := range 4000 {
		b.WriteString(auditConnectLines(auditMsgID(now, i), 5000+i, enclave))
	}
	f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(b.String())
	_ = f.Close()

	if !waitUntil(5*time.Second, func() bool { return slow.n.Load() > 0 }) {
		t.Fatal("watcher never started on the backlog")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("Run still draining the backlog 1.5s after cancel (%d alerts shipped)", slow.n.Load())
	}
}

// slowShipper sleeps per alert, to make a backlog expensive to drain.
type slowShipper struct {
	delay time.Duration
	n     atomic.Int64
}

func (s *slowShipper) Ship(context.Context, Alert) error {
	s.n.Add(1)
	time.Sleep(s.delay)
	return nil
}

func TestCorrelator_IgnoresOtherRecordTypes(t *testing.T) {
	c := newCorrelator()
	for i := range 1000 {
		for _, typ := range []string{"PROCTITLE", "EOE", "CWD", "PATH", "SOCKETCALL"} {
			rec, ok := parseAuditLine(fmt.Sprintf(`type=%s msg=audit(1.000:%d): x=1`, typ, i))
			if !ok {
				t.Fatalf("%s did not parse", typ)
			}
			if _, emitted := c.feed(rec); emitted {
				t.Fatalf("%s record emitted an event", typ)
			}
		}
	}
	if n := len(c.pendingByID); n != 0 {
		t.Errorf("%d pending entries after only non-SYSCALL/SOCKADDR records, want 0", n)
	}
}

func TestCorrelator_NoLeftoverAfterPairAndProctitle(t *testing.T) {
	c := newCorrelator()
	for _, line := range strings.Split(strings.TrimSpace(auditConnectLines("1.000:1", 7, sockaddrVMHex(40, 5000, 16))), "\n") {
		rec, _ := parseAuditLine(line)
		c.feed(rec)
	}
	if n := len(c.pendingByID); n != 0 {
		t.Errorf("%d pending entries after a complete record group, want 0", n)
	}
}

// fakeClock is a settable clock safe for concurrent use.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func feedLine(t *testing.T, c *correlator, line string) (Event, bool) {
	t.Helper()
	rec, ok := parseAuditLine(line)
	if !ok {
		t.Fatalf("line did not parse: %s", line)
	}
	return c.feed(rec)
}

func syscallLine(id string) string {
	return fmt.Sprintf(`type=SYSCALL msg=audit(%s): pid=7 uid=0 gid=0 comm="x" exe="/tmp/x"`, id)
}

func sockaddrLine(id string) string {
	return fmt.Sprintf(`type=SOCKADDR msg=audit(%s): saddr=%s`, id, sockaddrVMHex(40, 5000, 16))
}

func TestCorrelator_ExpiresUnpairedEntries(t *testing.T) {
	clk := newFakeClock()
	c := newCorrelator()
	c.now = clk.Now

	feedLine(t, c, syscallLine("1.000:1"))
	clk.Advance(9 * time.Second)
	feedLine(t, c, syscallLine("1.000:2"))
	if n := len(c.pendingByID); n != 2 {
		t.Fatalf("pending = %d before expiry, want 2", n)
	}
	clk.Advance(2 * time.Second) // entry 1 is now 11s old, entry 2 is 2s old
	feedLine(t, c, syscallLine("1.000:3"))
	if n := len(c.pendingByID); n != 2 {
		t.Errorf("pending = %d after expiry, want 2 (entry 1 expired)", n)
	}
	if _, ok := feedLine(t, c, sockaddrLine("1.000:1")); ok {
		t.Error("SOCKADDR paired with a SYSCALL that had expired")
	}
	if _, ok := feedLine(t, c, sockaddrLine("1.000:2")); !ok {
		t.Error("SOCKADDR did not pair with a SYSCALL still inside the TTL")
	}
}

func TestCorrelator_CapEvictsOldestFirst(t *testing.T) {
	c := newCorrelator()
	c.maxPending = 4
	for i := 1; i <= 6; i++ {
		feedLine(t, c, syscallLine(fmt.Sprintf("1.000:%d", i)))
	}
	if n := len(c.pendingByID); n != 4 {
		t.Fatalf("pending = %d, want the cap of 4", n)
	}
	// Probe the survivors first: an unpaired SOCKADDR is itself a new entry.
	if _, ok := feedLine(t, c, sockaddrLine("1.000:3")); !ok {
		t.Error("an entry inside the cap was evicted")
	}
	// The newest record was kept, never refused.
	if _, ok := feedLine(t, c, sockaddrLine("1.000:6")); !ok {
		t.Error("the newest SYSCALL was dropped instead of the oldest")
	}
	if _, ok := feedLine(t, c, sockaddrLine("1.000:1")); ok {
		t.Error("the oldest entry survived the cap")
	}
}

func TestCorrelator_PairsAfterUnpairedFlood(t *testing.T) {
	c := newCorrelator()
	const flood = 100_000
	for i := range flood {
		feedLine(t, c, syscallLine(fmt.Sprintf("1.000:%d", i)))
	}
	if n := len(c.pendingByID); n > maxPendingAuditEvents {
		t.Fatalf("pending = %d, want at most %d", n, maxPendingAuditEvents)
	}
	if got := c.order.Len(); got != len(c.pendingByID) {
		t.Errorf("arrival list holds %d entries but the map %d", got, len(c.pendingByID))
	}
	id := "2.000:1"
	feedLine(t, c, syscallLine(id))
	if _, ok := feedLine(t, c, sockaddrLine(id)); !ok {
		t.Fatal("a real SYSCALL+SOCKADDR pair did not pair after 100k unpaired SYSCALL records")
	}
}

// lockedBuffer is a bytes.Buffer safe for slog handlers on several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), sub)
}

func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

func TestCorrelator_OverflowLoggedAtMostOncePerMinute(t *testing.T) {
	logs := captureLogs(t)
	clk := newFakeClock()
	c := newCorrelator()
	c.now = clk.Now
	c.maxPending = 4

	for i := range 50 {
		feedLine(t, c, syscallLine(fmt.Sprintf("1.000:%d", i)))
	}
	if n := logs.count("vsockwatch.audit.pending_overflow"); n != 1 {
		t.Fatalf("overflow logged %d times in one burst, want 1", n)
	}
	clk.Advance(30 * time.Second)
	for i := 100; i < 150; i++ {
		feedLine(t, c, syscallLine(fmt.Sprintf("1.000:%d", i)))
	}
	if n := logs.count("vsockwatch.audit.pending_overflow"); n != 1 {
		t.Errorf("overflow logged %d times within a minute, want 1", n)
	}
	clk.Advance(31 * time.Second)
	feedLine(t, c, syscallLine("1.000:900"))
	if n := logs.count("vsockwatch.audit.pending_overflow"); n != 2 {
		t.Errorf("overflow logged %d times after a minute, want 2", n)
	}
}

func TestCorrelator_EventTimeIsTheRecordTime(t *testing.T) {
	c := newCorrelator()
	feedLine(t, c, syscallLine("1700000000.123:5"))
	ev, ok := feedLine(t, c, sockaddrLine("1700000000.123:5"))
	if !ok {
		t.Fatal("no event")
	}
	if want := time.Unix(1700000000, 123_000_000); !ev.Time.Equal(want) {
		t.Errorf("Event.Time = %v, want %v", ev.Time, want)
	}
}

func TestCorrelator_EventTimeFallsBackToClock(t *testing.T) {
	clk := newFakeClock()
	c := newCorrelator()
	c.now = clk.Now
	feedLine(t, c, syscallLine("garbage:5"))
	ev, ok := feedLine(t, c, sockaddrLine("garbage:5"))
	if !ok {
		t.Fatal("no event")
	}
	if !ev.Time.Equal(clk.Now()) {
		t.Errorf("Event.Time = %v, want the clock's %v for an unparseable id", ev.Time, clk.Now())
	}
}

func TestAuditMsgTime(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want time.Time
		ok   bool
	}{
		{"1700000000.123:5", time.Unix(1700000000, 123_000_000), true},
		{"1700000000.5:5", time.Unix(1700000000, 500_000_000), true},
		{"1700000000:5", time.Unix(1700000000, 0), true},
		{"1700000000.123", time.Time{}, false},
		{".123:5", time.Time{}, false},
		{"0.123:5", time.Time{}, false},
		{"-5.123:5", time.Time{}, false},
		{"1700000000.:5", time.Time{}, false},
		{"1700000000.12x:5", time.Time{}, false},
		{"99999999999999.000:5", time.Time{}, false},
		{"", time.Time{}, false},
	} {
		got, ok := auditMsgTime(tc.id)
		if ok != tc.ok || (ok && !got.Equal(tc.want)) {
			t.Errorf("auditMsgTime(%q) = %v, %v; want %v, %v", tc.id, got, ok, tc.want, tc.ok)
		}
	}
}

func lagWatcher(clk *fakeClock) (*AuditWatcher, *fakeShipper, *correlator) {
	ship := &fakeShipper{}
	w := &AuditWatcher{
		Allowlist: testAllowlist(999, nil, 0, errors.New("no cgroup")),
		Shipper:   ship,
		now:       clk.Now,
	}
	return w, ship, newCorrelator()
}

func procTitleAt(at time.Time) string {
	return fmt.Sprintf("type=PROCTITLE msg=audit(%s): proctitle=78", auditMsgID(at, 1))
}

func TestAuditWatcher_Healthy_LagTransitions(t *testing.T) {
	logs := captureLogs(t)
	clk := newFakeClock()
	w, ship, corr := lagWatcher(clk)
	ctx := t.Context()

	if !w.Healthy() {
		t.Fatal("a watcher that has read nothing must be healthy")
	}
	w.handleLine(ctx, corr, procTitleAt(clk.Now().Add(-10*time.Second)))
	if !w.Healthy() {
		t.Error("10s behind must still be healthy")
	}
	w.handleLine(ctx, corr, procTitleAt(clk.Now().Add(-60*time.Second)))
	if w.Healthy() {
		t.Error("60s behind must be unhealthy")
	}
	w.handleLine(ctx, corr, procTitleAt(clk.Now().Add(-59*time.Second)))
	if tm := ship.tamperAlerts(); len(tm) != 1 || tm[0].Detector != SourceAuditd {
		t.Errorf("tamper alerts = %+v, want exactly one from the auditd detector for the transition", tm)
	}
	if n := logs.count("vsockwatch.audit.lagging"); n != 1 {
		t.Errorf("lagging logged %d times, want 1", n)
	}
	w.handleLine(ctx, corr, procTitleAt(clk.Now().Add(-2*time.Second)))
	if !w.Healthy() {
		t.Error("a current record must clear the lag")
	}
	if n := logs.count("vsockwatch.audit.caught_up"); n != 1 {
		t.Errorf("caught_up logged %d times, want 1", n)
	}
	// Falling behind again is a new transition and alerts again.
	w.handleLine(ctx, corr, procTitleAt(clk.Now().Add(-90*time.Second)))
	if w.Healthy() || len(ship.tamperAlerts()) != 2 {
		t.Errorf("healthy=%v tamper=%d, want unhealthy with a second alert", w.Healthy(), len(ship.tamperAlerts()))
	}
	// Reaching EOF means caught up whatever the last record's age.
	w.noteCaughtUp(ctx)
	if !w.Healthy() {
		t.Error("EOF must clear the lag")
	}
}

func TestAuditWatcher_Healthy_IsRaceFree(t *testing.T) {
	clk := newFakeClock()
	w, _, corr := lagWatcher(clk)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				_ = w.Healthy()
			}
		}
	})
	for i := range 2000 {
		age := 5 * time.Second
		if i%2 == 0 {
			age = 2 * time.Minute
		}
		w.handleLine(t.Context(), corr, procTitleAt(clk.Now().Add(-age)))
	}
	close(stop)
	wg.Wait()
}

func TestParseAuditLine_NodePrefix(t *testing.T) {
	line := `node=audit-host.example type=SYSCALL msg=audit(1626272718.123:456): arch=c000003e syscall=42 pid=4242 uid=999 exe="/usr/bin/x"`
	rec, ok := parseAuditLine(line)
	if !ok {
		t.Fatal("a line led by node=<name> (auditd name_format) did not parse")
	}
	if rec.recordType != "SYSCALL" || rec.msgID != "1626272718.123:456" {
		t.Errorf("recordType=%q msgID=%q, want SYSCALL and 1626272718.123:456", rec.recordType, rec.msgID)
	}
	if rec.fields["pid"] != "4242" || rec.fields["exe"] != "/usr/bin/x" {
		t.Errorf("fields = %v", rec.fields)
	}
}

func TestParseAuditLine_NodePrefixWithoutType(t *testing.T) {
	good := `node=h type=SYSCALL msg=audit(1.000:1): pid=1`
	if _, ok := parseAuditLine(good); !ok {
		t.Fatal("control line did not parse")
	}
	for name, line := range map[string]string{
		"node but no type":    `node=h msg=audit(1.000:1): pid=1`,
		"node alone":          `node=h`,
		"node with no value":  `node= type=SYSCALL msg=audit(1.000:1): pid=1`,
		"two tokens before":   `node=h extra type=SYSCALL msg=audit(1.000:1): pid=1`,
		"node twice":          `node=h node=h type=SYSCALL msg=audit(1.000:1): pid=1`,
		"node after the type": `type=SYSCALL node=h msg=audit(1.000:1): pid=1`,
	} {
		if name == "node after the type" {
			// Not a node prefix at all: it is an ordinary line whose first
			// token is type=, which parses; the node field is just another key.
			if _, ok := parseAuditLine(line); !ok {
				t.Errorf("%s: want it to parse as an ordinary line", name)
			}
			continue
		}
		if rec, ok := parseAuditLine(line); ok {
			t.Errorf("%s: parsed as %+v, want rejected", name, rec)
		}
	}
}

func TestCorrelator_PairsNodePrefixedRecords(t *testing.T) {
	c := newCorrelator()
	feedLine(t, c, `node=h1 `+syscallLine("1.000:1"))
	ev, ok := feedLine(t, c, `node=h1 `+sockaddrLine("1.000:1"))
	if !ok || ev.PID != 7 || !ev.Addr.IsEnclaveTarget() {
		t.Fatalf("ev=%+v ok=%v, want the node-prefixed pair to pair", ev, ok)
	}
}

func TestAuditWatcher_Run_AlertsWithNodePrefix(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.log")
	mustWrite(t, log, "")
	ship := &fakeShipper{}
	w := &AuditWatcher{
		Path: log, PollInterval: 10 * time.Millisecond,
		Allowlist: testAllowlist(999, nil, 0, errors.New("no cgroup")), Shipper: ship,
	}
	ready := make(chan struct{})
	go func() { _ = w.Run(t.Context(), func() { close(ready) }) }()
	<-ready

	id := auditMsgID(time.Now(), 1)
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(auditConnectLines(id, 4242, sockaddrVMHex(40, 5000, 16))), "\n") {
		b.WriteString("node=audit-host.example " + l + "\n")
	}
	f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(b.String())
	_ = f.Close()

	if !waitUntil(3*time.Second, func() bool { return ship.anomalyPIDs()[4242] == 1 }) {
		t.Fatalf("no alert for a node-prefixed connect: %v", ship.anomalyPIDs())
	}
	if !w.Healthy() {
		t.Error("a log that parses must leave the watcher healthy")
	}
}

func TestAuditWatcher_Unparseable_Threshold(t *testing.T) {
	logs := captureLogs(t)
	clk := newFakeClock()
	w, ship, corr := lagWatcher(clk)
	ctx := t.Context()
	garbage := func(i int) string {
		return fmt.Sprintf(`{"json":"line %d","not":"an audit record, and long enough to be cut"}`, i)
	}

	for i := range auditUnparseableThreshold - 1 {
		w.handleLine(ctx, corr, garbage(i))
	}
	w.handleLine(ctx, corr, "   \n") // blank lines neither count nor reset
	if !w.Healthy() {
		t.Fatalf("unhealthy after %d unparseable lines, want the threshold of %d", auditUnparseableThreshold-1, auditUnparseableThreshold)
	}
	w.handleLine(ctx, corr, garbage(auditUnparseableThreshold-1))
	if w.Healthy() {
		t.Fatalf("still healthy after %d consecutive unparseable lines", auditUnparseableThreshold)
	}
	for i := range 200 {
		w.handleLine(ctx, corr, garbage(1000+i))
	}
	if tm := ship.tamperAlerts(); len(tm) != 1 || tm[0].Detector != SourceAuditd {
		t.Errorf("tamper alerts = %+v, want exactly one from the auditd detector", tm)
	}
	if n := logs.count("vsockwatch.audit.unparseable"); n != 1 {
		t.Errorf("unparseable logged %d times, want 1", n)
	}
	// The first offending line is logged, cut to 40 bytes: its start is there,
	// the rest of it and later lines are not.
	if logs.count(`line 0`) != 1 || logs.count(`an audit record,`) != 1 {
		t.Error("log does not carry the first 40 bytes of the first offending line")
	}
	if logs.count(`and long enough`) != 0 || logs.count(`line 1\`) != 0 {
		t.Error("log carries more than the first 40 bytes of the first offending line")
	}

	// The first line that parses recovers it.
	w.handleLine(ctx, corr, procTitleAt(clk.Now()))
	if !w.Healthy() {
		t.Error("a parseable line must recover the watcher")
	}
	if n := logs.count("vsockwatch.audit.parse_recovered"); n != 1 {
		t.Errorf("parse_recovered logged %d times, want 1", n)
	}
	// And a fresh run of failures alerts again.
	for i := range auditUnparseableThreshold {
		w.handleLine(ctx, corr, garbage(i))
	}
	if w.Healthy() || len(ship.tamperAlerts()) != 2 {
		t.Errorf("healthy=%v tamper=%d, want unhealthy with a second alert", w.Healthy(), len(ship.tamperAlerts()))
	}
}

func TestAuditWatcher_Unparseable_ParseableLineResetsTheRun(t *testing.T) {
	clk := newFakeClock()
	w, ship, corr := lagWatcher(clk)
	ctx := t.Context()
	for round := range 3 {
		for i := range auditUnparseableThreshold - 1 {
			w.handleLine(ctx, corr, fmt.Sprintf("garbage %d %d", round, i))
		}
		w.handleLine(ctx, corr, procTitleAt(clk.Now()))
	}
	if !w.Healthy() || len(ship.tamperAlerts()) != 0 {
		t.Errorf("healthy=%v tamper=%d, want healthy with no alert: the run never reached the threshold",
			w.Healthy(), len(ship.tamperAlerts()))
	}
}

// alertOrder returns the pids of the vsock-anomaly alerts in shipping order.
func (f *fakeShipper) alertOrder() []uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []uint32
	for _, a := range f.alerts {
		if a.Kind == KindVSockAnomaly {
			out = append(out, a.PID)
		}
	}
	return out
}

// rotationHandover sets up the state Run is in when it notices a rotation: an
// old file read to EOF, then the test's mutation, then reopenIfRotated.
func rotationHandover(t *testing.T, mutate func(log string)) (w *AuditWatcher, ship *fakeShipper, corr *correlator,
	old *bufio.Reader, frag *strings.Builder, curInfo os.FileInfo, newF *os.File) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "audit.log")
	mustWrite(t, log, "")
	mustChtimes(t, log, time.Now().Add(-10*time.Minute))
	f, reader, err := openAtEnd(log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	ship = &fakeShipper{}
	w = &AuditWatcher{Path: log, Allowlist: testAllowlist(999, nil, 0, errors.New("no cgroup")), Shipper: ship}
	corr = newCorrelator()
	frag = &strings.Builder{}
	if err := w.drain(t.Context(), corr, reader, frag); err != nil { // the watcher is at EOF
		t.Fatal(err)
	}
	mutate(log)
	rotated, curInfo, newF, _, err := reopenIfRotated(log, f)
	if err != nil || !rotated {
		t.Fatalf("reopenIfRotated: rotated=%v err=%v", rotated, err)
	}
	t.Cleanup(func() { _ = newF.Close() })
	return w, ship, corr, reader, frag, curInfo, newF
}

func appendTo(t *testing.T, path, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

// TestAuditWatcher_Rotation_ReadsTheTailOfTheOldFile: auditd appended records
// to the file after the watcher's last read to EOF and before it renamed it.
// Those records, the rest of a half-written line included, must still be
// handled, before the rotated files written after it, each exactly once.
func TestAuditWatcher_Rotation_ReadsTheTailOfTheOldFile(t *testing.T) {
	enclave := sockaddrVMHex(40, 5000, 16)
	now := time.Now()
	w, ship, corr, old, frag, curInfo, newF := rotationHandover(t, func(log string) {
		// The tail of the old file: a whole pair, then the first half of a
		// line that the watcher's read already carried over...
		appendTo(t, log, auditConnectLines(auditMsgID(now, 1), 1001, enclave))
		appendTo(t, log, `type=SYSCALL msg=audit(`+auditMsgID(now, 2)+`): pid=10`)
		// ...but rotation happens before the poll that would have read it.
		// Second rotation: the old file is .2, the middle file .1.
		mustRename(t, log, log+".2")
		mustWrite(t, log+".1", auditConnectLines(auditMsgID(now, 3), 2002, enclave))
		mustWrite(t, log, "")
	})
	_ = old
	// The partial line is in the old reader's buffer, not yet in frag: read it
	// first (as a poll tick would) so frag carries it across the handover.
	if err := w.drain(t.Context(), corr, old, frag); err != nil {
		t.Fatal(err)
	}
	if got := ship.alertOrder(); len(got) != 1 || got[0] != 1001 {
		t.Fatalf("before the handover alerts = %v, want [1001]", got)
	}
	// The rest of that line is appended after the drain, to the same inode.
	appendTo(t, w.Path+".2", "1 uid=1000 gid=1000 comm=\"x\" exe=\"/tmp/x\"\n"+
		`type=SOCKADDR msg=audit(`+auditMsgID(now, 2)+`): saddr=`+enclave+"\n")

	if err := w.finishRotation(t.Context(), corr, old, frag, curInfo, newF); err != nil {
		t.Fatalf("finishRotation: %v", err)
	}
	// Oldest first: the rest of the old file (1001 already, then 101), then the middle file.
	if got := ship.alertOrder(); len(got) != 3 || got[1] != 101 || got[2] != 2002 {
		t.Errorf("alerts in order = %v, want [1001 101 2002]: the old file's tail must be handled once, before the middle file", got)
	}
}

func TestAuditWatcher_Rotation_FinishRotationHonoursCancel(t *testing.T) {
	enclave := sockaddrVMHex(40, 5000, 16)
	w, ship, corr, old, frag, curInfo, newF := rotationHandover(t, func(log string) {
		appendTo(t, log, auditConnectLines(auditMsgID(time.Now(), 1), 1001, enclave))
		mustRename(t, log, log+".1")
		mustWrite(t, log, "")
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.finishRotation(ctx, corr, old, frag, curInfo, newF); !errors.Is(err, context.Canceled) {
		t.Errorf("finishRotation = %v, want context.Canceled", err)
	}
	if got := ship.alertOrder(); len(got) != 0 {
		t.Errorf("handled %v after cancel, want nothing", got)
	}
}

// TestAuditWatcher_Rotation_OrdersByRotationNumberNotMtime: auditd numbers its
// rotations by age (.1 is the newest), so which files are newer than the one
// being read follows from the numbers. Modification times lie once the wall
// clock has been stepped back: the newer file must still be read, and the older
// one must not be read again.
func TestAuditWatcher_Rotation_OrdersByRotationNumberNotMtime(t *testing.T) {
	enclave := sockaddrVMHex(40, 5000, 16)
	now := time.Now()
	w, ship, corr, old, frag, curInfo, newF := rotationHandover(t, func(log string) {
		// Two rotations since the last poll: .3 is older than the file being
		// read, .2 is that file, .1 was written after it.
		mustWrite(t, log+".3", auditConnectLines(auditMsgID(now, 1), 3003, enclave))
		mustRename(t, log, log+".2")
		mustWrite(t, log+".1", auditConnectLines(auditMsgID(now, 2), 1001, enclave))
		mustWrite(t, log, "")
		// The clock was stepped back between the rotations: the newer file has
		// an earlier mtime than the file being read, the older one a later mtime.
		mustChtimes(t, log+".2", now.Add(-5*time.Minute))
		mustChtimes(t, log+".1", now.Add(-8*time.Minute))
		mustChtimes(t, log+".3", now.Add(-1*time.Minute))
	})
	if err := w.finishRotation(t.Context(), corr, old, frag, curInfo, newF); err != nil {
		t.Fatalf("finishRotation: %v", err)
	}
	if got := ship.alertOrder(); !slices.Equal(got, []uint32{1001}) {
		t.Errorf("alerts = %v, want [1001]: the lower-numbered rotation is the newer one whatever its mtime says", got)
	}
	if got := ship.tamperAlerts(); len(got) != 0 {
		t.Errorf("tamper alerts = %v, want none: nothing was lost", got)
	}
}

// TestAuditWatcher_Rotation_RotatedAgainWhileReadingBacklog: reading one rotated
// file takes long enough for auditd to rotate again, which renames every other
// file. The files that were listed must be the files that get read: none
// skipped, and the new current file not read here (Run reads it afterwards).
func TestAuditWatcher_Rotation_RotatedAgainWhileReadingBacklog(t *testing.T) {
	enclave := sockaddrVMHex(40, 5000, 16)
	now := time.Now()
	w, ship, corr, old, frag, curInfo, newF := rotationHandover(t, func(log string) {
		// Three rotations since the last poll: .3 is the file being read, .2
		// and .1 were written after it, and audit.log is the new current file.
		mustRename(t, log, log+".3")
		mustWrite(t, log+".2", auditConnectLines(auditMsgID(now, 1), 1001, enclave))
		mustWrite(t, log+".1", auditConnectLines(auditMsgID(now, 2), 2002, enclave))
		mustWrite(t, log, auditConnectLines(auditMsgID(now, 3), 3003, enclave))
	})
	log := w.Path
	var once sync.Once
	w.Shipper = shipperFunc(func(ctx context.Context, a Alert) error {
		err := ship.Ship(ctx, a)
		// The first alert comes out of the first rotated file: rotate again now.
		once.Do(func() {
			mustRename(t, log+".3", log+".4")
			mustRename(t, log+".2", log+".3")
			mustRename(t, log+".1", log+".2")
			mustRename(t, log, log+".1")
			mustWrite(t, log, "")
		})
		return err
	})
	if err := w.finishRotation(t.Context(), corr, old, frag, curInfo, newF); err != nil {
		t.Fatalf("finishRotation: %v", err)
	}
	if got := ship.alertOrder(); !slices.Equal(got, []uint32{1001, 2002}) {
		t.Errorf("alerts = %v, want [1001 2002]: a rotation during the backlog must not swap a listed file for another", got)
	}
}

// TestOpenRotations_LeavesOutAFileThatMoved: between listing the rotations and
// opening them auditd can rotate again, so a listed path may by then name
// another file. That file must not be read in the listed one's place.
func TestOpenRotations_LeavesOutAFileThatMoved(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.log")
	mustWrite(t, log+".3", "cur\n")
	mustWrite(t, log+".2", "two\n")
	mustWrite(t, log+".1", "one\n")
	cur, err := os.Stat(log + ".3")
	if err != nil {
		t.Fatal(err)
	}
	newer, _, curListed := rotatedAfter(log, cur, nil)
	if !curListed || len(newer) != 2 || newer[0].n != 2 || newer[1].n != 1 {
		t.Fatalf("rotatedAfter = %+v (curListed %v), want .2 then .1", newer, curListed)
	}
	// One more rotation: every listed path now names the next-newer file.
	mustRename(t, log+".3", log+".4")
	mustRename(t, log+".2", log+".3")
	mustRename(t, log+".1", log+".2")
	mustWrite(t, log+".1", "kept\n")

	files, failure := openRotations(newer)
	for _, f := range files {
		_ = f.Close()
	}
	if failure == nil {
		t.Error("openRotations reported no failure after the listed files were renamed")
	}
	if len(files) != 0 {
		t.Errorf("openRotations kept %d files, want none: no listed path names its listed file any more", len(files))
	}

	// Listing again after the rename settles finds the same two files, by content.
	files, gap := openRotatedAfter(log, cur, nil)
	var got []string
	for _, f := range files {
		b, _ := os.ReadFile(f.Name())
		got = append(got, strings.TrimSpace(string(b)))
		_ = f.Close()
	}
	if gap != "" || !slices.Equal(got, []string{"two", "one", "kept"}) {
		t.Errorf("openRotatedAfter = %v (gap %q), want [two one kept] and no gap", got, gap)
	}
}

// TestAuditWatcher_Rotation_UnopenableRotationIsReported: a rotation that is
// listed but cannot be opened is a hole in what the watcher read, so it is
// reported the same way a missing file is.
func TestAuditWatcher_Rotation_UnopenableRotationIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open a mode-000 file")
	}
	enclave := sockaddrVMHex(40, 5000, 16)
	w, ship, corr, old, frag, curInfo, newF := rotationHandover(t, func(log string) {
		mustRename(t, log, log+".2")
		mustWrite(t, log+".1", auditConnectLines(auditMsgID(time.Now(), 1), 1001, enclave))
		if err := os.Chmod(log+".1", 0); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, log, "")
	})
	if err := w.finishRotation(t.Context(), corr, old, frag, curInfo, newF); err != nil {
		t.Fatalf("finishRotation: %v", err)
	}
	if got := ship.tamperAlerts(); len(got) != 1 || !strings.Contains(got[0].Reason, "could not be opened") {
		t.Errorf("tamper alerts = %+v, want one saying a rotated file could not be opened", got)
	}
}
