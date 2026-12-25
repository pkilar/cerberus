package vsockwatch

import (
	"bufio"
	"container/list"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This file implements the auditd detection path described in
// docs/vsock-connect-detection.md §3 (Option A) / §4.2: an auditd rule
//
//	auditctl -a always,exit -F arch=b64 -S connect -k cerberus_vsock_watch
//
// (see packaging/audit-rules/61-cerberus-vsock.rules) logs every connect()
// syscall from every process, including the expected ssh-cert-api binary —
// deliberately not filtered by exe, since AuditWatcher needs to see and
// classify a connect() from that exact exe path too, in case it's running
// under the wrong uid or outside cerberus-api.service's cgroup (see
// Allowlist.Classify). That rule alone is noisy (it fires for ANY connect(),
// not just vsock ones), so this package tails the audit log, correlates each
// SYSCALL record with its paired SOCKADDR record (both share the same
// `msg=audit(timestamp:serial)` id), decodes the SOCKADDR's raw sockaddr_vm
// bytes, and only then narrows to (CID, port) == the enclave's. It is
// intentionally independent of the eBPF path in ebpf/loader.go: a different
// kernel facility, a different code path, so an attacker has to disable both
// to fully blind the system (§4.4).
//
// The real security decision is Allowlist.Classify below, applied to every
// parsed event — a misconfigured or absent auditctl rule degrades to "more
// log lines to parse" (or none at all), not "silently stops working".

// auditRecord is one parsed `type=... msg=audit(...): k=v k=v ...` line.
type auditRecord struct {
	recordType string
	msgID      string
	fields     map[string]string
}

// auditEnrichmentSeparator is auditd's AUDIT_INTERP_SEPARATOR.
const auditEnrichmentSeparator = "\x1d"

// parseAuditLine parses a single audit log line. ok is false for lines that
// don't match the expected `type=X msg=audit(...):` shape (blank lines,
// continuation lines, or unrelated record types we don't care about). With
// auditd.conf's name_format set (hostname, fqd, numeric or user) every line is
// led by one `node=<name> ` token before `type=`; that one token is skipped.
// With log_format = ENRICHED auditd appends auditEnrichmentSeparator and then
// interpreted KEY=value fields directly after the last raw field; everything from
// the first separator on is discarded before any field is read. The kernel
// hex-encodes untrusted strings holding control bytes, so a raw record never
// contains it.
func parseAuditLine(line string) (rec auditRecord, ok bool) {
	line, _, _ = strings.Cut(line, auditEnrichmentSeparator)
	line = strings.TrimSpace(line)
	if rest, found := strings.CutPrefix(line, "node="); found {
		name, after, found := strings.Cut(rest, " ")
		if !found || name == "" {
			return auditRecord{}, false
		}
		line = strings.TrimLeft(after, " ")
	}
	if line == "" || !strings.HasPrefix(line, "type=") {
		return auditRecord{}, false
	}

	sp := strings.IndexByte(line, ' ')
	if sp < 0 {
		return auditRecord{}, false
	}
	recordType := strings.TrimPrefix(line[:sp], "type=")

	open := strings.Index(line, "audit(")
	if open < 0 {
		return auditRecord{}, false
	}
	open += len("audit(")
	closeParen := strings.IndexByte(line[open:], ')')
	if closeParen < 0 {
		return auditRecord{}, false
	}
	msgID := line[open : open+closeParen]

	rest := line[open+closeParen:]
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		rest = rest[idx+1:]
	}

	return auditRecord{
		recordType: recordType,
		msgID:      msgID,
		fields:     splitAuditKV(rest),
	}, true
}

// splitAuditKV tokenizes the "key=value key2=\"quoted value\"" tail of an
// audit record. Quoted values may contain spaces; unquoted values may not
// (matching how auditd itself formats these lines).
func splitAuditKV(s string) map[string]string {
	fields := make(map[string]string)
	i := 0
	n := len(s)
	for i < n {
		for i < n && s[i] == ' ' {
			i++
		}
		start := i
		for i < n && s[i] != '=' && s[i] != ' ' {
			i++
		}
		if i >= n || s[i] != '=' {
			// No '=' found before the next space/EOL: not a key=value token,
			// skip to the next space.
			for i < n && s[i] != ' ' {
				i++
			}
			continue
		}
		key := s[start:i]
		i++ // skip '='
		if i < n && s[i] == '"' {
			i++
			valStart := i
			for i < n && s[i] != '"' {
				i++
			}
			fields[key] = s[valStart:i]
			if i < n {
				i++ // skip closing quote
			}
		} else {
			valStart := i
			for i < n && s[i] != ' ' {
				i++
			}
			fields[key] = s[valStart:i]
		}
	}
	return fields
}

const (
	// maxPendingAuditEvents bounds the correlator's unpaired-record map. A
	// connect flood (every connect() on the host is audited, not only vsock
	// ones) must not be able to grow it without limit, nor push a real
	// enclave connect's two adjacent records out: when the cap is reached the
	// OLDEST entry is evicted, never the record being fed.
	maxPendingAuditEvents = 16384
	// pendingOverflowLogInterval rate-limits the vsockwatch.audit.pending_overflow
	// warning so an ongoing flood cannot also flood the log.
	pendingOverflowLogInterval = time.Minute
	// auditLagThreshold is how far behind the records it is processing the
	// watcher may fall before Healthy reports false.
	auditLagThreshold = 30 * time.Second
	// auditCtxCheckLines is the most lines the read loop handles between ctx
	// checks, so a large backlog cannot delay shutdown.
	auditCtxCheckLines = 256
	// auditUnparseableThreshold is how many consecutive non-blank lines may fail
	// to parse before the watcher declares the log unreadable.
	auditUnparseableThreshold = 50
	// auditBadLineBytes is how much of the first unparseable line is logged.
	auditBadLineBytes = 40
	// auditUndecodableSockaddrThreshold is how many SOCKADDR records in a row,
	// with no decodable one between them, must fail to decode before the watcher
	// reports that it cannot see connect targets.
	auditUndecodableSockaddrThreshold = 50
)

// pending is the half-assembled state of one audit event, keyed by msgID.
type pending struct {
	id        string
	fields    map[string]string
	saddrHex  string
	firstSeen time.Time
}

// correlator groups SYSCALL and SOCKADDR records by their shared msgID and
// emits a combined Event once both halves have arrived. Unpaired entries are
// expired after pendingTTL — a normal connect() always logs both record types
// back-to-back, so anything left unpaired that long is either a truncated
// tail (process restarted mid-stream) or a record we're not interested in
// (e.g. a SYSCALL for a different socket family never followed by a
// SOCKADDR at all is not possible for connect(), but defense in depth).
//
// Entries are also kept in arrival order (order, oldest first) so expiry and
// cap eviction pop from the front in O(1) instead of walking the map.
type correlator struct {
	mu          sync.Mutex
	pendingByID map[string]*list.Element // value: *pending
	order       *list.List
	pendingTTL  time.Duration
	maxPending  int
	now         func() time.Time

	evicted         int // evictions since the last overflow log
	lastOverflowLog time.Time
}

func newCorrelator() *correlator {
	return &correlator{
		pendingByID: make(map[string]*list.Element),
		order:       list.New(),
		pendingTTL:  10 * time.Second,
		maxPending:  maxPendingAuditEvents,
		now:         time.Now,
	}
}

// feed processes one parsed record and returns a decoded Event when the
// SYSCALL+SOCKADDR pair for its msgID is complete.
func (c *correlator) feed(rec auditRecord) (Event, bool) {
	// Only these two record types carry what is paired; anything else
	// (PROCTITLE, EOE, CWD, ...) must not touch the map at all.
	if rec.recordType != "SYSCALL" && rec.recordType != "SOCKADDR" {
		return Event{}, false
	}
	ev, ok, overflow := c.feedLocked(rec)
	if overflow > 0 {
		slog.Warn("vsockwatch.audit.pending_overflow",
			"evicted", overflow, "cap", c.maxPending,
			"hint", "unpaired audit records exceeded the cap; the oldest were dropped (a connect flood, or an audit rule matching far more than connect())")
	}
	return ev, ok
}

// feedLocked is feed's body. overflow is non-zero when the rate-limited
// overflow warning is due, and then holds the evictions since the last one.
func (c *correlator) feedLocked(rec auditRecord) (ev Event, ok bool, overflow int) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	c.expireLocked(now)

	var p *pending
	if el, found := c.pendingByID[rec.msgID]; found {
		p, _ = el.Value.(*pending)
	}
	if p == nil {
		for c.order.Len() >= c.maxPending {
			c.removeLocked(c.order.Front())
			c.evicted++
		}
		p = &pending{id: rec.msgID, firstSeen: now}
		c.pendingByID[rec.msgID] = c.order.PushBack(p)
		if c.evicted > 0 && now.Sub(c.lastOverflowLog) >= pendingOverflowLogInterval {
			overflow, c.evicted, c.lastOverflowLog = c.evicted, 0, now
		}
	}

	switch rec.recordType {
	case "SYSCALL":
		p.fields = rec.fields
	case "SOCKADDR":
		if saddr, found := rec.fields["saddr"]; found {
			p.saddrHex = saddr
		}
	}

	if p.fields == nil || p.saddrHex == "" {
		return Event{}, false, overflow
	}
	c.removeLocked(c.pendingByID[rec.msgID])

	raw, err := hex.DecodeString(p.saddrHex)
	if err != nil {
		return Event{}, false, overflow
	}
	addr, err := DecodeSockaddrVM(raw)
	if err != nil {
		return Event{}, false, overflow
	}

	// The event happened when auditd stamped the record, not now: a watcher
	// that is behind must not make an old connect look current (a reactive
	// kill checks the process against this time, see ProcessKiller.Block).
	at, parsed := auditMsgTime(rec.msgID)
	if !parsed {
		at = now
	}
	return Event{
		Time:   at,
		PID:    parseUintField(p.fields["pid"]),
		UID:    parseUintField(p.fields["uid"]),
		GID:    parseUintField(p.fields["gid"]),
		Comm:   p.fields["comm"],
		Exe:    p.fields["exe"],
		Addr:   addr,
		Source: SourceAuditd,
	}, true, overflow
}

// expireLocked drops entries older than pendingTTL from the front of the
// arrival-ordered list; each entry is removed at most once, so the cost is
// amortized O(1) per record.
func (c *correlator) expireLocked(now time.Time) {
	cutoff := now.Add(-c.pendingTTL)
	for el := c.order.Front(); el != nil; el = c.order.Front() {
		p, _ := el.Value.(*pending)
		if p != nil && !p.firstSeen.Before(cutoff) {
			return
		}
		c.removeLocked(el)
	}
}

func (c *correlator) removeLocked(el *list.Element) {
	if el == nil {
		return
	}
	if p, ok := el.Value.(*pending); ok {
		delete(c.pendingByID, p.id)
	}
	c.order.Remove(el)
}

// auditMsgTime parses the "<sec>.<ms>:<serial>" id auditd stamps on a record
// into the record's own timestamp.
func auditMsgTime(msgID string) (time.Time, bool) {
	stamp, _, ok := strings.Cut(msgID, ":")
	if !ok {
		return time.Time{}, false
	}
	secStr, fracStr, hasFrac := strings.Cut(stamp, ".")
	sec, err := strconv.ParseInt(secStr, 10, 64)
	// Reject non-positive and beyond-year-9999 values: not an audit clock.
	if err != nil || sec <= 0 || sec > 253402300799 {
		return time.Time{}, false
	}
	var nsec int64
	if hasFrac {
		if fracStr == "" || len(fracStr) > 9 {
			return time.Time{}, false
		}
		frac, err := strconv.ParseUint(fracStr, 10, 32)
		if err != nil {
			return time.Time{}, false
		}
		nsec = int64(frac)
		for range 9 - len(fracStr) {
			nsec *= 10
		}
	}
	return time.Unix(sec, nsec), true
}

func parseUintField(s string) uint32 {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
}

// AuditWatcher tails an auditd log file, correlates SYSCALL/SOCKADDR record
// pairs, classifies each connect() that targets the enclave, and ships an
// alert for anything that isn't Expected.
type AuditWatcher struct {
	// Path to the audit log, e.g. "/var/log/audit/audit.log".
	Path string
	// PollInterval controls how often the tailer checks for new data and for
	// log rotation (inode change). 500ms keeps alert latency well under the
	// "within seconds" goal without busy-looping.
	PollInterval time.Duration
	Allowlist    *Allowlist
	Shipper      Shipper
	// Blocker, if set, is invoked for Verdict.Blockworthy() events (the
	// opt-in reactive-kill response; see block.go). Nil disables blocking,
	// the default.
	Blocker Blocker

	// now is the clock behind lag tracking; nil means time.Now. Tests set it.
	now func() time.Time

	// hmu guards the health state below, which Healthy reads from other
	// goroutines while the read loop updates it.
	hmu         sync.Mutex
	lagging     bool
	badRun      int    // consecutive non-blank lines that failed to parse
	firstBad    string // the first of them, cut to auditBadLineBytes
	unparseable bool

	// Owned by the read loop.
	badSaddrRun    int // consecutive SOCKADDR records that could not be decoded
	lastSaddrAlert time.Time
}

func (w *AuditWatcher) clock() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

// Healthy reports whether the watcher is keeping up: false while it is more
// than auditLagThreshold behind the records it is processing, or while the
// log it is reading does not parse (auditUnparseableThreshold consecutive
// lines failed). A watcher that has not started yet, or has read everything
// on disk, is healthy. Safe to
// call from any goroutine; cmd/cerberus-vsock-watch gates the external
// heartbeat on it so a detector that is minutes behind turns the dead-man's
// switch red instead of vouching for itself.
func (w *AuditWatcher) Healthy() bool {
	w.hmu.Lock()
	defer w.hmu.Unlock()
	return !w.lagging && !w.unparseable
}

// noteUnparsed counts a line that failed to parse. A blank line is neither a
// failure nor a success. A long enough run means the log is not in the format
// this parser understands, which would otherwise leave the detector reading
// nothing, silently.
func (w *AuditWatcher) noteUnparsed(ctx context.Context, line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	w.hmu.Lock()
	w.badRun++
	if w.badRun == 1 {
		w.firstBad = line[:min(len(line), auditBadLineBytes)]
	}
	trip := w.badRun == auditUnparseableThreshold && !w.unparseable
	first := w.firstBad
	if trip {
		w.unparseable = true
	}
	w.hmu.Unlock()
	if !trip {
		return
	}
	slog.Error("vsockwatch.audit.unparseable", "path", w.Path, "consecutive", auditUnparseableThreshold,
		"first_line", fmt.Sprintf("%q", first),
		"hint", "the audit log is not in the expected record format, so no connect can be detected through it")
	w.shipTamper(ctx, fmt.Sprintf("the audit log does not parse: %d consecutive lines are not audit records; "+
		"vsock-connect detection through auditd is blind", auditUnparseableThreshold))
}

// noteParsed records a line that parsed, ending any run of failures.
func (w *AuditWatcher) noteParsed() {
	w.hmu.Lock()
	w.badRun = 0
	recovered := w.unparseable
	w.unparseable = false
	w.hmu.Unlock()
	if recovered {
		slog.Info("vsockwatch.audit.parse_recovered", "path", w.Path)
	}
}

// noteSockaddr tracks whether SOCKADDR records can still be decoded. One with no
// address family (no saddr, not hex, fewer than two bytes) cannot be matched
// against the enclave address, so a run of them means connects are going unseen.
// Any address family that decodes ends the run. While it goes on, the alert
// repeats at most once per auditLostAlertInterval.
func (w *AuditWatcher) noteSockaddr(ctx context.Context, saddr string) {
	if raw, err := hex.DecodeString(saddr); err == nil && len(raw) >= 2 {
		w.badSaddrRun = 0
		return
	}
	w.badSaddrRun++
	if w.badSaddrRun < auditUndecodableSockaddrThreshold {
		return
	}
	now := w.clock()
	if !w.lastSaddrAlert.IsZero() && now.Sub(w.lastSaddrAlert) < auditLostAlertInterval {
		return
	}
	w.lastSaddrAlert = now
	slog.Warn("vsockwatch.audit.sockaddr_undecodable", "path", w.Path, "consecutive", w.badSaddrRun,
		"hint", "connect targets cannot be read from the audit log, so vsock connects may go undetected through auditd")
	w.shipTamper(ctx, fmt.Sprintf("at least %d audit SOCKADDR records in a row could not be decoded; "+
		"vsock-connect detection through auditd may be blind", auditUndecodableSockaddrThreshold))
}

// noteLag records how far behind the watcher is, from the timestamp of the
// record it is processing, and reports each transition once.
func (w *AuditWatcher) noteLag(ctx context.Context, msgID string) {
	at, ok := auditMsgTime(msgID)
	if !ok {
		return
	}
	lag := w.clock().Sub(at)
	if lag > auditLagThreshold {
		w.setLagging(ctx, true, lag)
	} else {
		w.setLagging(ctx, false, lag)
	}
}

// noteCaughtUp is called once the current log file has been read to EOF: the
// watcher has nothing left to catch up on, whatever the last record's age.
func (w *AuditWatcher) noteCaughtUp(ctx context.Context) {
	w.setLagging(ctx, false, 0)
}

func (w *AuditWatcher) setLagging(ctx context.Context, lagging bool, lag time.Duration) {
	w.hmu.Lock()
	changed := w.lagging != lagging
	w.lagging = lagging
	w.hmu.Unlock()
	if !changed {
		return
	}
	if !lagging {
		slog.Info("vsockwatch.audit.caught_up", "path", w.Path)
		return
	}
	slog.Warn("vsockwatch.audit.lagging", "path", w.Path, "lag", lag.Round(time.Second),
		"hint", "the audit detector is behind the records it is processing; alerts are delayed and the heartbeat is withheld until it catches up")
	w.shipTamper(ctx, fmt.Sprintf("audit log processing is %s behind the records being read; "+
		"vsock-connect detection through auditd is delayed", lag.Round(time.Second)))
}

func (w *AuditWatcher) shipTamper(ctx context.Context, reason string) {
	if w.Shipper == nil {
		return
	}
	if err := w.Shipper.Ship(ctx, NewTamperAlert(SourceAuditd, reason)); err != nil {
		slog.Error("vsockwatch.ship.failed", "detector", SourceAuditd, "error", err)
	}
}

// Run tails Path from EOF (not from the beginning of an existing file — we
// only care about connects from now on) until ctx is canceled. It transparently
// follows log rotation: if the underlying inode changes (logrotate replacing
// the file), Run first reads what is left of the file it was tailing, then any
// rotated files (Path.1, Path.2, ...) written after it, oldest first, then
// continues with Path from its start — so a rotation that happens while the watcher is behind, or twice
// between polls, does not skip a file. onReady, if non-nil, is called exactly
// once, immediately after Path is successfully opened and before Run starts
// polling — callers use this to signal process readiness (e.g. systemd's
// sd_notify READY=1, see cmd/cerberus-vsock-watch) only once this detector
// is actually watching, not merely once the process has started.
func (w *AuditWatcher) Run(ctx context.Context, onReady func()) error {
	interval := w.PollInterval
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	corr := newCorrelator()

	f, reader, err := openAtEnd(w.Path)
	if err != nil {
		return fmt.Errorf("vsockwatch: opening audit log %q: %w", w.Path, err)
	}
	if onReady != nil {
		onReady()
	}
	defer func() { _ = f.Close() }()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// pending holds a line fragment read without its trailing '\n' — the
	// tail of a write this poll tick caught mid-append. ReadString only
	// returns a non-nil error when it stops without finding the delimiter, so
	// on that path the bytes it did return must be carried over rather than
	// handled as a complete record; otherwise a record that straddles two
	// poll ticks is split, and its second half (which no longer starts with
	// "type=") is silently rejected by parseAuditLine on the next tick —
	// losing exactly the record that might have been alert-worthy.
	var pending strings.Builder

	// lastReopenErr de-dupes reopenIfRotated logging so a persistent failure
	// (permissions changed, path removed, disk issue) is reported instead of
	// spinning silently forever — indistinguishable from a healthy idle
	// watcher — while a merely transient one (e.g. logrotate mid-swap) isn't
	// logged on every tick.
	var lastReopenErr string

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := w.drain(ctx, corr, reader, &pending); err != nil {
				return err
			}
			w.noteCaughtUp(ctx)

			rotated, curInfo, newF, newReader, err := reopenIfRotated(w.Path, f)
			if err != nil {
				if msg := err.Error(); msg != lastReopenErr {
					slog.Warn("vsockwatch.audit.reopen_failed", "path", w.Path, "error", err)
					lastReopenErr = msg
				}
				continue
			}
			if lastReopenErr != "" {
				slog.Info("vsockwatch.audit.reopen_recovered", "path", w.Path)
				lastReopenErr = ""
			}
			if rotated {
				// newF is already open, so a further rotation while the
				// backlog is read cannot make us skip it.
				err := w.finishRotation(ctx, corr, reader, &pending, curInfo, newF)
				_ = f.Close()
				f, reader = newF, newReader
				if err != nil {
					return err
				}
			}
		}
	}
}

// finishRotation hands over from the file that was being tailed to its
// replacement, handling everything that was not yet handled, oldest first:
// the rest of the old file, then the rotated files written after it.
func (w *AuditWatcher) finishRotation(ctx context.Context, corr *correlator, old *bufio.Reader,
	frag *strings.Builder, curInfo os.FileInfo, kept *os.File) error {
	// auditd may have appended to the old file after the last read to EOF and
	// before renaming it. The descriptor still reads that inode, so drain it
	// once more, with the fragment carried over, before anything else.
	if err := w.drain(ctx, corr, old, frag); err != nil {
		return err
	}
	// The old file is gone: any unterminated fragment left from it will never
	// be completed.
	frag.Reset()
	return w.readRotatedBacklog(ctx, corr, curInfo, kept)
}

// drain reads reader until it has no complete line left, handling each. frag
// carries an unterminated trailing fragment between calls. It returns ctx's
// error if ctx ends first, checking at least every auditCtxCheckLines lines.
func (w *AuditWatcher) drain(ctx context.Context, corr *correlator, reader *bufio.Reader, frag *strings.Builder) error {
	for n := 0; ; n++ {
		if n%auditCtxCheckLines == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		line, readErr := reader.ReadString('\n')
		if readErr == nil {
			w.handleLine(ctx, corr, frag.String()+line)
			frag.Reset()
			continue
		}
		if line != "" {
			frag.WriteString(line)
		}
		return nil
	}
}

// rotatedOpenAttempts bounds how often the rotations are listed again when the
// log is rotated once more between listing them and opening them.
const rotatedOpenAttempts = 3

// readRotatedBacklog processes, oldest first, the rotated files (Path.<n>,
// auditd's naming, .1 newest) written after cur, the file the watcher was
// tailing when it noticed the rotation. cur itself and anything older than it
// are skipped: re-reading them would raise stale alerts. kept is the already
// open new Path, which is read by the caller afterwards and so is skipped too.
//
// Every file is opened before any is read. Reading one can take long enough for
// auditd to rotate again, which renames all the others; a path opened only then
// would name a different file, skipping one and reading another twice.
func (w *AuditWatcher) readRotatedBacklog(ctx context.Context, corr *correlator, cur os.FileInfo, kept *os.File) error {
	var keptInfo os.FileInfo
	if kept != nil {
		keptInfo, _ = kept.Stat()
	}
	files, gap := openRotatedAfter(w.Path, cur, keptInfo)
	defer func() {
		for _, rf := range files {
			_ = rf.Close()
		}
	}()
	if gap != "" {
		slog.Warn("vsockwatch.audit.rotation_gap", "path", w.Path, "reason", gap,
			"hint", "audit records may have been lost (auditd num_logs too small, logs removed, or rotation faster than the watcher can follow)")
		w.shipTamper(ctx, "the audit log was rotated and "+gap+"; audit records may have been lost")
	}
	for _, rf := range files {
		slog.Info("vsockwatch.audit.rotated_read", "path", rf.Name())
		var frag strings.Builder
		if err := w.drain(ctx, corr, bufio.NewReader(rf), &frag); err != nil {
			return err
		}
	}
	return nil
}

// openRotatedAfter opens the rotations rotatedAfter lists, oldest first, and
// checks each opened file is the one that was listed. If a rename raced the
// listing, everything is closed and listed again, up to rotatedOpenAttempts
// times. gap is non-empty when records may have been lost: the file being read
// is no longer among the rotations, or a listed file could not be opened.
func openRotatedAfter(path string, cur, kept os.FileInfo) (files []*os.File, gap string) {
	for attempt := 1; ; attempt++ {
		newer, numbered, curListed := rotatedAfter(path, cur, kept)
		opened, failure := openRotations(newer)
		switch {
		case failure == nil:
			if numbered && !curListed {
				gap = "the file being read is gone"
			}
			return opened, gap
		case attempt == rotatedOpenAttempts:
			slog.Warn("vsockwatch.audit.rotated_open_failed", "path", path, "attempts", attempt, "error", failure)
			return opened, "a rotated file could not be opened"
		}
		for _, rf := range opened {
			_ = rf.Close()
		}
	}
}

// openRotations opens each listed rotation and keeps it only if the opened file
// is still the listed one. failure is the last reason a file was left out.
func openRotations(newer []rotation) (files []*os.File, failure error) {
	for _, r := range newer {
		// #nosec G304 -- r.path is AuditWatcher.Path (operator configuration)
		// plus a numeric suffix found next to it.
		rf, err := os.Open(r.path)
		if err != nil {
			failure = err
			continue
		}
		if info, err := rf.Stat(); err != nil || !os.SameFile(info, r.info) {
			_ = rf.Close()
			failure = fmt.Errorf("%s was renamed while the rotations were being opened", r.path)
			continue
		}
		files = append(files, rf)
	}
	return files, failure
}

// rotation is one numbered rotation of the audit log found on disk.
type rotation struct {
	n    int
	path string
	info os.FileInfo
}

// rotatedAfter lists the numbered rotations of path that hold records newer
// than cur, oldest first. auditd numbers rotations by age (.1 is the newest), so
// when cur is itself one of them the newer ones are exactly those with a lower
// number; modification times are not consulted, since a clock stepped backwards
// makes them lie. Only when cur is gone (curListed false) is the mtime used:
// every rotation not modified before cur was. kept is never listed. numbered
// reports whether any numbered file exists at all.
func rotatedAfter(path string, cur, kept os.FileInfo) (newer []rotation, numbered, curListed bool) {
	dir, base := filepath.Dir(path), filepath.Base(path)+"."
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, false
	}
	var found []rotation
	curN := 0
	for _, e := range entries {
		suffix, ok := strings.CutPrefix(e.Name(), base)
		if !ok || suffix == "" || strings.Trim(suffix, "0123456789") != "" {
			continue
		}
		n, err := strconv.Atoi(suffix)
		if err != nil {
			continue
		}
		full := filepath.Join(dir, e.Name())
		info, err := os.Stat(full)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		numbered = true
		switch {
		case os.SameFile(cur, info):
			curListed, curN = true, n
		case kept != nil && os.SameFile(kept, info):
		default:
			found = append(found, rotation{n, full, info})
		}
	}
	newer = slices.DeleteFunc(found, func(r rotation) bool {
		if curListed {
			return r.n > curN
		}
		return r.info.ModTime().Before(cur.ModTime())
	})
	slices.SortFunc(newer, func(a, b rotation) int { return b.n - a.n }) // highest n is oldest
	return newer, numbered, curListed
}

func (w *AuditWatcher) handleLine(ctx context.Context, corr *correlator, line string) {
	rec, ok := parseAuditLine(line)
	if !ok {
		w.noteUnparsed(ctx, line)
		return
	}
	w.noteParsed()
	w.noteLag(ctx, rec.msgID)
	if rec.recordType == "SOCKADDR" {
		w.noteSockaddr(ctx, rec.fields["saddr"])
	}
	ev, ok := corr.feed(rec)
	if !ok {
		return
	}
	if !ev.Addr.IsEnclaveTarget() {
		return
	}
	cls := w.Allowlist.Classify(ev)
	if !cls.Verdict.Alertworthy() {
		return
	}
	// Blocker runs before Ship: an alert-delivery attempt (even an async,
	// non-blocking one) must never be able to delay the reactive kill, which
	// only has value if it happens promptly. See ship_async.go.
	if w.Blocker != nil && cls.Verdict.Blockworthy() {
		if err := w.Blocker.Block(ctx, ev); err != nil {
			slog.Error("vsockwatch.block.failed", "pid", ev.PID, "uid", ev.UID, "exe", ev.Exe, "error", err)
		} else {
			slog.Error("vsockwatch.block.killed", "pid", ev.PID, "uid", ev.UID, "exe", ev.Exe)
		}
	}
	if w.Shipper != nil {
		if err := w.Shipper.Ship(ctx, NewAnomalyAlert(ev, cls)); err != nil {
			slog.Error("vsockwatch.ship.failed", "pid", ev.PID, "uid", ev.UID, "exe", ev.Exe, "error", err)
		}
	}
}

func openAtEnd(path string) (*os.File, *bufio.Reader, error) {
	// #nosec G304 -- path is AuditWatcher.Path, operator configuration (a
	// systemd EnvironmentFile or CLI flag), not untrusted input.
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, bufio.NewReader(f), nil
}

// reopenIfRotated reports whether path no longer names the file current has
// open. If so it returns current's FileInfo (as of now) and the newly opened
// path, positioned at its start.
func reopenIfRotated(path string, current *os.File) (rotated bool, curInfo os.FileInfo, f *os.File, r *bufio.Reader, err error) {
	curInfo, err = current.Stat()
	if err != nil {
		return false, nil, nil, nil, err
	}
	pathInfo, err := os.Stat(path)
	if err != nil {
		// Path missing momentarily during rotation: not fatal, caller retries.
		return false, nil, nil, nil, err
	}
	if os.SameFile(curInfo, pathInfo) {
		return false, nil, nil, nil, nil
	}
	// #nosec G304 -- path is AuditWatcher.Path, operator configuration (a
	// systemd EnvironmentFile or CLI flag), not untrusted input.
	newF, err := os.Open(path)
	if err != nil {
		return false, nil, nil, nil, err
	}
	return true, curInfo, newF, bufio.NewReader(newF), nil
}
