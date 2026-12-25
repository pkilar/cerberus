package vsockwatch

import (
	"strings"
	"testing"
	"time"
)

const gs = "\x1d" // separates raw fields from auditd's interpreted ones

func enrichedPair(id string) (syscallRec, sockaddrRec string) {
	syscallRec = `type=SYSCALL msg=audit(` + id + `): arch=c000003e syscall=42 pid=7 uid=1000 gid=1000 comm="x" exe="/tmp/x" key="cerberus_vsock_watch"` +
		gs + `ARCH=x86_64 SYSCALL=connect UID="someone" GID="someone"`
	sockaddrRec = sockaddrLine(id) + gs + `SADDR={ saddr_fam=unknown-family(40) }`
	return syscallRec, sockaddrRec
}

func TestCorrelator_EnrichedRecordsYieldTheRawEvent(t *testing.T) {
	const id = "1800000000.000:1"
	sys, sa := enrichedPair(id)
	rawSys, _, _ := strings.Cut(sys, gs)

	raw := newCorrelator()
	feedLine(t, raw, rawSys)
	want, ok := feedLine(t, raw, sockaddrLine(id))
	if !ok || !want.Addr.IsEnclaveTarget() {
		t.Fatalf("control: raw pair yielded ok=%v event=%+v, want an enclave connect", ok, want)
	}

	tests := map[string][2]string{
		"enriched":                      {sys, sa},
		"enriched with node prefix":     {"node=host.example.com " + sys, "node=host.example.com " + sa},
		"two separators":                {sys + gs + "MORE=1", sa + gs + "MORE=1"},
		"enrichment repeats raw fields": {sys + ` pid=99 uid=0 exe="/usr/bin/ssh-cert-api"`, sa + ` saddr=0200 type=SYSCALL msg=audit(2.000:9):`},
	}
	for name, lines := range tests {
		t.Run(name, func(t *testing.T) {
			c := newCorrelator()
			feedLine(t, c, lines[0])
			got, ok := feedLine(t, c, lines[1])
			if !ok {
				t.Fatal("no event, want the same one the raw pair yields")
			}
			if got != want {
				t.Fatalf("event = %+v, want %+v", got, want)
			}
		})
	}
}

func TestParseAuditLine_NothingAfterTheSeparatorIsRead(t *testing.T) {
	const head = `type=SOCKADDR msg=audit(1.000:1): `
	saddr := "saddr=" + sockaddrVMHex(40, 5000, 16)

	for name, line := range map[string]string{
		"separator first":         gs + head + saddr,
		"only enrichment":         gs + `SADDR={ saddr_fam=vsock } type=SOCKADDR ` + saddr,
		"separator before header": `type=SOCKADDR ` + gs + `msg=audit(1.000:1): ` + saddr,
	} {
		if rec, ok := parseAuditLine(line); ok {
			t.Errorf("%s: parsed as %+v, want a rejected line", name, rec)
		}
	}

	rec, ok := parseAuditLine(head + gs + saddr)
	if !ok {
		t.Fatal("record with a header before the separator did not parse")
	}
	if got, found := rec.fields["saddr"]; found {
		t.Errorf("saddr = %q taken from the interpreted part, want none", got)
	}
}

// sockaddrFeeder hands SOCKADDR records with a current timestamp to a watcher.
type sockaddrFeeder struct {
	t       *testing.T
	w       *AuditWatcher
	clock   *fakeClock
	shipper *fakeShipper
	serial  int
}

func newSockaddrFeeder(t *testing.T) *sockaddrFeeder {
	clock, shipper := newFakeClock(), &fakeShipper{}
	return &sockaddrFeeder{t: t, clock: clock, shipper: shipper,
		w: &AuditWatcher{Shipper: shipper, now: clock.Now, Allowlist: testAllowlist(999, nil, 1, nil)}}
}

func (f *sockaddrFeeder) feed(n int, fields string) {
	f.t.Helper()
	corr := newCorrelator()
	for range n {
		f.serial++
		id := auditMsgID(f.clock.Now(), f.serial)
		f.w.handleLine(f.t.Context(), corr, "type=SOCKADDR msg=audit("+id+"): "+fields+"\n")
	}
}

func (f *sockaddrFeeder) wantAlerts(n int) {
	f.t.Helper()
	got := f.shipper.tamperAlerts()
	if len(got) != n || f.shipper.count() != n {
		f.t.Fatalf("shipped %d tamper alerts (%d in all), want %d", len(got), f.shipper.count(), n)
	}
}

func TestAuditWatcher_UndecodableSockaddrRunAlerts(t *testing.T) {
	for name, fields := range map[string]string{
		"no saddr":            "laddr=1",
		"not hex":             "saddr=zz00",
		"odd length":          "saddr=280",
		"shorter than family": "saddr=28",
		"empty":               "saddr=",
	} {
		t.Run(name, func(t *testing.T) {
			f := newSockaddrFeeder(t)
			f.feed(auditUndecodableSockaddrThreshold-1, fields)
			f.wantAlerts(0)
			f.feed(1, fields)
			f.wantAlerts(1)
			if a := f.shipper.tamperAlerts()[0]; a.Detector != SourceAuditd || !strings.Contains(a.Reason, "SOCKADDR") {
				t.Errorf("alert = %+v, want an auditd alert naming SOCKADDR records", a)
			}
		})
	}
}

func TestAuditWatcher_UndecodableSockaddrAlertIsRateLimited(t *testing.T) {
	logs := captureLogs(t)
	f := newSockaddrFeeder(t)
	f.feed(4*auditUndecodableSockaddrThreshold, "saddr=zz")
	f.wantAlerts(1)
	f.clock.Advance(auditLostAlertInterval - time.Second)
	f.feed(1, "saddr=zz")
	f.wantAlerts(1)
	f.clock.Advance(time.Second)
	f.feed(1, "saddr=zz")
	f.wantAlerts(2)
	if got := logs.count("vsockwatch.audit.sockaddr_undecodable"); got != 2 {
		t.Errorf("logged %d warnings, want 2", got)
	}
}

func TestAuditWatcher_DecodableSockaddrResetsTheRun(t *testing.T) {
	for name, fields := range map[string]string{
		"vsock":            "saddr=" + sockaddrVMHex(40, 5000, 16),
		"inet":             "saddr=020001BB7F0000010000000000000000",
		"short unix":       "saddr=01002F7800",
		"family only":      "saddr=0100",
		"other vsock port": "saddr=" + sockaddrVMHex(40, 22, 3),
	} {
		t.Run(name, func(t *testing.T) {
			f := newSockaddrFeeder(t)
			for range 3 {
				f.feed(auditUndecodableSockaddrThreshold-1, "saddr=zz")
				f.feed(1, fields)
			}
			f.wantAlerts(0)
			f.feed(3*auditUndecodableSockaddrThreshold, fields)
			f.wantAlerts(0)
		})
	}
}

// A log made only of interpreted text must count as unreadable, not as silence.
func TestAuditWatcher_EnrichmentOnlyLinesAreUnparseable(t *testing.T) {
	f := newSockaddrFeeder(t)
	corr := newCorrelator()
	for range auditUnparseableThreshold {
		f.w.handleLine(t.Context(), corr, gs+"SADDR={ saddr_fam=vsock }\n")
	}
	f.wantAlerts(1)
	if f.w.Healthy() {
		t.Error("Healthy() = true for a log that does not parse, want false")
	}
}
