package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkilar/cerberus/vsockwatch"
)

// TestRecoverDetector_SwallowsPanic verifies a panic inside a detector
// goroutine does not propagate past recoverDetector. Without this, a bug in
// any single detector (auditd, eBPF, tamper-watch, heartbeat) would crash the
// whole process, taking every other, deliberately independent detector down
// with it.
func TestRecoverDetector_SwallowsPanic(t *testing.T) {
	func() {
		defer recoverDetector("test", nil)
		panic("boom")
	}()
}

// TestRecoverDetector_CallsOnPanic verifies a panicking detector still runs
// its onPanic callback -- auditd/eBPF rely on this to mark themselves down
// and check whether every detector is now gone, even when the goroutine dies
// via panic rather than a normal error return.
func TestRecoverDetector_CallsOnPanic(t *testing.T) {
	called := false
	func() {
		defer recoverDetector("test", func() { called = true })
		panic("boom")
	}()
	if !called {
		t.Error("onPanic was not called")
	}
}

func TestDetectorHealth_AllDown_RequiresBothWhenEBPFUsed(t *testing.T) {
	h := &detectorHealth{ebpfUsed: true}
	if h.allDown() {
		t.Fatal("allDown() = true before either detector stopped")
	}
	h.markAuditdDown()
	if h.allDown() {
		t.Fatal("allDown() = true with eBPF still running")
	}
	h.markEBPFDown()
	if !h.allDown() {
		t.Fatal("allDown() = false once both detectors are down")
	}
}

func TestDetectorHealth_AllDown_AuditdOnlyWhenEBPFDisabled(t *testing.T) {
	h := &detectorHealth{ebpfUsed: false}
	if h.allDown() {
		t.Fatal("allDown() = true before auditd stopped")
	}
	h.markAuditdDown()
	if !h.allDown() {
		t.Fatal("allDown() = false once the only enabled detector (auditd) is down")
	}
}

// TestValidateLSMFlags verifies --lsm-enforce is rejected as a hard startup
// error whenever --lsm-monitor isn't also set -- the structural half of the
// monitor-first rollout (docs/vsock-connect-detection.md §4.6): enforcement
// must never be silently auto-promoted, only explicitly opted into on top of
// an already-running monitor mode. The unconditional refusal from the
// restart-race era is gone now that the cgroup pin is race-free (see
// docs/vsock-connect-detection.md §4.6's history) -- --lsm-enforce is once
// again just "requires --lsm-monitor first", not "always refused".
func TestValidateLSMFlags(t *testing.T) {
	tests := []struct {
		name    string
		monitor bool
		enforce bool
		wantErr bool
	}{
		{"neither set", false, false, false},
		{"monitor only", true, false, false},
		{"monitor and enforce", true, true, false},
		{"enforce without monitor", false, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateLSMFlags(tt.monitor, tt.enforce)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateLSMFlags(%v, %v) error = %v, wantErr %v", tt.monitor, tt.enforce, err, tt.wantErr)
			}
		})
	}
}

// TestDeriveAPISlice verifies --api-slice derivation from --unit, and in
// particular that a --lsm-monitor-requiring derivation failure is actually
// caught. A prior version of this logic derived apiSlice by unconditionally
// appending ".slice" to the trimmed --unit BEFORE checking whether the
// result was empty -- since string concatenation with a non-empty literal
// suffix can never produce "", that check was dead code, and a misconfigured
// --unit (e.g. "") silently produced the nonsensical slice name ".slice"
// instead of failing fast at startup (docs/vsock-connect-detection.md §4.6).
func TestDeriveAPISlice(t *testing.T) {
	tests := []struct {
		name      string
		apiSlice  string
		unit      string
		monitor   bool
		wantSlice string
		wantErr   bool
	}{
		{"explicit flag wins over unit", "custom.slice", "cerberus-api.service", true, "custom.slice", false},
		{"derived from normal unit", "", "cerberus-api.service", true, "cerberus-api.slice", false},
		{"derived from unit without .service suffix", "", "cerberus-api", true, "cerberus-api.slice", false},
		{"empty unit without monitor is lenient", "", "", false, ".slice", false},
		{"empty unit with monitor fails fast", "", "", true, "", true},
		{"unit is bare .service with monitor fails fast", "", ".service", true, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := deriveAPISlice(tt.apiSlice, tt.unit, tt.monitor)
			if (err != nil) != tt.wantErr {
				t.Fatalf("deriveAPISlice(%q, %q, %v) error = %v, wantErr %v", tt.apiSlice, tt.unit, tt.monitor, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.wantSlice {
				t.Errorf("deriveAPISlice(%q, %q, %v) = %q, want %q", tt.apiSlice, tt.unit, tt.monitor, got, tt.wantSlice)
			}
		})
	}
}

func TestParseWebhookFormat(t *testing.T) {
	tests := []struct {
		in      string
		want    vsockwatch.WebhookFormat
		wantErr bool
	}{
		{"", vsockwatch.WebhookFormatAuto, false},
		{"slack", vsockwatch.WebhookFormatSlack, false},
		{"generic", vsockwatch.WebhookFormatGeneric, false},
		{"slcak", "", true},
	}
	for _, tt := range tests {
		got, err := parseWebhookFormat(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("parseWebhookFormat(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if err == nil && got != tt.want {
			t.Errorf("parseWebhookFormat(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestEnvConfig_Bool pins that a malformed boolean is surfaced as an error
// naming the variable instead of silently becoming the default. The motivating
// case: CERBERUS_VSOCK_WATCH_LSM_ENFORCE=ture used to log a Warn and run with
// enforcement OFF, i.e. a typo in a security flag silently disabled it.
func TestEnvConfig_Bool(t *testing.T) {
	const key = "CERBERUS_VSOCK_WATCH_TEST_BOOL"
	tests := []struct {
		name    string
		set     bool
		value   string
		def     bool
		want    bool
		wantErr bool
	}{
		{name: "unset uses default false", def: false, want: false},
		{name: "unset uses default true", def: true, want: true},
		{name: "true", set: true, value: "true", want: true},
		{name: "false overrides default true", set: true, value: "false", def: true, want: false},
		{name: "1", set: true, value: "1", want: true},
		{name: "typo is an error", set: true, value: "ture", wantErr: true},
		{name: "empty is an error", set: true, value: "", wantErr: true},
		{name: "yes is an error", set: true, value: "yes", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.set {
				t.Setenv(key, tt.value)
			}
			var cfg envConfig
			got := cfg.Bool(key, tt.def)
			err := cfg.Err()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Err() = nil for %q, want an error", tt.value)
				}
				if !strings.Contains(err.Error(), key) {
					t.Errorf("error %q does not name the variable %s", err, key)
				}
				return
			}
			if err != nil {
				t.Fatalf("Err() = %v, want nil", err)
			}
			if got != tt.want {
				t.Errorf("Bool() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEnvConfig_Duration(t *testing.T) {
	const key = "CERBERUS_VSOCK_WATCH_TEST_DURATION"
	t.Run("unset uses default", func(t *testing.T) {
		var cfg envConfig
		if got := cfg.Duration(key, 7*time.Second); got != 7*time.Second || cfg.Err() != nil {
			t.Errorf("Duration() = %v, Err() = %v; want 7s, nil", got, cfg.Err())
		}
	})
	t.Run("valid value", func(t *testing.T) {
		t.Setenv(key, "250ms")
		var cfg envConfig
		if got := cfg.Duration(key, time.Second); got != 250*time.Millisecond || cfg.Err() != nil {
			t.Errorf("Duration() = %v, Err() = %v; want 250ms, nil", got, cfg.Err())
		}
	})
	t.Run("malformed is an error naming the variable", func(t *testing.T) {
		t.Setenv(key, "5 seconds")
		var cfg envConfig
		cfg.Duration(key, time.Second)
		err := cfg.Err()
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("Err() = %v, want an error naming %s", err, key)
		}
	})
}

// TestEnvConfig_ReportsEveryBadVariable pins that one pass reports all
// malformed variables, so an operator fixes them in one edit rather than one
// restart per typo.
func TestEnvConfig_ReportsEveryBadVariable(t *testing.T) {
	t.Setenv("CERBERUS_VSOCK_WATCH_TEST_A", "ture")
	t.Setenv("CERBERUS_VSOCK_WATCH_TEST_B", "soon")
	var cfg envConfig
	cfg.Bool("CERBERUS_VSOCK_WATCH_TEST_A", false)
	cfg.Duration("CERBERUS_VSOCK_WATCH_TEST_B", time.Second)
	err := cfg.Err()
	if err == nil {
		t.Fatal("Err() = nil, want both variables reported")
	}
	for _, k := range []string{"CERBERUS_VSOCK_WATCH_TEST_A", "CERBERUS_VSOCK_WATCH_TEST_B"} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error %q does not mention %s", err, k)
		}
	}
}

func TestDetectorHealth_AllHealthy(t *testing.T) {
	t.Run("both used", func(t *testing.T) {
		h := &detectorHealth{ebpfUsed: true}
		if !h.allHealthy() {
			t.Fatal("allHealthy() = false with nothing stopped")
		}
		h.markEBPFDown()
		if h.allHealthy() {
			t.Fatal("allHealthy() = true after the eBPF detector stopped")
		}
	})
	t.Run("auditd down alone", func(t *testing.T) {
		h := &detectorHealth{ebpfUsed: true}
		h.markAuditdDown()
		if h.allHealthy() {
			t.Fatal("allHealthy() = true after the auditd detector stopped")
		}
	})
	t.Run("auditd running but behind its log", func(t *testing.T) {
		behind := false
		h := &detectorHealth{ebpfUsed: true, auditHealthy: func() bool { return !behind }}
		if !h.allHealthy() {
			t.Fatal("allHealthy() = false while the audit detector is keeping up")
		}
		behind = true
		if h.allHealthy() {
			t.Fatal("allHealthy() = true while the audit detector is behind its log")
		}
		behind = false
		if !h.allHealthy() {
			t.Fatal("allHealthy() did not recover once the audit detector caught up")
		}
	})
	t.Run("eBPF disabled by config is not a lost detector", func(t *testing.T) {
		h := &detectorHealth{ebpfUsed: false}
		if !h.allHealthy() {
			t.Fatal("allHealthy() = false although the only configured detector (auditd) is up")
		}
		h.markEBPFDown() // can never happen for a disabled detector; must still not matter
		if !h.allHealthy() {
			t.Fatal("a disabled eBPF detector must not count against health")
		}
		h.markAuditdDown()
		if h.allHealthy() {
			t.Fatal("allHealthy() = true after auditd stopped")
		}
	})
}

type recordingShipper struct {
	mu     sync.Mutex
	alerts []vsockwatch.Alert
}

func (r *recordingShipper) Ship(_ context.Context, a vsockwatch.Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alerts = append(r.alerts, a)
	return nil
}

func (r *recordingShipper) snapshot() []vsockwatch.Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]vsockwatch.Alert(nil), r.alerts...)
}

// TestReportDetectorStopped_AlertsOnSingleDetector pins that losing ONE
// detector ships a tamper alert on its own. Previously only "both detectors
// down" alerted, so an attacker (or a crash) that took out one detector left
// nothing but a log line.
func TestReportDetectorStopped_AlertsOnSingleDetector(t *testing.T) {
	for _, src := range []vsockwatch.Source{vsockwatch.SourceAuditd, vsockwatch.SourceEBPF} {
		t.Run(string(src), func(t *testing.T) {
			rs := &recordingShipper{}
			reportDetectorStopped(context.Background(), rs, src, "boom")

			got := rs.snapshot()
			if len(got) != 1 {
				t.Fatalf("shipped %d alerts, want exactly 1", len(got))
			}
			if got[0].Kind != vsockwatch.KindDetectorTamper {
				t.Errorf("Kind = %q, want %q", got[0].Kind, vsockwatch.KindDetectorTamper)
			}
			if got[0].Detector != src {
				t.Errorf("Detector = %q, want %q", got[0].Detector, src)
			}
			if !strings.Contains(got[0].Reason, "boom") {
				t.Errorf("Reason = %q, want it to carry the stop reason", got[0].Reason)
			}
		})
	}
}

// TestReportDetectorStopped_SilentDuringShutdown: a detector returning because
// the process is being stopped on purpose is not tampering.
func TestReportDetectorStopped_SilentDuringShutdown(t *testing.T) {
	rs := &recordingShipper{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reportDetectorStopped(ctx, rs, vsockwatch.SourceEBPF, "context canceled")
	if n := len(rs.snapshot()); n != 0 {
		t.Fatalf("shipped %d alerts during shutdown, want 0", n)
	}
}
