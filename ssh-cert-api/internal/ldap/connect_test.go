package ldap

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pkilar/cerberus/ssh-cert-api/internal/config"
)

type fakeSRVResolver struct {
	recs  []*net.SRV
	err   error
	calls int
}

func (f *fakeSRVResolver) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	f.calls++
	return "", f.recs, f.err
}

func TestURLTarget(t *testing.T) {
	tests := []struct {
		url      string
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{"ldaps://ad.corp.example:636", "ad.corp.example", 636, false},
		{"ldaps://ad.corp.example", "ad.corp.example", 636, false},
		{"ldap://ad.corp.example", "ad.corp.example", 389, false},
		{"ldap://ad.corp.example:1389", "ad.corp.example", 1389, false},
		{"ldaps://", "", 0, true},
	}
	for _, tt := range tests {
		got, err := urlTarget(tt.url)
		if tt.wantErr {
			if err == nil {
				t.Fatalf("%s: expected error", tt.url)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tt.url, err)
		}
		if got.host != tt.wantHost || got.port != tt.wantPort {
			t.Fatalf("%s: got %+v, want {%s %d}", tt.url, got, tt.wantHost, tt.wantPort)
		}
	}
}

func TestEffectiveTLSMode(t *testing.T) {
	cases := []struct {
		b    config.LDAPBackend
		want string
	}{
		{config.LDAPBackend{URL: "ldaps://x:636"}, config.LDAPTLSModeLDAPS},
		{config.LDAPBackend{URL: "ldap://x:389"}, config.LDAPTLSModeNone},
		// url.Parse lowercases the scheme, so the mode must follow the parsed
		// scheme: a case-sensitive prefix test treated LDAPS:// as plaintext.
		{config.LDAPBackend{URL: "LDAPS://x:636"}, config.LDAPTLSModeLDAPS},
		{config.LDAPBackend{SRV: &config.LDAPSRV{Domain: "x"}, TLSMode: config.LDAPTLSModeStartTLS}, config.LDAPTLSModeStartTLS},
		{config.LDAPBackend{SRV: &config.LDAPSRV{Domain: "x"}, TLSMode: config.LDAPTLSModeLDAPS}, config.LDAPTLSModeLDAPS},
		{config.LDAPBackend{SRV: &config.LDAPSRV{Domain: "x"}, TLSMode: config.LDAPTLSModeNone}, config.LDAPTLSModeNone},
	}
	for _, c := range cases {
		if got := effectiveTLSMode(c.b); got != c.want {
			t.Fatalf("%+v: got %q want %q", c.b, got, c.want)
		}
	}
}

func TestPlanDial(t *testing.T) {
	base := &tls.Config{MinVersion: tls.VersionTLS12}

	ldaps := &client{backend: config.LDAPBackend{URL: "ldaps://x:636"}, tlsBase: base}
	p := ldaps.planDial(target{host: "dc1", port: 636})
	if p.dialURL != "ldaps://dc1:636" || p.startTLS || p.tlsConfig == nil || p.tlsConfig.ServerName != "dc1" {
		t.Fatalf("ldaps plan = %+v", p)
	}

	starttls := &client{backend: config.LDAPBackend{SRV: &config.LDAPSRV{Domain: "x"}, TLSMode: config.LDAPTLSModeStartTLS}, tlsBase: base}
	p = starttls.planDial(target{host: "dc2", port: 389})
	if p.dialURL != "ldap://dc2:389" || !p.startTLS || p.tlsConfig == nil || p.tlsConfig.ServerName != "dc2" {
		t.Fatalf("starttls plan = %+v", p)
	}

	none := &client{backend: config.LDAPBackend{SRV: &config.LDAPSRV{Domain: "x"}, TLSMode: config.LDAPTLSModeNone}}
	p = none.planDial(target{host: "dc3", port: 389})
	if p.dialURL != "ldap://dc3:389" || p.startTLS || p.tlsConfig != nil {
		t.Fatalf("none plan = %+v", p)
	}
}

func TestOrderedTargets_URL(t *testing.T) {
	c := &client{backend: config.LDAPBackend{URL: "ldaps://ad.corp.example:636"}}
	got, err := c.orderedTargets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != (target{"ad.corp.example", 636}) {
		t.Fatalf("got %+v", got)
	}
}

func TestOrderedTargets_SRVCaching(t *testing.T) {
	f := &fakeSRVResolver{recs: []*net.SRV{{Target: "dc1.corp.example.com.", Port: 389, Priority: 0, Weight: 0}}}
	c := &client{
		backend: config.LDAPBackend{
			Name:    "corp",
			SRV:     &config.LDAPSRV{Domain: "corp.example.com", Service: "ldap", Proto: "tcp", CacheTTL: time.Minute},
			TLSMode: config.LDAPTLSModeStartTLS,
		},
		resolver: f,
	}
	ctx := context.Background()

	got, err := c.orderedTargets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != (target{"dc1.corp.example.com", 389}) {
		t.Fatalf("got %+v", got)
	}
	if _, err := c.orderedTargets(ctx); err != nil { // within TTL -> cached
		t.Fatal(err)
	}
	if f.calls != 1 {
		t.Fatalf("expected 1 lookup (cache reuse), got %d", f.calls)
	}
	c.srvExpires = time.Now().Add(-time.Second) // force expiry
	if _, err := c.orderedTargets(ctx); err != nil {
		t.Fatal(err)
	}
	if f.calls != 2 {
		t.Fatalf("expected re-resolve after expiry, got %d lookups", f.calls)
	}
}

func TestOrderedTargets_SRVNoUsableTargets(t *testing.T) {
	f := &fakeSRVResolver{recs: []*net.SRV{{Target: ".", Port: 0}}}
	c := &client{
		backend:  config.LDAPBackend{Name: "corp", SRV: &config.LDAPSRV{Domain: "x", Service: "ldap", Proto: "tcp", CacheTTL: time.Minute}, TLSMode: config.LDAPTLSModeNone},
		resolver: f,
	}
	if _, err := c.orderedTargets(context.Background()); err == nil {
		t.Fatal("expected error for single-dot (no usable targets)")
	}
}

func TestHostUnderDomain(t *testing.T) {
	tests := []struct {
		host, domain string
		want         bool
	}{
		{"corp.example.com", "corp.example.com", true},
		{"dc1.corp.example.com", "corp.example.com", true},
		{"a.b.corp.example.com", "corp.example.com", true},
		{"DC1.Corp.Example.COM", "corp.example.com", true},
		{"dc1.corp.example.com", "CORP.example.com", true},
		{"dc1.corp.example.com.", "corp.example.com", true},
		{"dc1.corp.example.com", "corp.example.com.", true},
		// Same suffix, no dot boundary.
		{"evilcorp.example.com", "corp.example.com", false},
		{"xcorp.example.com", "corp.example.com", false},
		// Parent of the domain, unrelated host, bare label.
		{"example.com", "corp.example.com", false},
		{"dc1.attacker.test", "corp.example.com", false},
		{"dc1", "corp.example.com", false},
		// Domain as a prefix or label inside the host, not a suffix.
		{"corp.example.com.attacker.test", "corp.example.com", false},
		// Malformed hosts never match.
		{"", "corp.example.com", false},
		{".corp.example.com", "corp.example.com", false},
		{"dc1..corp.example.com", "corp.example.com", false},
		{"dc1.corp.example.com..", "corp.example.com", false},
		{"dc1.corp.example.com", "", false},
	}
	for _, tt := range tests {
		if got := hostUnderDomain(tt.host, tt.domain); got != tt.want {
			t.Errorf("hostUnderDomain(%q, %q) = %v, want %v", tt.host, tt.domain, got, tt.want)
		}
	}
}

func srvClientForTest(f *fakeSRVResolver, srv config.LDAPSRV) *client {
	srv.Service, srv.Proto, srv.CacheTTL = "ldap", "tcp", time.Minute
	return &client{
		backend:  config.LDAPBackend{Name: "corp", SRV: &srv, TLSMode: config.LDAPTLSModeLDAPS},
		resolver: f,
	}
}

// captureWarnings routes slog to a buffer for the duration of the test. Tests
// using it must not run in parallel: slog.SetDefault is process-global.
func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestOrderedTargets_SRVRejectsTargetsOutsideDomain(t *testing.T) {
	logs := captureWarnings(t)
	f := &fakeSRVResolver{recs: []*net.SRV{
		{Target: "dc1.attacker.test.", Port: 636, Priority: 0},
		{Target: "evilcorp.example.com.", Port: 636, Priority: 1},
		{Target: "DC2.Corp.Example.Com.", Port: 636, Priority: 2},
		{Target: "corp.example.com.", Port: 636, Priority: 3},
	}}
	c := srvClientForTest(f, config.LDAPSRV{Domain: "corp.example.com"})

	got, err := c.orderedTargets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []target{{"DC2.Corp.Example.Com", 636}, {"corp.example.com", 636}}
	if !slices.Equal(got, want) {
		t.Fatalf("targets = %+v, want %+v", got, want)
	}
	out := logs.String()
	for _, frag := range []string{"ldap.srv.target_rejected", "dc1.attacker.test", "evilcorp.example.com", "corp.example.com"} {
		if !strings.Contains(out, frag) {
			t.Errorf("warn log missing %q:\n%s", frag, out)
		}
	}
	if strings.Contains(out, "DC2.Corp.Example.Com") {
		t.Errorf("accepted target was logged as rejected:\n%s", out)
	}
}

func TestOrderedTargets_SRVAllTargetsRejectedFailsClosed(t *testing.T) {
	f := &fakeSRVResolver{recs: []*net.SRV{
		{Target: "dc1.attacker.test.", Port: 636},
		{Target: "evilcorp.example.com.", Port: 636},
	}}
	c := srvClientForTest(f, config.LDAPSRV{Domain: "corp.example.com"})
	_, err := c.orderedTargets(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no usable targets") {
		t.Fatalf("want a no-usable-targets error, got %v", err)
	}
}

func TestOrderedTargets_SRVAllowedTargetDomains(t *testing.T) {
	f := &fakeSRVResolver{recs: []*net.SRV{
		{Target: "dc1.dirs.example.net.", Port: 636, Priority: 0},
		{Target: "dc1.corp.example.com.", Port: 636, Priority: 1},
		{Target: "dc1.other.example.org.", Port: 636, Priority: 2},
	}}
	c := srvClientForTest(f, config.LDAPSRV{
		Domain:               "corp.example.com",
		AllowedTargetDomains: []string{"dirs.example.net", "Backup.Example.NET."},
	})
	got, err := c.orderedTargets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// allowed_target_domains replaces srv.domain: the configured domain itself
	// is no longer implicitly trusted once the list is set.
	want := []target{{"dc1.dirs.example.net", 636}}
	if !slices.Equal(got, want) {
		t.Fatalf("targets = %+v, want %+v", got, want)
	}
}

func TestOrderedTargets_SRVRejectedAnswerIsCachedAndStillFailsClosed(t *testing.T) {
	f := &fakeSRVResolver{recs: []*net.SRV{{Target: "dc1.attacker.test.", Port: 636}}}
	c := srvClientForTest(f, config.LDAPSRV{Domain: "corp.example.com"})
	for range 2 {
		if _, err := c.orderedTargets(context.Background()); err == nil {
			t.Fatal("expected an error for a fully rejected answer")
		}
	}
}

func TestNewClient_RejectsUnknownURLScheme(t *testing.T) {
	for _, u := range []string{"http://x:80", "ldapi://x", "x:389"} {
		_, err := NewClient(config.LDAPBackend{
			Name: "corp", URL: u, Bind: config.LDAPBind{Method: config.LDAPBindAnonymous},
		}, "", nil)
		if err == nil || !strings.Contains(err.Error(), "scheme") {
			t.Errorf("NewClient(%q): want a scheme error, got %v", u, err)
		}
	}
}
