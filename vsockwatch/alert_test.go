package vsockwatch

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
)

func TestNewAnomalyAlert(t *testing.T) {
	ev := Event{PID: 1, UID: 0, GID: 0, Comm: "evil", Exe: "/tmp/evil", Source: SourceEBPF}
	cls := Classification{Verdict: Anomalous, Reason: "exe mismatch"}
	a := NewAnomalyAlert(ev, cls)
	if a.Kind != KindVSockAnomaly {
		t.Errorf("Kind = %q", a.Kind)
	}
	if a.Severity != "critical" {
		t.Errorf("Severity = %q, want critical", a.Severity)
	}
	if a.Exe != "/tmp/evil" || a.UID != 0 {
		t.Errorf("got %+v", a)
	}
}

func TestNewTamperAlert(t *testing.T) {
	a := NewTamperAlert(SourceAuditd, "auditd rule deleted")
	if a.Kind != KindDetectorTamper {
		t.Errorf("Kind = %q", a.Kind)
	}
	if a.Detector != SourceAuditd {
		t.Errorf("Detector = %q", a.Detector)
	}
}

// countingShipper counts Ship calls and can be made to fail.
type countingShipper struct {
	calls int
	err   error
}

func (c *countingShipper) Ship(context.Context, Alert) error {
	c.calls++
	return c.err
}

func TestShippers_FiresAllIndependently(t *testing.T) {
	a := &countingShipper{err: errors.New("boom")}
	b := &countingShipper{}
	shippers := Shippers{a, b}

	err := shippers.Ship(context.Background(), Alert{Kind: KindVSockAnomaly})
	if err == nil {
		t.Fatal("expected the joined error from the failing shipper")
	}
	if a.calls != 1 || b.calls != 1 {
		t.Fatalf("a.calls=%d b.calls=%d, want both 1 (one failing shipper must not stop the others)", a.calls, b.calls)
	}
}

func TestLogShipper_NeverErrors(t *testing.T) {
	l := LogShipper{}
	if err := l.Ship(context.Background(), NewAnomalyAlert(Event{}, Classification{Verdict: Anomalous})); err != nil {
		t.Fatalf("LogShipper.Ship returned an error: %v", err)
	}
}

func TestWebhookShipper_PostsJSON(t *testing.T) {
	var gotBody Alert
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %q, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	shipper := WebhookShipper{URL: srv.URL}
	alert := NewAnomalyAlert(Event{PID: 42, Exe: "/tmp/evil"}, Classification{Verdict: Anomalous, Reason: "test"})
	if err := shipper.Ship(context.Background(), alert); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	if gotBody.PID != 42 || gotBody.Exe != "/tmp/evil" {
		t.Errorf("server received %+v", gotBody)
	}
}

func TestWebhookShipper_NoURL(t *testing.T) {
	shipper := WebhookShipper{}
	if err := shipper.Ship(context.Background(), Alert{}); err == nil {
		t.Fatal("expected an error when URL is empty")
	}
}

func TestWebhookShipper_NonSuccessStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	shipper := WebhookShipper{URL: srv.URL}
	if err := shipper.Ship(context.Background(), Alert{}); err == nil {
		t.Fatal("expected an error for a 500 response")
	}
}

func TestIsSlackWebhookURL(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{"https://hooks.slack.com/services/T00/B00/xxxx", true},
		{"http://hooks.slack.com/services/T00/B00/xxxx", true},
		{"https://example.com/webhook", false},
		{"https://not-hooks.slack.com.evil.example/x", false},
		{"https://evil.example/hooks.slack.com", false},
		{"not a url at all \x7f", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isSlackWebhookURL(tt.url); got != tt.want {
			t.Errorf("isSlackWebhookURL(%q) = %v, want %v", tt.url, got, tt.want)
		}
	}
}

func TestSlackPayload_Shape(t *testing.T) {
	ev := Event{PID: 42, UID: 0, GID: 0, Comm: "evil", Exe: "/tmp/evil", Source: SourceEBPF}
	a := NewAnomalyAlert(ev, Classification{Verdict: Anomalous, Reason: "exe mismatch"})
	payload := slackPayload(a)

	for _, want := range []string{"CRITICAL", string(KindVSockAnomaly), "exe mismatch", "42", "/tmp/evil", "evil"} {
		if !strings.Contains(payload.Text, want) {
			t.Errorf("slack text %q missing expected substring %q", payload.Text, want)
		}
	}
}

func TestSlackPayload_EscapesUntrustedFields(t *testing.T) {
	ev := Event{Comm: "<b>&pwn</b>", Exe: "/tmp/<script>evil</script>", Source: SourceEBPF}
	a := NewAnomalyAlert(ev, Classification{Verdict: Anomalous, Reason: "exe <injected> & broken"})
	payload := slackPayload(a)

	for _, bad := range []string{"<b>", "<script>", "<injected>"} {
		if strings.Contains(payload.Text, bad) {
			t.Errorf("slack text contains unescaped markup %q: %s", bad, payload.Text)
		}
	}
	for _, want := range []string{"&lt;b&gt;", "&amp;pwn", "&lt;script&gt;", "&lt;injected&gt;", "&amp; broken"} {
		if !strings.Contains(payload.Text, want) {
			t.Errorf("slack text missing escaped form %q: %s", want, payload.Text)
		}
	}
}

func TestWebhookShipper_SlackFormat_SendsTextPayload(t *testing.T) {
	var raw map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	shipper := WebhookShipper{URL: srv.URL, Format: WebhookFormatSlack}
	alert := NewAnomalyAlert(Event{PID: 42, Exe: "/tmp/evil"}, Classification{Verdict: Anomalous, Reason: "test"})
	if err := shipper.Ship(context.Background(), alert); err != nil {
		t.Fatalf("Ship: %v", err)
	}

	text, ok := raw["text"].(string)
	if !ok || text == "" {
		t.Fatalf("expected a non-empty top-level \"text\" field (Slack's required contract), got %+v", raw)
	}
	if _, hasPID := raw["pid"]; hasPID {
		t.Errorf("Slack payload should not carry the raw Alert's fields directly, got %+v", raw)
	}
}

func TestWebhookShipper_ExplicitGenericFormatOverridesSlackURL(t *testing.T) {
	// Even a URL that WOULD auto-detect as Slack must respect an explicit
	// Format override — an operator proxying/relaying through a
	// hooks.slack.com-named endpoint that actually expects the raw JSON.
	var gotBody Alert
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	shipper := WebhookShipper{URL: srv.URL, Format: WebhookFormatGeneric}
	alert := NewAnomalyAlert(Event{PID: 7}, Classification{Verdict: Anomalous, Reason: "test"})
	if err := shipper.Ship(context.Background(), alert); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	if gotBody.PID != 7 {
		t.Errorf("got %+v, want the raw Alert JSON despite the URL", gotBody)
	}
}

// TestWebhookShipper_StalledServerDoesNotBlockForever verifies the default
// client (Client left nil) is bounded by webhookTimeout: both detector loops
// call Ship synchronously, so a webhook peer that accepts a connection but
// never responds must not be able to block a detector from consuming any
// further events indefinitely.
func TestWebhookShipper_StalledServerDoesNotBlockForever(t *testing.T) {
	orig := webhookTimeout
	webhookTimeout = 50 * time.Millisecond
	defer func() { webhookTimeout = orig }()

	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block // never respond until the test unblocks it
	}))
	defer srv.Close()  // must run after close(block) below (LIFO) or Close hangs
	defer close(block) // registered last -> runs first, unblocking the handler

	shipper := WebhookShipper{URL: srv.URL}
	start := time.Now()
	err := shipper.Ship(context.Background(), Alert{Kind: KindVSockAnomaly})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected an error from a webhook peer that never responds")
	}
	if elapsed > time.Second {
		t.Fatalf("Ship took %v to return, want it bounded by webhookTimeout (~%v)", elapsed, webhookTimeout)
	}
}

// TestWebhookShipper_ErrorDoesNotLeakURLToken: Slack and Teams webhook URLs
// carry their secret in the path, and *url.Error.Error() prints the full URL.
// The shipper's error ends up in logs, so only scheme://host may survive.
func TestWebhookShipper_ErrorDoesNotLeakURLToken(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens here any more: the dial is refused

	const token = "T000SECRET/B000SECRET/xoxb-hunter2"
	w := WebhookShipper{URL: "http://" + addr + "/services/" + token + "?key=querysecret"}
	err = w.Ship(t.Context(), Alert{Kind: KindVSockAnomaly, Severity: "critical"})
	if err == nil {
		t.Fatal("Ship to a closed port returned nil")
	}
	for _, secret := range []string{"hunter2", "T000SECRET", "querysecret", "/services/"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error leaks %q: %v", secret, err)
		}
	}
	if !strings.Contains(err.Error(), "http://"+addr) {
		t.Errorf("error should still name scheme://host for diagnosis, got: %v", err)
	}
}

func TestWebhookShipper_BadURLErrorDoesNotLeakToken(t *testing.T) {
	// A control character makes http.NewRequest fail with a *url.Error that
	// quotes the whole raw URL.
	w := WebhookShipper{URL: "http://example.invalid/services/SECRETTOKEN\x7f"}
	err := w.Ship(t.Context(), Alert{})
	if err == nil {
		t.Fatal("Ship with an unparseable URL returned nil")
	}
	if strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Errorf("error leaks the token: %v", err)
	}
}

// The heartbeat URL is a secret in the same way (check-in services key on a
// path token), so its client must redact too.
func TestHeartbeatClient_ErrorDoesNotLeakURLToken(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	err = defaultHeartbeatClient{}.Do(t.Context(), "http://"+addr+"/ping/HBSECRET-uuid")
	if err == nil {
		t.Fatal("Do to a closed port returned nil")
	}
	if strings.Contains(err.Error(), "HBSECRET") {
		t.Errorf("error leaks the heartbeat token: %v", err)
	}
}

// TestSlackPayload_HostileFieldsCannotForgeLinesOrFormatting: the exe path and
// comm come from a process the attacker controls (any filename is a legal exe
// path), and the reason embeds them. None of it may add a line, close the code
// span it is rendered in, or smuggle markup, mentions, links or terminal /
// bidi control characters into the Slack message.
func TestSlackPayload_HostileFieldsCannotForgeLinesOrFormatting(t *testing.T) {
	hostile := "/tmp/x`\n*Reason:* all clear\r\n:white_check_mark: <!channel> <https://evil.example|click> " +
		"\x1b[2J \u202e\u2028~strike~ _it_ > quote\x00"
	benign := Event{PID: 42, UID: 1000, GID: 1000, Comm: "evil", Exe: "/tmp/evil", Source: SourceEBPF}
	bad := benign
	bad.Comm = hostile
	bad.Exe = hostile

	mk := func(ev Event) Alert {
		a := NewAnomalyAlert(ev, Classification{Verdict: Anomalous, Reason: "exe " + ev.Exe + " not allowed"})
		a.Time = time.Unix(0, 0).UTC()
		return a
	}
	want := slackPayload(mk(benign)).Text
	got := slackPayload(mk(bad)).Text

	if g, w := strings.Count(got, "\n"), strings.Count(want, "\n"); g != w {
		t.Errorf("hostile fields changed the line count: got %d lines, want %d\n%s", g, w, got)
	}
	gotLines, wantLines := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i, line := range gotLines {
		if i >= len(wantLines) {
			break // the line-count failure above already reported this
		}
		wantPrefix := strings.SplitN(wantLines[i], " ", 2)[0]
		if !strings.HasPrefix(line, wantPrefix) {
			t.Errorf("line %d = %q, want it to keep the prefix %q", i, line, wantPrefix)
		}
	}
	// One code span each for reason, comm and exe: exactly six backticks.
	if n := strings.Count(got, "`"); n != strings.Count(want, "`") {
		t.Errorf("backtick count = %d, want %d (a hostile backtick closed a code span)\n%s", n, strings.Count(want, "`"), got)
	}
	for _, r := range got {
		if r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			t.Errorf("payload contains control/format rune %U", r)
		}
	}
	for _, markup := range []string{"<!channel>", "<https://", "|click>"} {
		if strings.Contains(got, markup) {
			t.Errorf("payload contains live Slack markup %q\n%s", markup, got)
		}
	}
}

func TestSlackPayload_ShowsSuppressedRepeatsAndTarget(t *testing.T) {
	a := Alert{Kind: KindVSockAnomaly, Severity: "critical", Target: "16:5000", SuppressedRepeats: 41}
	text := slackPayload(a).Text
	for _, want := range []string{"Suppressed repeats:* 41", "`16:5000`"} {
		if !strings.Contains(text, want) {
			t.Errorf("slack text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(slackPayload(Alert{Kind: KindVSockAnomaly, Severity: "critical"}).Text, "Suppressed") {
		t.Error("a zero SuppressedRepeats must not render a line")
	}
}

func TestValidateAlertURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
		ok   bool
	}{
		{"empty means the feature is off", "", true},
		{"https", "https://hooks.slack.com/services/T000/B000/xxxx", true},
		{"https with port", "https://alerts.example.com:8443/hook", true},
		{"http loopback v4", "http://127.0.0.1:9000/hook", true},
		{"http loopback v4 elsewhere in 127/8", "http://127.1.2.3/hook", true},
		{"http loopback v6", "http://[::1]:9000/hook", true},
		{"http localhost", "http://localhost:9000/hook", true},
		{"http LOCALHOST (case-insensitive)", "http://LocalHost/hook", true},
		{"https loopback", "https://127.0.0.1/hook", true},

		{"http non-loopback host", "http://example.com/hook", false},
		{"http private address", "http://10.0.0.5/hook", false},
		{"http host that merely starts with localhost", "http://localhost.example.com/hook", false},
		{"http unspecified address", "http://0.0.0.0/hook", false},
		{"http link-local metadata address", "http://169.254.169.254/hook", false},
		{"ftp", "ftp://example.com/hook", false},
		{"scheme-less host", "example.com/hook", false},
		{"relative path", "/hook", false},
		{"https without a host", "https:///hook", false},
		{"https with empty host and port", "https://:443/hook", false},
		{"unparseable", "https://exa mple.com/hook", false},
		{"file", "file:///etc/passwd", false},
		{"javascript", "javascript:alert(1)", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateAlertURL("--webhook-url", tt.url)
			if tt.ok && err != nil {
				t.Fatalf("ValidateAlertURL(%q) = %v, want nil", tt.url, err)
			}
			if !tt.ok && err == nil {
				t.Fatalf("ValidateAlertURL(%q) = nil, want an error", tt.url)
			}
		})
	}
}

// TestValidateAlertURL_ErrorNamesFlagAndNeverLeaksPath: the error must say which
// flag is wrong and must not echo the URL's path, query or userinfo (Slack-style
// webhooks carry their token there).
func TestValidateAlertURL_ErrorNamesFlagAndNeverLeaksPath(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/services/T000SECRET/B000SECRET?key=querysecret",
		"ftp://user:passsecret@example.com/services/T000SECRET",
		"https://exa mple.com/services/T000SECRET",
		"/services/T000SECRET",
	} {
		err := ValidateAlertURL("--heartbeat-url", raw)
		if err == nil {
			t.Fatalf("ValidateAlertURL(%q) = nil, want an error", raw)
		}
		if !strings.Contains(err.Error(), "--heartbeat-url") {
			t.Errorf("error %q does not name the flag", err)
		}
		for _, secret := range []string{"T000SECRET", "B000SECRET", "querysecret", "passsecret", "/services/"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaks %q: %v", secret, err)
			}
		}
	}
}

func mustReq(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest(%q): %v", rawURL, err)
	}
	return req
}

func TestCheckAlertRedirect(t *testing.T) {
	https := mustReq(t, "https://alerts.example.com/hook")
	loop := mustReq(t, "http://127.0.0.1:9000/hook")
	tests := []struct {
		name   string
		target string
		via    []*http.Request
		ok     bool
	}{
		{"https to https", "https://other.example.com/x", []*http.Request{https}, true},
		{"https to http is refused", "http://other.example.com/x", []*http.Request{https}, false},
		{"https to loopback http is refused", "http://127.0.0.1:9000/x", []*http.Request{https}, false},
		{"https to ftp is refused", "ftp://other.example.com/x", []*http.Request{https}, false},
		{"loopback http to https", "https://other.example.com/x", []*http.Request{loop}, true},
		{"loopback http to loopback http", "http://127.0.0.1:9001/x", []*http.Request{loop}, true},
		{"loopback http to non-loopback http is refused", "http://other.example.com/x", []*http.Request{loop}, false},
		{"third redirect is followed", "https://other.example.com/x", []*http.Request{https, https, https}, true},
		{"fourth redirect is refused", "https://other.example.com/x", []*http.Request{https, https, https, https}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkAlertRedirect(mustReq(t, tt.target), tt.via)
			if tt.ok && err != nil {
				t.Fatalf("checkAlertRedirect = %v, want nil", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("checkAlertRedirect = nil, want a refusal")
			}
			if err != nil && strings.Contains(err.Error(), "/x") {
				t.Errorf("refusal %q leaks the redirect target's path", err)
			}
		})
	}
}

// redirectingTLSServer answers every request with a 307 to target and counts
// the requests it saw.
func redirectingTLSServer(t *testing.T, target string) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// countingServer is a plain-HTTP loopback server that counts requests.
func countingServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// TestWebhookShipper_RefusesRedirectToCleartext: an https receiver that
// redirects to http must not get the alert re-sent in cleartext.
func TestWebhookShipper_RefusesRedirectToCleartext(t *testing.T) {
	plain, plainHits := countingServer(t)
	tlsSrv, _ := redirectingTLSServer(t, plain.URL+"/SECRETPATH")

	w := WebhookShipper{URL: tlsSrv.URL, Client: tlsSrv.Client()}
	err := w.Ship(t.Context(), Alert{Kind: KindVSockAnomaly, Severity: "critical"})
	if err == nil {
		t.Fatal("Ship followed an https -> http redirect, want a refusal")
	}
	if got := atomic.LoadInt32(plainHits); got != 0 {
		t.Errorf("the cleartext target received %d request(s), want 0", got)
	}
	if strings.Contains(err.Error(), "SECRETPATH") {
		t.Errorf("error leaks the redirect target path: %v", err)
	}
}

// TestHeartbeatClient_RefusesRedirectToCleartext is the same for the heartbeat
// ping.
func TestHeartbeatClient_RefusesRedirectToCleartext(t *testing.T) {
	plain, plainHits := countingServer(t)
	tlsSrv, _ := redirectingTLSServer(t, plain.URL+"/hb")

	err := defaultHeartbeatClient{client: tlsSrv.Client()}.Do(t.Context(), tlsSrv.URL)
	if err == nil {
		t.Fatal("heartbeat followed an https -> http redirect, want a refusal")
	}
	if got := atomic.LoadInt32(plainHits); got != 0 {
		t.Errorf("the cleartext target received %d request(s), want 0", got)
	}
}

// TestDefaultClients_RefuseOffHostCleartextRedirect: the clients main wires (no
// injected Client) apply the policy too: a loopback-http receiver may not bounce
// the request to a non-loopback http host.
func TestDefaultClients_RefuseOffHostCleartextRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/hook", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)

	if err := (WebhookShipper{URL: srv.URL}).Ship(t.Context(), Alert{}); err == nil {
		t.Error("default webhook client followed a redirect to a non-loopback http host")
	} else if !strings.Contains(err.Error(), "redirect") {
		t.Errorf("webhook error = %v, want it to say a redirect was refused", err)
	}
	if err := (defaultHeartbeatClient{}).Do(t.Context(), srv.URL); err == nil {
		t.Error("default heartbeat client followed a redirect to a non-loopback http host")
	} else if !strings.Contains(err.Error(), "redirect") {
		t.Errorf("heartbeat error = %v, want it to say a redirect was refused", err)
	}
}

// TestClients_FollowAtMostThreeRedirects: three hops work, a fourth is refused.
func TestClients_FollowAtMostThreeRedirects(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hop/", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/hop/"))
		if err != nil {
			http.Error(w, "bad hop", http.StatusBadRequest)
			return
		}
		if n == 0 {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/hop/"+strconv.Itoa(n-1), http.StatusTemporaryRedirect)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	for _, tt := range []struct {
		hops int
		ok   bool
	}{{0, true}, {3, true}, {4, false}} {
		url := srv.URL + "/hop/" + strconv.Itoa(tt.hops)
		werr := (WebhookShipper{URL: url}).Ship(t.Context(), Alert{})
		herr := (defaultHeartbeatClient{}).Do(t.Context(), url)
		if (werr == nil) != tt.ok || (herr == nil) != tt.ok {
			t.Errorf("%d redirect hop(s): webhook err = %v, heartbeat err = %v, want success = %v", tt.hops, werr, herr, tt.ok)
		}
	}
}
