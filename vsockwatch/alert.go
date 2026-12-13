package vsockwatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Kind distinguishes a vsock-connect anomaly from a "someone is tampering
// with the detector itself" meta-alert (docs/vsock-connect-detection.md
// §4.4). Both are shipped through the same Shipper set at the same
// "critical" severity.
type Kind string

const (
	KindVSockAnomaly   Kind = "vsock_connect_anomaly"
	KindDetectorTamper Kind = "detector_tampering"
	// KindVSockLSMBlock is a would-deny (monitor mode) or actually-denied
	// (enforce mode) event from the preventive LSM gate (§4.6). Deliberately
	// a DISTINCT Kind from KindVSockAnomaly: the LSM gate's cgroup-only
	// in-kernel decision is an architecturally coarser signal than the
	// detective path's full exe/uid/cgroup classification, and conflating
	// them under one Kind would mislead anyone triaging alerts.
	KindVSockLSMBlock Kind = "vsock_lsm_block"
	// KindLSMEnforcementDown fires when the preventive LSM gate was explicitly
	// requested to enforce (--lsm-enforce) but is no longer running — whether
	// it never attached at startup, or stopped later. Distinct from both
	// KindDetectorTamper (an already-running detector being interfered with)
	// and KindVSockLSMBlock (a specific connect event): this alert means "the
	// blocking guarantee the operator explicitly asked for is not currently
	// active," which is a materially different and higher-stakes condition
	// than either — see cmd/cerberus-vsock-watch/main.go's wiring.
	KindLSMEnforcementDown Kind = "lsm_enforcement_down"
	// KindLSMPinRefreshed fires when the LSM gate noticed that its dedicated
	// API slice was removed and recreated (a new cgroup id) and republished the
	// in-kernel pin. Between the recreation and the refresh the gate denied
	// every enclave connect in enforce mode, so this is never silent.
	KindLSMPinRefreshed Kind = "lsm_pin_refreshed"
)

// highPriority reports whether alerts of this kind use AsyncShipper's reserved
// lane: the two kinds that say "the detection or enforcement you rely on is gone
// or interfered with". Producers (every call site in vsockwatch/ and cmd/):
//
//   - KindDetectorTamper, via NewTamperAlert: TamperWatch (auditd rule removed),
//     the ring-buffer drop monitor (vsockwatch/ebpf/drops.go, one alert per poll
//     in which the kernel dropped events), and cmd/cerberus-vsock-watch's
//     detector-stopped and all-detectors-down reports.
//   - KindLSMEnforcementDown, via NewLSMEnforcementDownAlert: main's
//     lsmEnforceFatal, once per process.
//
// Not all of those are rare: the drop monitor's rate follows the connect rate,
// which an unprivileged local process drives, and each alert carries new counts.
// The lane therefore COALESCES (priorityLane): one pending alert per kind,
// detector and reason-with-digits-normalised, latest wins, so a flood occupies
// one slot and cannot crowd out the others. KindVSockLSMBlock is deliberately
// NOT here even when it records an actual denial: it is emitted per denied
// connect, with a different pid each time, so it would be a flood of distinct
// keys.
func (k Kind) highPriority() bool {
	return k == KindDetectorTamper || k == KindLSMEnforcementDown
}

// Alert is the structured payload shipped on every alert-worthy Event or
// detector-tampering condition. Fields are exported so it marshals cleanly
// to JSON, matching Cerberus's LOG_FORMAT=json convention elsewhere in the
// codebase (logging/logging.go).
type Alert struct {
	Time     time.Time `json:"time"`
	Severity string    `json:"severity"`
	Kind     Kind      `json:"kind"`
	Reason   string    `json:"reason"`
	Detector Source    `json:"detector,omitempty"`

	// Event fields, flattened rather than nested, so a log-line grep for
	// e.g. "uid=0" works without a JSON path query. Zero-valued when the
	// alert isn't about a specific Event (e.g. KindDetectorTamper).
	PID      uint32 `json:"pid,omitempty"`
	UID      uint32 `json:"uid,omitempty"`
	GID      uint32 `json:"gid,omitempty"`
	Comm     string `json:"comm,omitempty"`
	Exe      string `json:"exe,omitempty"`
	CgroupID uint64 `json:"cgroup_id,omitempty"`
	// Target is the connect() destination as "cid:port" ("unknown" when the
	// detector could not read the sockaddr). Part of the dedupe identity: the
	// same process connecting somewhere else is a different alert.
	Target string `json:"target,omitempty"`

	// SuppressedRepeats counts identical alerts (same kind, detector, pid, exe
	// and target) that AsyncShipper's dedupe withheld from the webhook since
	// the previous delivery of this alert. The local log is never deduped, so
	// it carries every copy itself. Zero (and omitted) when nothing was
	// suppressed.
	SuppressedRepeats int `json:"suppressed_repeats,omitempty"`

	// LSMMode and LSMDenied are set only on a KindVSockLSMBlock alert:
	// LSMMode is "monitor" or "enforce" (which mode the gate was running in
	// when this event fired), LSMDenied reports whether the connect() was
	// actually denied (always false in monitor mode). omitempty on both
	// means zero shape change to every other alert kind's JSON.
	LSMMode   string `json:"lsm_mode,omitempty"`
	LSMDenied bool   `json:"lsm_denied,omitempty"`
}

// NewAnomalyAlert builds an Alert for an Anomalous or Indeterminate
// classification of ev.
func NewAnomalyAlert(ev Event, cls Classification) Alert {
	return Alert{
		Time:     time.Now(),
		Severity: "critical",
		Kind:     KindVSockAnomaly,
		Reason:   fmt.Sprintf("%s: %s", cls.Verdict, cls.Reason),
		Detector: ev.Source,
		PID:      ev.PID,
		UID:      ev.UID,
		GID:      ev.GID,
		Comm:     ev.Comm,
		Exe:      ev.Exe,
		CgroupID: ev.CgroupID,
		Target:   targetString(ev),
	}
}

// targetString renders ev's destination for Alert.Target.
func targetString(ev Event) string {
	if ev.AddrUnreadable {
		return "unknown"
	}
	return fmt.Sprintf("%d:%d", ev.Addr.CID, ev.Addr.Port)
}

// NewLSMBlockAlert builds an Alert for a cgroup-mismatch event from the
// preventive LSM gate. cls comes from calling Allowlist.Classify(ev) purely
// for alert-message enrichment (a rich Reason using the existing
// Expected/Anomalous/Indeterminate vocabulary) — it is NEVER used for the
// in-kernel allow/deny decision itself, which is cgroup-only (see
// vsockwatch/ebpf/lsm.go and docs/vsock-connect-detection.md §4.6). mode is
// "monitor" or "enforce"; denied reports whether this specific event was
// actually blocked (always false in monitor mode, by construction).
func NewLSMBlockAlert(ev Event, cls Classification, mode string, denied bool) Alert {
	return Alert{
		Time:      time.Now(),
		Severity:  "critical",
		Kind:      KindVSockLSMBlock,
		Reason:    fmt.Sprintf("lsm cgroup mismatch (%s): %s", cls.Verdict, cls.Reason),
		Detector:  ev.Source,
		PID:       ev.PID,
		UID:       ev.UID,
		GID:       ev.GID,
		Comm:      ev.Comm,
		Exe:       ev.Exe,
		CgroupID:  ev.CgroupID,
		Target:    targetString(ev),
		LSMMode:   mode,
		LSMDenied: denied,
	}
}

// NewTamperAlert builds a KindDetectorTamper alert — used when one of the two
// detectors (auditd rule, eBPF watcher) is observed to have stopped or been
// removed. See docs/vsock-connect-detection.md §4.4: this alert exists
// precisely because a genuine root attacker CAN disable either detector, so
// doing so must itself be loud.
func NewTamperAlert(detector Source, reason string) Alert {
	return Alert{
		Time:     time.Now(),
		Severity: "critical",
		Kind:     KindDetectorTamper,
		Reason:   reason,
		Detector: detector,
	}
}

// NewLSMEnforcementDownAlert builds a KindLSMEnforcementDown alert — used
// when --lsm-enforce was explicitly requested but the LSM gate is not
// currently running (see cmd/cerberus-vsock-watch/main.go). reason should
// explain why (e.g. the underlying LSMGuard.Run error).
func NewLSMEnforcementDownAlert(reason string) Alert {
	return Alert{
		Time:     time.Now(),
		Severity: "critical",
		Kind:     KindLSMEnforcementDown,
		Reason:   reason,
	}
}

// NewLSMPinRefreshedAlert builds a KindLSMPinRefreshed alert: the API slice's
// cgroup id changed from oldID to newID and the gate's pin was republished.
// Warning, not critical: it is an operator-visible state change (the slice was
// recreated), not by itself evidence of an intruder.
func NewLSMPinRefreshedAlert(oldID, newID uint64) Alert {
	return Alert{
		Time:     time.Now(),
		Severity: "warning",
		Kind:     KindLSMPinRefreshed,
		Reason: fmt.Sprintf("the LSM gate's API slice was recreated: cgroup id %d -> %d; pin republished "+
			"(enclave connects from the API were denied in enforce mode until now)", oldID, newID),
		CgroupID: newID,
	}
}

// maxAlertRedirects bounds how many redirects the webhook and heartbeat clients
// follow (net/http's default is 10).
const maxAlertRedirects = 3

// ValidateAlertURL checks a webhook or heartbeat URL: it must be absolute and
// https; http is accepted only when the host is "localhost" or a loopback IP
// literal (127.0.0.0/8, ::1), where nothing crosses a network. name is the flag
// it came from and is the only operator text echoed back: the URL itself can
// carry a token in its path, so an error never contains more than the scheme
// and host. The empty string is valid (the feature is off).
func ValidateAlertURL(name, raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		// The *url.Error text quotes the whole URL: say nothing of it.
		return fmt.Errorf("vsockwatch: %s is not a valid URL", name)
	}
	host := u.Hostname()
	if u.Scheme == "" || host == "" {
		return fmt.Errorf("vsockwatch: %s must be an absolute https URL (got scheme %q, host %q)", name, u.Scheme, host)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(host) {
			return nil
		}
	}
	return fmt.Errorf("vsockwatch: %s must be an https URL; http is accepted only for localhost or a loopback IP address "+
		"(got scheme %q, host %q)", name, u.Scheme, host)
}

// isLoopbackHost reports whether host (a URL Hostname: no port, no brackets) is
// "localhost" or a loopback IP literal.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// isLoopbackHTTP reports whether u is an http URL to a loopback host.
func isLoopbackHTTP(u *url.URL) bool {
	return u.Scheme == "http" && isLoopbackHost(u.Hostname())
}

// checkAlertRedirect is the CheckRedirect policy of the webhook and heartbeat
// clients: follow at most maxAlertRedirects redirects, and only to https. The
// one exception keeps a loopback-http receiver (a local relay) working: a
// request that started as loopback http may be redirected to another loopback
// http URL. Anything else, in particular a downgrade from https, is refused so
// the alert (or the ping) cannot be re-sent in cleartext. The error names the
// target's scheme and host only; its path can be a token.
func checkAlertRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxAlertRedirects {
		return fmt.Errorf("vsockwatch: stopped after %d redirects", maxAlertRedirects)
	}
	if req.URL.Scheme == "https" {
		return nil
	}
	if len(via) > 0 && isLoopbackHTTP(via[0].URL) && isLoopbackHTTP(req.URL) {
		return nil
	}
	return fmt.Errorf("vsockwatch: refusing redirect to %s://%s: only https redirects are followed",
		req.URL.Scheme, req.URL.Host)
}

// withAlertRedirectPolicy returns c with checkAlertRedirect installed, unless c
// already has its own CheckRedirect. A nil c yields a fresh client. c itself is
// never modified.
func withAlertRedirectPolicy(c *http.Client) *http.Client {
	if c == nil {
		return &http.Client{CheckRedirect: checkAlertRedirect}
	}
	if c.CheckRedirect != nil {
		return c
	}
	clone := *c
	clone.CheckRedirect = checkAlertRedirect
	return &clone
}

// Shipper delivers an Alert somewhere. Multiple Shippers are combined via
// Shippers so that no single delivery channel is a single point of failure —
// see docs/vsock-connect-detection.md §4.2 ("send-alert-first, log-second").
type Shipper interface {
	Ship(ctx context.Context, a Alert) error
}

// Shippers fires every configured Shipper for each Alert, independently: one
// failing does not stop the others from being attempted, and all errors are
// joined and returned so the caller can log them, rather than one channel's
// outage silently swallowing an alert on every other channel too.
type Shippers []Shipper

func (s Shippers) Ship(ctx context.Context, a Alert) error {
	var errs []error
	for _, shipper := range s {
		if err := shipper.Ship(ctx, a); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// LogShipper writes the Alert as a structured slog record. This is the
// lowest-common-denominator channel — always available, but on a fully
// compromised host its destination (local disk, or a forwarder process) can
// itself be tampered with, which is why it should never be the only Shipper
// configured in production (pair with WebhookShipper or equivalent).
type LogShipper struct {
	Logger *slog.Logger
}

func (l LogShipper) Ship(_ context.Context, a Alert) error {
	logger := l.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Error("vsockwatch.alert",
		"kind", a.Kind,
		"severity", a.Severity,
		"reason", a.Reason,
		"detector", a.Detector,
		"pid", a.PID,
		"uid", a.UID,
		"gid", a.GID,
		"comm", a.Comm,
		"exe", a.Exe,
		"cgroup_id", a.CgroupID,
		"lsm_mode", a.LSMMode,
		"lsm_denied", a.LSMDenied,
	)
	return nil
}

// WebhookFormat selects the JSON shape WebhookShipper sends. Slack's
// Incoming Webhooks API (and Slack-compatible receivers, e.g. Mattermost)
// reject the raw Alert JSON — they require a payload with a "text" field —
// so posting an Alert unmodified to a Slack webhook URL fails outright
// (Slack returns a 400 "no_text" body), silently dropping every alert.
type WebhookFormat string

const (
	// WebhookFormatAuto detects the shape from URL: a hooks.slack.com URL
	// gets WebhookFormatSlack, anything else gets WebhookFormatGeneric. The
	// zero value, so existing configuration (URL only, no Format) keeps
	// working exactly as before for non-Slack receivers.
	WebhookFormatAuto WebhookFormat = ""
	// WebhookFormatSlack sends {"text": "..."}, Slack's Incoming Webhook
	// contract. Also selected automatically for hooks.slack.com URLs.
	WebhookFormatSlack WebhookFormat = "slack"
	// WebhookFormatGeneric sends the Alert struct as JSON (PagerDuty/SNS/a
	// custom receiver).
	WebhookFormatGeneric WebhookFormat = "generic"
)

// WebhookShipper POSTs the Alert to URL — intended for an external,
// out-of-band alert channel (Slack, PagerDuty, SNS, a generic webhook) that
// does not sit behind the same local log pipeline a host-resident attacker
// might also control. Per docs/vsock-connect-detection.md §4.2, this is
// fired in parallel with (not instead of) the log channel, and should be
// attempted before local acknowledgment.
type WebhookShipper struct {
	URL    string
	Client *http.Client
	// Format overrides auto-detection — set WebhookFormatSlack for a
	// Slack-compatible receiver whose URL isn't literally hooks.slack.com
	// (e.g. a Mattermost incoming webhook, or an internal relay in front of
	// Slack), or WebhookFormatGeneric to force the raw Alert JSON even
	// against a hooks.slack.com URL. Leave as WebhookFormatAuto (the zero
	// value) for the common case.
	Format WebhookFormat
}

// webhookTimeout bounds the default client's request when Client is nil.
// AsyncShipper (vsockwatch/ship_async.go) delivers alerts on its own
// goroutine, decoupled from the detectors' event-consumption loops, but that
// goroutine still calls Ship synchronously for each queued alert — so a
// webhook peer that accepts a connection but never responds must not be able
// to block delivery of any further queued alerts indefinitely. A var, not a
// const, so tests can shorten it rather than waiting out the default.
var webhookTimeout = 10 * time.Second

func (w WebhookShipper) Ship(ctx context.Context, a Alert) error {
	if w.URL == "" {
		return fmt.Errorf("vsockwatch: WebhookShipper has no URL configured")
	}

	format := w.Format
	if format == WebhookFormatAuto {
		format = WebhookFormatGeneric
		if isSlackWebhookURL(w.URL) {
			format = WebhookFormatSlack
		}
	}

	var payload any = a
	if format == WebhookFormatSlack {
		payload = slackPayload(a)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("vsockwatch: marshal alert: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("vsockwatch: build webhook request: %w", redactURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")

	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: webhookTimeout}
	}
	resp, err := withAlertRedirectPolicy(client).Do(req)
	if err != nil {
		return fmt.Errorf("vsockwatch: webhook delivery failed: %w", redactURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return &webhookStatusError{Code: resp.StatusCode}
	}
	return nil
}

// webhookStatusError is a non-2xx webhook response. It reports itself
// Permanent for a 4xx other than 408 (timeout) and 429 (rate limited): those
// mean the receiver rejected this request (bad or revoked URL, malformed
// payload), which repeating cannot fix. 5xx, 408 and 429 are transient.
type webhookStatusError struct{ Code int }

func (e *webhookStatusError) Error() string {
	return fmt.Sprintf("vsockwatch: webhook returned status %d", e.Code)
}

func (e *webhookStatusError) Permanent() bool {
	return e.Code >= 400 && e.Code < 500 && e.Code != http.StatusRequestTimeout && e.Code != http.StatusTooManyRequests
}

// redactURLError strips the secret-bearing parts of a webhook URL out of err.
// Slack and Teams webhook URLs carry their token in the path, and a *url.Error
// (what http.Client.Do and http.NewRequest return) prints its full URL, path
// and query included -- straight into the logs. Only scheme://host survives,
// which is enough to diagnose a connectivity failure. The wrapped cause is
// kept (a dial or TLS error names a host:port, not the URL path).
func redactURLError(err error) error {
	ue, ok := errors.AsType[*url.Error](err)
	if !ok {
		return err
	}
	return &url.Error{Op: ue.Op, URL: redactedURL(ue.URL), Err: ue.Err}
}

// redactedURL reduces raw to scheme://host, or a fixed placeholder when it
// does not parse into one.
func redactedURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted>"
	}
	return u.Scheme + "://" + u.Host
}

// isSlackWebhookURL reports whether rawURL's host is Slack's Incoming
// Webhook endpoint. An unparseable URL is treated as not-Slack; WebhookShipper
// will still attempt delivery and let the HTTP client surface the real error.
func isSlackWebhookURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return u.Hostname() == "hooks.slack.com"
}

// slackWebhookPayload is Slack's Incoming Webhook message contract: a "text"
// field is required (mrkdwn formatting is on by default for incoming
// webhooks), everything else is optional and not needed here.
type slackWebhookPayload struct {
	Text string `json:"text"`
}

// slackPayload renders a as a Slack mrkdwn message. Fields that can contain
// attacker-influenced content (Reason, Comm, Exe — an Anomalous event's exe
// path or TASK_COMM come directly from the misbehaving process) are escaped
// per Slack's formatting rules before being embedded, so a hostile process
// can't inject Slack markup or break the message structure.
func slackPayload(a Alert) slackWebhookPayload {
	var b strings.Builder
	fmt.Fprintf(&b, ":rotating_light: *%s* — `%s`\n", strings.ToUpper(a.Severity), a.Kind)
	fmt.Fprintf(&b, "*Reason:* `%s`\n", slackEscape(a.Reason))
	if a.Detector != "" {
		fmt.Fprintf(&b, "*Detector:* %s\n", a.Detector)
	}
	if a.PID != 0 || a.UID != 0 || a.GID != 0 {
		fmt.Fprintf(&b, "*PID:* %d  *UID:* %d  *GID:* %d\n", a.PID, a.UID, a.GID)
	}
	if a.Comm != "" {
		fmt.Fprintf(&b, "*Comm:* `%s`\n", slackEscape(a.Comm))
	}
	if a.Exe != "" {
		fmt.Fprintf(&b, "*Exe:* `%s`\n", slackEscape(a.Exe))
	}
	if a.CgroupID != 0 {
		fmt.Fprintf(&b, "*Cgroup ID:* %d\n", a.CgroupID)
	}
	if a.Target != "" {
		fmt.Fprintf(&b, "*Target:* `%s`\n", slackEscape(a.Target))
	}
	if a.SuppressedRepeats > 0 {
		fmt.Fprintf(&b, "*Suppressed repeats:* %d identical alerts withheld since the last one\n", a.SuppressedRepeats)
	}
	if a.LSMMode != "" {
		fmt.Fprintf(&b, "*LSM mode:* %s  *Denied:* %t\n", a.LSMMode, a.LSMDenied)
	}
	fmt.Fprintf(&b, "*Time:* %s", a.Time.Format(time.RFC3339))
	return slackWebhookPayload{Text: b.String()}
}

// slackEscape renders untrusted text (an exe path, TASK_COMM, or a reason that
// embeds them) safe to place inside a Slack code span. Slack's required
// mrkdwn escaping (https://api.slack.com/reference/surfaces/formatting#escaping)
// covers &, < and >, which also defuses <!channel>, <@user> and <url|label>.
// Beyond that, every field here is attacker-chosen -- any byte sequence is a
// legal filename -- so it must also be unable to:
//
//   - end the code span: a backtick is replaced by the visible text \x60
//     (Slack has no escape for a backtick inside a code span);
//   - start a new line or forge a field: newlines and every other control
//     character, plus Unicode line/paragraph separators and format characters
//     (bidi overrides, zero-width), become visible \n, \r, \xNN or \uNNNN
//     escapes, so the text stays inspectable instead of vanishing;
//   - pass invalid UTF-8 through, which clients render unpredictably.
//
// The exact bytes remain in the local log and the generic webhook JSON; this
// is display-only escaping, so it is lossy by design in the Slack text.
func slackEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '`':
			b.WriteString(`\x60`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x80 && unicode.IsControl(r):
			fmt.Fprintf(&b, "\\x%02x", r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029':
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}
