# VSOCK-Connect Detection Design

> **Status:** Implemented (Option C — both detectors), plus an opt-in reactive-kill response (§4.5; default off)
> and an opt-in preventive LSM gate (§4.6; default off). **`--lsm-enforce` works**, gated behind `--lsm-monitor`
> exactly as originally designed (`validateLSMFlags` in `cmd/cerberus-vsock-watch/main.go` refuses `--lsm-enforce`
> without `--lsm-monitor`; monitor-first is a rollout habit, not a workaround for a bug). The gate's cgroup check
> is pinned against a dedicated, stable systemd slice (`cerberus-api.slice` by default, `--api-slice` to
> override) resolved at `cerberus-vsock-watch` startup (and re-resolved only if the slice itself is recreated) — not polled against `ssh-cert-api`'s own leaf
> cgroup, which systemd destroys and recreates on every restart. See §4.6 for why that makes the check
> structurally race-free rather than just a smaller polling window. Companion to `docs/THREAT-MODEL.md`
> (`SIGN-1`).
> **Kind of control:** Primarily detective, plus a narrow, opt-in preventive gate (§4.6) that only blocks by
> cgroup identity. See §7 for why no host-side control can fully prevent `SIGN-1` — the LSM gate narrows the gap,
> it does not close it.
> The opt-in reactive kill in §4.5 is a mitigation response, not prevention either — see that section.
> **Code:** `vsockwatch/` (allowlist, alerting, auditd correlator, tamper watch, heartbeat, reactive-kill blocker)
> and `vsockwatch/ebpf/` (the eBPF loader/probe, the LSM gate loader, and `cgroup_slice.go`'s slice-cgroup-path
> computation), wired together in `cmd/cerberus-vsock-watch/main.go`. Packaged as `cerberus-vsock-watch`
> (RPM/deb/Arch — see `packaging/`); the packaged `cerberus-api.service` now declares a dedicated
> `Slice=cerberus-api.slice` that the LSM gate's ancestry check pins against (see that unit's `Slice=` comment).
>
> **Read before deploying:** the eBPF probe (`vsockwatch/ebpf/src/vsock_connect.c`) was written, compiled, and
> ELF-validated (`go test ./vsockwatch/ebpf/...`) in a development sandbox with no kernel BTF, no debugfs tracing
> tree, and no privilege to load BPF programs. It has genuinely never been load-tested against a live kernel or
> exercised against a real `connect(2)` syscall as part of this change — only its ELF structure (program/map/BTF
> sections, ring buffer event decoding) has been verified. The auditd path, by contrast, HAS been exercised
> end-to-end with the real compiled `cerberus-vsock-watch` binary against a synthetic audit log (§6) and is
> covered by an in-process integration test. Before relying on the eBPF detector in production, a maintainer
> must complete the real-hardware items in §6 — automated by `verify-vsock-watch-hardware.sh` (repo root) and
> walked through in `docs/vsock-connect-verification-runbook.md`. The LSM gate (`vsockwatch/ebpf/src/vsock_lsm.c`,
> §4.6) carries the SAME caveat, plus a longer history of real-hardware-only bugs, each found because a real load
> or restart attempt caught something no amount of local review did: (1) the wrong attach-point name,
> `security_socket_connect` instead of the bare hook `socket_connect`; (2) the wrong LSM calling convention (a
> plausible-but-wrong BTF pointer-type fix attempt first, then the actual fix — LSM programs take a single `ctx`
> argument array, not native per-argument parameters); (3) a cache-staleness bug, where the poll loop read
> straight through `Allowlist`'s 5s-TTL cached cgroup resolution instead of a fresh one; and (4) — found only
> after (3) was fixed — a deeper, architectural problem: `ssh-cert-api`'s enclave dial happens roughly 1ms after
> a `cerberus-api.service` restart, too fast for ANY fixed-interval poll of the service's own leaf cgroup (which
> systemd destroys and recreates on every restart) to reliably win that race. `--lsm-enforce` was disabled at the
> code level while (4) was unresolved (see git history around commit `d64457e`). It is fixed now, structurally
> rather than by tuning the poll interval: the gate checks the connecting process's cgroup ANCESTRY against a
> dedicated, stable systemd slice instead of the leaf cgroup, resolved at startup rather than raced against each
> restart — the slice's cgroup never changes across a service restart (it is re-resolved only if the slice itself
> is removed and recreated, §4.6). See §4.6 for
> the full mechanism, the `--api-slice` flag, and the restored monitor-first gating. `--lsm-monitor` alone was
> never affected by any of this and remains fully supported.

## 1. Problem statement

`SIGN-1` in the threat model (`docs/THREAT-MODEL.md`) documents the accepted residual: VSOCK between the EC2
host and the enclave has no transport-layer authentication (`docs/THREAT-MODEL.md:53`), and the enclave only
validates the *structure* of an `EnclaveSigningRequest` (`ssh-cert-signer/internal/handlers/sign-public-key.go:177-198`),
never the *policy* — that happens entirely on the host, inside `ssh-cert-api`. Any process with root on the host
can therefore dial the enclave directly —

```go
vsock.Dial(16 /* enclave CID */, 5000 /* constants.EnclaveListeningPort */, nil)
```

— construct an `EnclaveSigningRequest` with arbitrary `ValidPrincipals`, and mint a certificate the Casbin
authorizer would never have granted. This is architectural: the CID identifies a *VM*, not a *process*, so the
enclave has no way to distinguish `ssh-cert-api` from any other root-owned process on the same host.

This design adds a **detective** control: alert, in near-real-time, whenever a process other than the known-good
`ssh-cert-api` opens a VSOCK connection to the enclave. It does not attempt to block the connection (see §7).

## 2. Goals / non-goals

**Goals**
- Detect any `AF_VSOCK` `connect()` to `(CID=16, port=5000)` from a process other than the legitimate
  `ssh-cert-api`, within seconds.
- Zero false positives against the known-legitimate call sites (see §5).
- Ship the alert off-host before a host-resident attacker could plausibly suppress it.
- Two independent detection paths, so disabling one doesn't blind the system silently.

**Non-goals**
- Not a prevention barrier. A sufficiently patient root attacker can eventually disable any host-side agent —
  see §7 for the honest accounting of that limit, in the same spirit as the existing `KMS-1` writeup. (An opt-in
  reactive-kill response exists — §4.5 — but it is a mitigation, not prevention: see that section for why.)
- Does not replace or interact with Casbin/rate-limiting (different layer).
- Does not decode the *contents* of a rogue request (i.e., which principals it asked for). That would require
  either enclave-side logging changes or a payload-capture layer — out of scope here, noted in §8.

## 3. Detection mechanisms considered

### Option A — `auditd` syscall rule
```
auditctl -a always,exit -F arch=b64 -S connect -k cerberus_vsock_watch
```
`auditd` can't filter on socket address family in the rule itself, so a consumer must post-process the audit log:
parse the `SOCKADDR` record's `saddr=` hex field, decode `sa_family` (bytes 0-1, little-endian; `AF_VSOCK` = 40)
and, for a `sockaddr_vm`, the CID and port fields, and keep only `cid=16, port=5000`. The rule does **not**
exclude the packaged `ssh-cert-api` binary's own `connect()`s (an earlier draft added `-F exe!=/usr/bin/ssh-cert-api`
to cut log volume) — doing so would discard exactly the case where an attacker runs or bind-mounts that same
binary path under the wrong uid or outside its cgroup: `Allowlist.Classify` would call that `Anomalous`, but
`AuditWatcher` would never see the `connect()` to classify if the rule filtered it out first. See §4.1/§4.2 for
where the real exe+uid+cgroup decision is made, on every observed `connect()`, not just other processes'.

- **Pros:** ubiquitous (Amazon Linux ships `auditd`), integrates with whatever SIEM already ingests audit logs,
  no kernel module or BTF dependency.
- **Cons:** noisy at the raw-rule level (needs a real post-filter); `auditd` is a userspace daemon a root
  attacker can stop.

### Option B — eBPF, attached to `syscalls:sys_enter_connect`
Decode `struct sockaddr_vm` **in-kernel**, filtering `svm_family == 40 && svm_cid == 16 && svm_port == 5000`
before an event is even emitted — so only genuine vsock-to-enclave connects generate output, no post-filtering
needed. Capture `{pid, tgid, uid, gid, comm, cgroup_id}` at the hook; resolve `/proc/<pid>/exe` in userspace at
consume time.

- **Pros:** precise signal, low overhead, single-purpose.
- **Cons:** needs `CAP_BPF`/`CAP_PERFMON` (or `CAP_SYS_ADMIN` on older kernels) for the loader — itself a
  capability to scope tightly (§4.3).

**Implementation deviates from a CO-RE design on purpose.** The original draft of this section assumed CO-RE
(`vmlinux.h` generated from the target kernel's BTF). The actual program
(`vsockwatch/ebpf/src/vsock_connect.c`) reads no kernel-internal structure at all — only `struct sockaddr_vm`
(a stable UAPI type, and it's the *caller's own userspace argument* to `connect()`, not kernel state) and the
tracepoint's `trace_event_raw_sys_enter` argument struct, whose `{common_type, common_flags,
common_preempt_count, common_pid, id, args[6]}` layout has been part of ftrace's stable ABI for well over a
decade. That means the compiled object needs no kernel BTF/`vmlinux.h` to build or load, and — because eBPF
bytecode is a fixed virtual ISA — the same compiled object is portable across both `x86_64` and `aarch64` without
a separate per-arch build. The tradeoff: the object embedded via `go:embed` in the Go binary is a **checked-in,
prebuilt artifact** (`vsockwatch/ebpf/src/vsock_connect.bpf.o`), not rebuilt from source at package-build time —
see `make vsock-watch-bpf` (root `Makefile`) to regenerate it, and §6 for what must be re-verified after doing so.
`make vsock-watch-bpf-check`, run in CI by the `bpf-objects` job, rebuilds both objects with the pinned clang
(`BPF_CLANG_VERSION`) and fails unless each is byte-identical to the committed one, so a stale or substituted object
cannot ship unnoticed. The enclave CID and port are not compiled in: the loader writes them into each object's
`.rodata` from the `constants` package before load, so changing those constants needs no rebuild.

### Option C — both (recommended)
Run `auditd` (cheap, ubiquitous, independent code path) **and** the eBPF watcher (precise signal) side by side.
An attacker who wants to fully blind the system now has to find and disable two unrelated mechanisms, and
disabling either one is itself an event worth alerting on (§4.4).

## 4. Chosen design

### 4.1 Allowlist: what "expected" means

A `connect()` to `(CID=16, port=5000)` is **expected** iff all of:

- `exe` resolves to the packaged binary path (`/usr/bin/ssh-cert-api`; configurable per §4.3)
- `uid` matches the `cerberus` service account's uid, resolved dynamically at the watcher's startup (not
  hardcoded — differs per install)
- the process's cgroup matches `<Allowlist.Slice>/cerberus-api.service` — catches an attacker who copies the
  binary to the same path outside systemd, or spoofs `argv[0]`. The eBPF path carries the connecting task's
  cgroup id; the auditd path has none, so the watcher best-effort reads `/proc/<pid>/cgroup` for the audited pid
  and compares the same way. This check does not fail open: if the **expected** cgroup cannot be resolved (wrong
  `--api-slice`/`--unit`, cgroup v1, unit not running), or the audited process already exited so its cgroup cannot
  be read, the event is `Indeterminate` (alert, never `--block`). A lookup failure is logged at Warn
  (`vsockwatch.allowlist.cgroup_lookup_failed`) once per state change, with an Info on recovery. Consequence on
  a host where the cgroup check can never resolve (cgroup v1, or a unit without the packaged `Slice=`), every
  enclave connect — including the legitimate one — alerts, which is the intent: a misconfiguration must not
  silently remove the strongest identity signal.

**A package upgrade replaces the binary under a running API.** The kernel then reports the process's exe as
`/usr/bin/ssh-cert-api (deleted)` (`/proc/<pid>/exe`, and auditd's `exe=` field). `Classify` accepts exactly that
string — the configured path plus ` (deleted)` — as "expected path, file replaced on disk": the uid and cgroup
checks still run unchanged (a wrong uid is still `Anomalous`), and where the event would otherwise be `Expected` it
is `Indeterminate` with a reason saying the binary was replaced and the service should be restarted. The
legitimate API therefore alerts once per connect until it is restarted onto the new binary, but is never
`Blockworthy`, so `--block` cannot `SIGKILL` the signing API during an upgrade. No other path ending in
` (deleted)` matches, and no prefix or suffix matching is added.

Anything else connecting to `CID 16, port 5000` is an **anomaly** → alert at `critical` severity immediately.

`Allowlist.Slice` defaults to `system.slice` (pre-dating the dedicated-slice packaging change below), but
`cmd/cerberus-vsock-watch/main.go` overrides it to the same derived slice (`cerberus-api.slice` by default, via
`deriveAPISlice`) that §4.6's LSM gate pins its ancestor-cgroup check against — so the detective and preventive
paths always agree on where `ssh-cert-api` actually lives, and both track `--api-slice` if it's overridden. A
caller that leaves `Slice` at its zero value gets the pre-existing `system.slice` behavior unchanged. The
expected uid (`os/user.Lookup`) and cgroup inode (`os.Stat` on `SliceCgroupPath(Slice)/<Unit>`) are each resolved
dynamically and cached for `DefaultCacheTTL` (5s) rather than fixed at watcher startup, so a service-account
change or unit reinstall is picked up without restarting the watcher.

**Revalidation on a cache-derived uid mismatch**: the cached expected uid can simply be a few seconds stale.
`Classify` does one uncached re-check (`refreshUID`) before declaring a uid mismatch — a single extra lookup,
only on the mismatch path, never on every event — which resolves the common case back to `Expected`. A uid
mismatch that survives that recheck is `Anomalous`: uid is a static `/etc/passwd` entry, not a per-restart kernel
object, so a real mismatch there isn't a timing artifact.

**Bounded retry on a cache-derived cgroup mismatch**: a `cerberus-api.service` restart can change its cgroup —
systemd may `rmdir`+recreate a unit's cgroup once it briefly becomes empty between stop and start — and, unlike
uid, this can still be *in progress* by the time an event is classified: the kernel can assign the newly-started
process to its new cgroup before the configured slice's well-known `<Slice>/<unit>` path `stat()`s to that same
inode. A single immediate recheck (tried first, in an earlier version of this fix) isn't reliably enough to win
that race — real hardware testing (`verify-vsock-watch-hardware.sh`'s `api-restart` chaos test, §6) showed it
still produced an occasional false `Anomalous`. `Classify` now retries `refreshCgroupID` up to
`cgroupRevalidateAttempts` times (default 10, `cgroupRevalidateInterval` apart, default 50ms — vars, not consts,
so tests can shrink them), giving systemd's settling a bounded window to finish before giving up. This only
runs on the mismatch path — in practice, only right around a restart — so a few hundred milliseconds of retry
here is a materially different cost than blocking the hot path on every event the way an unconditional retry
would (the same problem `AsyncShipper`, §4.2, exists to avoid on the delivery side).

**Why a cgroup mismatch that survives the full retry budget downgrades to `Indeterminate`, not `Anomalous`**: the
retry budget is generous but can't be unbounded, and can't guarantee it always wins the race on every host under
every load condition. `exe` and `uid` already matched by this point, so this isn't "any random process" the way
an exe or uid mismatch is. `Indeterminate` still alerts at the same `critical` severity as `Anomalous` (§4.2), but
is deliberately never `Blockworthy` (`event.go`), so `--block` cannot `SIGKILL` the legitimate, freshly-restarted
`ssh-cert-api` if the retry budget is ever exhausted. A genuine attacker satisfying this narrower bar (same exe,
same uid, wrong cgroup — a copied binary running under the right account but outside `cerberus-api.service`) is
still loudly alerted on every time, just not auto-killed by this signal alone.

This went through three real-hardware rounds via `verify-vsock-watch-hardware.sh`'s `api-restart` chaos test
(§6) before landing here: round 1 found the raw cache-staleness false positive; a single-recheck fix closed most
of it but one restart still produced a false `Anomalous`; downgrading a persisting mismatch to `Indeterminate`
closed that safely, but real testing showed it still alerted (safely, but noisily) on essentially every restart,
which the bounded retry above now resolves in the common case without changing the safety net.

### 4.2 Event pipeline

1. **eBPF collector** (`cerberus-vsock-watch`, a small Go binary + embedded object) attaches to the
   `sys_enter_connect` **tracepoint** (§3B; not the `socket_connect` LSM hook — see §4.5/§7 for why this is
   deliberately a detective, not a preventive, attach point), filters in-kernel, and pushes one ring-buffer event
   per matching connect.
2. **Userspace consumer** (same binary) enriches each event: resolves `/proc/<pid>/exe` (best-effort — a process
   that's already gone by read time is itself suspicious and logged as such), checks against the allowlist
   (§4.1), and classifies expected vs. anomalous.
3. **`auditd` path**, independently: a companion script/`audisp` plugin tails the audit log, decodes `saddr=` on
   `SOCKADDR` records correlated to the matching `connect()` syscall record, filters to
   `family=40, cid=16, port=5000`, and classifies the same way — a second, structurally independent detector.
4. **Alerting:** on an anomalous classification, both detectors (a) write a structured JSON log line
   (matching Cerberus's existing `LOG_FORMAT=json` convention) and (b) forward it synchronously to the external
   log aggregator (already a trusted component per `docs/THREAT-MODEL.md` Appendix A) **before** local
   acknowledgment. In parallel, fire directly to an out-of-band alert channel (`CERBERUS_VSOCK_WATCH_WEBHOOK_URL`
   — Slack, PagerDuty, SNS, or a generic webhook) from the watch daemon itself, independent of the logging
   pipeline — so a host that kills the log forwarder mid-attack still gets one alert out first. Slack's Incoming
   Webhook contract requires a `{"text": ...}` payload rather than arbitrary JSON; a `hooks.slack.com` URL is
   auto-detected and formatted accordingly (`CERBERUS_VSOCK_WATCH_WEBHOOK_FORMAT` overrides the detection for a
   Slack-compatible receiver on a different host, or to force the raw JSON shape). Untrusted fields (the
   anomalous process's `comm`/`exe`, which it fully controls) are Slack-mrkdwn-escaped before being embedded, so
   a hostile process can't inject formatting or break the alert message. Webhook delivery goes through a bounded,
   non-blocking queue (`AsyncShipper`, 256 slots; a full queue drops the webhook copy and reports it, and the
   local log always keeps every alert). A second, reserved queue (64 slots) carries the two kinds that say the
   detection or enforcement itself is gone — `detector_tampering` and `lsm_enforcement_down` — and the delivery
   worker always drains it first, so a flood of ordinary anomaly alerts cannot push those out. The reserved
   queue also coalesces: one pending alert per kind, detector and reason text with digit runs normalised (the
   ring-buffer drop alert's counts change on every poll and a connect flood drives that rate), the latest
   replacing the pending one in place, so a flood occupies one slot and cannot fill it. Per-connect kinds
   (`vsock_connect_anomaly`, `vsock_lsm_block`, even for an actual denial) deliberately stay in the ordinary
   queue: a reserved queue that an attacker can fill by connecting would protect nothing.
   The webhook and heartbeat URLs are validated at startup (`vsockwatch.ValidateAlertURL`): absolute and `https`;
   `http` is accepted only for `localhost` or a loopback IP literal (127.0.0.0/8, `::1`), and anything else is a
   startup error naming the flag (never the URL, whose path can be a token). Both HTTP clients follow at most 3
   redirects and refuse one to a non-`https` URL (a loopback-`http` receiver may only redirect to another
   loopback-`http` URL), so an alert or heartbeat is never re-sent in cleartext.
5. *(Phase 2, not in this design):* snapshot `/proc/<pid>/maps`, open FDs, and cmdline on anomaly detection for
   forensics. Adds complexity and its own risk surface; flagged as a follow-up, not required for v1.

**Audit-path behaviour under load and rotation** (`vsockwatch/audit.go`). Every `connect()` on the host is audited,
so a hostile local process can produce records faster than they are parsed; the watcher is built so that doing so
does not blind it:

- *Bounded correlation.* Only `SYSCALL` and `SOCKADDR` records are paired; other record types (`PROCTITLE`, `EOE`,
  ...) never touch the pending map. Unpaired entries expire after 10 s, in arrival order (amortized O(1) per
  record), and the map is capped at 16384 entries with **oldest-first** eviction, so the newest record, which a
  real connect's adjacent `SYSCALL`/`SOCKADDR` pair needs, is never the one refused. Evictions are logged as
  `vsockwatch.audit.pending_overflow` at most once a minute.
- *Prompt shutdown.* The read loop checks the context at least every 256 lines, so a large backlog cannot delay a
  stop.
- *No skipped rotation.* When `audit.log` is replaced, the watcher first reads whatever auditd appended
  to the file it was tailing between its last read and the rename (the open descriptor still reads that inode),
  then the numbered rotations (`audit.log.<n>`, `.1` newest) written after that file, oldest first, then reopens
  `audit.log` from its start. Which rotations are newer follows from their numbers, not their modification times
  (a clock stepped backwards makes those lie), and all of them are opened before any is read, so a further
  rotation while one is being read cannot swap a listed file for another. Files older than the one it was tailing
  are never re-read (stale alerts, stale kills). If numbered files exist but the file it was tailing is not among
  them, or a listed rotation cannot be opened, records may have been lost (`num_logs` too small, logs removed, or
  rotation faster than the watcher can follow): `vsockwatch.audit.rotation_gap` is logged and one
  `detector_tampering` alert ships. Raise `num_logs` in `auditd.conf` if a flood can outrun rotation on your hosts.
- *`name_format`.* With `name_format = hostname|fqd|numeric|user` in `auditd.conf`, auditd leads every line with
  `node=<name> `; the parser skips exactly one such token before `type=` (a line with `node=` but no `type=` is
  still rejected). *Unreadable log is loud.* The watcher counts consecutive non-blank lines that fail to parse;
  at 50 in a row it logs `vsockwatch.audit.unparseable` (Error, with the first 40 bytes of the first offending
  line, quoted), ships one `detector_tampering` alert and `Healthy()` turns false, so the heartbeat (§4.4) is
  withheld. This is what a log in an unsupported format (or the wrong file) looks like; the first line that
  parses logs `vsockwatch.audit.parse_recovered` and clears it.
- *Event time and lag.* An audit event carries the time auditd stamped on the record (`msg=audit(<sec>.<ms>:...)`),
  not the time it was processed. The watcher tracks how far behind that stamp it is; beyond 30 s it logs
  `vsockwatch.audit.lagging`, ships one `detector_tampering` alert, and `AuditWatcher.Healthy()` turns false, which
  withholds the heartbeat (§4.4) until the watcher has caught up (`vsockwatch.audit.caught_up`). A detector that is
  minutes behind is therefore visible to the external dead-man's switch, and the reactive kill (§4.5) knows how old
  the event is.

### 4.3 Deployment

- New unit, `cerberus-vsock-watch.service`, packaged alongside `cerberus-api`/`cerberus-signer` in the existing
  RPM/deb/arch packaging. Runs as its **own** restricted service account (e.g. `cerberus-audit`), *not* `cerberus`
  — so a compromise of the `cerberus` account alone can't also blind the watcher.
- Only this unit holds `CAP_BPF`/`CAP_PERFMON` (or `CAP_SYS_ADMIN`); `cerberus-api.service` is unaffected and
  keeps its current hardening (`NoNewPrivileges=yes`, `ProtectSystem=strict`, etc. — see
  `packaging/rpm/cerberus-api.service`).
- Ordering: `cerberus-vsock-watch.service` runs `Type=notify` (not `Type=simple`) and sends systemd `READY=1`
  (`cmd/cerberus-vsock-watch/sdnotify.go`) only once at least one enabled detector has completed its own startup
  sequence (the audit log is open, or the eBPF program is attached) — not merely once the process has forked.
  `cerberus-api.service` declares `After=cerberus-vsock-watch.service` **and** `Wants=cerberus-vsock-watch.service`
  (a soft dependency: a host without the vsock-watch package installed at all is unaffected — `Wants=`/`After=` on
  a nonexistent unit is a no-op), so when the watcher IS installed and enabled, `ssh-cert-api` cannot start dialing
  the enclave while the watcher is still *initializing* — closing the boot-time blind window that `Type=simple`
  ordering alone could not (systemd considers a `Type=simple` unit "started" the instant it's forked, regardless
  of what its goroutines have or haven't finished doing yet). This is **not** an airtight guarantee: `After=` only
  delays `cerberus-api`'s start job until the watcher's start job *concludes*, not until it *succeeds* — if the
  watcher fails outright at boot before ever sending `READY=1` (e.g. missing `CAP_DAC_READ_SEARCH`, a bad audit-log
  path, or an unsupported kernel with auditd also broken — the exhausted-detectors case in §4.4), its start job
  concludes (as failed) almost immediately, and `cerberus-api.service` starts right behind it, unblocked,
  reproducing the same gap this ordering exists to close. `Requires=` would close that too, but was deliberately
  not used here: it would turn the vsock-watch package from an optional bolt-on into a hard dependency of
  `cerberus-api`, so a host that hasn't installed or configured it correctly would have `cerberus-api` refuse to
  start at all rather than degrade — a materially worse operational failure mode than the residual gap it would
  close. `Restart=on-failure` on the watcher unit means this gap is also self-limiting in practice (the watcher
  keeps retrying), but the window exists on every restart attempt, not just the very first boot.
  - Readiness policy is deliberately **OR**, not AND, across the two detectors — matching
    `detectorHealth.allDown()`'s existing policy (§4.4) that single-detector operation is an acceptable degraded
    mode, not a fatal one. Waiting for both auditd AND eBPF before signaling ready would mean a host where eBPF
    can never attach (unsupported kernel: missing `BPF_PROG_TYPE_TRACEPOINT`/`BPF_MAP_TYPE_RINGBUF` support, or
    the loader lacks `CAP_BPF`/`CAP_PERFMON`) but `--disable-ebpf` wasn't set would never send `READY=1` at all —
    and with the `Wants=`/`After=` ordering above, that would block `cerberus-api.service` from starting forever,
    a materially worse outcome than today's graceful auditd-only degradation.
- Config: expected exe path + service unit name, overridable like the rest of Cerberus's config surface;
  defaults baked in.

### 4.4 Tampering with the detector itself

Stated plainly, in the same spirit as the existing `KMS-1` writeup: a genuine root attacker **can**
`systemctl stop cerberus-vsock-watch`, `auditctl -D`, or unload the BPF program. This design's value is:

- (a) doing so is itself a loud, independently-shipped event — treat "watcher process exited" / "audit rule
  deleted" as its own `critical` alert, distinct from a vsock anomaly, and
- (b) pair this with an **external dead-man's-switch heartbeat**: the watcher pushes an "I'm alive" ping on a
  fixed interval, and the *external* monitoring system (not the host) alerts on the ping's absence. This is
  strictly more robust than relying on a compromised host to self-report its own death.

The loss of any ONE configured detector is reported on its own: when the auditd or eBPF detector returns or
panics while the process is still meant to be running (including an eBPF program that fails to attach at
startup), a `detector_tampering` alert naming that detector ships immediately, and the heartbeat is withheld
for as long as any configured detector is down (it is a health signal, not a bare liveness ping, so the
external monitor goes red). A detector disabled by configuration (`--disable-ebpf`) is not "configured" and
does not suppress the heartbeat. Only "every detector down" additionally exits the process for the supervisor
to restart. Limit: this keys on the detector goroutine ending. A BPF link detached out from under a still
running process does not by itself end the goroutine, so it is not detected by this mechanism.

**Audit-path tamper signals** (`vsockwatch/tamper.go`, `TamperWatch`). Besides "the rule is no longer listed", the
periodic check also reads `auditctl -s` (`enabled`, `pid`, `lost`, `backlog`, `backlog_limit`), because the rule can
stay listed while audit produces nothing. Each of these ships one `detector_tampering` alert (detector `auditd`) and
re-arms once the condition clears:

- `enabled` goes from 1 or 2 to 0 (`auditctl -e 0`: rules stay loaded, no records are produced);
- `pid` goes from non-zero to 0 (no audit daemon is registered, so nothing is written to `audit.log`);
- `lost` grows (the kernel dropped records because its backlog was full), at most one alert per 5 minutes, naming
  the growth since the previous alert. The first reading is the baseline and a lower reading (a reset, a reboot)
  is a new baseline.

A state never seen healthy is not tampering (audit that was never enabled, no daemon ever registered), and an
`auditctl -s` that fails is "unknown", never an alert, the same rule as for the rule check. `auditctl -s` talks to
the kernel over the same NETLINK_AUDIT socket as `auditctl -l`.

Kernel audit backlog and failure mode are host-wide settings, deliberately not in
`packaging/audit-rules/61-cerberus-vsock.rules`. Because the rule logs every `connect()` on the host, size them for
that load: `-b <n>` is the number of records the kernel buffers before it must drop (raise it well above a
minimal rules file's value on busy hosts; the `backlog` / `backlog_limit` pair in `auditctl -s` shows the
headroom, and `lost` above is what overflow looks like), and `-f` is what the kernel does when it cannot queue a
record: `0` silent, `1` print to the kernel log and carry on, `2` panic. `-f 1` keeps the host up but loses records
(alerted on by `lost`); `-f 2` makes a flood fail closed for the host, which may be worth it on a host whose only job
is signing, and is a deliberate availability trade-off. Put them in a rules file that loads first (for example
`10-base-config.rules`) or in `audit.rules`; the same `-b`/`-f` lines in a file loaded after other rules still apply
but are easy to overlook.

An opportunistic or semi-automated attacker (a compromised dependency, an SSRF-to-RCE chain) is far less likely
to know to disable a bespoke, non-obvious watcher than to just run their exploit — so this meaningfully raises
the bar even though it cannot stop a fully-informed, patient human attacker.

### 4.5 Reactive blocking (opt-in, default off)

`CERBERUS_VSOCK_WATCH_BLOCK=true` (or `--block`) turns on a best-effort mitigation: on a confirmed `Anomalous`
classification (`vsockwatch/block.go`'s `ProcessKiller`), the watcher sends `SIGKILL` to the offending PID. This
is deliberately **not** the same thing as prevention:

- Neither detector can block the `connect()` itself. The auditd path only sees the syscall after auditd has
  already logged it; the eBPF path is attached to the `sys_enter_connect` **tracepoint**, which has no return
  value the kernel acts on to deny a syscall. By the time either detector's userspace consumer classifies the
  event and a `Blocker` runs, the `connect()` — and any `EnclaveSigningRequest` the offending process already
  sent to the enclave over it — may have already completed.
- Its actual value is cutting off a persistent attacker's ability to *retry* (e.g. a shell loop dialing the
  enclave repeatedly), not stopping the first attempt.
- Only `Verdict.Anomalous` triggers a kill — never `Verdict.Indeterminate`. Indeterminate means the allowlist
  itself couldn't be resolved (e.g. a transient uid-lookup failure against NSS/LDAP), which says nothing about
  whether the *connecting* process's identity actually mismatches. Treating Indeterminate as block-worthy would
  risk `SIGKILL`-ing the legitimate `ssh-cert-api` process on a transient hiccup — a materially worse outcome
  than the noisy-but-safe alert Indeterminate already produces. (See `Verdict.Blockworthy()` in `event.go`.)
- A pid is not an identity, and a detector that is behind (§4.2) can hand the blocker an old event whose pid now
  belongs to an unrelated process. Before signalling, `ProcessKiller.Block` therefore (1) opens a handle on the pid
  (`os.FindProcess`, which on Linux opens a pidfd and signals with `pidfd_send_signal(2)`, so the signal can only
  reach the process the handle was opened on), (2) reads that process's start time from `/proc/<pid>/stat` field
  22 (parsed after the last `)`, since comm may contain spaces and parentheses) plus `btime` from `/proc/stat`
  (USER_HZ = 100), and (3) refuses, without signalling, if the process started more than 100 ms after the event's
  time, if the start time cannot be read, or if the event has no time. The auditd path stamps the record's own
  time; the eBPF paths stamp the time they decode the ring-buffer record. The 100 ms allowance exists because the
  kernel stamps an audit record from its coarse clock, up to one timer tick behind; every other error runs the
  safe way (`btime` and the tick count are both rounded down, so the computed start is never later than the real
  one). Residual risk: on a kernel without pidfd support the standard library falls back to a bare pid, leaving
  only the start-time check; a pid reused by a process that started within about a second of the event (the
  allowance plus `btime`'s one-second resolution), or (eBPF) during ring-buffer latency, is not distinguished;
  and a wall-clock step between the event and the check can make the comparison refuse a kill or, stepping
  backwards, allow one it should not.
- Requires `CAP_KILL` (packaged unconditionally in `cerberus-vsock-watch.service`, alongside the other
  capabilities in §4.3) since `cerberus-audit` runs as a different account than the process being killed.
- Wired independently into both detectors (`AuditWatcher.Blocker`, `ebpf.Watcher.Blocker`) so either one can
  trigger it; a real connect is expected to be observed by both, making a redundant, harmless second `SIGKILL`
  to an already-dead PID the common case rather than the exception.

**True kernel-level prevention is now built — see §4.6.** Actually denying a non-allowlisted `connect()` before
it succeeds requires a BPF program attached to the `socket_connect` **LSM** hook (not a tracepoint), which can
return a nonzero value the kernel treats as a deny — unlike the reactive kill above, which cannot stop the first
attempt. §4.6 covers the design, its narrower (cgroup-only) scope, and why it still does not close `SIGN-1`.

### 4.6 Preventive LSM gate (opt-in, monitor-first, default off)

`CERBERUS_VSOCK_WATCH_LSM_MONITOR=true` (or `--lsm-monitor`) loads a second, independent eBPF program
(`vsockwatch/ebpf/src/vsock_lsm.c`, loaded by `vsockwatch/ebpf/lsm.go`'s `LSMGuard`) attached to the
`socket_connect` **LSM** hook (`SEC("lsm/socket_connect")` — the kernel's `security_socket_connect()` is the
dispatcher that invokes this hook, along with every other registered LSM's; the BPF attach point is always named
after the bare hook, never the dispatcher — see `vsock_lsm.c`'s header comment) rather than a tracepoint. Unlike
`sys_enter_connect`, an LSM hook's return value IS acted on by the kernel: a nonzero return denies the
`connect()` before it succeeds. This is the one piece of this design that is genuinely preventive, not just
detective.

**Why this is narrower than the detective path, not a superset of it.** An LSM hook must decide allow/deny
synchronously, entirely in-kernel — there is no way to pause the syscall and ask a Go userspace process "does
`/proc/<pid>/exe` match?" the way `Allowlist.Classify` does. The only identity signal cheap and available
entirely in-kernel is `bpf_get_current_ancestor_cgroup_id()` — the connecting process's cgroup ID at a
given ancestor level, checked against the dedicated `cerberus-api.slice` cgroup (see Mechanism below), not
`ssh-cert-api`'s own leaf cgroup. So the LSM gate denies a connect only when the caller is OUTSIDE that pinned
slice — it does NOT check exe path or uid the way the detective path does. A compromised `ssh-cert-api` itself
(or anything else sharing its slice) still passes the gate untouched. **This does not close `SIGN-1`** (see
§7) — it prevents a rogue, *non*-ssh-cert-api process from reaching the enclave at all, which the detective
path could previously only alert on after the fact.

**Mechanism:**
- `vsock_lsm.c` maintains a double-buffered `lsm_policy` map (2 slots, each an `allowed_cgroup_id` +
  `ancestor_level` + `populated` flag) plus a single-word `lsm_active_slot` index: `LSMGuard.Run` writes a full
  new policy into the currently-INACTIVE slot, then flips the index as a publish barrier, so an in-kernel reader
  never observes a torn write straddling the cgroup id and its "populated" flag.
- A separate `lsm_mode` map (0=monitor, 1=enforce) decouples the enforce toggle from the cgroup pin entirely.
- **Fail-open bootstrap is structural, not a convention**: the maps are zero-initialized by the kernel, so
  before `LSMGuard` ever publishes a policy, `populated=0` and every connect is allowed — there is no window
  where an unconfigured gate denies everything.
- **The cgroup pin is resolved at `cerberus-vsock-watch` startup** (`LSMGuard.Run`'s
  `resolveAPISliceCgroup`), against a dedicated systemd slice — never against `ssh-cert-api`'s own leaf cgroup,
  which systemd destroys and recreates on every restart. `sliceCgroupPath` (`vsockwatch/ebpf/cgroup_slice.go`)
  computes the slice's on-disk cgroupfs path and its ancestor level (the slice's own fixed depth from the
  cgroup root — root is level 0, each step down the hierarchy is +1 — which `bpf_get_current_ancestor_cgroup_id`
  takes as an absolute argument, not a distance measured from the connecting process's own cgroup) directly
  from systemd's own slice-naming convention — dash-delimited segments are nested parent slices, so e.g.
  `cerberus-api.slice` actually lives two levels down, at `.../cerberus.slice/cerberus-api.slice`. This is
  computed, never assumed as a hardcoded constant, because this feature has already been bitten more than once
  by an unverified assumption about kernel/systemd behavior (see the history below). `resolveAPISliceCgroup`
  retries up to `apiSliceResolveAttempts` (default 20 × `apiSliceResolveInterval`, 250ms) times before giving
  up — this bounds only the first-ever-boot ordering edge case (`cerberus-vsock-watch` starting before systemd
  has ever instantiated the slice), a materially easier problem than the restart race this whole redesign
  exists to close, since after the first successful resolution the slice's cgroup persists across every
  subsequent `cerberus-api.service` restart untouched.
- **The pin is refreshed if the slice itself is recreated** (`LSMGuard.refreshPin`, on every `pollLoop` tick —
  `--lsm-poll-interval`, default 250ms — alongside the `--lsm-enforce-state-file` toggle check). Each tick costs
  one `stat` of the slice path, compared with the pinned id. This is not the retired leaf-cgroup polling: that
  value changed on every service restart and could never be read in time, whereas the slice's id changes only if
  the slice directory is removed and recreated (stopping and starting `cerberus-api.slice`, a manual `rmdir`), and nothing in the connect path waits on the refresh. When
  the id differs, one non-blocking attempt re-resolves id **and** ancestor level (`resolveAPISliceOnce`, the
  startup resolver without its retry loop), publishes them through the same write-the-inactive-slot-then-flip
  path as the seed (the two slots alternate), updates the pin, logs `vsockwatch.lsm.pin.refreshed` (Warn, old and
  new id) and ships a `lsm_pin_refreshed` alert (`warning`) so a recreation is never silent; `lsm_mode` is never
  touched. If the slice directory is missing the old pin is kept — everything is denied, fail closed — and
  `vsockwatch.lsm.pin.unresolvable` (Warn) is logged once per transition. A stale pin therefore lasts at most one
  poll interval after the recreation (in enforce mode the real API's connects are denied for that window, and
  `maybeBlock` still refuses to kill on a stale pin). The mechanism needs no change to the BPF object: the policy
  slot already carries id, level and the populated flag. It is verified by unit tests with a fake map writer
  only; behaviour against a live recreated slice needs a Nitro host.
- **The dedicated slice is named via `--api-slice`** (default: derived from `--unit` by `deriveAPISlice` —
  strip a trailing `.service` and append `.slice`, e.g. `cerberus-api.service` → `cerberus-api.slice`). It MUST
  contain ONLY `cerberus-api.service` — sharing it with any other unit would weaken the ancestry check back
  toward "any process in this slice." The packaged `cerberus-api.service` sets `Slice=cerberus-api.slice`
  exclusively for this purpose (see `packaging/*/cerberus-api.service`'s `Slice=` comment); a manual/non-RPM
  deployment must add the equivalent `Slice=` directive itself before `--lsm-enforce` can be trusted.

**`--lsm-enforce` is restored to its original monitor-first gating.** Rollout is monitor-first, exactly as
originally designed: `--lsm-monitor` loads the gate and ships a `vsock_lsm_block` alert on every cgroup mismatch
without ever denying; `--lsm-enforce` requires `--lsm-monitor` to also be set
(`cmd/cerberus-vsock-watch/main.go`'s `validateLSMFlags` — a hard startup error, not a silent auto-promotion, if
`--lsm-enforce` is passed without `--lsm-monitor`), and an operator is expected to have run `--lsm-monitor`
alone across a real `cerberus-api.service` restart and confirmed it logs cleanly before ever adding
`--lsm-enforce`. `validateLSMFlags` used to refuse `--lsm-enforce` unconditionally, regardless of
`--lsm-monitor` — that was a temporary, code-level block put in place while the restart race described below
was unresolved (see git history around commit `d64457e`), not a permanent design choice. It's gone now that the
race is closed structurally by the dedicated-slice mechanism above — monitor-first is once again a cheap
operational habit, not a workaround for a bug.

The `lsmEnforceFatal` mechanism (ships a `lsm_enforcement_down` critical alert and exits the process if
`--lsm-enforce` was requested and the gate stops running) is live again now that `--lsm-enforce` can actually be
set past startup — see `cmd/cerberus-vsock-watch/main.go`'s wiring of the LSM goroutine.

**History: two real-hardware bugs found while the cgroup pin was still poll-based, the second one
architectural — and the fix that actually closed it.**

Bug 1 (fixed): `LSMGuard`'s poll loop was calling `Allowlist.CgroupID()`, the SAME cached cgroup resolution the
detective path uses (`Allowlist.DefaultCacheTTL`, 5s). The poll loop's 250ms ticker was an illusion of tight
refresh — the underlying value only actually changed every 5 seconds. `ssh-cert-api` dials the enclave (its own
startup handshake) well within that 5-second window after every restart, so the LSM gate denied the legitimate,
freshly-restarted process on effectively every restart. Fixed by adding `Allowlist.RefreshCgroupID` (uncached)
and having the poll loop call that instead — zero change to the detective path, which still uses the cached
path and tolerates its staleness via its own separate bounded retry on a mismatch
(`cgroupRevalidateAttempts`/`Interval`), a fallback the preventive path never had.

Bug 2 (NOT fixable by tightening the poll interval): with bug 1 fixed, real hardware still showed the LSM gate
denying `ssh-cert-api` on effectively every restart. Correlating `cerberus-vsock-watch`'s alerts against
`ssh-cert-api`'s own log showed why: after the cache fix, `ssh-cert-api`'s enclave dial fails with `operation
not permitted` (an LSM deny — synchronous, before any network I/O, hence near-instant) roughly **1 millisecond**
after the process starts. No poll interval, however tight, can be relied on to win a race against an event that
happens in ~1ms — this is a structural mismatch between "resolve the cgroup pin on a fixed timer" and "the
target event happens almost immediately," not an off-by-one or a cache bug. Tightening `--lsm-poll-interval`
narrows the window but cannot close it. `ssh-cert-api` has no dial retry on the signing path
(`ssh-cert-api/internal/enclave/client.go`), so a lost race is a real, user-visible signing failure every time,
not a silently-absorbed hiccup — which is why disabling `--lsm-enforce` outright (rather than leaving it as a
documented residual risk operators might reasonably accept) was the right call at the time: the actual fix
needed an architectural change, not a tunable.

**What actually fixed this**: not a tighter poll interval, and not an inotify watch on the cgroup directory
either (both were considered) — the underlying flaw was polling a value that changes on every restart at all
(`ssh-cert-api`'s own leaf cgroup). The fix instead compares against a value that NEVER changes across a
restart: a dedicated, stable systemd slice (`cerberus-api.slice`, exclusive to `cerberus-api.service` — see
`packaging/*/cerberus-api.service`'s `Slice=` directive) whose cgroup is resolved at
`cerberus-vsock-watch` startup (`resolveAPISliceCgroup`), not raced against each restart. There is nothing
per-restart left to poll for, and therefore no restart race window at all — see the Mechanism bullets above for
exactly how the ancestor-cgroup check and the resolution work. This is why it's accurate to describe the fix as
structurally race-free rather than merely a smaller window: the old design's flaw was inherent to polling a
value that could change again after every read; the new design compares against a value that provably doesn't
change across a restart.

**Kernel prerequisites** (materially higher bar than the tracepoint path): `CONFIG_BPF_LSM=y` and `bpf` present
in the kernel's active `lsm=` list (append, never replace — replacing silently drops SELinux/AppArmor), plus a
new `CAP_MAC_ADMIN` grant (`packaging/*/cerberus-vsock-watch.service`). See `docs/RUNBOOK.md`'s "Preventive LSM
gate prerequisites" for verification commands. A real load attempt confirmed the `socket_connect` hook IS
exposed to `BPF_PROG_TYPE_LSM` on a live kernel, but also caught a real bug in the process: the program declared
the hook's three arguments as separate native parameters (`sock`, `address`, `addrlen`), which the kernel
verifier rejects for a trampoline-attached (LSM/fentry/fexit) program — these programs are invoked with a
single `ctx` pointer to an array of the hook's raw argument values, not the arguments passed natively in
registers. Fixed by taking that single `ctx` parameter and manually unpacking `ctx[1]`/`ctx[2]` (see
`vsock_lsm.c`'s header comment for the full mechanism). An earlier fix attempt addressed a different, plausible
but wrong theory (BTF pointer-type matching) and made no difference on real hardware — the verifier error was
byte-for-byte identical before and after, since the underlying instructions hadn't actually changed. This is the
third real-hardware-only bug this feature has hit — the first was the wrong attach-point name,
`security_socket_connect` instead of `socket_connect` — a reminder that this class of mistake is easy to make
and only a real kernel load attempt fully confirms it's fixed.

## 5. False-positive inventory

Every legitimate call site that reaches `CID 16, port 5000` today, all from the same exe/uid/cgroup so the
allowlist covers them without special-casing:

- `SignPublicKey` (`ssh-cert-api/internal/enclave/client.go:158`)
- `Ping` / `GetEnclaveMetrics`, polled every 5s by the host-side `HealthMonitor` (`client.go:122,142`)
- `BeginKeyLoad` / `CompleteKeyLoad` at startup (`client.go:184,200`)
- `cerberus-api.service` restarts (new PID each time) — handled by the dynamic MainPID lookup in §4.1

One documented exception: the `CERBERUS_SIGNER_ENDPOINT` override (`ssh-cert-api/internal/enclave/endpoint.go`)
lets an operator point `ssh-cert-api` at a non-enclave signer (e.g. a USB HSM bridge) over TCP/Unix instead of
VSOCK. If that override is in use, the watcher's expected destination should be retuned accordingly — it should
not special-case the override automatically, since an operator using that escape hatch already deviates from the
default trust model and should configure the watcher to match (documented operational note, not silent handling).

## 6. Testing plan

**Done, as part of the implementation:**

- Unit tests for `DecodeSockaddrVM`/`IsEnclaveTarget` (`vsockwatch/vsockaddr_test.go`) covering the negative cases
  (`cid=17`, `port=5001`, `family=AF_INET`, etc.).
- Unit tests for `Allowlist.Classify` (`vsockwatch/allowlist_test.go`) covering exe/uid/cgroup matches and
  mismatches, uid-lookup failure (fail-secure → `Indeterminate`), and non-enclave traffic never alerting.
- Unit tests for the auditd `SYSCALL`/`SOCKADDR` correlator, including out-of-order arrival and cross-`msgID`
  isolation (`vsockwatch/audit_test.go`).
- An in-process integration test (`TestAuditWatcher_Run_*`, same file) that runs the real `AuditWatcher.Run`
  against a temp file being appended to concurrently — the closest thing to an end-to-end test this sandbox can
  run without a real `auditd`.
- A manual smoke test of the actual compiled `cerberus-vsock-watch` binary (not just `go test`): a synthetic
  rogue `connect()` appended to a fake audit log produced a correct structured alert within ~1s; a legitimate
  caller (with the fail-secure uid-lookup-failure path exercised, since this sandbox has no `cerberus` user)
  correctly alerted rather than silently passing.
- `TestEmbeddedObject_ParsesAsValidELF` (`vsockwatch/ebpf/loader_test.go`): loads the compiled
  `vsock_connect.bpf.o` via `cilium/ebpf`'s `LoadCollectionSpecFromReader` and asserts the expected program
  (correct type, correct tracepoint section name) and ring buffer map are present. This validates ELF/BTF
  structure, NOT verifier acceptance or runtime correctness.
- Running the real binary end-to-end: with no kernel privilege available, `vsockwatch/ebpf.Watcher.Run` reached
  the kernel and failed with a genuine, specific error (`neither debugfs nor tracefs are mounted`), confirming
  the loader/attach code path executes correctly up to the point this sandbox can't go further, and that the
  failure degrades gracefully (auditd detector unaffected, no crash).
- Unit tests for `TamperWatch`/`Heartbeat` (`vsockwatch/tamper_test.go`) with a faked `auditctl -l` output and a
  faked HTTP client.

**Verified on real hardware** (RHEL 10, 2026-07-23, via `verify-vsock-watch-hardware.sh`, three runs; see
`docs/vsock-connect-verification-runbook.md`):

- Live tracepoint format matches `struct trace_event_raw_sys_enter` in `vsock_connect.c` — `uservaddr` (the
  second `connect(2)` argument) confirmed at offset 24, size 8, exactly matching `ctx->args[1]`.
- The BPF verifier accepts the compiled object and the tracepoint attaches (`link.Tracepoint` succeeding).
- A real `AF_VSOCK` connect (driven by `cerberus-stress signer -transport vsock`) produced a correctly classified
  `ebpf`-sourced anomaly event.
- `cerberus-api.service` genuinely waits on `cerberus-vsock-watch`'s `Type=notify` `READY=1`, not just its process
  start (§4.3).
- Chaos test (audit-rule removal → tampering meta-alert): confirmed stable across the second and third runs — the
  `detector_tampering` alert fired correctly both times. (The first run's "audit support not in kernel" failure was
  specific to that boot/session on this host, not a Cerberus issue — see the runbook's known-findings log.)
- `--block` + `CAP_KILL`: end-to-end confirmed twice — a `cerberus-stress` process running as a different uid than
  `cerberus-audit` was genuinely `SIGKILL`ed, confirming cross-uid signaling actually works, not just that the
  capability string is present.
- Deployment freshness: `verify-vsock-watch-hardware.sh`'s item 0 confirmed the installed binary was actually
  rebuilt from the fixed source before the third run — ruling out "the fix wasn't deployed" as an explanation for
  `api-restart` still failing that run (see below).

**Found and fixed across three rounds of the `api-restart` chaos test** — this one caught a real gap the check
was specifically designed to catch, and took three fix attempts (two Cerberus code fixes, one verification-script
fix) to fully address:

- Round 1: `Allowlist`'s cached cgroup inode went stale across a restart that changed the unit's cgroup,
  misclassifying the newly-restarted, perfectly legitimate `ssh-cert-api` as `Anomalous` (and, with `--block`
  enabled, would have been killed outright) for the length of the 5s cache window. Fixed with an uncached
  recheck before declaring a mismatch.
- Round 2: the recheck fix reduced the false positives (four alerts down to one) but didn't fully close it — a
  single immediate recheck isn't guaranteed to win the race against systemd's own cgroup settling during a
  restart. Fixed by downgrading a cgroup mismatch that survives the recheck to `Indeterminate` (alerts, never
  auto-kills) rather than trying to outrun the timing race.
- Round 3: the third re-run (with the deployment-freshness check confirming the fix genuinely was deployed) still
  reported `api_restart_chaos` as `FAIL` — but the underlying Cerberus behavior was actually correct
  (`Indeterminate`, not `Anomalous`); `verify-vsock-watch-hardware.sh`'s own check was the bug, grepping for any
  alert mentioning `ssh-cert-api` regardless of verdict. Fixed the script to only fail on `Anomalous` (treating an
  occasional `Indeterminate` as an expected, non-failing warning), and separately improved `Allowlist.Classify` to
  retry the cgroup recheck with a bounded budget (`cgroupRevalidateAttempts`/`cgroupRevalidateInterval`, default
  10× 50ms) instead of a single attempt — see §4.1's "Bounded retry on a cache-derived cgroup mismatch" — so the
  common case resolves to a clean `Expected` with no alert at all, rather than relying on the `Indeterminate`
  safety net on every restart. **Needs a fourth re-run to confirm.**

**Still not done:**

- Chaos test: `systemctl stop cerberus-vsock-watch` (killing both detectors at once) noticed by an external
  heartbeat monitor — depends on operator-side monitoring infrastructure outside this repo (§4.4/§8), flagged as
  a `MANUAL` step in the runbook.
- The documented `Wants=`/`After=` residual gap (§4.3: watcher fails outright before `READY=1`, `cerberus-api`
  starts anyway) — also flagged as a `MANUAL` step, not yet independently reproduced.

## 7. Why this is detection, not prevention

Any secret or agent that lives only on the host is reachable by the same root access this design defends
against — root can read `ssh-cert-api`'s memory, disable `auditd`, or unload an eBPF program (including the
LSM gate itself — a root attacker can unload it exactly as easily as the tracepoint detectors). This is why the
design leans on (a) two independent detection paths, (b) alerting on tampering with the detectors themselves,
(c) an external heartbeat that doesn't depend on the host to self-report, and, additionally, (d) the §4.6
preventive LSM gate — but (d) only ever checks cgroup membership, so it does not change this section's
conclusion for anything running IN ssh-cert-api's own cgroup. None of this closes `SIGN-1`; between the
detective paths and the LSM gate, it makes exploitation by anything else observable and, opt-in, preventable —
but a compromise of ssh-cert-api itself remains fully in scope. Actually *closing* the gap requires moving the
authorization decision into the enclave itself (forwarding the original Kerberos ticket/OIDC token and
re-deriving policy inside the PCR0-measured image) — a materially larger project, tracked separately.

### 7.1 Known limits of the tracepoint (and audit) detectors

The `syscalls:sys_enter_connect` probe and the auditd rule watch the *syscall entry*, not the point where the
kernel acts on the address. That leaves three documented gaps, all of which are closed by running the §4.6 LSM
gate (at minimum `--lsm-monitor`, which logs and never denies; its `socket_connect` hook runs for every syscall ABI):

- **Address read before the kernel copies it (TOCTOU).** The probe reads the `sockaddr` out of the caller's
  memory at `sys_enter`; the kernel copies it later (`move_addr_to_kernel`). A second thread can rewrite the
  buffer between the two, so the probe can see a harmless address while the kernel connects to the enclave. The
  probe also cannot fault in a user page the process never touched, whereas the kernel's own copy can: that
  case is no longer a silent drop — the program emits an event flagged "address unreadable", which
  `Allowlist.Classify` reports as `Indeterminate` (alert, never `--block`, because the target is unknown). A
  `connect()` shorter than `sizeof(struct sockaddr_vm)` or with a NULL address is not reported (the kernel
  rejects both for vsock). Expect an occasional unreadable-address alert for an unrelated socket whose
  `sockaddr` page was swapped out between being written and the syscall; the alert carries pid/exe, so such
  noise is attributable.
- **`io_uring` `IORING_OP_CONNECT` never reaches `sys_enter_connect`.** The connect is issued from the ring's
  worker/submit path (`io_connect` in `io_uring/net.c`), so neither the tracepoint nor an auditd rule on
  `connect` fires for it.
- **32-bit processes on x86-64 (`connect` and `socketcall(2)` alike).** On x86-64 the kernel's per-syscall tracing
  is built to skip ia32-compat syscalls altogether. The kernel header `arch/x86/include/asm/ftrace.h` defines
  `ARCH_TRACE_IGNORE_COMPAT_SYSCALLS` (under `CONFIG_FTRACE_SYSCALLS && CONFIG_IA32_EMULATION`), with the comment:
  "Because ia32 syscalls do not map to x86_64 syscall numbers this screws up the trace output when tracing a ia32
  task. Instead of reporting bogus syscalls, just do not trace them. If the user really wants these, then they
  should use the raw syscall tracepoints with filtering." So a 32-bit process's direct `connect()` is
  invisible to the `sys_enter_connect` tracepoint, not only its `socketcall(2)` multiplexer calls (syscall 102,
  which dispatch to the same `__sys_connect()`). What was checked: that header
  text, on kernel 7.3.8 with `CONFIG_FTRACE_SYSCALLS=y` and `CONFIG_IA32_EMULATION=y`; the code that consults the
  macro (`kernel/trace/trace_syscalls.c`) was not available to read, and no 32-bit binary was run against the
  probe. The auditd rules file (`packaging/audit-rules/61-cerberus-vsock.rules`) carries `arch=b32 -S connect` and
  `arch=b32 -S socketcall` rules, which cover both forms; the correlator needs no change (it pairs by record id and
  never keys on the syscall number). The eBPF tracepoint remains blind to both. The x32 ABI was not analysed:
  check `CONFIG_X86_X32_ABI` in the kernel config.

The LSM gate does not share these gaps. Its hook, `security_socket_connect()`, is called from
`connect_socket()` (formerly inlined in `__sys_connect_file()`) in `net/socket.c`, which every path funnels
through: `__sys_connect()` calls `move_addr_to_kernel()` first and hands the kernel-resident
`sockaddr_storage` to `__sys_connect_file()`; the `socketcall` multiplexer dispatches to the same
`__sys_connect()`; and io_uring's `io_connect()` calls `__sys_connect_file()` directly. So the gate sees the
address *after* the kernel's own copy (no TOCTOU) and on the io_uring path. In monitor mode it still emits an
event for a cgroup-mismatched enclave connect (it only skips the deny), so `--lsm-monitor` closes all three
gaps for detection purposes. Its limit is the one already documented in §4.6: it checks cgroup ancestry only.
This was checked against the kernel source (`net/socket.c`, `io_uring/net.c`), not assumed; it has not been
exercised on hardware. **Recommendation: run `--lsm-monitor` alongside the two detectors** wherever the host
kernel supports BPF LSM.

## 8. Open questions / follow-ups

- Capturing the anomalous request's actual payload (which principals it asked for) would need a payload-capture
  layer beyond connect() detection (e.g. hooking `writev`) — likely not worth the added complexity, since
  connect-detection alone already proves an out-of-band dial happened, which is sufficient to trigger incident
  response and cert revocation via `sshd`'s short validity window.
- The external dead-man's-switch heartbeat (§4.4) needs its own home — presumably the same external monitoring
  system already watching `/health` behind the LB, but that's a separate piece of infrastructure to stand up.
- Enclave-side authorization (the actual fix for `SIGN-1`, not just detection of its exploitation) is tracked as
  a separate, larger design.
- True kernel-level prevention is now built — see §4.6. What's still open: closing the cgroup-vs-exe/uid gap
  (denying a connect from a process that shares ssh-cert-api's cgroup but has a different exe/uid) isn't
  feasible without a synchronous userspace round-trip, which an LSM hook cannot do — this is a hard
  architectural ceiling on the gate's precision, not a missing feature to build.
