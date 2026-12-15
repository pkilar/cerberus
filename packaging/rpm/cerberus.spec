%global goipath     cerberus

# build-rpm.sh passes --define "rpm_version <VERSION>". This fallback exists so a
# bare `rpmbuild -ba cerberus.spec`, with no --define, fails in an obvious place
# instead of a confusing one: without it rpmbuild only warns about an unexpanded
# macro, carries the literal "%%{rpm_version}" into Version:, and then dies much
# later in %%setup when the tarball's directory name does not match. 0.0.0 is
# unmistakably not a release.
%{!?rpm_version: %global rpm_version 0.0.0}

# Fedora requires a written reason whenever debuginfo generation is disabled.
# These binaries are linked with `-s -w` (see %build), so they carry neither a
# symbol table nor DWARF, and find-debuginfo would emit an empty -debuginfo
# subpackage. It would in fact fail outright: Go's internal linker emits no
# NT_GNU_BUILD_ID note, and find-debuginfo runs --strict-build-id.
# Producing usable debuginfo would mean dropping -s -w and forcing
# -linkmode=external (what Fedora's own %%gobuild macro does), which pulls in a
# C toolchain. Not worth it for these binaries.
%global debug_package %{nil}

Name:           cerberus
Version:        %{rpm_version}
Release:        1%{?dist}
Summary:        SSH Certificate Authority for AWS Nitro Enclaves

License:        MIT
URL:            https://github.com/pkilar/cerberus
Source0:        %{name}-%{version}.tar.gz
# sysusers.d fragments. These are not optional: %files entries carry
# %%attr(...,cerberus,...) / %%attr(...,cerberus-audit,...), and rpm's dependency
# generator turns those into Requires: user()/group(). Only a packaged sysusers.d
# file emits the matching Provides -- see the comment in cerberus.sysusers.
Source1:        cerberus.sysusers
Source2:        cerberus-vsock-watch.sysusers

# The distribution's golang only bootstraps the build. go.mod pins the toolchain
# that compiles the binaries, and %%build sets GOTOOLCHAIN=auto so an older golang
# downloads that toolchain first. This floor therefore tracks the oldest host
# repositories worth supporting, not the version go.mod names: Go 1.26 reached
# RHEL only in 9.8 and 10.2 (9.7 and 10.1 ship 1.25, 9.6 and 10.0 ship 1.24), and
# an Amazon Linux 2023 host stays locked to its AMI's release -- 2023.10 (January
# 2026) still ships 1.24. RHEL 9.4 and 9.5 (Go 1.21 and 1.23) are deliberately
# below it, although any Go >= 1.21 could technically bootstrap the build.
BuildRequires:  golang >= 1.24
BuildRequires:  systemd-rpm-macros

# Every subpackage is arch-specific now that cerberus-client ships the compiled
# cerberus-session renewal bridge, so the allowlist is the two build arches and
# nothing else. Re-add `noarch` here alongside any future `BuildArch: noarch`
# subpackage: without it in this list, such a subpackage cannot be built on any
# host.
ExclusiveArch:  x86_64 aarch64

%description
Cerberus is an SSH Certificate Authority that runs inside an AWS Nitro Enclave.
The CA private key is KMS-encrypted and only decrypted inside the enclave,
ensuring the key never exists in plaintext on the host.

Supported distributions: Amazon Linux 2023, Fedora, RHEL 9+.
Amazon Linux 2 and RHEL 8 are not supported: both are end-of-life, and
neither can satisfy this spec's BuildRequires: systemd-rpm-macros, which is
not available in their default repositories.

# ---------------------------------------------------------------------------
# Subpackage: cerberus-api
# ---------------------------------------------------------------------------
%package api
Summary:        Cerberus SSH Certificate API service
Requires:       krb5-libs
Requires(pre):  shadow-utils
%{?systemd_requires}
%{?sysusers_requires_compat}

%description api
The HTTPS API service for Cerberus. Runs on the EC2 host and provides
Kerberos/SPNEGO authenticated endpoints for SSH certificate signing.
Forwards signing requests to the signer running inside a Nitro Enclave
over VSOCK and performs the attested KMS Decrypt on the enclave's behalf
(the enclave has no network).

# ---------------------------------------------------------------------------
# Subpackage: cerberus-signer
# ---------------------------------------------------------------------------
%package signer
Summary:        Cerberus SSH Certificate Signer (Nitro Enclave)
Requires:       aws-nitro-enclaves-cli
%{?systemd_requires}

%description signer
The SSH certificate signer for Cerberus. Packaged as a Nitro Enclave Image
File (EIF) that runs inside an AWS Nitro Enclave. Receives the host-mediated,
attested KMS Decrypt result over VSOCK (the enclave has no network of its own),
decrypts the CMS envelope to install the in-memory CA signer, and signs SSH
certificates received over VSOCK.

# ---------------------------------------------------------------------------
# Subpackage: cerberus-vsock-watch
#
# The detective control from docs/vsock-connect-detection.md: alerts on any
# AF_VSOCK connect() to the enclave from a process other than cerberus-api
# itself (e.g. a root-level process bypassing Casbin authorization entirely —
# see docs/THREAT-MODEL.md SIGN-1). Runs two independent detectors (an auditd
# rule + an eBPF tracepoint probe) side by side. It does NOT authorize or
# block signing requests; it only makes an out-of-band signing attempt
# observable. Requires audit (auditctl) for the auditd-based detector; on
# RHEL 10 that package alone isn't sufficient -- see the Requires block below.
# The eBPF detector needs no additional package (the object is prebuilt and
# embedded in the binary) but does need a 5.8+ kernel with BPF ring buffer
# support and CAP_BPF/CAP_PERFMON (granted via the unit's
# AmbientCapabilities, not requiring root).
# ---------------------------------------------------------------------------
%package vsock-watch
Summary:        Cerberus VSOCK-connect detective control (out-of-band signing detection)
Requires:       audit
# RHEL 10 split the classic audit userspace tooling: auditctl (needed by
# TamperWatch's AuditRulePresent, vsockwatch/tamper.go, to verify the auditd
# rule is still installed) ships in audit-rules there, not the base audit
# package -- confirmed via `dnf provides '*/auditctl'` on a RHEL 10 host.
# Gated on the rhel macro (>= 10) so Amazon Linux 2023, Fedora, and RHEL 9
# (which leave it undefined, or define it below 10) are unaffected -- audit
# alone is sufficient there, and audit-rules isn't guaranteed to exist as a
# distinct package on those distributions.
%if 0%{?rhel} >= 10
Requires:       audit-rules
%endif
Requires(pre):  shadow-utils
%{?systemd_requires}
%{?sysusers_requires_compat}

%description vsock-watch
Detects an AF_VSOCK connect() to the Cerberus enclave from any process other
than the legitimate cerberus-api — the signal that something on the host
bypassed Casbin authorization and is attempting to mint SSH certificates
directly against the enclave. Runs an auditd-based detector and an eBPF
tracepoint probe independently, ships alerts to a structured log and,
optionally, an external webhook, and pings an external heartbeat endpoint so
tampering with the detectors themselves is also observable. This is a
detective, not preventive, control — see docs/vsock-connect-detection.md.

# ---------------------------------------------------------------------------
# Subpackage: cerberus-client
#
# End-user workstation helper: the native `cerberus-session` renewal bridge plus
# the `cssh` shell function (bash + zsh) installed to /etc/profile.d/. That
# compiled bridge is why this subpackage is arch-specific rather than noarch, as
# it was through 0.13.0. Independent of the API and signer services; carries no
# key material and no server config.
# ---------------------------------------------------------------------------
%package client
Summary:        Cerberus SSH client helper (cssh) for bash and zsh
Requires:       openssh-clients
Requires:       curl
Requires:       jq
Requires:       krb5-workstation

%description client
The `cssh` shell wrapper for end-user workstations. Using the caller's Kerberos
credentials (SPNEGO), it fetches a short-lived OpenSSH user certificate from the
Cerberus signing API, caches it next to the matching private key as
<key>-cert.pub, and hands off to ssh(1), re-signing only when the cached cert is
missing or about to expire.

Installed as /etc/profile.d/cssh.sh; it defines the `cssh` function for login
shells (bash directly; zsh where the system sources /etc/profile). Set the site
endpoint with CERBERUS_URL (and CERBERUS_CACERT for a private CA). See the cssh
howto in %{_docdir}/%{name}-client/cssh.md.

# ---------------------------------------------------------------------------
# Subpackage: cerberus-signer-eif  (OPTIONAL, opt-in)
#
# Bundles a prebuilt Enclave Image File so a deployment can ship as a single
# artifact. Produced ONLY when the build is invoked with
#   --define "eif_file /abs/path/to/ssh-cert-signer-<arch>.eif"
# (the build-rpm.sh --eif flag). It is NOT part of a default build.
#
# SECURITY: the EIF bakes in the KMS-encrypted CA private key (ca_key.enc) and
# the PCR0-pinned CA public key (ca_key.pub), so this package carries
# per-deployment CA key material through the RPM channel and pins a
# deployment-specific PCR0. It is per-deployment and per-architecture — NOT a
# redistributable artifact. Publish it only to an operator-controlled channel,
# never to a shared or public repository.
# ---------------------------------------------------------------------------
%if %{defined eif_file}
%package signer-eif
Summary:        Cerberus signer Enclave Image File (per-deployment; carries CA key material)
Requires:       cerberus-signer = %{version}-%{release}

%description signer-eif
Prebuilt Nitro Enclave Image File for the Cerberus signer, installed at
%{_datadir}/cerberus/ssh-cert-signer.eif. CONDITIONAL and per-deployment: the EIF
bakes in the KMS-encrypted CA private key and the PCR0-pinned CA public key, so
this package carries CA key material and pins a deployment-specific PCR0. It is
per-architecture and must be distributed only over an operator-controlled
channel, never a shared or public repository. Built only when the RPM build is
invoked with --define "eif_file <path>" (note the space, not '='). build-rpm.sh
sets that automatically when the tree holds ca_key.enc + ca_key.pub, or from an
explicit --eif; --no-eif suppresses it.
%endif

# ---------------------------------------------------------------------------
# prep / build / install
# ---------------------------------------------------------------------------
%prep
%setup -q

%build
# Detect the rpm build architecture and map to Go architecture.
%ifarch x86_64
    export GOARCH=amd64
%endif
%ifarch aarch64
    export GOARCH=arm64
%endif
export GOOS=linux
# Fedora's Go macros set GOTOOLCHAIN=local so a distro build never downloads a
# toolchain. That is the right default for packages built in Fedora's own
# network-isolated buildsystem, but it is not how these packages are produced:
# they are built in an ephemeral container by packaging/build-in-container.sh,
# which already needs the network because the Go module dependencies are not
# vendored. go.mod requires Go 1.27.5, which no supported distribution's stable
# repositories ship yet, and the BuildRequires floor above deliberately accepts
# an older golang, so allow the toolchain to be fetched.
#
# This is safe for what is shipped: CGO_ENABLED=0 below makes the binaries
# statically linked, so the compiler version leaves no trace in the package --
# rpm generates no library dependencies from them at all. The fetched toolchain
# lives and dies inside the build container.
#
# The cost is that this spec can no longer be rebuilt in a network-isolated
# builder such as mock or Koji. That was already true for the unvendored module
# dependencies; this does not make it newly true, but it does mean vendoring
# alone would not restore it.
export GOTOOLCHAIN=auto
# Amazon Linux 2023's golang package additionally sets GOSUMDB=off, and a
# toolchain download is a module fetch that must be checksum-verified -- with the
# sum database disabled Go refuses it outright ("checksum database disabled by
# GOSUMDB=off"). Restore the upstream default. This strengthens the fetch rather
# than weakening it: the alternative would be disabling verification, not
# avoiding it.
export GOSUMDB=sum.golang.org
export CGO_ENABLED=0

# Build the API binary.
cd ssh-cert-api
go build -ldflags="-s -w -X github.com/pkilar/cerberus/version.Version=%{version}" -o ssh-cert-api ./cmd/ssh-cert-api
cd ..

# Build the signer binary.
cd ssh-cert-signer
go build -ldflags="-s -w -X github.com/pkilar/cerberus/version.Version=%{version}" -o ssh-cert-signer ./cmd/ssh-cert-signer
cd ..

# Build the vsock-watch detective control (root module — no cd needed). The
# embedded eBPF object (vsockwatch/ebpf/src/vsock_connect.bpf.o) is prebuilt
# and checked in rather than compiled here: it needs only clang -target bpf
# against stable UAPI headers (no kernel BTF/vmlinux.h — see
# vsockwatch/ebpf/src/vsock_connect.c's header comment), and eBPF bytecode is
# architecture-portable, so one object serves both x86_64 and aarch64. Run
# `make vsock-watch-bpf` to regenerate it from source if that file changes.
go build -ldflags="-s -w -X github.com/pkilar/cerberus/version.Version=%{version}" -o cerberus-vsock-watch ./cmd/cerberus-vsock-watch

go build -ldflags="-s -w" -o cerberus-session ./cmd/cerberus-session

%install
rm -rf %{buildroot}

# --- cerberus-api ---
install -D -m 0755 ssh-cert-api/ssh-cert-api \
    %{buildroot}%{_bindir}/ssh-cert-api

install -D -m 0644 packaging/rpm/cerberus-api.service \
    %{buildroot}%{_unitdir}/cerberus-api.service

install -D -m 0640 packaging/rpm/cerberus-api.sysconfig \
    %{buildroot}%{_sysconfdir}/sysconfig/cerberus-api

# The config template lives in %{_datadir}, not %{_sysconfdir}: nothing reads
# it, operators copy it to config.yaml. Shipping it as configuration froze it --
# once an admin touched it, upgrades stopped refreshing it and new options never
# surfaced. As read-only package data it is replaced on every upgrade, and 0644
# is unremarkable there (it carries no secrets and is public in the repo).
install -D -m 0644 ssh-cert-api/configs/config-example.yaml \
    %{buildroot}%{_datadir}/cerberus/config.yaml.example

# /etc/cerberus is where operators put the config.yaml they derive from that
# template, so the package still owns the directory even though it no longer
# ships a file into it.
install -d -m 0750 %{buildroot}%{_sysconfdir}/cerberus

install -D -m 0644 %{SOURCE1} %{buildroot}%{_sysusersdir}/cerberus.conf
install -D -m 0644 %{SOURCE2} %{buildroot}%{_sysusersdir}/cerberus-vsock-watch.conf

install -d -m 0750 %{buildroot}%{_localstatedir}/log/cerberus

# --- cerberus-signer ---
install -D -m 0755 ssh-cert-signer/ssh-cert-signer \
    %{buildroot}%{_bindir}/ssh-cert-signer

install -D -m 0644 packaging/rpm/cerberus-signer.service \
    %{buildroot}%{_unitdir}/cerberus-signer.service

install -D -m 0640 packaging/rpm/cerberus-signer.sysconfig \
    %{buildroot}%{_sysconfdir}/sysconfig/cerberus-signer

install -D -m 0755 packaging/rpm/run-enclave.sh \
    %{buildroot}%{_libexecdir}/cerberus/run-enclave.sh

install -D -m 0644 ssh-cert-signer/Dockerfile \
    %{buildroot}%{_datadir}/cerberus/Dockerfile

# Stage the EIF directory. By default it is left EMPTY: the Enclave Image File
# bakes in the KMS-encrypted CA key (Dockerfile COPYs ca_key.enc) + PCR0 pin, so
# it is per-deployment and is NOT shipped in the default cerberus-signer RPM.
# Operators normally build the EIF separately and drop it here post-install
# (see docs/RUNBOOK.md, Post-Install Setup). The OPTIONAL cerberus-signer-eif
# subpackage (built only with --define "eif_file <path>") bundles a prebuilt EIF
# into this directory for single-artifact, per-deployment installs.
install -d -m 0755 %{buildroot}%{_datadir}/cerberus

%if %{defined eif_file}
install -D -m 0644 %{eif_file} \
    %{buildroot}%{_datadir}/cerberus/ssh-cert-signer.eif
%endif

# --- cerberus-vsock-watch ---
install -D -m 0755 cerberus-vsock-watch \
    %{buildroot}%{_bindir}/cerberus-vsock-watch

install -D -m 0644 packaging/rpm/cerberus-vsock-watch.service \
    %{buildroot}%{_unitdir}/cerberus-vsock-watch.service

install -D -m 0640 packaging/rpm/cerberus-vsock-watch.sysconfig \
    %{buildroot}%{_sysconfdir}/sysconfig/cerberus-vsock-watch

install -D -m 0644 packaging/audit-rules/61-cerberus-vsock.rules \
    %{buildroot}%{_sysconfdir}/audit/rules.d/61-cerberus-vsock.rules

# --- cerberus-client ---
install -D -m 0755 cerberus-session %{buildroot}%{_bindir}/cerberus-session
# cssh.sh is plain code (replaced on upgrade so fixes always apply); site config
# lives in the companion cerberus-env.sh, shipped %config(noreplace).
install -D -m 0644 packaging/profile.d/cssh.sh \
    %{buildroot}%{_sysconfdir}/profile.d/cssh.sh
install -D -m 0644 packaging/profile.d/cerberus-env.sh \
    %{buildroot}%{_sysconfdir}/profile.d/cerberus-env.sh

# ---------------------------------------------------------------------------
# cerberus-api scriptlets
# ---------------------------------------------------------------------------
%pre api
# Belt AND braces, because neither mechanism alone covers every supported target.
#
# The sysusers.d file (Source1) is what makes the package installable at all on
# rpm >= 6: %%files carries %%attr(...,cerberus,...), so rpm generates
# Requires: user(cerberus)/group(cerberus), and only a packaged sysusers.d emits
# the matching Provides. Without it dnf and rpm both refuse ("nothing provides
# user(cerberus)") -- confirmed on rpm 6.0.2.
#
# But shipping it is not sufficient. On RHEL 9 %%sysusers_create_compat expands to
# nothing and rpm 4.16 has no native sysusers handling, so nothing creates the
# account and every %%attr file lands root-owned ("warning: user cerberus does not
# exist - using root") -- verified by installing on Rocky 9. Amazon Linux 2023
# behaves the same way. So create the account explicitly as well. The %%{?...}
# guard also keeps the scriptlet valid where the macro is undefined outright.
#
# Both paths are idempotent: the getent guards make the useradd a no-op when
# sysusers already ran. Never invoked from %%postun, so the account survives erase.
%{?sysusers_create_compat:%sysusers_create_compat %{SOURCE1}}
getent group cerberus >/dev/null || groupadd -r cerberus
getent passwd cerberus >/dev/null || \
    useradd -r -g cerberus -d /etc/cerberus -s /sbin/nologin \
    -c "Cerberus SSH CA" cerberus
exit 0

%post api
%systemd_post cerberus-api.service

%preun api
%systemd_preun cerberus-api.service

%postun api
%systemd_postun_with_restart cerberus-api.service

# ---------------------------------------------------------------------------
# cerberus-signer scriptlets
# ---------------------------------------------------------------------------
%post signer
%systemd_post cerberus-signer.service

%preun signer
%systemd_preun cerberus-signer.service

%postun signer
%systemd_postun_with_restart cerberus-signer.service

# ---------------------------------------------------------------------------
# cerberus-vsock-watch scriptlets
# ---------------------------------------------------------------------------
%pre vsock-watch
# A DIFFERENT account than cerberus-api's own "cerberus" user: a compromise of the
# cerberus account alone must not also blind this watcher. See
# docs/vsock-connect-detection.md §4.3. Home is "/" rather than /etc/cerberus for
# the same reason -- that directory belongs to the other account.
#
# Ships a sysusers.d fragment (Source2) *and* creates the account explicitly, for
# the reasons spelled out in %%pre api above: the shipped file is what satisfies
# rpm >= 6's generated group(cerberus-audit) dependency, and the explicit creation
# is what actually makes the account exist on RHEL 9 and Amazon Linux 2023.
%{?sysusers_create_compat:%sysusers_create_compat %{SOURCE2}}
getent group cerberus-audit >/dev/null || groupadd -r cerberus-audit
getent passwd cerberus-audit >/dev/null || \
    useradd -r -g cerberus-audit -d / -s /sbin/nologin \
    -c "Cerberus VSOCK-watch detective control" cerberus-audit
exit 0

%post vsock-watch
%systemd_post cerberus-vsock-watch.service

%preun vsock-watch
%systemd_preun cerberus-vsock-watch.service

%postun vsock-watch
%systemd_postun_with_restart cerberus-vsock-watch.service

# ---------------------------------------------------------------------------
# File lists
# ---------------------------------------------------------------------------
%files api
%license LICENSE
%doc docs/RUNBOOK.md
%{_bindir}/ssh-cert-api
%{_unitdir}/cerberus-api.service
%config(noreplace) %attr(0640,root,cerberus) %{_sysconfdir}/sysconfig/cerberus-api
%dir %attr(0750,root,cerberus) %{_sysconfdir}/cerberus
%{_sysusersdir}/cerberus.conf
%dir %{_datadir}/cerberus
%{_datadir}/cerberus/config.yaml.example
%dir %attr(0750,cerberus,cerberus) %{_localstatedir}/log/cerberus
# Ghost-declare the optional LDAP simple-bind password file so `rpm -V` flags
# accidentally world-readable rotations. The file is NOT shipped — operators
# create it (mode 0600) only if they configure an LDAP backend with
# bind.method=simple. If unused, the ghost entry is harmless.
%ghost %attr(0600,cerberus,cerberus) %config(noreplace) %{_sysconfdir}/cerberus/ldap.pw

%files signer
%license LICENSE
%{_bindir}/ssh-cert-signer
%{_unitdir}/cerberus-signer.service
%config(noreplace) %attr(0640,root,root) %{_sysconfdir}/sysconfig/cerberus-signer
%dir %{_libexecdir}/cerberus
%{_libexecdir}/cerberus/run-enclave.sh
%dir %{_datadir}/cerberus
%{_datadir}/cerberus/Dockerfile

%files vsock-watch
%license LICENSE
%doc docs/vsock-connect-detection.md
%{_bindir}/cerberus-vsock-watch
%{_unitdir}/cerberus-vsock-watch.service
%config(noreplace) %attr(0640,root,cerberus-audit) %{_sysconfdir}/sysconfig/cerberus-vsock-watch
%{_sysusersdir}/cerberus-vsock-watch.conf
%config(noreplace) %{_sysconfdir}/audit/rules.d/61-cerberus-vsock.rules

%files client
%{_bindir}/cerberus-session
%license LICENSE
%doc docs/cssh.md
# cssh.sh is plain code: NOT %config, so security/functionality fixes always
# apply on upgrade. Site config (CERBERUS_URL) lives in cerberus-env.sh, shipped
# %config(noreplace) so operator edits survive upgrades.
%{_sysconfdir}/profile.d/cssh.sh
%config(noreplace) %{_sysconfdir}/profile.d/cerberus-env.sh

%if %{defined eif_file}
%files signer-eif
%{_datadir}/cerberus/ssh-cert-signer.eif
%endif

# ---------------------------------------------------------------------------
# Changelog
# ---------------------------------------------------------------------------
%changelog
* Tue Dec 15 2026 Paul Kilar <pkilar@gmail.com> - 0.19.1-1
- Adds an optional terminal title for cssh sessions. Only the client's shell
  files changed (cssh.sh, and a commented example in cerberus-env.sh): the API,
  the signer, vsock-watch, cerberus-session, the enclave protocol, the server
  configuration and the Go toolchain (1.27.5) are as in 0.19.0.
- cssh: with CSSH_TITLE set, cssh names the terminal after the session it opens.
  The value is literal text plus tokens, lettered as in ssh_config(5): %%r the
  login name on the remote host, %%h the remote host name (after any HostName in
  ssh_config), %%n the host as typed, %%u the local user name and %%%% a percent
  sign. CSSH_TITLE='crb: %%r@%%n' gives "crb: jsmith@web01". Until now a
  terminal tab or tmux window that labels itself with the running program showed
  "cerberus-session" for every host.
- cssh: the title is off unless CSSH_TITLE is set, and it is written only when
  stdout is a terminal: never to a pipe or a file, never for TERM=dumb or
  TERM=linux, and never from --sign-only, which the renewal bridge runs while a
  session owns the terminal. cssh saves the terminal's title first and restores
  it when the session ends.
- cssh: %%r is read after a login_as_issued certificate has set the login name,
  so it names the account the session really opens. Control characters are
  removed from the expanded title, so a HostName from ssh_config or a principal
  from a certificate cannot carry an escape sequence into it. An unknown token
  is reported and the session opens with the title left alone.
- Limits, described in docs/cssh.md. Ctrl-C while the connection is still being
  made can make the shell abandon cssh before it restores the title. A remote
  shell prompt that sets the title replaces this one. tmux takes the title as
  the pane title; its window name keeps following the running program unless
  automatic-rename-format is pointed at the pane title, and the docs give that
  line.
- Upgrade: shells started after the upgrade get the new cssh; a shell that is
  already open keeps the function it loaded. cerberus-env.sh gains a commented
  CSSH_TITLE example. It is a configuration file, so where it was edited the
  local copy stays (rpm writes cerberus-env.sh.rpmnew, pacman
  cerberus-env.sh.pacnew, dpkg asks or keeps yours). CSSH_TITLE works either
  way.
- No enclave code changed, so an EIF built from 0.19.0 can stay deployed. The
  signer binary carries the version string, so an EIF rebuilt from 0.19.1, or a
  cerberus-signer-eif package built from it, has a new PCR0: update a
  PCR0-conditioned KMS key policy first, as for any new EIF.
- Tests: tests/cssh_title_test.sh runs cssh on a pseudo-terminal from script(1),
  under bash and zsh, and is part of the CI cssh job.
- govulncheck reports no vulnerabilities in any module.
- Checked in tmux 3.8a, from interactive bash and zsh: the pane title follows
  the session and the previous title returns afterwards. Not yet verified: a
  session to a real host with CSSH_TITLE set (the tests use stand-in ssh and
  cerberus-session programs), and terminals other than tmux. This release
  verifies none of the checks that 0.19.0 lists as not yet verified.
* Mon Dec 14 2026 Paul Kilar <pkilar@gmail.com> - 0.19.0-1
- This release fixes the 30 findings of a second security review of the whole
  codebase: 5 rated Must, 17 Should and 8 Consider. It also moves to Go 1.27.5
  and updates dependencies. Minor rather than patch: code that runs inside the
  enclave changed and the enclave image is built differently, so the EIF has to
  be rebuilt and its PCR0 changes, and the API, the client and vsock-watch now
  refuse several files, settings and requests that 0.18.1 accepted. Read the
  upgrade notes before upgrading. The enclave protocol is unchanged, and no
  configuration key was added or removed.
- Upgrade: rebuild the EIF from this release. Its PCR0 differs from that of any
  earlier EIF: the enclave image's base is now pinned by digest (amazonlinux
  2023.12.20261204.0) and the signer is built static and path-free
  (CGO_ENABLED=0, -trimpath, -buildvcs=false). Where the KMS key policy is
  conditioned on PCR0, update it from the new pcr-manifest-<arch>.json BEFORE
  the new EIF is deployed. A later base-image update arrives as a Dependabot
  pull request, and merging one changes PCR0 again.
- Upgrade: cerberus-api refuses to start when the TLS private key has any group
  or other permission bit, as it already did for the keytab. Give the key to the
  service user with mode 0600 or 0400; root:cerberus 0640 is refused.
- Upgrade: cerberus-api refuses to start with an oauth.issuer that is not https
  (http is accepted only for localhost or a loopback address), and when an https
  issuer's discovery document names a jwks_uri that is not https. A redirect
  from https to http is never followed.
- Upgrade: cerberus-vsock-watch exits with status 2 at startup when
  --webhook-url or --heartbeat-url (CERBERUS_VSOCK_WATCH_WEBHOOK_URL,
  CERBERUS_VSOCK_WATCH_HEARTBEAT_URL) is not https, with the same loopback
  exception. Redirects to cleartext are refused.
- Upgrade: cerberus-api.service is sandboxed further, the same way in all three
  packagings: empty capability sets, a @system-service system-call filter,
  PrivateDevices, restricted address families (AF_VSOCK stays allowed),
  MemoryDenyWriteExecute and related directives. A listen port below 1024 now
  needs a drop-in that sets both AmbientCapabilities and CapabilityBoundingSet
  to CAP_NET_BIND_SERVICE; the unit's comment shows it. A drop-in that clears a
  directive restores the old behaviour for it.
- Upgrade: /sign accepts a public key of exactly one line: at most one line
  ending, no leading or trailing blanks, no comment or junk lines around it.
  cssh uploads only a file whose name ends in .pub and that holds one public-key
  line.
- Upgrade: the renewal proof for an RSA key (cerberus-session) is now an
  rsa-sha2-512 signature, never the SHA-1 ssh-rsa form. The remote 'logsh
  extend' verifier, which is not part of this repository, must accept
  rsa-sha2-512; if it accepts only ssh-rsa, renewals for RSA keys fail. ECDSA
  keys are unaffected.
- Upgrade: /etc/cerberus becomes root:cerberus 0750 on Debian (was 0755) and on
  Arch (was root:root), as it already is on RPM systems.
- Upgrade: strip_realms no longer strips the realm from a name whose user part
  itself contains '@'; list such an identity in full in members:.
  self_principal.deny and the rate limiter now match without regard to case.
- Upgrade: with OIDC, cached signing keys expire after 15 minutes. An IdP outage
  longer than that rejects every bearer token until the keys can be fetched
  again (oidc.jwks.stale, oidc.jwks.recovered).
- Go 1.27.5 in all three modules. It fixes four standard-library advisories
  (GO-2026-7038, GO-2026-7049, GO-2026-7051, GO-2026-7052); the first, the cost
  of decoding JSON, is reachable before authentication when OIDC is enabled. The
  packaged builds fetch the toolchain as before.
- vsock-watch: a flood of connects can no longer blind the audit detector. Its
  correlation table is bounded, it reads everything written before and during a
  log rotation in order, and it reports when it falls behind, loses records
  across a rotation or cannot parse the log (detector_tampering alerts; the
  heartbeat is withheld meanwhile). Audit lines that start with node= are
  parsed.
- vsock-watch: the reactive kill (--block) first checks, by its start time, that
  the process is the one that made the connect, and refuses when it cannot tell;
  the alert is still shipped. A running API whose binary was replaced on disk is
  reported as indeterminate until cerberus-api restarts and is never killed.
  Before, a package upgrade with --block on killed the API.
- vsock-watch: alerts when audit is switched off, when the audit daemon goes
  away and when the kernel drops audit records (read from auditctl -s). It
  republishes the LSM gate's slice pin when cerberus-api.slice is recreated
  (lsm_pin_refreshed alert), and keeps tamper and enforcement alerts in a
  reserved queue that a flood of connect alerts cannot fill.
- API: an AP-REQ whose ticket has no service name is refused with 401 before the
  Kerberos library indexes the empty name. The enclave is dialled with the
  request's context, so a cancelled request stops waiting for the connection.
- cssh: every network call has a timeout and the device-flow timers are clamped
  (the flow gives up after at most 30 minutes); UTF-8 encoded C1 control
  characters are stripped from server text; a login_as_issued certificate whose
  principal is not a plain login name stops cssh before ssh runs.
  cerberus-session checks the renewed certificate's CA signature and validity
  before handing it on.
- Build and CI: workflow actions are pinned by commit SHA, govulncheck by
  version and the packaging build images by digest (packaging/targets.tsv;
  Dependabot does not read that file, and its header says how to refresh a
  digest). packaging/build-in-container.sh forwards only the proxy variables and
  GOPROXY into the build container. claude.yml runs only for the owner, members
  and collaborators.
- Dependencies: golang.org/x/crypto v0.61.0 (with x/net v0.64.0 and x/sys
  v0.51.0), aws-sdk-go-v2 v1.49.1, its config v1.33.30 and service/kms v1.64.1,
  smithy-go v1.30.0 and go-oidc v3.22.0.
- Docs: docs/vsock-connect-detection.md says that the eBPF tracepoint sees no
  32-bit connect() on x86-64 and what covers that case; docs/RUNBOOK.md gives
  the keytab mode the API accepts (cerberus:cerberus 0600).
  verify-vsock-watch-hardware.sh keeps its temporary files in a private
  directory and keeps the output of a failed check.
- govulncheck reports no vulnerabilities in any module.
- Checked on a Nitro host: cerberus-api starts, cerberus-vsock-watch runs and
  cssh obtains a certificate. Not yet verified there: the reactive kill's 100 ms
  start-time allowance, the LSM pin refresh, a real audit log rotation and the
  auditctl -s checks. Also not verified: an RSA renewal against a remote 'logsh
  extend', and an install of the Arch package.
* Mon Dec 07 2026 Paul Kilar <pkilar@gmail.com> - 0.18.1-1
- Fixes cerberus-api 0.18.0, which does not start. Only the API changed: the
  signer, the enclave protocol, the configuration file, the TLS profile and the
  Go toolchain (1.27.4) are as in 0.18.0.
- cerberus-api 0.18.0 exits at startup with "http2: TLSConfig.CipherSuites is
  missing an HTTP/2-required AES_128_GCM_SHA256 cipher". net/http turns HTTP/2
  on by default and refuses to start it when the TLS 1.2 cipher suites lack
  TLS_ECDHE_*_WITH_AES_128_GCM_SHA256, which RFC 9113 section 9.2.2 makes
  mandatory for HTTP/2 over TLS 1.2 and which the CNSA 1.0 suite list of 0.18.0
  leaves out. The HTTPS listener now speaks HTTP/1.1 only. Clients choose the
  protocol through ALPN, so curl, Go clients and browsers need no change. The
  TLS profile is unchanged: SecP384r1MLKEM1024 or P-384 key exchange, and under
  TLS 1.2 only the ECDHE AES-256-GCM-SHA384 suites.
- A host that cannot upgrade at once can start 0.18.0 with GODEBUG=http2server=0
  in /etc/sysconfig/cerberus-api (RPM), /etc/default/cerberus-api (Debian) or
  /etc/conf.d/cerberus-api (Arch). Remove it after upgrading; 0.18.1 does not
  need it.
- No enclave code changed, so an EIF built from 0.18.0 can stay deployed. The
  signer binary carries the version string, so an EIF rebuilt from 0.18.1, or a
  cerberus-signer-eif package built from it, has a new PCR0: update a
  PCR0-conditioned KMS key policy first, as for any new EIF.
- A new test starts the HTTPS server through ServeTLS, as cerberus-api does, and
  makes requests over TLS 1.3 and TLS 1.2. The 0.18.0 tests made handshakes on a
  bare TLS listener only, which is how the failure shipped.
- docs/RUNBOOK.md has a row for the startup error; EDGE-9 in
  docs/THREAT-MODEL.md notes that the listener speaks HTTP/1.1.
- govulncheck reports no vulnerabilities in any module.
- Not yet verified: the packaged cerberus-api starting end to end, which needs
  an enclave and KMS for the CA-key load that comes first; and, as for 0.18.0, a
  key load and signing with an ECDSA P-384 CA key on a Nitro host.
* Sun Dec 06 2026 Paul Kilar <pkilar@gmail.com> - 0.18.0-1
- Cerberus now holds every key it handles to the CNSA 1.0 set, following the
  NSA's December 2026 advisory "Immediate Actions to Push Toward Post-Quantum"
  (PP-26-4956), which lists EdDSA and every elliptic curve other than P-384 and
  P-521 as not approved, and OpenSSH's switch of ssh-keygen's default key type
  to ECDSA P-384. The HTTPS API moves to a post-quantum hybrid key exchange.
  Minor rather than patch: user keys that 0.17.0 certified are refused, some TLS
  clients can no longer connect, and code that runs inside the enclave changed,
  so the EIF has to be rebuilt and its PCR0 changes. Read the upgrade notes
  before upgrading. The enclave protocol, the configuration file and the Go
  toolchain (1.27.4) are unchanged.
- Upgrade: rebuild the EIF from this release. Where the KMS key policy is
  conditioned on PCR0, update it to the new PCR0 (pcr-manifest-<arch>.json)
  BEFORE the new EIF is deployed.
- Upgrade: only ECDSA P-384, ECDSA P-521 and RSA keys of at least 3072 bits are
  certified. Ed25519, ECDSA P-256, RSA below 3072 bits and FIDO security keys
  (sk-ecdsa-sha2-nistp256@openssh.com, sk-ssh-ed25519@openssh.com) are refused
  with a 400 that names the key and how to make a new one. cssh users on the
  default key get a P-384 key on first use (see cssh below). Anyone who sets
  CSSH_PUBKEY to an older key, or calls /sign directly with one, needs a new
  key: ssh-keygen -t ecdsa -b 384. Nothing changes on the sshd side, which
  trusts the CA, not the user key.
- Upgrade: the HTTPS listener offers only SecP384r1MLKEM1024 (ML-KEM-1024 with
  P-384) and P-384 for key exchange, and under TLS 1.2 only the ECDHE
  AES-256-GCM-SHA384 suites. A client that offers only X25519 or P-256, or only
  AES-128 or ChaCha20 under TLS 1.2, fails the handshake. Go's default client,
  current curl/OpenSSL and browsers connect. The plain-HTTP observability
  listener is unaffected.
- Upgrade: an existing CA key outside CNSA 1.0 (make encrypt-ca-key generated
  Ed25519 until now) keeps working, with a warning at every load. "Rotating the
  CA key to ECDSA P-384" in docs/RUNBOOK.md replaces it, with an overlap period
  in which sshd trusts both CAs.
- Key policy: a new root package, keypolicy, holds the CNSA 1.0 set. The API and
  the enclave run the same keypolicy.ParseUserKey on the same request string, so
  they cannot disagree, and the enclave's verdict is the one that counts. A key
  must be one authorized_keys line of type ecdsa-sha2-nistp384,
  ecdsa-sha2-nistp521 or ssh-rsa, without options or trailing data; a
  certificate sent as a key is refused.
- API:
  - /sign checks the key before authorization and answers 400 "Invalid SSH key"
    for input that is not one bare key (metric outcome invalid_key), or 400 "SSH
    key not accepted: ..." for an unapproved key (outcome key_not_approved,
    logged at Info as sign.key.not_approved with the principal, the key type and
    the remote address). Both used to come back from the enclave as a 500.
  - startup.tls_cert.not_approved (Warn) when the TLS certificate's key is
    outside CNSA 1.0. It is a warning only: the certificate is the operator's.
  - make -C ssh-cert-api tls-certs makes a P-384 certificate.
- Signer:
  - loadkey.ca_key.not_approved (Warn) at every load of a CA key outside
    CNSA 1.0.
  - make encrypt-ca-key generates an ECDSA P-384 CA key (was Ed25519).
  - The attestation key stays RSA-2048: RSAES_OAEP_SHA_256 is the only recipient
    algorithm KMS offers, and AWS does not document which key sizes it accepts.
    KMS-8 in docs/THREAT-MODEL.md records the harvest-now-decrypt-later risk
    this leaves.
- cssh: the default key is ~/.ssh/id_ecdsa, generated as ECDSA P-384 when
  missing. An existing key is never changed, so a user whose only key was
  ~/.ssh/id_ed25519 gets a new P-384 key at the new path on first use, and a
  certificate for it.
- cerberus-stress generates ECDSA P-384 keys.
- Dependencies in ssh-cert-api and ssh-cert-signer: aws-sdk-go-v2 1.48.0 ->
  1.49.0, config 1.33.21 -> 1.33.26 and service/kms 1.63.0 -> 1.63.3.
  golang.org/x/crypto becomes a direct requirement of ssh-cert-api.
- docs/RUNBOOK.md (CA rotation, events, metric outcomes, troubleshooting),
  docs/THREAT-MODEL.md (SIGN-6 and EDGE-9 updated; KMS-8, SIGN-11 and EDGE-11
  added), docs/kms-attestation-policy.md and docs/cssh.md follow.
- govulncheck reports no vulnerabilities in any module.
- Not yet verified on a Nitro host: a key load and signing end to end with an
  ECDSA P-384 CA key.
* Thu Dec 03 2026 Paul Kilar <pkilar@gmail.com> - 0.17.0-1
- This release fixes the 21 findings of a security review of the whole codebase:
  7 rated Must, 9 Should and 5 Consider. Minor rather than patch: code that runs
  inside the enclave changed, so the EIF has to be rebuilt and its PCR0 changes,
  and the API, the client and vsock-watch now refuse several configurations,
  requests and settings that 0.16.0 accepted. Read the upgrade notes before
  upgrading. The enclave protocol and the Go toolchain (1.27.4) are unchanged.
- Upgrade: rebuild the EIF from this release. Where the KMS key policy is
  conditioned on PCR0, update it to the new PCR0 (pcr-manifest-<arch>.json)
  BEFORE the new EIF is deployed.
- Upgrade: config.yaml is checked more strictly, and the RPM and Debian packages
  restart a running cerberus-api, so review the configuration before upgrading:
  one that 0.16.0 accepted can now stop the API from starting. It is refused
  when:
  - it has an unknown or misspelled key, is empty, or holds more than one YAML
    document;
  - a group name, member, allowed_principals entry or self_principal.deny entry
    contains whitespace, a control or invisible Unicode formatting character,
    U+FFFD, ',' or '#';
  - there are two or more LDAP backends and a group with ldap_groups does not
    name its ldap_backend (with one backend it is implied);
  - an LDAP url scheme is not exactly lower-case ldap or ldaps (an upper-case
    LDAPS:// was treated as plaintext);
  - an srv: backend has a single-label srv.domain and no
    srv.allowed_target_domains;
  - login-as-principal@cerberus appears under permissions or critical_options,
    an OpenSSH critical option under permissions or static_attributes, a
    standard extension under critical_options, or one key in both permissions
    and static_attributes;
  - oauth.realm equals an LDAP backend realm, a strip_realms entry, a static
    member's realm or the service principal's realm (this was a warning).
- Upgrade: an srv: LDAP backend now uses only SRV targets inside srv.domain.
  Where the directory hosts live elsewhere, notably Active Directory's
  dc._msdcs.<domain>, which points at hosts under <domain>, every target is
  rejected (ldap.srv.target_rejected, then "no usable targets") until
  srv.allowed_target_domains names the domain the hosts are in.
- Upgrade: /sign requires Content-Type: application/json and answers anything
  else with 415. cssh and cerberus-stress already send it; other clients must.
- Upgrade: cssh refuses a CERBERUS_URL, --url, OIDC issuer or discovery endpoint
  that is not https://, with no opt-out.
- Upgrade: where oauth: or ldap: is configured, the policy fingerprint changes
  once, so every cssh user re-signs on first use after the upgrade.
- Upgrade: cerberus-session refuses a renewed certificate whose principals,
  critical options or extensions differ from the original's, so a policy change
  now stops the renewal of an open session instead of reaching the remote side
  unnoticed.
- Upgrade: a CA_PUBLIC_KEY_PATH that is set but empty now stops the signer from
  loading the CA key; only an absent variable opts out of the pin. The packaged
  Dockerfile sets it to /app/ca_key.pub.
- Upgrade: cerberus-vsock-watch:
  - refuses to start (exit 2) on a malformed CERBERUS_VSOCK_WATCH_* value
    instead of falling back to the default;
  - alerts on every enclave connect on a cgroup v1 host, or when cerberus-api
    runs outside the packaged Slice=cerberus-api.slice: the cgroup check used to
    be skipped silently there;
  - pauses the external heartbeat while a configured detector is down;
  - has a 0755 runtime directory (was 0750), so that cerberus-api can read its
    status file, and ignores an lsm-enforce toggle file that is group- or
    world-writable;
  - runs with RestrictNamespaces, RestrictRealtime, RestrictSUIDSGID,
    LockPersonality, ProtectClock, ProtectHostname and RestrictAddressFamilies
    in its unit;
  - ships an extra audit rule for 32-bit connects (arch=b32 -S socketcall);
    delete that one line if augenrules rejects it on your architecture.
- Upgrade: unless cerberus-vsock-watch runs with --lsm-enforce, cerberus-api
  logs startup.vsock_unenforced and vsock-watch logs vsockwatch.lsm.unenforced
  at every start: until the LSM gate enforces, any local account on the host can
  reach the enclave and have it sign. These are warnings only; enforcement is
  unchanged.
- Upgrade: the enclave reports every failure to decrypt a CompleteKeyLoad
  envelope as "CiphertextForRecipient rejected: could not decrypt it into a CA
  private key" and logs the cause inside the enclave as
  loadkey.complete.envelope_rejected. Anything that matches on the old texts
  needs the new one.
- API and authentication:
  - The Kerberos username and realm come from the KDC-issued ticket. The
    authenticator's realm, which the client chooses, used to be trusted, so any
    holder of a service ticket could authenticate as the same name in another
    realm. A mismatch is a 401 (auth.kerberos.realm_mismatch).
  - OIDC tokens are verified against a key set that refetches the JWKS at most
    once per 30 s, where any caller could make each forged token trigger an IdP
    request. An IdP key rotation can take up to 30 s to be honoured.
  - The application/json requirement on /sign stops a hostile web page from
    sending a signing request with a visitor's Kerberos credentials.
  - One listener failing stops the process, so the cleartext /health can no
    longer report healthy while /sign is down. Idle per-principal rate limiters
    are evicted, and /health staleness is logged once per transition.
- Signer:
  - The attestation RSA key is single-use: it is replaced after every
    CompleteKeyLoad, success or failure, and every envelope failure looks the
    same to the host. Together these close a CMS/CBC padding oracle through
    which a compromised host could decrypt the CA key it relays. A failed
    CompleteKeyLoad needs a new BeginKeyLoad, which cerberus-api already sends.
  - nitro-enclaves-sdk-go 1.2.2 refuses an envelope with bytes appended after
    it, where they used to be dropped and the envelope still decrypted.
- Authorization and LDAP:
  - An ldap_groups binding matches only groups resolved by the backend it names,
    so a group in one directory can no longer satisfy a binding meant for
    another.
  - Startup warns (config.ldap.srv_system_roots) when an srv: backend uses TLS
    without tls.ca_file.
  - Principal, group and member names pass one check, applied at config load, to
    the /sign body and to the authenticated username.
  - The policy fingerprint covers the OIDC claim settings and each LDAP
    backend's routing and query fields, so editing them invalidates cssh's
    cached certificates.
  - A cancelled request no longer fails the LDAP lookups that share its fetch,
    and a uid matching several entries is a query error rather than a dead
    connection.
- New, opt-in: KMS_POLICY_CANARY_PATH names a throwaway ciphertext under the CA
  key's CMK. After the attested Decrypt, cerberus-api tries to decrypt it
  without attestation and stops unless KMS refuses, that is unless the key
  policy really requires attestation (keyload.canary.*). See
  docs/kms-attestation-policy.md.
- cssh and cerberus-session:
  - OIDC tokens and client secrets reach curl on stdin, never on its command
    line.
  - Text from the server or the IdP is stripped of terminal escape sequences
    before it is printed, and no curl call follows a redirect to anything but
    https.
  - An option given without its value exits 2 instead of looping, cssh no longer
    changes the permissions of key directories it did not create, and renewal
    never prompts.
- cerberus-vsock-watch:
  - The LSM path kills a process only on a Blockworthy verdict, from outside the
    API's slice, with the slice's cgroup re-checked at that moment.
  - A detector that stops raises an alert, a connect whose address cannot be
    read is reported instead of dropped, and ring-buffer reserve failures are
    counted and alerted on.
  - Slack alerts escape attacker-chosen exe paths, logged webhook and heartbeat
    errors carry only scheme://host, and the local alert record is written
    independently of the webhook, which is retried and deduplicated over 30 s.
  - The LSM gate's effective mode is published in
    /run/cerberus-vsock-watch/lsm-status (--lsm-status-file).
  - The enclave CID and port are set at load time from the constants package,
    and make vsock-watch-bpf-check, run in CI, proves the committed BPF objects
    are a byte-for-byte build of their sources with the pinned clang 18.1.3.
  - The LSM guard no longer hangs on a ring-buffer read error.
- Dependencies in ssh-cert-api and ssh-cert-signer: aws-sdk-go-v2/config 1.33.18
  -> 1.33.21 and service/kms 1.62.6 -> 1.63.0. In ssh-cert-signer:
  nitro-enclaves-sdk-go 1.2.1 -> 1.2.2.
- docs/THREAT-MODEL.md, docs/RUNBOOK.md and docs/kms-attestation-policy.md
  follow each fix.
- govulncheck reports no vulnerabilities in any module.
- Not yet verified on a Nitro host: that the rebuilt BPF objects load and
  attach, that vsock-watch starts under its new sandboxing, the 32-bit
  socketcall audit rule, and the key load end to end with the single-use
  attestation key. The canary's assumptions about KMS have not been checked
  against live KMS.
* Tue Nov 17 2026 Paul Kilar <pkilar@gmail.com> - 0.16.0-1
- The enclave signer now reaches the Nitro Security Module through the NSM
  driver in nitro-enclaves-sdk-go 1.2.1, and github.com/hf/nsm, which has had no
  commits since 2022, is gone. Minor rather than patch: code that runs inside
  the enclave changed, so the EIF has to be rebuilt and its PCR0 changes. The
  API, the client and vsock-watch carry no change: certificate issuance,
  authorization, the enclave protocol and the configuration surface are all
  untouched.
- Upgrade: the new driver runs only in an EIF built from this release. Where the
  KMS key policy is conditioned on PCR0, update it to the new PCR0
  (pcr-manifest-<arch>.json) BEFORE the new EIF is deployed.
- ssh-cert-signer talks to the NSM through
  github.com/pkilar/nitro-enclaves-sdk-go/nsm, the driver the SDK gained in
  1.2.0, in place of github.com/hf/nsm. /dev/nsm is opened read-write, as the
  official Rust NSM library opens it, where hf/nsm opened it read-only. Nothing
  in the configuration changes.
- A refusal by the NSM is reported as "NSM attestation request failed: nsm:
  request failed: <code>" where it read "NSM returned error: <code>". Anything
  that matches on the old text needs the new one.
- NSM replies are decoded strictly. An attestation document of no bytes is
  refused inside the enclave and no longer handed to the host, and a request
  sent after the session has closed returns an error where hf/nsm panicked.
- Attestation document generation is covered by tests for the first time,
  against a fake NSM device: the request must carry the enclave's public key and
  nothing else.
- The driver has run against a real NSM. On a Nitro instance the SDK's nsm-check
  passes all nine of its checks, and the signer's EIF was tested there before
  this release.
- Dependencies in ssh-cert-signer: nitro-enclaves-sdk-go 1.1.0 -> 1.2.1 and
  fxamacker/cbor 2.9.3 -> 2.10.0. hf/nsm is removed, and with it the old modules
  only it pulled in: go.sum is 31 lines shorter.
- docs/THREAT-MODEL.md follows: the nitro-enclaves-sdk-go fork now supplies the
  NSM driver as well as the CMS parser, and SC-3 names the new pin.
- govulncheck reports no vulnerabilities in any module.
* Sun Nov 15 2026 Paul Kilar <pkilar@gmail.com> - 0.15.2-1
- A security rebuild on Go 1.27.4 and a dependency refresh. The API and the signer
  carry no change beyond their toolchain and dependencies: certificate issuance,
  authorization, the enclave protocol and the configuration surface are all
  untouched, so a server-side upgrade needs nothing but the new packages.
- The Go toolchain moves from 1.27.3 to 1.27.4 in all three modules, which clears
  GO-2026-6859: an HTTP/1 server crash caused by a header race in net/http's
  MaxBytesReader. ssh-cert-api wraps the /sign request body in
  http.MaxBytesReader, so the API sits on the affected path, and govulncheck
  reported the advisory as called from all three modules. The binaries are
  statically linked, so the fix arrives only with rebuilt packages: 0.15.1 builds
  keep the 1.27.3 net/http whatever Go the host has installed.
- golang.org/x/crypto 0.58.0 -> 0.59.0 and golang.org/x/sys 0.49.0 -> 0.50.0 in
  all three modules. x/crypto 0.59.0 refuses to sign an SSH certificate with no
  principals, which OpenSSH would accept for any user. Issuance does not change:
  the enclave signer already refused an empty principals list before signing. Two
  cerberus-session test fixtures that built principal-less certificates now carry
  a principal.
- Dependencies: AWS SDK v2 refresh in both service modules: core 1.47.5 -> 1.48.0,
  kms 1.62.2 -> 1.62.6 (the attested Decrypt the host performs on the enclave's
  behalf), config 1.33.13 -> 1.33.18, credentials 1.20.13 -> 1.21.0, sts 1.51.6
  -> 1.52.0, imds 1.20.5 -> 1.20.9, smithy-go 1.28.7 -> 1.28.9, plus the signin,
  sso, ssooidc, v4a, presigned-url, accept-encoding, configsources and endpoints
  set. ssh-cert-api additionally moves go-jose/v4 4.1.8 -> 4.1.9 and
  golang.org/x/sync 0.24.0 -> 0.25.0.
- govulncheck reports no vulnerabilities in any module.
* Mon Nov 09 2026 Paul Kilar <pkilar@gmail.com> - 0.15.1-1
- A security rebuild on Go 1.27.3, a packaging build fix, and a dependency
  refresh. The API and the signer carry no change beyond their toolchain and
  dependencies: certificate issuance, authorization, the enclave protocol and the
  configuration surface are all untouched, so a server-side upgrade needs nothing
  but the new packages.
- The Go toolchain moves from 1.27.2 to 1.27.3 in all three modules, which clears
  GO-2026-6809 (CVE-2026-111943): crypto/x509 now refuses a denylist of
  compromised intermediate certificates in Certificate.Verify, covering hosts
  whose system trust store has not been updated to distrust them. govulncheck
  reported it as called from all three modules; in the API it sits under every
  TLS connection the service verifies -- KMS, including the attested Decrypt, the
  OIDC issuer and LDAP. The binaries are statically linked, so the fix arrives
  only with rebuilt packages: 0.15.0 builds keep the 1.27.2 crypto/x509 whatever
  Go the host has installed.
- The golang BuildRequires floor drops from 1.26 to 1.24. The old floor stopped
  dnf builddep on anything but each distribution's newest release, so a RHEL 9.7
  or Amazon Linux 2023.10 host could not build these RPMs at all; RHEL 9.6 and
  later, all of RHEL 10 and Amazon Linux 2023.10 and later now can, while RHEL
  9.5 stays below the floor on purpose. The distribution's golang only bootstraps
  the build -- %build sets GOTOOLCHAIN=auto and fetches the Go that go.mod pins --
  so the floor never chose the compiler that produced the binaries.
- CI builds and lints every packaging/targets.tsv target on a runner of its own
  architecture for each pull request and push to main, so a packaging regression
  fails CI instead of surfacing at the next hand-run build-in-container.sh.
- Dependencies: golang.org/x/net 0.60.0 -> 0.62.0, mdlayher/vsock 1.3.0 -> 1.4.0
  (the host-to-enclave transport) and mdlayher/socket 0.7.0 -> 0.8.0 in all three
  modules, and golang.org/x/sync 0.23.0 -> 0.24.0 in the root and signer modules.
  AWS SDK v2 refresh in both service modules: core 1.47.3 -> 1.47.5, kms 1.61.4
  -> 1.62.2 (the attested Decrypt the host performs on the enclave's behalf),
  config 1.33.9 -> 1.33.13, credentials 1.20.9 -> 1.20.13, sts 1.51.4 -> 1.51.6,
  imds 1.20.3 -> 1.20.5, smithy-go 1.28.5 -> 1.28.7, plus the signin, sso,
  ssooidc, v4a, presigned-url, accept-encoding, configsources and endpoints set.
  ssh-cert-api additionally moves go-jose/v4 4.1.5 -> 4.1.8, which go-oidc uses
  to verify OIDC tokens.
- govulncheck reports no vulnerabilities reachable from any module.
* Mon Oct 19 2026 Paul Kilar <pkilar@gmail.com> - 0.15.0-1
- Packaging correctness, one client warning, and a dependency refresh. The API and
  the signer carry no change beyond their dependencies: certificate issuance,
  authorization, the enclave protocol and the configuration surface are all
  untouched, so a server-side upgrade needs nothing but the new packages. No RPM
  upgrade note this time -- the conffile fix below is Debian-only, because this
  packaging already had the behaviour it restores.
- cssh warns on stderr before connecting when the certificate carries
  permit-session-renewal@cerberus but cerberus-session is not on PATH. That
  combination silently drops the renewal bridge, and the failure otherwise
  surfaces only later and elsewhere, as "this session has no renewal bridge" from
  logsh on the server. The session still opens; only renewal is unavailable. The
  certificate's extension list is parsed once and shared with the login-as check,
  so a connect still makes one ssh-keygen call.
- build-rpm.sh staged its working-tree packaging/ overlay with "cp -a packaging"
  onto a directory git archive had already created, so the overlaid files landed
  at packaging/packaging/ where this spec never looks, and every source tarball
  carried a duplicate copy of the packaging tree. It now merge-copies the
  contents, as the Debian and Arch builders already did. Build-time only: a build
  from a clean checkout was never affected, since the tracked copies come out of
  git archive either way.
- The Debian package stopped shipping /etc/profile.d/cssh.sh as a dpkg conffile,
  which froze it once an admin edited it. This packaging is the reference for that
  fix and is unchanged: cssh.sh stays a plain (non-%config) file that rpm replaces
  on every upgrade, and cerberus-env.sh stays %config(noreplace) so operator edits
  survive. Both halves were verified with the real packages: with both files
  edited by hand, cssh.sh comes out byte-identical to the shipped 0.15.0 script
  (rpm keeps no .rpmsave for a non-config file) while the cerberus-env.sh edit is
  kept and the new default is written as .rpmnew; with neither edited, both take
  the new shipped content.
- rsync is documented as a prerequisite for build-deb.sh and build-arch.sh. Both
  fall back to it when the tree is not a usable git work tree -- an exported
  tarball, or a worktree whose .git the build cannot follow -- and only
  build-rpm.sh said so.
- ssh-cert-api is tidy again after the root module's x/crypto bump. The submodules
  replace the root, so MVS selected a version their own go.sum did not carry and
  every ssh-cert-api CI leg failed with "updates to go.mod needed"; x/crypto and
  x/sys now move in all three modules together.
- docs: the stale "noarch" descriptions of cerberus-client are corrected across
  the three packagings and the runbook, and docs/cssh.md states the upgrade
  contract for cssh.sh and cerberus-env.sh in each format's own terms rather than
  only this one's.
- Dependencies: golang.org/x/crypto 0.57.0 -> 0.58.0 and golang.org/x/sys 0.48.0
  -> 0.49.0 in all three modules. AWS SDK v2 refresh in both service modules: core
  1.47.1 -> 1.47.3, kms 1.61.2 -> 1.61.4 (the attested Decrypt the host performs
  on the enclave's behalf), config 1.33.7 -> 1.33.9, credentials 1.20.7 -> 1.20.9,
  sts 1.51.2 -> 1.51.4, imds 1.20.1 -> 1.20.3, smithy-go 1.28.1 -> 1.28.5, plus
  the signin, sso, ssooidc, v4a, presigned-url, accept-encoding, configsources and
  endpoints set. ssh-cert-api additionally moves prometheus/client_golang 1.24.1
  -> 1.25.0 and prometheus/common 0.71.0 -> 0.72.0.
- CI and "make test-cssh" gain tests/cssh_renewal_bridge_test.sh, run under bash
  and zsh beside the existing sidecar, login-as and extend suites.
- govulncheck reports no vulnerabilities reachable from any module.
* Wed Oct 14 2026 Paul Kilar <pkilar@gmail.com> - 0.14.0-1
- Session renewal for the cssh client, and the October Go security batch. The API
  and the signer carry no change beyond their dependencies: certificate issuance,
  authorization and the enclave protocol are untouched, and no server-side
  configuration changes. UPGRADE NOTE: cerberus-client is no longer noarch,
  because it now ships a compiled helper.
- cssh --extend renews the certificate of the session you are already in, taking
  no hostname, account or session id. It needs a certificate carrying both empty
  flag extensions permit-session-renewal@cerberus and
  terminate-on-cert-expiry@cerberus; the remote command delegates to "logsh
  extend", which asks the privileged session supervisor to move the running
  session's deadline.
- The new cerberus-session helper does the local half. It creates a private Unix
  socket, forwards it through the active SSH connection, and removes its local
  files when ssh exits; authentication, signing and proof of possession of the
  original key all stay on the workstation, so no credential and no private key
  is ever sent to the destination. The bridge pins the original certificate's
  serial, public key, CA and requested principal or mode (including a mapped mode
  such as root-ro), signs a domain-separated nonce with the original key, and
  writes each fresh certificate to a private file. Renewal therefore cannot widen
  a running session: a failed authentication or a changed certificate identity
  leaves the existing deadline in effect.
- Renewable sessions disable SSH connection multiplexing. Request concurrency,
  agent signing and authentication lifetime are all bounded, and signing
  subprocesses are terminated when a renewal is cancelled.
- The destination's sshd needs AcceptEnv CERBERUS_RENEW_SOCKET,
  AllowStreamLocalForwarding remote, and AllowTcpForwarding remote with
  PermitListen none in the applicable Match block. OpenSSH 10.5 gates remote
  Unix-socket forwarding on the TCP forwarding permission, so AllowTcpForwarding
  no blocks the bridge, while PermitListen none keeps remote TCP listeners
  refused. See docs/cssh.md for the full recipe.
- UPGRADE NOTE: cerberus-client is now an architecture-specific subpackage rather
  than noarch, because it installs /usr/bin/cerberus-session beside the cssh
  profile script. A mirror or deployment pipeline that assumed one noarch client
  package has to fetch the per-architecture build instead. The Debian and Arch
  packagings made the same change.
- The Go toolchain is pinned to 1.27.2 and golang.org/x/net raised to v0.60.0 in
  all three modules, which clears the October advisory batch (GO-2026-6603, 6605,
  6607, 6608, 6610, 6611, 6613 and 6617): eight vulnerabilities govulncheck
  reported as called, in net/http, net/http/internal/http2, net/textproto and
  crypto/tls.
- CI moves golangci-lint to v2.14.0 and builds gosec against golang.org/x/tools
  v0.50.0. Go 1.27.2 emits export-data version 5, which no released gosec and no
  earlier golangci-lint can read, so both gates failed on the toolchain bump with
  import errors rather than findings.
- SECURITY.md states how to report a vulnerability -- GitHub private reporting or
  the maintainer's address, never a public issue -- and that only the latest
  release receives fixes.
- .oss-scanner/ adds the build environment and threat-model summary used by
  Anthropic's OSS Scanner, which builds the image with the network on and then
  analyses it with the network off.
- AWS SDK v2 refresh in both service modules: core 1.47.0 -> 1.47.1, kms 1.61.0
  -> 1.61.2 (the attested Decrypt the host performs on the enclave's behalf),
  config 1.33.5 -> 1.33.7, credentials 1.20.5 -> 1.20.7, sts 1.51.0 -> 1.51.2,
  imds 1.20.0 -> 1.20.1, plus the signin, sso, ssooidc, v4a, presigned-url,
  configsources and endpoints set. ssh-cert-api additionally moves
  go-ldap/ldap/v3 to 3.4.15 and golang.org/x/sync to 0.24.0.
- CI gains tests/cssh_extend_test.sh, run under bash, zsh and sh beside the
  existing sidecar and login-as suites.
- govulncheck reports no vulnerabilities reachable from any module.
* Tue Sep 22 2026 Paul Kilar <pkilar@gmail.com> - 0.13.0-1
- Identity-scoped access, and a fix for a setting that silently did nothing. Both
  new features are opt-in and an existing configuration behaves exactly as
  before, with one exception: a service_principal set to a bare hostname now
  refuses to start, because that value could never have matched a keytab entry.
- allowed_principals mapping targets may now be the reserved "$self", which
  issues the requesting user's own short uid instead of a fixed name.
  "- root: $self" gives each member of a group a certificate naming them
  individually, so sshd's AuthorizedPrincipalsFile can map humans onto a shared
  account and every login is attributable in the host's own auth log.
- $self resolves through the same gate as self_principal (enabled, the realms
  allowlist and the deny list), so no uid becomes issuable that
  "self_principal: true" could not already obtain, and a group using it while
  that block is disabled is refused at config load. A caller the gate refuses is
  a coverage miss, so the next group alphabetically still gets a turn, logged as
  authz.self_target.ineligible at Debug; it is never a silent grant.
- certificate_rules.login_as_issued marks a group's certificates with the
  reserved flag extension login-as-principal@cerberus. sshd ignores it; cssh
  reads it as "log in as this certificate's single principal, not the name
  typed", which lets a requested name act as a mode selector: cssh root-ro@host
  against a "root-ro: $self" mapping connects you to your own account. It is
  applied only to single-principal certificates, announced on stderr when the
  login name changes, and skipped for --sign-only. The extension name is
  reserved; config load refuses a group that sets it through static_attributes.
- /sign now refuses a requested principal beginning with "$". Config already
  reserved the prefix on the requestable side of a mapping, but a group granting
  "*" matched any requested name and would otherwise have issued a certificate
  for a principal literally called "$self".
- service_principal now selects the keytab entry that decrypts incoming service
  tickets. It was passed to gokrb5's client-side SName option, which server-side
  verification never reads, so the setting had no effect and a client reaching
  the API under a name other than the keytab's SPN failed with "matching key not
  found in keytab". UPGRADE NOTE: a bare hostname is now refused at config load,
  since it can never match a two-component HTTP/ keytab entry. Give it a full
  service principal such as "HTTP/cerberus.example.com", optionally suffixed
  with a realm.
- Rollout order for the new features: upgrade cerberus-client before enabling a
  mapping, because an older cssh re-signs on every call once the server rewrites
  a requested name, and move every API instance to the new configuration
  together so clients see one policy fingerprint.
- AWS SDK v2 refresh in both service modules: core 1.46.0 -> 1.47.0, kms 1.59.0
  -> 1.61.0 (the attested Decrypt the host performs on the enclave's behalf), sts
  1.49.0 -> 1.51.0, imds 1.19.2 -> 1.20.0, config to 1.33.5 and credentials to
  1.20.5, plus the signin, sso, ssooidc, v4a, presigned-url, configsources and
  endpoints set.
- CI gains tests/cssh_login_as_test.sh, run under both bash and zsh beside the
  existing sidecar suite.
- govulncheck reports no vulnerabilities reachable from any module.
* Tue Sep 08 2026 Paul Kilar <pkilar@gmail.com> - 0.12.1-1
- Dependency-only release. No behavioural change to the API, the signer,
  vsock-watch, or the cssh client, and no configuration change: upgrading from
  0.12.0 needs nothing beyond installing the new packages.
- OIDC dependency refresh on the bearer-token authentication path:
  coreos/go-oidc/v3 to 3.21.0 and go-jose/v4 to 4.1.5, the latter being the JWS
  verification used to validate access tokens.
- golang.org/x/crypto 0.55.0 -> 0.57.0 across all three modules, plus x/net to
  0.59.0, x/sync to 0.23.0, x/sys to 0.48.0, x/oauth2 to 0.37.0 and x/time to
  0.16.0.
- AWS SDK v2 refresh in both service modules: core to 1.46.0, config to 1.33.3,
  kms to 1.59.0 (the attested Decrypt path), and the accompanying credentials,
  imds, endpoints, v4a, presigned-url, signin, sso, ssooidc and sts indirect set.
- mdlayher/socket to 0.7.0, under the VSOCK transport both services use.
- The sweep that closes this release moves all three modules together rather than
  one at a time. The submodules replace github.com/pkilar/cerberus with ../, so
  MVS folds the root's requirements into their builds and a shared dependency
  raised in one module alone breaks the other two. It also brings each
  submodule's stale github.com/pkilar/cerberus pin from v0.10.6 up to v0.12.0;
  the replace directive means that version never affected a build, but it had
  drifted three releases behind what the code is written against.
- govulncheck reports no vulnerabilities in any module. Nothing in this release
  is advisory-driven.
* Fri Sep 04 2026 Paul Kilar <pkilar@gmail.com> - 0.12.0-1
- allowed_principals entries may now be a "requested: issued" map, not just a
  plain name. A group can map "root: global-root", so a user asks for root and
  receives a certificate whose only principal is global-root. Casbin policy is
  keyed on the requested name alone, so a mapping target is not requestable
  unless a plain entry or "*" also covers it, and a mapped certificate never
  carries the requested name alongside the issued one.
- cssh survives requested != issued. A mapped certificate's principal list is no
  longer a record of what was asked for, so cssh records the serial, policy
  fingerprint and requested set in <privkey>-cert.requested and compares against
  that. Upgrade the client BEFORE enabling mapping on the server: a cssh without
  the sidecar re-signs on every invocation instead of reusing its cache.
- Policy changes invalidate client caches. config.PolicyFingerprint() (a SHA-256
  over groups, strip_realms and self_principal only -- never keytab, TLS, LDAP or
  OAuth material) is returned on every /sign success and by the new
  authenticated, limiter-exempt GET /policy. cssh probes it only after every
  local check says "reuse" and never prompts, so a certificate issued under a
  superseded policy cannot ride out its validity window.
- New optional plain-HTTP listener for /health and /metrics, for scrapers and
  load balancers that cannot present the CA's TLS trust. Configured under
  observability_http:; off by default, binds 127.0.0.1 rather than all
  interfaces, and listens on 9109. Both endpoints remain on the HTTPS listener as
  well -- this adds a route to them, it does not move them. The listener builds
  its own mux carrying only those two paths, so /sign and /policy are absent from
  it entirely and no Kerberos ticket or OIDC bearer token can be sent to it in
  cleartext. A non-loopback bind logs config.observability_http.exposed at
  startup, and a port equal to the one in listen is refused at config load rather
  than surfacing as an opaque "address already in use".
- The cssh certificate cache is now tested. Ten cases drive the real cssh
  function against real ssh-keygen-minted certificates under both bash and zsh,
  covering the sidecar's v1 and v2 record formats, the serial-mismatch fallback,
  and the removal of a record that could not be refreshed.
* Wed Sep 02 2026 Paul Kilar <pkilar@gmail.com> - 0.11.0-1
- build-rpm.sh was BROKEN in 0.10.6 and is repaired. 0.10.6 added Source1 and
  Source2 (the sysusers.d fragments) to the spec, but build-rpm.sh never staged
  them into SOURCES/, so rpmbuild failed with "cannot stat". The script now
  derives the SourceN list from the spec itself, so adding a Source3 later cannot
  silently break the build again.
- New multi-distro container build layer: packaging/build-in-container.sh builds
  a target's packages in a clean container and optionally lints them, driven by
  packaging/targets.tsv (fedora, rhel9, rhel10, amazonlinux2023, debian-bookworm,
  arch). The container supplies the DISTRIBUTION and the host supplies the
  ARCHITECTURE -- nothing is emulated or cross-compiled, which is what keeps
  dependency generation correct. Exposed as make package-<target>,
  make lint-package-<target> and make packages-all.
- cerberus-signer-eif is now built automatically when the working tree holds the
  CA key material the EIF is made from (ssh-cert-signer/ca_key.enc and
  ca_key.pub) rather than only when --eif was passed. A tree without them (CI,
  upstream, a clean checkout) is unaffected. --no-eif opts out; --eif still names
  one explicitly. Detection is shared across the RPM, Debian and Arch packagings
  via packaging/eif-detect.sh so it cannot drift between them.
- The build REFUSES a ca_key.enc that is really a plaintext private key. `make
  encrypt-ca-key` deliberately preserves the plaintext when the KMS call fails,
  so a tree can hold one, and nothing downstream re-checked it: the signer
  Makefile only tested that it was non-empty and the Dockerfile COPYs whatever is
  there, so an unencrypted CA key would have been baked into the EIF and
  published inside the package.
- The PCR manifest (pcr-manifest-<arch>.json) is saved next to the built packages
  in rpmbuild/RPMS/, and collected into dist/<target>/<arch>/ by
  build-in-container.sh. A PCR-conditioned KMS key policy has to be updated to
  the new PCR0 BEFORE the new EIF is deployed.
- rpmlint filters, each with a stated justification, so the lint gate is usable:
  statically-linked-binary (pure Go, CGO_ENABLED=0), domain vocabulary spelling,
  the deliberate 0640 env files and 0750 config/log directories, the explicit
  krb5-libs dependency, and for cerberus-signer-eif the no-binary finding (the
  package ships an EIF and the executable lives inside the image, where rpmlint
  cannot see it). The no-binary filter is scoped to that subpackage so it cannot
  hide a genuinely missing binary elsewhere.
- `make eif` builds the EIF for the host architecture instead of attempting both.
  nitro-cli assembles the image around blobs that exist only for the host arch,
  so the previous eif-amd64 + eif-arm64 default always produced one image and one
  error; off-native targets now refuse with an explanation. The enclave binary is
  no longer cross-compiled for the architecture this host cannot package
  (build-all still does both).
- .gitignore now covers the bare plaintext ca_key, not just ca_key.*, which
  `ssh-keygen -f ca_key` and a failed encrypt-ca-key both leave behind.
- Built with Go 1.27. No distribution ships it yet, so the build sets
  GOTOOLCHAIN=auto to fetch it, overriding the GOTOOLCHAIN=local baked into the
  official golang images. Binaries stay statically linked with no new library
  dependencies, so the packaged artifacts are unchanged in shape.
- Dependency refresh across all three modules: AWS SDK v2 (config 1.32.40 ->
  1.33.1, KMS 1.56.0 -> 1.57.1, plus the indirect set), golang.org/x/net 0.57.0
  -> 0.58.0, x/sync 0.21.0 -> 0.22.0, protobuf 1.36.11 -> 1.36.12, prometheus
  client_model/common/procfs, and fxamacker/cbor 2.9.2 -> 2.9.3 in the signer's
  CMS envelope parser. govulncheck reports no vulnerabilities in any module.
- Supported distributions in the package description no longer list RHEL 8, which
  is EOL. Amazon Linux 2023, Fedora and RHEL 9+ are the supported targets.

* Mon Aug 31 2026 Paul Kilar <pkilar@gmail.com> - 0.10.6-1
- Ship sysusers.d fragments so the packages install on rpm >= 6. Six %%files
  entries carry %%attr(...,cerberus,...) / %%attr(...,cerberus-audit,...), which
  rpm 6 turns into Requires: user()/group(); only a packaged sysusers.d file
  emits the matching Provides, so cerberus-api and cerberus-vsock-watch were
  uninstallable on current Fedora ("nothing provides user(cerberus)"). Older rpm
  (4.16, 4.20) does not generate the dependency, which is why this went
  unnoticed. The explicit account creation in %%pre is retained alongside the
  shipped file: on RHEL 9 %%sysusers_create_compat expands to nothing and rpm has
  no native sysusers handling, so the file alone would leave the account
  uncreated and every %%attr path root-owned.
- Committed Version/pkgver fields are now obvious placeholders rather than stale
  real-looking versions, so a bare rpmbuild fails visibly rather than carrying an
  unexpanded macro into %%setup.
- Repair the malformed 0.10.5 entry in the Debian changelog (missing trailer).
- Dependency updates: aws-sdk group bumped in ssh-cert-api and ssh-cert-signer.
* Mon Aug 17 2026 Paul Kilar <pkilar@gmail.com> - 0.10.5-1
- Ship the config template as %{_datadir}/cerberus/config.yaml.example instead
  of %%config(noreplace) %{_sysconfdir}/cerberus/config.yaml.example. Nothing
  reads the file -- operators copy it to config.yaml -- so marking it
  noreplace froze it: once an admin touched it, upgrades left it alone and
  newly added options never surfaced. As ordinary package data it is refreshed
  on every upgrade. Mode is now 0644; a restricted mode is anomalous under
  %{_datadir} and the template carries no secrets.
- cerberus-api still owns %{_sysconfdir}/cerberus (0750 root:cerberus). It was
  previously created only as a side effect of installing the template into it,
  and remains where the operator's config.yaml belongs.
* Thu Jul 23 2026 Paul Kilar <pkilar@gmail.com> - 0.10.4-1
- Reduce cerberus-vsock-watch alert noise on a cerberus-api.service
  restart: a third real restart chaos test on the same RHEL 10 host
  (verify-vsock-watch-hardware.sh) confirmed 0.10.3's Indeterminate
  downgrade was working correctly (the reported failure was actually a
  bug in the verification script, since fixed, that didn't distinguish
  Anomalous from Indeterminate alerts) -- but showed the Indeterminate
  alert still fires on essentially every restart, which is safe but
  noisy. Allowlist.Classify's single cgroup recheck is now a bounded
  retry loop (cgroupRevalidateAttempts/cgroupRevalidateInterval,
  default 10 attempts x 50ms) instead of one attempt, giving systemd's
  cgroup settling a real window to finish -- only on the rare mismatch
  path, not every event. The common case now resolves cleanly to
  Expected with no alert at all; the Indeterminate safety net (never
  Blockworthy) remains for whatever residual timing variance exceeds
  the retry budget. See docs/vsock-connect-detection.md §4.1.
* Thu Jul 23 2026 Paul Kilar <pkilar@gmail.com> - 0.10.3-1
- Fix a second round of a real false-positive in cerberus-vsock-watch,
  found via a second real cerberus-api.service restart chaos test on a
  real RHEL 10 host (verify-vsock-watch-hardware.sh): 0.10.2's uncached
  recheck reduced but did not fully close a cgroup-mismatch false
  positive, because a single immediate recheck can still race systemd's
  own cgroup settling during a restart. Allowlist.Classify now
  downgrades a cgroup mismatch that survives the recheck to
  Indeterminate (exe/uid already matched, so this isn't "any random
  process") rather than Anomalous -- it still alerts at critical
  severity, but is deliberately never Blockworthy, so --block cannot
  SIGKILL the legitimate, freshly-restarted ssh-cert-api over a
  cgroup-settling timing race. A genuine attacker satisfying the same
  narrow bar (matching exe and uid, wrong cgroup) is still loudly
  alerted on, just not auto-killed by this signal alone. See
  docs/vsock-connect-detection.md §4.1.
* Thu Jul 23 2026 Paul Kilar <pkilar@gmail.com> - 0.10.2-1
- Fix a real false-positive in cerberus-vsock-watch found via a live
  cerberus-api.service restart chaos test on a real RHEL 10 host
  (verify-vsock-watch-hardware.sh): Allowlist's cached expected cgroup
  inode can go stale across a restart that changes the unit's cgroup
  (systemd may rmdir+recreate an empty transient cgroup between stop and
  start), misclassifying the newly-restarted, perfectly legitimate
  ssh-cert-api as Anomalous for up to the 5s cache window -- and, with
  the opt-in --block reactive-kill enabled, killing it outright.
  Allowlist.Classify now does one uncached re-check (refreshUID/
  refreshCgroupID) before declaring a uid or cgroup mismatch Anomalous;
  a genuinely wrong uid/cgroup still mismatches on the fresh lookup, so
  this only closes the cache-timing false positive, not the actual
  security check. See docs/vsock-connect-detection.md §4.1.
* Thu Jul 23 2026 Paul Kilar <pkilar@gmail.com> - 0.10.1-1
- Fix cerberus-vsock-watch missing auditctl on RHEL 10: that release split
  the classic audit userspace tooling so auditctl (needed by TamperWatch's
  AuditRulePresent check, vsockwatch/tamper.go) ships in a separate
  audit-rules package rather than the base audit package. The vsock-watch
  subpackage now also Requires audit-rules when %{rhel} >= 10; Amazon Linux
  2023, Fedora, and RHEL 9 are unaffected (audit alone is still
  sufficient there). No functional change to any other subpackage.
* Wed Jul 22 2026 Paul Kilar <pkilar@gmail.com> - 0.10.0-1
- New cerberus-vsock-watch subpackage: a detective control for SIGN-1
  (docs/THREAT-MODEL.md) — a compromised host with root access can dial the
  enclave's VSOCK listener directly, bypassing ssh-cert-api's Casbin
  authorization entirely, and mint certificates for arbitrary principals.
  This does not close that gap (no host-side control fully can — see
  docs/vsock-connect-detection.md §7) but makes exploitation observable:
  two independent detectors (an auditd rule correlating SYSCALL/SOCKADDR
  records, and an eBPF probe on the syscalls:sys_enter_connect tracepoint)
  each classify every AF_VSOCK connect to the enclave against an allowlist
  of the known-good ssh-cert-api process (exe path, service-account uid,
  and — best-effort — cgroup), and ship a critical alert for anything else.
  Also watches for the auditd rule itself disappearing (a
  "detector tampering" meta-alert) and can ping an external heartbeat
  endpoint so a monitoring system outside this host notices if the watcher
  goes silent. Runs as its own cerberus-audit service account, distinct
  from cerberus-api's, so compromising the API service alone does not also
  blind the watcher. See docs/vsock-connect-detection.md.
* Fri Jul 10 2026 Paul Kilar <pkilar@gmail.com> - 0.9.0-1
- LDAP backends can now discover servers via DNS SRV records (srv: block with
  tls_mode) and fail over across them per RFC 2782, in addition to a fixed
  url:.

* Thu Jul 09 2026 Paul Kilar <pkilar@gmail.com> - 0.8.0-1
- cssh OIDC device-code login (cerberus-client): cssh can now authenticate to
  the signing API with an OIDC identity provider instead of Kerberos, via the
  OAuth 2.0 Device Authorization Grant (RFC 8628). Opt in per-shell with
  CSSH_AUTH=oidc or per-call with --oauth; the Kerberos path is unchanged by
  default. cssh prints a verification URL + user code, polls for the token, and
  sends it as an Authorization: Bearer header to /sign.
- The token (and, when the IdP grants offline_access, a refresh token) is cached
  at ~/.cache/cerberus/oidc-token.json (mode 0600) and refreshed silently, so
  the browser step happens once and later ssh/scp/rsync calls reuse or renew the
  token without re-prompting. A rejected token (HTTP 401) is refreshed and the
  request retried once. New site config lives in cerberus-env.sh: CSSH_OIDC_ISSUER,
  CSSH_OIDC_CLIENT_ID, CSSH_OIDC_SCOPE, CSSH_OIDC_AUDIENCE, CSSH_OIDC_TOKEN,
  CSSH_OIDC_CACERT, CSSH_OIDC_CLIENT_SECRET, CSSH_OIDC_OPEN. See docs/cssh.md.
* Thu Jul 09 2026 Paul Kilar <pkilar@gmail.com> - 0.7.0-1
- OIDC bearer-token authentication (optional, opt-in via the new top-level
  oauth: config block): the API now accepts Authorization: Bearer <JWT> from an
  OIDC identity provider (Okta, Azure AD, Google, Keycloak, any OIDC IdP) as a
  second authentication method alongside Kerberos/SPNEGO. The middleware
  dispatches on the Authorization scheme (Negotiate -> Kerberos, Bearer ->
  OIDC); when oauth is disabled the service behaves exactly as before.
- Tokens are validated entirely offline: issuer discovery at startup fetches and
  caches the JWKS (refreshed on key rotation); every request verifies the JWT
  signature, iss, aud, and exp/nbf/iat with a configurable clock-skew leeway.
  Accepted signing algorithms are restricted to an asymmetric allowlist
  (default RS256); none and any HMAC HS* algorithm are rejected at config load
  and again at verification to defeat algorithm-confusion attacks.
- Authorization for OIDC users comes from the token's groups claim, matched
  against a new per-group oidc_groups: binding (parallel to ldap_groups:). The
  username_claim plus a configured synthetic realm form the Username@Realm
  identity used for the cert KeyID, audit logs, and rate limiting. A group has
  exactly one membership source: members, ldap_groups, or oidc_groups.
- Server-side only in this release: there is no cssh device flow yet; callers
  send a token obtained out-of-band. See docs/RUNBOOK.md (OIDC / OAuth Bearer
  Authentication) and docs/THREAT-MODEL.md (OIDC-1..OIDC-6).
* Wed Jul 08 2026 Paul Kilar <pkilar@gmail.com> - 0.6.0-1
- New cerberus-client subpackage (noarch): installs the cssh SSH wrapper to
  /etc/profile.d/cssh.sh. cssh fetches a short-lived OpenSSH user certificate
  from the signing API with the caller's Kerberos credentials, caches it, and
  hands off to ssh(1). Requires openssh-clients, curl, jq, krb5-workstation.
  cssh.sh is plain code (replaced on upgrade so fixes always apply); site config
  (CERBERUS_URL/CERBERUS_CACERT) lives in the companion /etc/profile.d/
  cerberus-env.sh, shipped %config(noreplace) so operator edits survive upgrades.
  cssh also supports --sign-only: fetch/refresh the certificate without opening
  an ssh connection (silent by default; --verbose prints the cert path), so scp,
  rsync, sftp, and git reuse the pre-authenticated cert. The cache is principal-aware: cssh compares the
  cached cert's principals against the requested set and re-signs on a switch
  (principalA -> principalB), not only on expiry. First-time users need no
  setup: cssh generates a passphraseless ed25519 keypair when the key is missing
  (CSSH_AUTOGEN=0 to disable; a half-present key is left untouched, not clobbered).
- All-principals expansion: a /sign request may set all_principals: true to mint
  a cert for every principal in the user's first (alphabetical) group, instead
  of enumerating them. The API expands that group's finite allowed_principals
  and refuses a "*"-granting group (an unbounded set can't be enumerated). The
  cssh client exposes it as `cssh --sign-only --all-principals` (sign-only gated,
  mutually exclusive with --principals).
- Self-service certificates: an opt-in self_principal config block lets an
  authenticated user obtain a cert for their own short uid (jsmith@FOO.COM ->
  "jsmith") without group membership, constrained by a realm allowlist and a
  denylist that always includes "root". Granted two ways: explicitly via
  `cssh --self --sign-only`, and implicitly when a normal connect
  (`cssh jsmith@host` / `cssh host`) requests exactly the caller's own uid — the
  server verifies the requested principal equals the authenticated user. See
  docs/RUNBOOK.md and the config example.
- cssh hardened for bash AND native zsh: the optional --cacert is now passed
  via an explicit branch instead of the ${cacert:+...} idiom, which word-splits
  in bash but NOT in native zsh (curl would otherwise get "--cacert <path>" as a
  single mangled argument, breaking TLS to a private-CA API). Re-adds
  CERBERUS_CACERT support (dropped in an earlier revision), adds a --cacert
  per-call flag, a BSD/macOS `date -j` fallback for cert-expiry parsing, and an
  `id -un` fallback when $USER is unset.
- CA key generation moved to a RAM-backed tmpfs working dir (make encrypt-ca-key
  uses /dev/shm) so the plaintext CA key never touches durable storage on the
  default Linux path; falls back to the working dir + shred where /dev/shm is
  unavailable (docs/THREAT-MODEL.md SC-6).
- Realm stripping for static members: optional strip_realms config lets a listed
  realm's @REALM suffix be dropped before the members: match, so members can be
  enumerated by bare short name. Per-realm scoped; LDAP routing unaffected.
* Thu Jul 02 2026 Paul Kilar <pkilar@gmail.com> - 0.5.0-1
- Optional, opt-in cerberus-signer-eif subpackage: bundles a prebuilt
  Enclave Image File at /usr/share/cerberus/ssh-cert-signer.eif so a
  deployment can ship as a single artifact. Built ONLY when the RPM
  build is invoked with --define "eif_file <path>" (build-rpm.sh --eif);
  a default build is unchanged and still produces only cerberus-api and
  cerberus-signer. SECURITY: the EIF bakes in the KMS-encrypted CA key
  and the PCR0-pinned public key, so this package carries per-deployment
  CA key material and is per-architecture — distribute it only over an
  operator-controlled channel, never a shared or public repository.
- CA-key protection guardrails in ssh-cert-signer/Makefile: make
  encrypt-ca-key now REFUSES to overwrite existing ca_key/ca_key.pub/
  ca_key.enc (regenerating mints a different CA and would force
  re-distributing the public key to every SSH server); make clean no
  longer deletes CA key material; a new make clean-ca-key removes it
  explicitly for a deliberate rotation.
- Hardened encrypt-ca-key: a failed KMS encrypt no longer leaves a
  0-byte ca_key.enc and shreds the plaintext — the plaintext CA key is
  preserved on failure. Plaintext is securely deleted with shred (falling
  back to rm), and require-ca-files rejects an empty ca_key.enc.
* Wed Jul 01 2026 Paul Kilar <pkilar@gmail.com> - 0.4.0-1
- Host-mediated, attested KMS Decrypt: the enclave no longer has any
  network of its own and the standalone VSOCK KMS proxy is removed. The
  API host performs the attested kms:Decrypt on the enclave's behalf via
  a two-message BeginKeyLoad/CompleteKeyLoad handshake; the CA-key
  plaintext is never visible to the host and AWS credentials never enter
  the enclave. ACTION REQUIRED: the KMS key policy must require
  attestation for Decrypt (deny non-attested Decrypt) and grant the EC2
  instance role Decrypt; see docs/kms-attestation-policy.md.
- One-shot CA-key load gate: the CA identity is pinned on first load. A
  post-load swap to a different key is refused, a same-key reload is
  idempotent (the host re-drives the handshake on every restart).
- CA public-key pin baked into the EIF by default (CA_PUBLIC_KEY_PATH):
  a decrypted CA key whose public half does not match is refused.
- LDAP-backed RBAC (opt-in): Cerberus groups may resolve membership from
  LDAP, routed by Kerberos realm, with positive caching and fail-closed
  semantics for LDAP-backed groups.
- Configurable signer endpoint via CERBERUS_SIGNER_ENDPOINT
  (vsock://, tcp://, unix://).
- Structured slog events for key-load gate refusals; sentinel errors.
- Kerberos keytab path is now sourced only from keytab_path in
  config.yaml (the KERBEROS_KEYTAB_PATH env var is no longer read).
- STRIDE/DREAD threat model added (docs/THREAT-MODEL.md).
- Module paths renamed to canonical github.com/pkilar/cerberus/*.
- Go toolchain bumped to 1.26.4; AWS SDK and golang.org/x/crypto
  dependency refresh.

* Thu May 21 2026 Paul Kilar <pkilar@gmail.com> - 0.3.0-1
- Expose Nitro Enclave CPU and memory utilization as Prometheus metrics
  (sourced via NSM in-band describe-pcr; no host metrics).
- Switch ssh-cert-signer to github.com/pkilar/nitro-enclaves-sdk-go v1.1.0

* Thu May 21 2026 Paul Kilar <pkilar@gmail.com> - 0.2.0-1
- API rejects empty Principals; signer applies the same check as defense
  in depth.
- Config validation refuses zero or negative validity durations.
- Signer rejects SSH key inputs that carry authorized_keys-style prefix
  options or trailing data.
- Enclave-side ECDSA curve allowlist made explicit (P-256/P-384/P-521).

* Mon May 18 2026 Paul Kilar <pkilar@gmail.com> - 0.1.1-1
- Fix ARM64 install failure: drop the hardcoded ARCH=amd64 variable from
  /etc/sysconfig/cerberus-signer.

* Sun Mar 22 2026 Paul Kilar <pkilar@gmail.com> - 0.1.0-1
- Initial RPM packaging
- Separate subpackages for API and signer services
- Systemd integration with security hardening
- Enclave lifecycle management via run-enclave.sh wrapper
