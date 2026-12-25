# `cssh` — Cerberus-signed SSH wrapper

A small shell function that fetches a short-lived OpenSSH user certificate
from the Cerberus signing API and hands off to `ssh(1)`. It caches the cert
between runs and only re-signs when the cert is missing, expired, or about
to expire — so the typical interactive workflow (`kinit` once a day, then
`cssh` for every connection) hits the API only when necessary.

The cert is the **only** identity `cssh` uses. Agent keys and `IdentityFile`
entries from `~/.ssh/config` are ignored. Run plain `ssh` if you want a
different identity.

---

## Prerequisites

- A Kerberos TGT for the realm Cerberus authenticates against (`kinit`).
- `curl` built with GSS-API support (the system `curl` on RHEL / Amazon
  Linux / Debian / Ubuntu all qualify).
- `jq`.
- An ECDSA P-384 keypair at `~/.ssh/id_ecdsa` (override with `CSSH_PUBKEY`).
  Cerberus certifies only CNSA 1.0 keys: ECDSA P-384, ECDSA P-521, or RSA of
  3072 bits or more. Ed25519, ECDSA P-256, RSA-2048 and FIDO `sk-*` keys are
  refused. If you don't have a key at the default path, `cssh` generates a
  P-384 one for you on first use (disable with `CSSH_AUTOGEN=0`). An existing
  key is never replaced.
- The Cerberus API host's CA must be trusted by curl, either via the system
  trust store or by setting `CERBERUS_CACERT` to a CA bundle.

---

## Setup

Install `cssh` (see [Installing](#installing)), then export the Cerberus URL
once. The cacert is only needed if the API uses a private CA that isn't in your
system trust store.

```sh
export CERBERUS_URL=https://cerberus.example.com:8443
export CERBERUS_CACERT=/etc/pki/ca-trust/source/anchors/cerberus-ca.pem
```

| Variable              | Default                 | Purpose                                                         |
| --------------------- | ----------------------- | --------------------------------------------------------------- |
| `CERBERUS_URL`        | *(required)*            | Base URL of the signing API; must be `https://`. `/sign` is appended. |
| `CERBERUS_CACERT`     | system trust            | CA bundle to trust for the API's TLS cert.                      |
| `CSSH_PUBKEY`         | `~/.ssh/id_ecdsa.pub`   | Public key to sign; the path must end in `.pub`. The matching private key must exist. |
| `CSSH_REFRESH_BEFORE` | `300`                   | Re-sign if cert expires within this many seconds.               |
| `CSSH_PRINCIPALS`     | *(unset)*               | Comma-separated principals to request. If unset, `cssh` requests the destination's login user, resolved via `ssh -G` (falling back to your local login name). |
| `CSSH_AUTOGEN`        | `1` (on)                | Auto-generate a passphraseless ECDSA P-384 keypair when the key is missing. Set `0`/`false`/`no`/`off` to disable and error instead. |
| `CSSH_AUTH`           | `kerberos`              | Authentication method: `kerberos` (SPNEGO) or `oidc` (device flow). See [OIDC authentication](#oidc-authentication-device-flow). |
| `CSSH_TITLE`          | *(unset)*               | Terminal title for the session, e.g. `crb: %r@%n`. Unset or empty leaves the title alone. See [Terminal title](#terminal-title). |

---

## OIDC authentication (device flow)

By default `cssh` authenticates to the API with your Kerberos ticket. If your
Cerberus deployment has OIDC enabled (server-side `oauth:` block), users
**without Kerberos** can authenticate with an OIDC identity provider instead,
via the OAuth 2.0 Device Authorization Grant (RFC 8628).

Point `cssh` at your issuer and client, then opt in with `CSSH_AUTH=oidc` (or
`--oauth` per call):

```sh
export CSSH_AUTH=oidc
export CSSH_OIDC_ISSUER=https://idp.example.com
export CSSH_OIDC_CLIENT_ID=cerberus-cssh
cssh user@host
```

The first sign triggers the device flow:

```
cssh: to authenticate, open this URL in a browser:

    https://idp.example.com/device

and enter the code:  WXYZ-1234

cssh: waiting for authorization (Ctrl-C to abort)...
```

Approve in the browser and `cssh` obtains a bearer token, caches it at
`~/.cache/cerberus/oidc-token.json` (mode `0600`), and completes the request.
Subsequent calls reuse the cached token and — when the IdP grants
`offline_access` — silently refresh it, so you approve **once** and then
`ssh`/`scp`/`rsync` for as long as the refresh token lives. Authorization is by
the token's groups claim mapped to the server's `oidc_groups:`; requested
principals work exactly as with Kerberos.

| Variable                  | Default                                      | Purpose                                                        |
| ------------------------- | -------------------------------------------- | -------------------------------------------------------------- |
| `CSSH_AUTH`               | `kerberos`                                   | `oidc` selects the device flow (or pass `--oauth` per call).   |
| `CSSH_OIDC_ISSUER`        | *(required for OIDC)*                         | OIDC issuer URL; its discovery document is fetched.            |
| `CSSH_OIDC_CLIENT_ID`     | *(required for OIDC)*                         | Public client ID registered for the device grant.             |
| `CSSH_OIDC_SCOPE`         | `openid profile email groups offline_access` | Scopes to request (`offline_access` enables silent refresh).   |
| `CSSH_OIDC_AUDIENCE`      | *(unset)*                                     | Requested token audience; set it if your IdP needs it to mint an access token carrying the API's `aud` (e.g. Auth0). |
| `CSSH_OIDC_TOKEN`         | `access`                                      | Which token to send: `access` or `id`.                        |
| `CSSH_OIDC_CACERT`        | system trust                                  | CA bundle to trust for the IdP's TLS.                          |
| `CSSH_OIDC_CLIENT_SECRET` | *(unset)*                                     | Client secret, if the IdP requires one.                       |
| `CSSH_OIDC_OPEN`          | off                                           | Try to open the verification URL in a browser (`xdg-open`/`open`). |

The cached token file holds the access token and (if issued) a long-lived
refresh token — protect it like any credential. Delete it to force a fresh
browser login: `rm ~/.cache/cerberus/oidc-token.json`.

All URLs `cssh` contacts must be `https://`: `CERBERUS_URL` / `--url`, the OIDC
issuer, and the device-authorization and token endpoints its discovery document
names. Any other scheme (`http://`, `file://`, none) is refused with an error
before anything is sent, and `curl` is additionally pinned to https for both the
request and any redirect (`--proto '=https' --proto-redir '=https'`). There is no
opt-out; put a TLS-terminating proxy in front of a test server instead. `curl` is
also run with `-q` first, so no `.curlrc` is read, wherever `HOME`, `CURL_HOME` or
`XDG_CONFIG_HOME` points; set a proxy with `https_proxy` and a private CA with
`CERBERUS_CACERT` or `CSSH_OIDC_CACERT`. Text
that comes from the server or the IdP (error messages, the device-flow URL and
code) is stripped of terminal control characters before it is printed: ESC
sequences, C0 controls and DEL, and the C1 controls U+0080-U+009F (UTF-8 bytes `C2 80`
to `C2 9F`, which include the single-character CSI and OSC). A lone byte `80`-`9F`
is not removed, because ordinary UTF-8 text is made of such bytes; only a terminal
that is not in UTF-8 mode would act on one. Other UTF-8 text is
left as it is.

Every network call is bounded: `curl` gets `--connect-timeout 10 --max-time 30`
(the policy probe a shorter `--max-time 5`), so a slow or unreachable server or
IdP fails the command instead of hanging the shell. The device flow does not take
the IdP's timers as given: the polling `interval` is clamped to 1-30 seconds (5
when missing or not a number) and `expires_in` to 1-1800 seconds (300 when missing
or not a number), including after a `slow_down` reply.

Bearer tokens, refresh tokens, device codes and the client secret are never
passed to `curl` or `jq` as command-line arguments, where any local user could
read them from `/proc/<pid>/cmdline` while the command runs. `cssh` hands them
to `curl` as a config read from a pipe (`curl -K -`), and they are not written to
temporary files.

---

## Usage

```sh
kinit                                   # once per ticket lifetime
cssh user@host                          # signs (or reuses) cert, then ssh's
cssh --principals root user@host        # request a specific principal set
cssh --force user@host                  # re-sign even if cached cert is valid
cssh --pubkey ~/.ssh/id_rsa.pub host    # sign a non-default key
cssh --cacert /path/to/ca.pem user@host # trust a private CA for the API's TLS
cssh --sign-only                        # refresh the cert silently; don't connect
cssh --sign-only --verbose              # refresh, then print the cert path
cssh --sign-only user@host              # refresh a cert for host's login user
cssh --sign-only --all-principals       # cert for every principal in your group
cssh --self --sign-only                 # fetch a cert for your own identity; don't connect
cssh -- -L 8080:localhost:80 user@host  # pass-through ssh args after --
cssh                                    # prints usage
cssh --help                             # prints usage
```

The cert is written to `<privkey>-cert.pub` (e.g.
`~/.ssh/id_ecdsa-cert.pub`), the conventional OpenSSH path. Inspect it
with:

```sh
ssh-keygen -L -f ~/.ssh/id_ecdsa-cert.pub
```

An explicit sign also writes `<privkey>-cert.requested` — one line with the cert's serial and the principal set
you asked for — which `cssh` uses for its cache decision (see **Cache** below). It is safe to delete; the next
sign recreates it.

---

## Pre-authenticating (scp, rsync, sftp, git…)

`cssh --sign-only` fetches or refreshes the certificate and **exits without
connecting**. It is silent by default; add `--verbose` to print the cert path
(e.g. `cert=$(cssh --sign-only --verbose)`). Use it to authenticate once and
then run other OpenSSH-based tools:

```sh
cssh --sign-only                 # refresh ~/.ssh/id_ecdsa-cert.pub
scp bigfile user@host:/tmp/      # picks up the adjacent cert automatically
rsync -avz dir/ user@host:/dest/ # rsync runs ssh, which loads the cert
sftp user@host
git clone ssh://git@host/repo.git
```

Because the cert is written next to the private key as `<privkey>-cert.pub`,
OpenSSH loads it automatically **when the tool uses that key as a default
identity** — i.e. the default `~/.ssh/id_ecdsa` (or another default name such
as `id_rsa`, `id_ecdsa`). The common case needs no extra flags.

If you signed a **non-default** key (via `CSSH_PUBKEY`/`--pubkey`), or your
`~/.ssh/config` pins a different identity, point the tool at the key explicitly —
OpenSSH then loads the adjacent `<key>-cert.pub`:

```sh
cssh --sign-only --pubkey ~/.ssh/work_key.pub
scp -i ~/.ssh/work_key file user@host:
rsync -e 'ssh -i ~/.ssh/work_key' dir/ user@host:/dest/
```

To force the Cerberus cert and nothing else (mirroring how `cssh` itself
connects — no agent keys, no other identities), pass the same options `cssh`
uses:

```sh
scp -o IdentitiesOnly=yes -i ~/.ssh/id_ecdsa \
    -o CertificateFile=~/.ssh/id_ecdsa-cert.pub file user@host:
```

`--sign-only` still honors caching: it re-signs only when the cert is missing or
within `CSSH_REFRESH_BEFORE` of expiry, so calling it before each command is
cheap. `HOST` is optional in this mode — supply one only to resolve the login
principal from `ssh -G`, or pass `--principals` to mint a cert for the login
names you'll use across tools.

### `--all-principals`

If a single Cerberus group grants you several principals, `--all-principals`
mints one cert covering **all** of them, so you can act as any of those logins
without re-signing per principal:

```sh
cssh --sign-only --all-principals   # e.g. a cert valid for root, ec2-user, deploy
scp file user@host:                 # use whichever principal the target expects
ssh -i ~/.ssh/id_ecdsa root@host2
```

- The server expands the **first group (alphabetically)** you belong to into its
  full `allowed_principals` set — you don't enumerate them.
- It **requires `--sign-only`** (a broad, multi-identity cert is for staging, not
  a single interactive session) and is **mutually exclusive** with
  `--principals`.
- If that first group grants `allowed_principals: ["*"]` (any principal), the
  request is **refused** — an unbounded set can't be enumerated into a cert.
  Request explicit `--principals` instead.
- The broad cert is cached on expiry alone (there's no fixed requested set to
  compare); entitlement changes are picked up on the next re-sign (expiry or
  `--force`).

### Connecting as yourself, and `--self`

If the server has `self_principal` enabled for your realm, you can get a cert for
**your own identity** — the short uid of your Kerberos principal
(`jsmith@FOO.COM` → `jsmith`) — without being enumerated in any group. Two ways:

```sh
cssh jsmith@host             # connect as yourself — accepted implicitly, no flag
cssh host                    # same, when the login equals your Kerberos uid
cssh --self --sign-only      # explicitly fetch your own cert; don't connect
```

- **Just connect.** A normal `cssh jsmith@host` requests principal `jsmith`; the
  server accepts it via the self path because it equals your authenticated uid —
  no group needed, no flag needed. `cssh host` works the same way when the
  resolved login matches your uid (otherwise it requests that other login, which
  still needs a group).
- **`--self`** explicitly fetches a cert for your own uid and **requires
  `--sign-only`** (it means "hand me my cert", not "connect"). It is mutually
  exclusive with `--principals` and `--all-principals`.
- **Combining with `--principals`.** Your own uid can also ride along inside an
  explicit `--principals` list: `cssh --principals root,jsmith --sign-only`
  (as `jsmith`) succeeds as long as some single group grants `root`, even if
  that group doesn't list `jsmith` itself — `self_principal` supplies your own
  uid for free. A principal that is neither your own uid nor covered by a
  single group is still refused.
- Either way the server enforces `self_principal`'s realm allowlist and
  operator-configured denylist (there is no hardcoded `root` floor — self
  issuance for `root` is allowed by default, since this path is how Cerberus
  replaces static root SSH keys), and the issued cert only lets you into
  accounts the server maps to your principal (the account named after your
  uid, or an `AuthorizedPrincipalsFile` entry).

---

## Terminal title

Set `CSSH_TITLE` to have `cssh` name the terminal after the session it opens:

```sh
export CSSH_TITLE='crb: %r@%n'    # cssh web01  ->  "crb: jsmith@web01"
```

The value is literal text plus tokens. The letters are the ones `ssh_config(5)`
uses:

| Token | Replaced by                                                            |
| ----- | ---------------------------------------------------------------------- |
| `%r`  | The login name on the remote host. With `login_as_issued` this is the certificate's principal, not the name you typed. |
| `%h`  | The remote host name, after any `HostName` in your `ssh_config`.        |
| `%n`  | The host as you typed it (the same as `%h` where your `ssh` does not report it). |
| `%u`  | Your local user name.                                                  |
| `%%`  | A percent sign.                                                        |

- **Off by default.** With `CSSH_TITLE` unset or empty `cssh` writes nothing to
  the terminal. Set it per user, or for everyone in
  `/etc/profile.d/cerberus-env.sh`.
- **Terminals only.** The title is set when stdout is a terminal, and never for
  `TERM=dumb` or `TERM=linux`, so `cssh host cmd > file`, a pipe and
  `--sign-only` are unaffected.
- **Restored afterwards.** `cssh` saves the current title before setting its own
  and restores it when the session ends (the xterm title stack). One exception:
  press Ctrl-C while the connection is still being made and the shell can
  abandon `cssh` before it gets to the restore. The title then stays until
  something sets it again, such as a shell prompt that sets titles.
- **Unknown tokens.** Any other `%x`, or a `%` at the very end, makes `cssh`
  print `CSSH_TITLE has an unknown token` and connect with the title left alone.
- **Control characters are removed** from the result, so a host name or a
  principal cannot carry an escape sequence into the title.
- **The remote shell has the last word.** A prompt on the remote host that sets
  the title itself (many distributions' default `bash` prompt does) replaces
  this one once you are logged in.

**tmux.** Inside tmux the title becomes the *pane* title (`#{pane_title}`,
shown on the right of the default status line). The *window* name is a
different thing: tmux derives it from the running program, which is why a
session shows up as `cerberus-session`. To show the title there instead, for
`cssh` sessions only, add this to `~/.tmux.conf`:

```
set -g automatic-rename-format '#{?#{==:#{pane_current_command},cerberus-session},#{pane_title},#{pane_current_command}}'
```

Other terminals that label a tab with the running program's name behave the
same way: they show `cerberus-session` until they are told to use the title.

---

## Behavior

- **Key auto-generation.** If **neither** half of the key exists, `cssh`
  generates a passphraseless ECDSA P-384 keypair at the target path (the key is
  `0600`; a missing key directory is created as `0700`, but an existing
  directory keeps its mode) before signing. A half-present key (one
  file missing) is left untouched and surfaces as an error rather than being
  clobbered. Disable with `CSSH_AUTOGEN=0` to require a pre-existing key.
- **Cache.** A signed cert is reused only when it still covers the request:
  the set of principals it was **requested for** matches the one being
  requested now, its `Valid: from … to …` window doesn't close within
  `CSSH_REFRESH_BEFORE` seconds, **and** the server's authorization policy has
  not changed since it was issued. After every sign `cssh` records
  `<serial> <policy-fingerprint> <requested-set>` in `<privkey>-cert.requested`
  (`-` stands for an all-principals/self request or a server that sent no
  fingerprint). When the serial matches the cached cert, that record is what
  the request is compared against; then `cssh` asks the server for its current
  fingerprint (`GET /policy` — authenticated, cheap, no enclave work, not
  rate-limited) and re-signs if the recorded one is missing or different. The
  probe never prompts: without a Kerberos ticket or a cached OIDC token, or
  against a server that predates `/policy`, it is skipped and the cert is
  reused as before. Without a matching record (a cert signed by an older
  `cssh`, or one you copied in by hand) it falls back to comparing against the
  cert's own principal list and re-signs once to record a fingerprint. Any
  parse failure re-signs rather than reuses.
  A pre-sidecar `cssh` (before this feature) has no such record and re-signs
  on every call once the server maps the requested name — upgrade the
  client before enabling mapping server-side.
- **Login name from the certificate.** A group may set `login_as_issued`, which
  marks its certificates with `login-as-principal@cerberus`. `cssh` then logs in
  as the certificate's principal rather than the name you typed, and prints one
  line to stderr when that changes the account. This is what lets a requested
  name be a *mode*: `cssh root-ro@host` against a `root-ro: $self` mapping gets
  you a cert for your own uid and connects you to your own account. It applies
  only to a single-principal certificate; with several principals there is no
  one account to choose, so the login name is left alone and `cssh` says why.
  The principal is taken from the certificate, so it must be a plain login name:
  1 to 255 characters from `A-Z a-z 0-9 _ . @ -`, starting with a letter, digit
  or `_`. Anything else (a leading `-`, a space, `;`, `$(...)`, ...) makes `cssh`
  stop with `the certificate's principal is not a usable login name` and run no
  `ssh` at all; it does not fall back to the name you typed.
- **Principal switching.** A cert issued for `principalA` cannot authenticate
  as `principalB`, so `cssh alice@host` then `cssh deploy@host` (both in one
  Cerberus group) transparently re-signs on the switch instead of reusing
  alice's cert. The cert's principals may legitimately differ from what you
  requested: a group can map a requested name to a role principal
  (`root: global-root` in `allowed_principals`), in which case `cssh root@host`
  yields a cert whose principal is `global-root` — that is what the sidecar
  above is for. A group may also map it to `$self`, in which case the cert
  carries **your own uid** — `cssh root@host` yields a cert for `jsmith`, and
  the host decides which accounts that principal may open.
  A server-side mapping change is picked up on your next `cssh`
  call (the policy fingerprint changes), or immediately with `--force`.
- **Principal selection.** With `CSSH_PRINCIPALS`/`--principals` unset, `cssh`
  asks `ssh -G <args>` for the login user it would use for the destination —
  covering `user@host`, `-l user`, and `ssh_config` `User` directives — and
  requests a cert for that principal. If `ssh -G` yields nothing it falls back
  to your local login name.
- **Identity locking.** `cssh` invokes ssh with
  `-o IdentitiesOnly=yes -o PreferredAuthentications=publickey -i <privkey>
  -o CertificateFile=<cert>`. This disables agent forwarding of unrelated keys
  and any `IdentityFile` entries from `~/.ssh/config`, so only the Cerberus cert
  can authenticate the connection.
- **TGT check.** Before calling the signing API, `cssh` runs a robust check
  on the Kerberos cache and reports the actual failure mode (no cache,
  expired TGT, principal mismatch) so the user knows whether to `kinit`
  or something more.
- **Atomic write.** The signed cert is written to a `mktemp` file on the
  destination filesystem, validated with `ssh-keygen -L` (an unparseable
  response is discarded, never published), then `mv -f`'d into place — so a
  partial or malformed cert never lands on disk and breaks future ssh runs.

---

## Troubleshooting

| Symptom                                                     | Likely cause                                                                                           |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `cssh: no Kerberos credential cache (run: kinit)`           | No cache file. Run `kinit`.                                                                            |
| `cssh: TGT for X@REALM is expired (...) — run: kinit`       | Cache exists but the TGT has expired. Re-`kinit`.                                                      |
| `cssh: signing failed (HTTP 403): Not authorized for ...`   | The principal you requested isn't in any group you belong to in the Cerberus config.                   |
| `cssh: signing failed (HTTP 400): SSH key not accepted: ...` | The key's type is not CNSA 1.0 approved: Ed25519, ECDSA P-256, RSA below 3072 bits and FIDO `sk-*` keys are refused. `cssh` never changes an existing key. | Generate an approved key with `ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa`, or point `CSSH_PUBKEY` at an approved key. Users with an old `~/.ssh/id_ed25519` and the default config get a P-384 key generated automatically on first run, because the default path is now `~/.ssh/id_ecdsa`. |
| `cssh: signing failed (HTTP 401): ...`                      | SPNEGO auth was rejected. Common causes: keytab kvno mismatch with the KDC, clock skew >5 min, no TGT, or a TGT obtained under a name other than your account name (`kinit` with the account name). |
| sshd rejects with `Certificate option "permit-pty" corrupt` | Server-side config bug — a flag-style cert extension was given a non-empty value. Fix the YAML.        |
| ssh asks for a password                                     | The cert was issued for a different principal than the SSH login name. Use `--principals <login>`.     |
| `cssh: the public key path must end in .pub; ...`          | `CSSH_PUBKEY`/`--pubkey` names a file without the `.pub` suffix, usually the private key. Pass the `.pub` file. |
| `cssh: <path> is not a single-line public key ...`          | The file is not exactly one `<type> <base64> [comment]` line, or it mentions `PRIVATE KEY`. `cssh` uploads the file as is, so it refuses anything else before sending. |
| `cssh: the certificate's principal is not a usable login name: ...` | The group sets `login_as_issued` and the issued principal holds characters outside `A-Za-z0-9_.@-` (or is over 255 characters). Fix the principal or the mapping target in the server config. |
| `cssh: OIDC auth needs CSSH_OIDC_ISSUER and CSSH_OIDC_CLIENT_ID` | `CSSH_AUTH=oidc`/`--oauth` but the issuer/client aren't set. Set them (see [OIDC authentication](#oidc-authentication-device-flow)). |
| `cssh: issuer advertises no device_authorization_endpoint`  | The IdP's discovery doc lacks device-grant support, or the client isn't allowed to use it. Enable the device flow for the client. |
| `cssh: device code expired ...`                             | You didn't approve in the browser in time (at most 30 minutes, whatever the IdP offered). Run `cssh --oauth` again. |
| OIDC user gets `signing failed (HTTP 403)`                  | The token's groups claim matches no `oidc_groups:` group for the principal requested.                  |

If a cached cert seems wrong, the safest reset is:

```sh
rm -f ~/.ssh/id_ecdsa-cert.pub ~/.ssh/id_ecdsa-cert.requested
cssh --force user@host
```

---

## Installing

The canonical script lives at
[`packaging/profile.d/cssh.sh`](../packaging/profile.d/cssh.sh). It only
*defines* the `cssh` function — sourcing it runs nothing — so it is safe to load
from bash, zsh, or dash/sh.

### System-wide (`/etc/profile.d`)

```sh
sudo install -m 0644 packaging/profile.d/cssh.sh /etc/profile.d/cssh.sh
```

`/etc/profile.d/*.sh` is sourced for **login** shells:

- **bash** picks it up via `/etc/profile`. To also cover non-login interactive
  bash (new terminal tabs), source it from `/etc/bashrc` (RHEL / Fedora /
  Amazon Linux) or `/etc/bash.bashrc` (Debian / Ubuntu):
  ```sh
  [ -r /etc/profile.d/cssh.sh ] && . /etc/profile.d/cssh.sh
  ```
- **zsh** reads `/etc/profile.d/*.sh` **only** if the system's zsh startup
  sources `/etc/profile`. Debian / Ubuntu / Arch do this via `/etc/zprofile`
  (`emulate sh -c 'source /etc/profile'`). On RHEL / Fedora / Amazon Linux, add
  the same one-liner to `/etc/zshrc` (or `/etc/zsh/zshrc`).

Set the site endpoint once for all users in `/etc/profile.d/cerberus-env.sh`
(shipped alongside `cssh.sh` by the `cerberus-client` package). That file is
config and your edits survive package upgrades — `%config(noreplace)` on RPM,
`backup=()` on Arch, a dpkg conffile on Debian. `cssh.sh` is the opposite: plain
code, replaced on every upgrade **even if you edited it**, so fixes always
apply. On Debian that means `/etc/profile.d/cssh.sh` is a symlink to
`/usr/lib/cerberus/cssh.sh`, since a modified file under `/etc` would otherwise
be frozen as a conffile. Don't put site config in `cssh.sh`.

```sh
# /etc/profile.d/cerberus-env.sh
export CERBERUS_URL=https://cerberus.example.com:8443
export CERBERUS_CACERT=/etc/pki/ca-trust/source/anchors/cerberus-ca.pem
```

If you install `cssh.sh` by hand (not via the package), export the same
variables from wherever you manage environment — your own
`/etc/profile.d/cerberus-env.sh`, `~/.bashrc`/`~/.zshrc`, or config management.

### Per-user

Source the script from your rc file (works in both shells):

```sh
echo '. /etc/profile.d/cssh.sh' >> ~/.bashrc    # or ~/.zshrc
```

or, if you are not installing it system-wide, drop `cssh.sh` anywhere and source
that path instead.

### Notes on shell portability

- The script is quoted so it behaves identically under bash and **native** zsh.
  In particular, the optional `--cacert` argument is passed via an explicit
  branch rather than the `${cacert:+--cacert "$cacert"}` idiom, which
  word-splits in bash but **not** in native zsh (there curl would receive
  `--cacert <path>` as a single mangled argument).
- Certificate freshness is computed with GNU `date -d`, falling back to BSD/macOS
  `date -j -f`; if neither can parse the timestamp, `cssh` re-signs rather than
  trust an unparseable window.

## Extend an existing session

A certificate with both empty flag extensions `permit-session-renewal@cerberus`
and `terminate-on-cert-expiry@cerberus` enables session renewal. Connect normally
with `cssh root-ro@host`; inside that session, run `cssh --extend` (no arguments).
The remote command delegates to `logsh extend`, which submits the renewal request
to the privileged session supervisor. Authentication, certificate issuance, and
proof of ownership of the original SSH key take place on your local workstation.
Keep your local Kerberos ticket or OIDC authentication available. An encrypted
private key must be unlocked in your local ssh-agent.

The local helper checks the renewed certificate before it hands it on: the CA's
signature must verify and the certificate must be valid now, in addition to
carrying the same identity and policy as the original. For an RSA key the
ownership proof is an `rsa-sha2-512` signature, never the SHA-1 `ssh-rsa` form;
if the key's signer (for example an old agent) cannot produce that, the renewal
is refused. The remote `logsh extend` must therefore accept `rsa-sha2-512`
proofs for RSA keys. ECDSA keys are unaffected.

Renewal never prompts. The workstation helper runs `cssh` without a terminal while
the session is open, so with OIDC it may use a cached token or refresh it silently,
but it never starts the interactive device sign-in; a remote peer that can ask for
renewals cannot make sign-in prompts appear on your workstation. If the cached token
has expired and cannot be refreshed, the renewal fails and the existing deadline
stays in effect. Run `cssh --oauth --sign-only` in a terminal to sign in again,
then retry `cssh --extend`. (The helper marks this mode by setting
`CSSH_CERT_OUTPUT`, an internal variable; do not set it yourself.)

Install the architecture-specific `cerberus-client` package, including
`/usr/bin/cerberus-session`, on the workstation. The helper creates a private
Unix socket, forwards it through the active SSH connection, and removes its local
files when SSH exits. Renewable sessions disable SSH connection multiplexing.
Without the helper, `cssh` still connects, over plain `ssh` and with no renewal
bridge, and warns that `cssh --extend` will not work in that session. Inside such
a session `logsh extend` reports "this session has no renewal bridge".
The destination must install the cssh shell wrapper and a renewal-aware logsh
supervisor. Ensure `logsh` is on the remote shell's PATH (some installations put
it in `/usr/sbin`). Configure the destination sshd's applicable `Match` block:

```sshconfig
AcceptEnv CERBERUS_RENEW_SOCKET
AllowStreamLocalForwarding remote
AllowTcpForwarding remote
PermitListen none
```

Replace an existing `AllowTcpForwarding no` in that block rather than adding a
second directive later: sshd uses the first applicable value. OpenSSH 10.5 also
uses the TCP forwarding permission to authorize remote Unix-socket forwarding,
so `AllowTcpForwarding no` prevents the renewal bridge. `PermitListen none`
blocks remote TCP listeners while the Unix-socket bridge remains available.
Keep any separate local TCP forwarding restrictions as required by site policy.
The certificate needs empty `permit-port-forwarding`,
`permit-session-renewal@cerberus`, and `terminate-on-cert-expiry@cerberus` flags.
Forwarded socket names alone do not authorize renewal.

The renewal preserves the original requested principal or mode (for example
`root-ro`) and original key identity. It cannot increase the running session's
permissions. Failed authentication or a changed certificate identity leaves the
existing deadline in effect. So does a renewed certificate whose principals,
critical options (such as `source-address`) or extensions differ from the original,
for example after a policy change: the bridge refuses it, tells the remote side only
that the certificate changed, and logs the differing field on the workstation
(`session.renew.policy_changed`). Connect again to pick up the new policy. No credentials or private keys are sent remotely.
For a cssh script installed elsewhere, set `CSSH_SCRIPT_PATH` to its absolute path;
bash and zsh also capture the path when sourcing this file. A relative path is resolved
when the file is sourced. If the result is not an absolute path to a file, `cssh` connects
over plain `ssh` without the renewal bridge and says so for a renewable certificate, and
`cerberus-session` refuses a relative `--script`.
